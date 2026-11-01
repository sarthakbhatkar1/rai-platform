"""Minimal OpenAI compatible model server for local runs and tests.

Lets the full VanLLM stack run end to end without any provider API key. Point
the gateway at it instead of LiteLLM:

    python scripts/mock_llm.py --port 8002
    GATEWAY_LITELLM_BASE_URL=http://localhost:8002

It echoes the latest user message, so callers can see exactly what reached the
model (for example, whether input redaction applied). If the message contains
LEAK_SSN, the reply includes a fake US SSN, to exercise output scanning. If
it contains ECHO_ALL, the reply lists every message it received, so callers
can check what reached the model from earlier turns.

With "stream": true it answers with server sent events, the reply split into
five character pieces, so tokens such as the fake SSN arrive split across
events, as they do from real models. With stream_options.include_usage, the
last event before [DONE] carries the usage, as OpenAI sends it.

Usage counts one token per word: the prompt's words across every message,
and the reply's words.

POST /v1/embeddings answers with a short vector per input, the same for the
same text, as floats or, with "encoding_format": "base64", as OpenAI encodes
them. The OpenAI SDK asks for base64 by default. Usage counts the input's words.

Standard library only, so it runs wherever Python does.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# Voided by the Social Security Administration (it was printed on a sample
# card in an advertisement), so it belongs to nobody, but it is a valid number
# that real PII detectors, unlike for 000-12-3456, recognise.
_FAKE_SSN = "219-09-9999"
_LEAK_TRIGGER = "LEAK_SSN"
_ECHO_ALL_TRIGGER = "ECHO_ALL"


def build_completion(request: dict[str, Any]) -> dict[str, Any]:
    """Return an OpenAI shaped chat completion echoing the latest user message.

    Args:
        request: The parsed chat completions request body.

    Returns:
        A chat completion response body.
    """

    messages = request.get("messages") or []
    user_text = next(
        (m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), ""
    )
    reply = f"echo: {user_text}"
    if _ECHO_ALL_TRIGGER in user_text:
        reply = "echo all: " + " | ".join(m.get("content", "") for m in messages)
    if _LEAK_TRIGGER in user_text:
        reply += f" The SSN on file is {_FAKE_SSN}."
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": request.get("model", "mock"),
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": reply},
                "finish_reason": "stop",
            }
        ],
        "usage": _usage(messages, reply),
    }


def _usage(messages: list[dict[str, Any]], reply: str) -> dict[str, int]:
    """One token per word, so callers can predict the counts."""

    prompt = sum(len(str(m.get("content") or "").split()) for m in messages)
    completion = len(reply.split())
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


_EMBEDDING_DIMENSIONS = 8


def build_embeddings(request: dict[str, Any]) -> dict[str, Any]:
    """Return an OpenAI shaped embeddings reply.

    Args:
        request: The parsed embeddings request body.

    Returns:
        An embeddings response body.
    """

    raw = request.get("input")
    # A list of strings or of token lists is a batch; anything else is one input.
    inputs = raw if isinstance(raw, list) and raw and isinstance(raw[0], (str, list)) else [raw]
    data = []
    for index, item in enumerate(inputs):
        digest = hashlib.sha256(str(item).encode()).digest()
        vector = [byte / 255 for byte in digest[: _EMBEDDING_DIMENSIONS]]
        embedding: Any = vector
        if request.get("encoding_format") == "base64":
            packed = struct.pack(f"<{len(vector)}f", *vector)
            embedding = base64.b64encode(packed).decode()
        data.append({"object": "embedding", "index": index, "embedding": embedding})
    tokens = sum(
        len(item.split()) if isinstance(item, str) else len(item) if isinstance(item, list) else 1
        for item in inputs
    )
    return {
        "object": "list",
        "model": request.get("model", "mock"),
        "data": data,
        "usage": {"prompt_tokens": tokens, "total_tokens": tokens},
    }


class _Handler(BaseHTTPRequestHandler):
    """Serves POST /v1/chat/completions, POST /v1/embeddings, and GET /health."""

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path not in ("/v1/chat/completions", "/v1/embeddings"):
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("content-length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON"})
            return
        if self.path == "/v1/embeddings":
            self._send(200, build_embeddings(body))
            return
        completion = build_completion(body)
        if body.get("stream"):
            include_usage = (body.get("stream_options") or {}).get("include_usage") is True
            self._stream(completion, include_usage=include_usage)
        else:
            self._send(200, completion)

    def _stream(self, completion: dict[str, Any], *, include_usage: bool) -> None:
        """Send a completion as an OpenAI style event stream."""

        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        # No content length: the stream ends when the connection closes.
        self.send_header("connection", "close")
        self.end_headers()
        meta = {k: completion[k] for k in ("id", "created", "model")}
        meta["object"] = "chat.completion.chunk"

        def event(delta: dict[str, Any], finish: str | None = None) -> None:
            chunk = {**meta, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.flush()

        text = completion["choices"][0]["message"]["content"]
        event({"role": "assistant", "content": ""})
        for start in range(0, len(text), 5):
            event({"content": text[start : start + 5]})
        event({}, finish="stop")
        if include_usage:
            chunk = {**meta, "choices": [], "usage": completion["usage"]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep request logging quiet."""


def main() -> None:
    """Parse arguments and serve until interrupted."""

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8002)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    print(f"mock LLM listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
