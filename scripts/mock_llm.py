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

POST /v1/completions is the legacy route: it echoes the prompt, streams too,
and honours LEAK_SSN. POST /v1/moderations flags any input containing FLAG_ME.
POST /v1/rerank scores documents by how many of the query's words they hold,
in Cohere's format, with the documents as they arrived if asked to return them.
GET /v1/models lists a few models.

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


def build_text_completion(request: dict[str, Any]) -> dict[str, Any]:
    """Return an OpenAI shaped legacy completion echoing the prompt.

    Args:
        request: The parsed legacy completions request body.

    Returns:
        A legacy completion response body.
    """

    prompt = request.get("prompt")
    if isinstance(prompt, list):
        prompt = prompt[-1] if prompt else ""
    text = f"echo: {prompt}"
    if _LEAK_TRIGGER in str(prompt):
        text += f" The SSN on file is {_FAKE_SSN}."
    prompt_tokens = len(str(prompt).split())
    completion_tokens = len(text.split())
    return {
        "id": f"cmpl-{uuid.uuid4().hex}",
        "object": "text_completion",
        "created": int(time.time()),
        "model": request.get("model", "mock"),
        "choices": [{"index": 0, "text": text, "finish_reason": "stop", "logprobs": None}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def build_moderation(request: dict[str, Any]) -> dict[str, Any]:
    """Return an OpenAI shaped moderation: one result per input, no usage.

    Args:
        request: The parsed moderations request body.

    Returns:
        A moderations response body.
    """

    raw = request.get("input")
    inputs = raw if isinstance(raw, list) else [raw]
    return {
        "id": f"modr-{uuid.uuid4().hex}",
        "model": request.get("model", "mock"),
        "results": [
            {
                "flagged": "FLAG_ME" in json.dumps(item),
                "categories": {"harassment": "FLAG_ME" in json.dumps(item)},
                "category_scores": {"harassment": 0.9 if "FLAG_ME" in json.dumps(item) else 0.0},
            }
            for item in inputs
        ],
    }


def build_rerank(request: dict[str, Any]) -> dict[str, Any]:
    """Return a Cohere shaped rerank, best first.

    Args:
        request: The parsed rerank request body.

    Returns:
        A rerank response body.
    """

    query = set(str(request.get("query", "")).lower().split())
    documents = request.get("documents") or []

    def score(document: Any) -> float:
        text = document.get("text", "") if isinstance(document, dict) else str(document)
        return len(query & set(text.lower().split())) / max(len(query), 1)

    ranked = sorted(enumerate(documents), key=lambda item: score(item[1]), reverse=True)
    results = []
    for index, document in ranked[: request.get("top_n") or len(ranked)]:
        result: dict[str, Any] = {"index": index, "relevance_score": score(document)}
        if request.get("return_documents"):
            text = document if isinstance(document, str) else document.get("text", "")
            result["document"] = {"text": text}
        results.append(result)
    words = len(query) + sum(len(json.dumps(document).split()) for document in documents)
    return {
        "id": f"rerank-{uuid.uuid4().hex}",
        "results": results,
        "meta": {
            "api_version": {"version": "1"},
            "billed_units": {"search_units": 1},
            "tokens": {"input_tokens": words},
        },
    }


_MODELS = ("mock-model", "mock-embedding", "omni-moderation-latest", "mock-rerank")
_JSON_ROUTES = {
    "/v1/embeddings": build_embeddings,
    "/v1/moderations": build_moderation,
    "/v1/rerank": build_rerank,
    # Cohere's newer path, which LiteLLM's Cohere provider calls.
    "/v2/rerank": build_rerank,
}


class _Handler(BaseHTTPRequestHandler):
    """Serves the model routes of the OpenAI API, rerank, and GET /health."""

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        elif self.path == "/v1/models":
            data = [
                {"id": model, "object": "model", "created": 0, "owned_by": "mock"}
                for model in _MODELS
            ]
            self._send(200, {"object": "list", "data": data})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        generates = self.path in ("/v1/chat/completions", "/v1/completions")
        if not generates and self.path not in _JSON_ROUTES:
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("content-length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON"})
            return
        if self.path in _JSON_ROUTES:
            self._send(200, _JSON_ROUTES[self.path](body))
            return
        if self.path == "/v1/completions":
            completion = build_text_completion(body)
            if body.get("stream"):
                include_usage = (body.get("stream_options") or {}).get("include_usage") is True
                self._stream_text(completion, include_usage=include_usage)
            else:
                self._send(200, completion)
            return
        completion = build_completion(body)
        if body.get("stream"):
            include_usage = (body.get("stream_options") or {}).get("include_usage") is True
            self._stream(completion, include_usage=include_usage)
        else:
            self._send(200, completion)

    def _stream_text(self, completion: dict[str, Any], *, include_usage: bool) -> None:
        """Send a legacy completion as an event stream, in five character pieces."""

        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        meta = {k: completion[k] for k in ("id", "object", "created", "model")}

        def event(text: str, finish: str | None = None) -> None:
            choice = {"index": 0, "text": text, "finish_reason": finish, "logprobs": None}
            chunk = {**meta, "choices": [choice]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.flush()

        text = completion["choices"][0]["text"]
        for start in range(0, len(text), 5):
            event(text[start : start + 5])
        event("", finish="stop")
        if include_usage:
            chunk = {**meta, "choices": [], "usage": completion["usage"]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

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
