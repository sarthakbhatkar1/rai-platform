# vanllm-guardrail

Registry based scanner executor. Receives batch scan requests with guardrail ids
and content, resolves ids to scanner implementations, runs all scanners
concurrently via asyncio.gather, caches results by content for idempotency, and
fires async audit events to the management service.

## Scanners

Only the scanners listed in `GUARDRAIL_ENABLED_SCANNERS` are loaded. The
default set runs on a CPU and downloads without a Hugging Face login.

| Guardrail id | Type | Model | Default | Notes |
| --- | --- | --- | --- | --- |
| `pii-v1` | pii | Microsoft Presidio with spaCy `en_core_web_sm` | yes | Pattern based entities; redacts |
| `jailbreak-protectai-v2` | jailbreak | `protectai/deberta-v3-base-prompt-injection-v2` | yes | Apache 2.0, about 100 ms per message on CPU |
| `content-safety-hap-38m` | content_safety | `ibm-granite/granite-guardian-hap-38m` | yes | Apache 2.0, a few ms; hate, abuse and profanity only |
| `topic-guard-minilm-v1` | topic_guard | `sentence-transformers/all-MiniLM-L6-v2` | yes | Apache 2.0; needs `allowed_topics` in the policy |
| `content-safety-granite-guardian-2b` | content_safety | `ibm-granite/granite-guardian-3.1-2b` | no | Broad harm coverage; about 6 GB of memory, slow on CPU |
| `jailbreak-promptguard-v2` | jailbreak | `meta-llama/Llama-Prompt-Guard-2-86M` | no | Gated: needs `HF_TOKEN` with approved access |
| `content-safety-llamaguard-3-1b` | content_safety | `meta-llama/Llama-Guard-3-1B` | no | Gated: needs `HF_TOKEN` with approved access |

To enable opt-in scanners, list every scanner you want, for example:

```bash
GUARDRAIL_ENABLED_SCANNERS='["pii-v1","jailbreak-protectai-v2","content-safety-granite-guardian-2b"]'
```

A policy that references a scanner that is not loaded gets a BLOCK result for
it, so a misconfiguration fails closed.

Classifier scanners (jailbreak, HAP) scan long text in overlapping windows of
about 500 tokens, so content past the first window is never skipped.

## Real models

Install them with the `models` extra (`pip install -e ".[models]"`); the
Dockerfile does this by default, with PyTorch's CPU build. Weights download from
Hugging Face on first start into `GUARDRAIL_MODEL_CACHE_DIR` (default: the
Hugging Face cache, `HF_HOME`).

## Stub mode

Set `GUARDRAIL_STUB_MODELS=true` to run the service without downloading models.
Each scanner falls back to a keyword or regex heuristic, which is trivially
bypassed. This is for local development and CI only, never production; the
service logs a warning at startup when it is on.

## Ports

- REST: 8001
- gRPC: 50051
