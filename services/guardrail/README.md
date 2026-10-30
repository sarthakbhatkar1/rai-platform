# arbiter-guardrail

Registry based scanner executor. Receives batch scan requests with guardrail ids
and content, resolves ids to scanner implementations, runs all scanners
concurrently via asyncio.gather, caches results by turn_id for idempotency, and
fires async audit events to the management service.

## Scanners

| Guardrail id                   | Type           | Backing model                              |
| ------------------------------ | -------------- | ------------------------------------------ |
| pii-v1                         | pii            | Microsoft Presidio                         |
| jailbreak-promptguard-v2       | jailbreak      | meta-llama/Prompt-Guard-2-86M              |
| content-safety-llamaguard-4    | content_safety | meta-llama/LlamaGuard-4-12B                |
| topic-guard-minilm-v1          | topic_guard    | sentence-transformers/all-MiniLM-L6-v2     |

## Stub mode

Set `GUARDRAIL_STUB_MODELS=true` to run the service without downloading models.
Each scanner falls back to a lightweight rule based implementation. This is
intended for local development and CI, never production.

## Ports

- REST: 8001
- gRPC: 50051
