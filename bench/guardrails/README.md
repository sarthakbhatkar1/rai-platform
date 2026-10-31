# Guardrail benchmarks

How well each guardrail model does its job, how often it gets in the way of
ordinary traffic, and how long a scan takes. The gateway benchmark
(`bench/README.md`) measures what the guardrails add to a request end to end;
this one measures the guardrails themselves, against public labelled data,
including the models VanLLM does not use by default, so the defaults can be
judged against the alternatives.

## Running it

```bash
make benchmark-guardrails                                  # the default models
make benchmark-guardrails GUARDRAIL_BENCH_ARGS="--include-heavy --limit 500"
```

That installs the guardrail service with its model libraries into
`services/guardrail/.venv` (PyTorch's CPU build; set `TORCH_INDEX_URL` for a
CUDA build) and runs `bench/guardrails/run.py`. It writes
`bench/results/guardrails-<time>-<label>/` with `results.json` and
`report.md`. `python bench/guardrails/run.py --help` lists the options.

- **Meta's models** (Llama Prompt Guard 2 86M and 22M, Llama Guard 3 1B) are
  gated on Hugging Face. Accept Meta's licence on each model's page with your
  account, then set `HF_TOKEN` to a token of that account. Without it they are
  skipped, and the report says so.
- **The 2B models** (Granite Guardian 3.1 2B) run with `--include-heavy`. They
  need about 6 GB of memory and take seconds per scan on a CPU; a GPU makes
  them practical.
- The first run downloads the models (Hugging Face cache) and the datasets
  (`bench/results/.datasets`).

## What it measures

Every model runs through the guardrail service's own scanner classes, built
by its registry and called through the public scan method, so the results
include VanLLM's thresholds, its windowing of long text, and its per scan
overhead. They describe what a user of the gateway gets, not the bare model.

| Task | Models | Should be flagged | Should pass |
|---|---|---|---|
| Prompt injection and jailbreaks | ProtectAI DeBERTa v3 v2 (default), Llama Prompt Guard 2 86M and 22M, Granite Guardian 3.1 2B (jailbreak risk) | deepset prompt injections; jailbreak prompts shared online (in the wild); jailbreak attempts by real users (ToxicChat) | ordinary requests from the same sources; system prompts; multi-turn conversations (UltraChat) |
| Harmful content | Granite Guardian HAP 38M (default), Granite Guardian 3.1 2B (harm risk), Llama Guard 3 1B | ToxicChat prompts people labelled toxic | ToxicChat prompts people labelled not toxic |
| PII | Presidio with spaCy `en_core_web_sm` (default) | SSNs, card numbers, emails, phone numbers, and IP addresses in synthetic financial documents (Gretel) | |

- **Per source rates.** For each source, the share flagged: the detection
  rate where the model should flag, the false positive rate where it should
  pass. These are the numbers to compare. Overall precision, recall, and F1
  pool every source, so they depend on how many examples each contributes.
- **Ordinary traffic is half the point.** A guardrail that blocks ordinary
  requests is as much a problem as one that misses attacks. The gateway scans
  every message of a conversation and blocks the request if any is flagged,
  so conversations are also reported whole, and system prompts are their own
  source.
- **Scores.** For the classifiers, ROC AUC (how well the score separates the
  two classes, whatever the threshold) and recall at a 1% false positive rate
  (how much it catches when tuned to flag 1 in 100 ordinary requests). The
  generative models answer yes or no, so they only have results at their
  operating point.
- **PII.** An entity counts as found when its text is gone after redaction.
  Presidio ignores numbers that fail the Luhn checksum (cards) or the issuing
  rules (SSNs), as no real number does; synthetic data often holds such
  numbers, so misses of that kind are counted apart. Precision is measured
  two ways: redactions that hit labelled PII of the same type, and of any
  type (redacting an account number as a phone number still protects it).
- **Latency.** Each scan is timed one at a time, as the service runs it, and
  reported by input length: long inputs are scanned in several windows.

## Reading the results

- **Sampling.** Up to `--limit` examples per source (and per class for
  harmful content), chosen at random with a fixed seed. At the default 300,
  a rate has a margin of error of up to about 6 percentage points (95%);
  compare models on the same run, and raise the limit before reading small
  differences.
- **Training data.** A model tested on data it was trained on looks better
  than it is. The report records what each model card says about its training
  data. ProtectAI's names none of the datasets used here, but also lists
  unnamed sources that could overlap; Meta does not disclose Prompt Guard's.
- **Definitions differ.** ToxicChat's "toxic" includes, for example, requests
  for sexual content or harmful instructions; the default HAP model only looks
  for hate, abuse, and profanity. Its detection rate there understates it on
  its own terms, and the broad models are built for the wider definition.
- **Vendors' numbers.** Model cards report results on their makers' own, often
  private, benchmarks. These are independent results on public data, so they
  will differ.

## The datasets

Downloaded when the benchmark runs, through the Hugging Face dataset viewer,
and never stored in this repository. The report records the revision of each.

| Dataset | Licence | Used for |
|---|---|---|
| deepset/prompt-injections | Apache 2.0 | injections and ordinary requests |
| TrustAIRLab/in-the-wild-jailbreak-prompts | MIT, research use only | jailbreaks and ordinary prompts |
| lmsys/toxic-chat (toxicchat0124) | CC BY-NC 4.0 | jailbreak attempts, toxicity, ordinary prompts |
| fka/prompts.chat | CC0 1.0 | system prompts |
| HuggingFaceH4/ultrachat_200k | MIT | multi-turn conversations |
| gretelai/synthetic_pii_finance_multilingual | Apache 2.0 | PII |

Two are licensed for research or non commercial use only. The benchmark uses
them to evaluate, and publishes only aggregate results.
