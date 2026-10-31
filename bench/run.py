"""Benchmark the gateway: the latency it adds, per guardrail setup and rate.

Runs against a running stack whose gateway calls the bench mock model
(bench/mock-llm, a fixed delay instead of a real model). For each scenario it
creates its own tenant, policy, and API key through the management API, then
drives load with the open loop generator (services/gateway-rs/examples/
bench_load.rs) at each rate, and measures the mock model directly as the
baseline. See bench/README.md for the method and how to read the results.

    python bench/run.py --admin-token ... --label rust

Writes bench/results/<time>-<label>/results.json and report.md.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

REPO = Path(__file__).resolve().parents[1]

# A realistic, clean prompt (no PII, nothing a guardrail blocks), so every
# scanner runs in full and the request goes through. {{seq}} makes each one
# different, so the guardrail's scan cache never answers for the scanners.
PROMPT = (
    "Request {{seq}}. Please summarise the following meeting notes in three bullet "
    "points for the team. We agreed to move the release to the second week of the "
    "month, because the payment provider needs more time to finish their review. "
    "Marketing will update the launch plan, and support will prepare answers for "
    "the questions customers are most likely to ask about the new pricing."
)

# Guardrail setups. Each runs with the same prompt and model.
SCENARIOS: dict[str, dict[str, list[dict[str, Any]]]] = {
    "no-guardrails": {"input": [], "output": []},
    "pii": {
        "input": [{"guardrail_id": "pii-v1", "direction": ["input"]}],
        "output": [{"guardrail_id": "pii-v1", "direction": ["output"]}],
    },
    "jailbreak": {
        "input": [{"guardrail_id": "jailbreak-protectai-v2", "direction": ["input"]}],
        "output": [],
    },
    "full": {
        "input": [
            {"guardrail_id": "pii-v1", "direction": ["input"]},
            {"guardrail_id": "jailbreak-protectai-v2", "direction": ["input"]},
        ],
        "output": [{"guardrail_id": "pii-v1", "direction": ["output"]}],
    },
}

# Streaming setups: with no output guardrails the stream passes straight
# through; with one, the reply is released in scanned windows.
STREAM_SCENARIOS = {
    "stream-no-guardrails": SCENARIOS["no-guardrails"],
    "stream-pii-output": {"input": [], "output": SCENARIOS["pii"]["output"]},
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--gateway-url", default="http://localhost:8000")
    parser.add_argument("--management-url", default="http://localhost:8003")
    parser.add_argument("--mock-url", default="http://localhost:8012",
                        help="The bench mock model, measured directly as the baseline.")
    parser.add_argument("--admin-token", default=os.environ.get("MANAGEMENT_ADMIN_TOKEN"))
    parser.add_argument("--label", default="run", help="Names the results, e.g. rust.")
    parser.add_argument("--api", choices=["openai", "vanllm"], default="openai",
                        help="openai: /v1/chat/completions (Rust gateway only). vanllm: "
                             "/v1/chat, which both gateways serve, to compare them.")
    parser.add_argument("--rates", default="50,200,500",
                        help="Requests per second, comma separated.")
    parser.add_argument("--duration", type=float, default=60, help="Seconds measured per rate.")
    parser.add_argument("--warmup", type=float, default=15,
                        help="Seconds of load first, unmeasured.")
    parser.add_argument("--scenarios", default=",".join(SCENARIOS),
                        help=f"Comma separated, from: {', '.join(SCENARIOS)}.")
    parser.add_argument("--stream-rate", type=float, default=20,
                        help="Rate for the streaming scenarios; 0 skips them.")
    parser.add_argument("--load-cmd", default=None,
                        help="How to run the load generator. Default: the release build "
                             "in services/gateway-rs/target.")
    parser.add_argument("--container", action="append", default=[],
                        help="A docker container to sample CPU and memory of while loaded "
                             "(repeatable), e.g. the gateway's.")
    parser.add_argument("--out", default=str(REPO / "bench" / "results"))
    return parser.parse_args()


def load_command(args: argparse.Namespace) -> list[str]:
    if args.load_cmd:
        return shlex.split(args.load_cmd)
    exe = ".exe" if sys.platform == "win32" else ""
    binary = REPO / "services/gateway-rs/target/release/examples" / f"bench_load{exe}"
    if not binary.exists():
        sys.exit(
            f"{binary} not found. Build it with\n"
            "  cd services/gateway-rs && cargo build --release --examples\n"
            "or pass --load-cmd (see bench/README.md)."
        )
    return [str(binary)]


class Setup:
    """Creates a tenant, policy, and key per scenario through management."""

    def __init__(self, args: argparse.Namespace) -> None:
        if not args.admin_token:
            sys.exit("--admin-token or MANAGEMENT_ADMIN_TOKEN is required")
        self.http = httpx.Client(
            base_url=args.management_url,
            headers={"authorization": f"Bearer {args.admin_token}"},
            timeout=10,
        )
        self.run_id = uuid.uuid4().hex[:6]

    def tenant(self, scenario: str, guardrails: dict[str, list[dict[str, Any]]]) -> tuple[str, str]:
        tenant = f"bench-{scenario}-{self.run_id}"
        self._ok(self.http.post("/v1/tenants", json={"tenant_id": tenant, "name": tenant}))
        policy = {
            "tenant_id": tenant,
            "version": 1,
            "execution_mode": "sequential",
            "input_guardrails": guardrails["input"],
            "output_guardrails": guardrails["output"],
            "fail_mode": "fail_closed",
            # On, so every request pays for the Redis checks as in production,
            # but too high to ever refuse one.
            "rate_limit": {"requests_per_minute": 10_000_000, "tokens_per_minute": 10_000_000_000},
            "default_model": "bench-model",
        }
        self._ok(self.http.post(f"/v1/tenants/{tenant}/policy", json={"policy": policy}))
        key = self._ok(self.http.post(f"/v1/tenants/{tenant}/keys")).json()["api_key"]
        return tenant, key

    @staticmethod
    def _ok(response: httpx.Response) -> httpx.Response:
        if response.status_code >= 300:
            sys.exit(f"management: {response.request.url} returned "
                     f"{response.status_code}: {response.text[:300]}")
        return response


def request_for(args: argparse.Namespace, tenant: str, key: str, *, stream: bool,
                direct: bool) -> tuple[str, list[str], str]:
    """The URL, headers, and body template for one scenario."""

    messages = [{"role": "user", "content": PROMPT}]
    if direct:
        body: dict[str, Any] = {"model": "bench-model", "messages": messages}
        if stream:
            body["stream"] = True
        return f"{args.mock_url}/v1/chat/completions", [], json.dumps(body)
    if args.api == "openai":
        body = {"model": "bench-model", "messages": messages}
        if stream:
            body["stream"] = True
        return (f"{args.gateway_url}/v1/chat/completions",
                [f"authorization: Bearer {key}"], json.dumps(body))
    body = {
        "tenant_id": tenant,
        "conversation_id": "{{uuid}}",
        "turn_id": "{{uuid}}",
        "messages": messages,
    }
    return (f"{args.gateway_url}/v1/chat",
            [f"x-vanllm-key: {key}", f"x-vanllm-tenant: {tenant}"], json.dumps(body))


def check(url: str, headers: list[str], body: str) -> None:
    """One request must succeed, or the scenario would measure errors."""

    filled = body.replace("{{seq}}", "check").replace("{{uuid}}", str(uuid.uuid4()))
    head = dict(h.split(": ", 1) for h in headers)
    response = httpx.post(url, content=filled, headers={**head, "content-type": "application/json"},
                          timeout=60)
    if response.status_code != 200:
        sys.exit(f"check request to {url} returned {response.status_code}: {response.text[:300]}")
    if '"blocked":true' in response.text.replace(" ", ""):
        sys.exit(f"check request to {url} was blocked by a guardrail: {response.text[:300]}")


class Sampler:
    """Samples CPU and memory of docker containers in the background."""

    def __init__(self, containers: list[str]) -> None:
        self.containers = containers
        self.samples: dict[str, list[tuple[float, float]]] = {c: [] for c in containers}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self) -> Sampler:
        if self.containers:
            self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        if self.containers:
            self._thread.join(timeout=10)

    def _run(self) -> None:
        while not self._stop.is_set():
            out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{json .}}", *self.containers],
                capture_output=True, text=True, check=False,
            ).stdout
            for line in out.splitlines():
                stat = json.loads(line)
                name = stat.get("Name", "")
                if name in self.samples:
                    cpu = float(stat["CPUPerc"].rstrip("%"))
                    self.samples[name].append((cpu, _mib(stat["MemUsage"].split("/")[0])))
            self._stop.wait(1)

    def summary(self) -> dict[str, Any]:
        result = {}
        for name, samples in self.samples.items():
            if samples:
                cpus = [s[0] for s in samples]
                result[name] = {
                    "cpu_percent_mean": round(sum(cpus) / len(cpus), 1),
                    "cpu_percent_max": round(max(cpus), 1),
                    "memory_mib_max": round(max(s[1] for s in samples), 1),
                }
        return result


def _mib(text: str) -> float:
    text = text.strip()
    units = {
        "KiB": 1 / 1024, "MiB": 1, "GiB": 1024,
        "kB": 1 / 1024, "MB": 1, "GB": 1024, "B": 1 / 2**20,
    }
    for unit, factor in units.items():
        if text.endswith(unit):
            return float(text[: -len(unit)]) * factor
    return float(text)


def load(cmd: list[str], url: str, headers: list[str], body: str, *, rate: float,
         args: argparse.Namespace, stream: bool, sampler: Sampler) -> dict[str, Any]:
    argv = [*cmd, "--url", url, "--rate", str(rate), "--duration", str(args.duration),
            "--warmup", str(args.warmup), "--body", body]
    for header in headers:
        argv += ["--header", header]
    if stream:
        argv.append("--stream")
    with sampler:
        run = subprocess.run(argv, capture_output=True, text=True, check=False)
    if run.returncode != 0:
        sys.exit(f"load generator failed: {run.stderr[-1000:]}")
    result = json.loads(run.stdout.strip().splitlines()[-1])
    result["resources"] = sampler.summary()
    return result


def machine() -> dict[str, Any]:
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
    }
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        names = [line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                 if line.startswith("model name")]
        info["cpu_model"] = names[0] if names else None
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        total = meminfo.read_text().splitlines()[0].split()[1]
        info["memory_gib"] = round(int(total) / 2**20, 1)
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                         capture_output=True, text=True, check=False).stdout.strip()
    info["git_commit"] = sha or None
    return info


def main() -> int:
    args = parse_args()
    cmd = load_command(args)
    setup = Setup(args)
    rates = [float(r) for r in args.rates.split(",") if r.strip()]
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    unknown = [s for s in scenarios if s not in SCENARIOS]
    if unknown:
        sys.exit(f"unknown scenarios: {', '.join(unknown)}")

    results: dict[str, Any] = {
        "label": args.label,
        "api": args.api,
        "started": datetime.now(UTC).isoformat(timespec="seconds"),
        "settings": {"duration_s": args.duration, "warmup_s": args.warmup, "rates": rates},
        "machine": machine(),
        "runs": [],
    }

    def record(scenario: str, rate: float, url: str, headers: list[str], body: str,
               *, stream: bool = False) -> None:
        check(url, headers, body)
        print(f"{scenario} at {rate:g}/s ...", flush=True)
        result = load(cmd, url, headers, body, rate=rate, args=args, stream=stream,
                      sampler=Sampler(args.container))
        result.update(scenario=scenario, stream=stream)
        results["runs"].append(result)
        print(f"  {_line(result)}", flush=True)

    for rate in rates:
        url, headers, body = request_for(args, "", "", stream=False, direct=True)
        record("direct", rate, url, headers, body)
    for scenario in scenarios:
        tenant, key = setup.tenant(scenario, SCENARIOS[scenario])
        for rate in rates:
            url, headers, body = request_for(args, tenant, key, stream=False, direct=False)
            record(scenario, rate, url, headers, body)
    if args.stream_rate > 0 and args.api == "openai":
        url, headers, body = request_for(args, "", "", stream=True, direct=True)
        record("stream-direct", args.stream_rate, url, headers, body, stream=True)
        for scenario, guardrails in STREAM_SCENARIOS.items():
            tenant, key = setup.tenant(scenario, guardrails)
            url, headers, body = request_for(args, tenant, key, stream=True, direct=False)
            record(scenario, args.stream_rate, url, headers, body, stream=True)

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    out = Path(args.out) / f"{stamp}-{args.label}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "report.md").write_text(report(results), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


def _line(result: dict[str, Any]) -> str:
    lat = result.get("latency_ms") or {}
    errors = sum(result["errors"].values())
    text = (f"{result['achieved_rps']}/s ok, {errors} errors, "
            f"p50 {lat.get('p50')} p99 {lat.get('p99')} p99.9 {lat.get('p99_9')} ms")
    if result.get("ttft_ms"):
        text += f", first token p50 {result['ttft_ms']['p50']} p99 {result['ttft_ms']['p99']} ms"
    return text


def _added(value: float | None, base: float | None) -> str:
    if value is None or base is None:
        return "n/a"
    return f"{value - base:+.1f}"


def report(results: dict[str, Any]) -> str:
    """A Markdown report: absolute latencies, and what the gateway adds."""

    m = results["machine"]
    lines = [
        f"# Gateway benchmark: {results['label']}",
        "",
        f"- Started {results['started']}, commit {m.get('git_commit')}, API `{results['api']}`",
        f"- Machine: {m.get('cpu_model') or m['platform']}, {m['cpus']} CPUs, "
        f"{m.get('memory_gib', '?')} GiB",
        f"- {results['settings']['duration_s']:g} s measured per rate after "
        f"{results['settings']['warmup_s']:g} s of warm up; open loop, latency from when "
        "each request was due",
        "",
        "Latency in milliseconds. *Added* is the gateway's latency minus the mock "
        "model's own (the `direct` rows) at the same rate.",
        "",
        "| Scenario | Target/s | Achieved/s | Errors | p50 | p90 | p99 | p99.9 | Max "
        "| Added p50 | Added p99 |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    direct = {r["target_rps"]: r["latency_ms"] for r in results["runs"]
              if r["scenario"] == "direct"}
    for r in results["runs"]:
        if r["stream"]:
            continue
        lat = r["latency_ms"] or {}
        base = direct.get(r["target_rps"]) or {}
        errors = sum(r["errors"].values())
        lines.append(
            f"| {r['scenario']} | {r['target_rps']:g} | {r['achieved_rps']} | {errors} "
            f"| {lat.get('p50')} | {lat.get('p90')} | {lat.get('p99')} | {lat.get('p99_9')} "
            f"| {lat.get('max')} | {_added(lat.get('p50'), base.get('p50'))} "
            f"| {_added(lat.get('p99'), base.get('p99'))} |"
        )
    streams = [r for r in results["runs"] if r["stream"]]
    if streams:
        lines += [
            "",
            "Streaming: time to the first piece of text, in milliseconds.",
            "",
            "| Scenario | Rate/s | Errors | First token p50 | p99 | Added p50 | Added p99 |",
            "|---|---|---|---|---|---|---|",
        ]
        base = next((r["ttft_ms"] for r in streams if r["scenario"] == "stream-direct"), {})
        for r in streams:
            ttft = r.get("ttft_ms") or {}
            lines.append(
                f"| {r['scenario']} | {r['target_rps']:g} | {sum(r['errors'].values())} "
                f"| {ttft.get('p50')} | {ttft.get('p99')} "
                f"| {_added(ttft.get('p50'), base.get('p50'))} "
                f"| {_added(ttft.get('p99'), base.get('p99'))} |"
            )
    sampled = [r for r in results["runs"] if r.get("resources")]
    if sampled:
        lines += ["", "Resources while loaded:", "",
                  "| Scenario | Target/s | Container | CPU % mean | CPU % max | Memory MiB max |",
                  "|---|---|---|---|---|---|"]
        for r in sampled:
            for name, res in r["resources"].items():
                lines.append(
                    f"| {r['scenario']} | {r['target_rps']:g} | {name} "
                    f"| {res['cpu_percent_mean']} | {res['cpu_percent_max']} "
                    f"| {res['memory_mib_max']} |"
                )
    errors = [r for r in results["runs"] if sum(r["errors"].values())]
    if errors:
        lines += ["", "Errors by kind:", ""]
        lines += [f"- {r['scenario']} at {r['target_rps']:g}/s: {r['errors']}" for r in errors]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
