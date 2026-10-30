"""Cross platform gRPC stub generator.

Equivalent to scripts/gen_proto.sh but written in Python so it runs on Windows
without bash or sed. Generates the guardrail stubs into both the guardrail and
gateway services and rewrites the absolute import protoc emits into a relative
one so the generated package imports cleanly.

Usage:
    python scripts/gen_proto.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROTO_DIR = REPO_ROOT / "proto"
PROTO_FILE = PROTO_DIR / "guardrail.proto"

TARGETS = [
    REPO_ROOT / "services" / "guardrail" / "src" / "grpc_gen",
    REPO_ROOT / "services" / "gateway" / "src" / "grpc_gen",
]


def _generate(target: Path) -> None:
    """Generate stubs into a single target directory and fix the import."""

    target.mkdir(parents=True, exist_ok=True)
    (target / "__init__.py").touch(exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "grpc_tools.protoc",
        f"-I{PROTO_DIR}",
        f"--python_out={target}",
        f"--grpc_python_out={target}",
        str(PROTO_FILE),
    ]
    subprocess.run(cmd, check=True)

    # protoc emits "import guardrail_pb2" which fails inside a package. Rewrite it
    # to a relative import so the generated grpc module resolves its sibling.
    grpc_module = target / "guardrail_pb2_grpc.py"
    text = grpc_module.read_text(encoding="utf-8")
    text = text.replace(
        "\nimport guardrail_pb2", "\nfrom . import guardrail_pb2"
    )
    grpc_module.write_text(text, encoding="utf-8")
    print(f"generated stubs in {target}")


def main() -> int:
    """Generate stubs into every target. Returns a process exit code."""

    if not PROTO_FILE.exists():
        print(f"proto file not found: {PROTO_FILE}", file=sys.stderr)
        return 1
    try:
        import grpc_tools  # noqa: F401, PLC0415 - only checks that it is installed
    except ImportError:
        print(
            "grpcio-tools is not installed. Install it with: pip install grpcio-tools",
            file=sys.stderr,
        )
        return 1
    for target in TARGETS:
        _generate(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
