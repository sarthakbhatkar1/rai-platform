#!/usr/bin/env bash
# Generate gRPC Python stubs from proto/guardrail.proto into each service that
# needs them. Run from the repo root via "make proto" or directly.
#
# The generated modules are written into src/grpc_gen/ inside the guardrail and
# gateway services. They are build artifacts and are regenerated on every build.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTO_DIR="${REPO_ROOT}/proto"

TARGETS=(
  "${REPO_ROOT}/services/guardrail/src/grpc_gen"
  "${REPO_ROOT}/services/gateway/src/grpc_gen"
)

for target in "${TARGETS[@]}"; do
  mkdir -p "${target}"
  python -m grpc_tools.protoc \
    -I "${PROTO_DIR}" \
    --python_out="${target}" \
    --grpc_python_out="${target}" \
    "${PROTO_DIR}/guardrail.proto"
  # Ensure the generated package is importable and fix the relative import that
  # protoc emits for the grpc module.
  touch "${target}/__init__.py"
  if [[ "$(uname)" == "Darwin" ]]; then
    sed -i '' 's/^import guardrail_pb2/from . import guardrail_pb2/' \
      "${target}/guardrail_pb2_grpc.py"
  else
    sed -i 's/^import guardrail_pb2/from . import guardrail_pb2/' \
      "${target}/guardrail_pb2_grpc.py"
  fi
  echo "generated stubs in ${target}"
done
