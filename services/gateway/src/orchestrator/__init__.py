"""Execution orchestrators: parallel, sequential, and conditional flows."""

from __future__ import annotations

from typing import Protocol

from arbiter_commons.schemas.policy import ExecutionMode, TenantPolicy

from src.api.schemas import ChatResponse
from src.orchestrator.assembler import GuardrailGate, LLMInvoker, TurnRequest
from src.orchestrator.conditional import ConditionalOrchestrator
from src.orchestrator.parallel import ParallelOrchestrator
from src.orchestrator.sequential import SequentialOrchestrator


class Orchestrator(Protocol):
    """Structural type implemented by every orchestrator."""

    async def execute(
        self, request: TurnRequest, policy: TenantPolicy
    ) -> ChatResponse:
        """Execute the flow and return the assembled response."""
        ...


def build_orchestrator(
    mode: ExecutionMode, gate: GuardrailGate, invoker: LLMInvoker
) -> Orchestrator:
    """Construct the orchestrator for a given execution mode.

    Args:
        mode: The tenant configured execution mode.
        gate: Guardrail gate with circuit breaker and fail mode.
        invoker: LLM invoker with circuit breaker.

    Returns:
        The orchestrator implementing the requested mode.
    """

    if mode is ExecutionMode.PARALLEL:
        return ParallelOrchestrator(gate, invoker)
    if mode is ExecutionMode.SEQUENTIAL:
        return SequentialOrchestrator(gate, invoker)
    return ConditionalOrchestrator(gate, invoker)


__all__ = [
    "Orchestrator",
    "build_orchestrator",
    "GuardrailGate",
    "LLMInvoker",
    "TurnRequest",
    "ParallelOrchestrator",
    "SequentialOrchestrator",
    "ConditionalOrchestrator",
]
