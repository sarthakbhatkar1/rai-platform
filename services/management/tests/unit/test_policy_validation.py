"""Tests for rejecting policies that would silently weaken their own protection.

Regression for threat model gap G5: the API accepted policies in which PII
redaction could never reach the model input, or in which a listed guardrail
never ran at all.
"""

from __future__ import annotations

import pytest

from vanllm_commons.schemas.policy import (
    ExecutionMode,
    ExecutionStage,
    GuardrailConfig,
    policy_problems,
)
from vanllm_testing.factories import TenantPolicyFactory

from src.db.models import PolicyVersion, Tenant, TenantStatus
from src.services.policy_service import PolicyInvalidError, PolicyService

_PII = GuardrailConfig(guardrail_id="pii-v1", direction=["input"])
_JAILBREAK = GuardrailConfig(guardrail_id="jailbreak-protectai-v2", direction=["input"])


def _conditional(*stages: ExecutionStage):
    return TenantPolicyFactory.build(
        execution_mode=ExecutionMode.CONDITIONAL,
        input_guardrails=[_PII, _JAILBREAK],
        stages=list(stages),
    )


def test_sequential_policy_with_pii_is_sound() -> None:
    assert policy_problems(TenantPolicyFactory.build()) == []


def test_default_mode_is_sequential() -> None:
    """A policy that does not choose a mode gets the one where redaction works."""

    policy = TenantPolicyFactory.build()
    data = policy.model_dump()
    del data["execution_mode"]
    assert type(policy).model_validate(data).execution_mode is ExecutionMode.SEQUENTIAL


def test_parallel_mode_cannot_redact_input() -> None:
    policy = TenantPolicyFactory.build(execution_mode=ExecutionMode.PARALLEL)
    [problem] = policy_problems(policy)
    assert "pii-v1" in problem and "parallel" in problem


def test_parallel_mode_without_redaction_is_sound() -> None:
    policy = TenantPolicyFactory.build(
        execution_mode=ExecutionMode.PARALLEL, input_guardrails=[_JAILBREAK]
    )
    assert policy_problems(policy) == []


def test_conditional_redaction_before_the_model_call_is_sound() -> None:
    policy = _conditional(
        ExecutionStage(name="pii", guardrail_ids=["pii-v1"]),
        ExecutionStage(name="rest", guardrail_ids=["jailbreak-protectai-v2"], run_llm=True),
    )
    assert policy_problems(policy) == []


@pytest.mark.parametrize("pii_stage_index", [0, 1])
def test_conditional_redaction_in_or_after_the_model_stage_is_rejected(
    pii_stage_index: int,
) -> None:
    stages = [
        ExecutionStage(name="first", guardrail_ids=["jailbreak-protectai-v2"], run_llm=True),
        ExecutionStage(name="second", guardrail_ids=[]),
    ]
    stages[pii_stage_index].guardrail_ids.append("pii-v1")
    [problem] = policy_problems(_conditional(*stages))
    assert "pii-v1" in problem and "cannot redact" in problem


def test_conditional_guardrail_in_no_stage_is_rejected() -> None:
    policy = _conditional(ExecutionStage(name="only", guardrail_ids=["pii-v1"]))
    [problem] = policy_problems(policy)
    assert "jailbreak-protectai-v2" in problem and "never runs" in problem


def test_disabled_guardrails_are_not_required_in_stages() -> None:
    policy = TenantPolicyFactory.build(
        execution_mode=ExecutionMode.CONDITIONAL,
        input_guardrails=[_PII, _JAILBREAK.model_copy(update={"enabled": False})],
        stages=[ExecutionStage(name="pii", guardrail_ids=["pii-v1"])],
    )
    assert policy_problems(policy) == []


class _NullPublisher:
    async def publish_policy_invalidation(self, tenant_id: str, *, version: int) -> None:
        return None


async def test_writing_an_unsound_policy_is_refused(session) -> None:
    session.add(Tenant(id="t1", name="T1", status=TenantStatus.ACTIVE))
    await session.flush()
    service = PolicyService(session, _NullPublisher())

    with pytest.raises(PolicyInvalidError) as caught:
        await service.create_version(
            "t1", TenantPolicyFactory.build(execution_mode=ExecutionMode.PARALLEL)
        )
    assert caught.value.problems
    assert await service.list_versions("t1") == []


async def test_rolling_back_to_an_unsound_version_is_refused(session) -> None:
    """Versions written before validation existed may be unsound."""

    session.add(Tenant(id="t1", name="T1", status=TenantStatus.ACTIVE))
    # Flush the tenant first: no ORM relationship orders these inserts, and
    # Postgres enforces the foreign key.
    await session.flush()
    unsound = TenantPolicyFactory.build(execution_mode=ExecutionMode.PARALLEL)
    session.add(
        PolicyVersion(
            tenant_id="t1", version=1, config_json=unsound.model_dump(mode="json"), is_active=False
        )
    )
    await session.flush()
    service = PolicyService(session, _NullPublisher())
    await service.create_version("t1", TenantPolicyFactory.build())

    with pytest.raises(PolicyInvalidError):
        await service.rollback("t1", target_version=1)
    assert (await service.get_active("t1")).version == 2
