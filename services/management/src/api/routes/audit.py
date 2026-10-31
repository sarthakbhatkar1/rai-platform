"""Audit routes: ingest events fire and forget, and query the audit log.

The ingest endpoint enqueues onto the background audit writer and returns
immediately. The query endpoint reads the partitioned audit_events table with
optional filters and pagination.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.schemas.audit import AuditEvent

from src.api.auth import ADMIN, SERVICE
from src.api.schemas import AuditEventResponse
from src.db.models import AuditEventRow
from src.db.session import get_session

router = APIRouter(tags=["audit"])


@router.post("/v1/audit/events", status_code=202, dependencies=SERVICE)
async def ingest_audit_event(request: Request, event: AuditEvent) -> Response:
    """Enqueue an audit event for background persistence.

    Returns 202 Accepted immediately; the event is flushed to Postgres by the
    background writer.
    """

    request.app.state.audit_writer.enqueue(event)
    return Response(status_code=202)


@router.get("/v1/audit", response_model=list[AuditEventResponse], dependencies=ADMIN)
async def query_audit(
    *,
    tenant_id: str | None = Query(default=None),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    verdict: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[AuditEventResponse]:
    """Query the audit log with optional filters and pagination."""

    stmt = select(AuditEventRow)
    if tenant_id is not None:
        stmt = stmt.where(AuditEventRow.tenant_id == tenant_id)
    if start is not None:
        stmt = stmt.where(AuditEventRow.created_at >= start)
    if end is not None:
        stmt = stmt.where(AuditEventRow.created_at <= end)
    if verdict is not None:
        stmt = stmt.where(AuditEventRow.verdict == verdict)
    stmt = stmt.order_by(AuditEventRow.created_at.desc()).limit(limit).offset(offset)

    result = await session.execute(stmt)
    return [
        AuditEventResponse(
            tenant_id=row.tenant_id,
            conversation_id=row.conversation_id,
            turn_id=row.turn_id,
            direction=row.direction,
            verdict=row.verdict,
            triggered_rules=row.triggered_rules_json,
            content_hash=row.content_hash,
            latency_ms=row.latency_ms,
            trace_id=row.trace_id,
            created_at=row.created_at,
        )
        for row in result.scalars().all()
    ]
