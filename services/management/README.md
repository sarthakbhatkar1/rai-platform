# arbiter-management

Control plane for Arbiter. Handles tenant onboarding, API key provisioning,
immutable versioned policy CRUD, guardrail configuration, the model registry, and
audit log storage and query. Publishes policy invalidation events to Redis and
runs a background worker that batches audit events into Postgres.

## Policy versioning

Every policy write inserts a new immutable version row. The active version is a
pointer flag. Rollback re-points the flag; versions are never deleted or mutated.

## Audit pipeline

The guardrail service posts audit events fire and forget. The API enqueues them
onto an asyncio queue. A background writer flushes to Postgres every 100ms or
every 50 events, whichever comes first.

## Database

Postgres via asyncpg and SQLAlchemy async. Alembic manages migrations. The
audit_events table is range partitioned by created_at.

## Port

- REST: 8003
