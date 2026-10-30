# ADR 001: Monorepo over polyrepo

## Status

Accepted

## Context

Arbiter is four deployable services and two shared packages that move together.
The shared wire contracts (scan requests, policies, audit events) must stay in
lockstep across producers and consumers. We considered a polyrepo where each
service and package has its own repository.

## Decision

Use a single monorepo. Shared schemas, observability setup, and test helpers live
in path dependency packages (arbiter-commons, arbiter-testing) consumed by every
service. CI only runs the tests and builds for services whose files changed.

## Consequences

Positive:

- A contract change and all of its consumers land in one atomic commit, so the
  build is never split across repositories mid migration.
- One toolchain, one lint and type configuration, one dependency manager (uv).
- Cross cutting refactors (renaming a verdict, adding a span attribute) are a
  single pull request.

Negative:

- The repository is larger and CI must be path filtered to stay fast. We mitigate
  this with the changes job in ci.yml that scopes test and build matrices.
- Independent versioning of packages requires discipline; we pin via path
  dependencies rather than published versions.
