# arbiter-commons

Shared internal package for all Arbiter services. Provides Pydantic v2 schemas,
OpenTelemetry tracing setup, structured JSON logging, a typed error hierarchy,
and health probe base classes.

This package contains no service specific logic. It is imported as a path
dependency by every deployable service so that wire formats and observability
behavior stay consistent across the fleet.
