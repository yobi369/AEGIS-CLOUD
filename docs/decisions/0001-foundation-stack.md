# ADR 0001: Foundation implementation stack

- **Status:** Accepted for the v0.1 foundation
- **Date:** 2026-11-25

## Context

AEGIS CLOUD must remain cloud-agnostic, inexpensive to develop, and compatible with the existing Python-based PacketWhisperer analysis service. The first implementation should be testable without provisioning a cloud account.

## Decision

- Python 3.11+ and FastAPI for the initial HTTP service.
- Pydantic Settings for typed environment configuration.
- PostgreSQL as the production persistence target.
- SQLite is permitted only for local development and isolated tests where its semantics are sufficient.
- Pytest and Ruff for tests and static quality checks.
- GitHub Actions with read-only repository permissions for CI.
- Keep the first deployment as a modular monolith; do not introduce Kubernetes or a message broker in the foundation spike.

## Consequences

- The API and future PacketWhisperer adapter can share the Python ecosystem without sharing application internals.
- Production configuration must reject SQLite.
- Database models, migrations, tenant identity, and workload authentication are separate implementation steps; this initial service skeleton does not claim them.
- Dependency versions are bounded in pyproject.toml; a reproducible lock strategy remains to be added before release.
