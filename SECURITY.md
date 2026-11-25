# Security Policy

## Project status

AEGIS CLOUD is an early-stage project. It is not currently represented as production-ready security software. Do not use it to protect production infrastructure or submit real customer-sensitive telemetry.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details in a public issue.

Use GitHub's private vulnerability reporting feature for this repository if it is enabled. If private reporting is unavailable, contact the repository maintainer through a private channel before sharing technical details.

Include:
- A clear description and potential impact.
- Affected commit, version, or file.
- Reproduction steps or a proof of concept that does not access third-party systems or data.
- Any suggested mitigation.

Do not conduct destructive testing, access data that is not yours, or disrupt services.

## Scope priorities

High-priority areas include:
- Authentication and workload identity.
- Cross-tenant authorization and data isolation.
- Telemetry ingestion and evidence integrity.
- SSRF and unsafe network access.
- Secret handling and audit integrity.
- AI-adapter boundaries and remediation authorization.

## Response expectations

This project has no guaranteed response-time SLA. Reports will be assessed as maintainer capacity permits. Please allow reasonable time for triage and coordinated remediation before public disclosure.
