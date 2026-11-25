# Contributing to AEGIS CLOUD

Thank you for helping improve AEGIS CLOUD.

## Before contributing

- Read the project README, architecture, threat model, and development plan.
- Check existing issues and pull requests before starting substantial work.
- For significant design changes, propose an Architecture Decision Record first.
- Never include credentials, private keys, customer telemetry, packet captures, or production infrastructure details.

## Pull request expectations

Every pull request should:
- Explain the problem and proposed change.
- Identify affected trust boundaries and security implications.
- Include tests for changed behavior and relevant negative cases.
- Update documentation and the threat model where needed.
- Avoid unsupported claims about security, performance, or production readiness.
- Keep changes focused and reasonably small.

## Security-sensitive changes

Changes involving authentication, authorization, tenant isolation, ingestion, evidence integrity, secrets, network access, or remediation require explicit security review. Do not introduce arbitrary command execution or bypass approval and audit controls.

## Development status

The project is at the foundation stage. Implementation conventions and contribution automation will evolve as the initial stack is selected.
