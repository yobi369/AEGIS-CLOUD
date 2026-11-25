# Detection Engine v0.1

## Scope

The first rule is `AUTH-001`: five or more distinct `auth.login.failed`
events from the same valid source IP within a rolling ten-minute window for
one organization. The rule emits a **medium-severity, moderate-confidence
investigation lead** with the exact event IDs used as evidence.

The evaluator is deterministic and side-effect free. It does not label an
organization, user, or host as compromised. It does not execute response
actions. Malformed source IP values are ignored by this rule rather than
trusted or guessed.

## Trust and isolation boundaries

- The caller supplies the authenticated organization ID; the evaluator ignores
  events whose organization ID differs.
- Event payloads are untrusted input. Only the validated `source_ip` string
  is consumed by this rule.
- Event timestamps must be timezone-aware and are normalized to UTC.
- Evidence references point to stored event IDs; raw payloads are not copied
  into the alert summary.
- Fingerprints are deterministic identifiers, not cryptographic proof that
  source telemetry is authentic.

## Current limitations

This initial rule requires a source IP and groups observations by that address.
It does not yet persist alerts, maintain cross-request correlation state, apply
allowlists, enrich indicators, or deduplicate alerts across ingestion batches.
Those capabilities belong in the next implementation slice. Severity and
confidence are rule outputs, not calibrated probabilities.

Automated remediation remains disabled. Human investigation and approval
controls must be implemented and tested before any production-impacting action.
