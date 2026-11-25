# Detection Engine v0.1

## Scope

The first rule is `AUTH-001`: five or more distinct `auth.login.failed`
events from the same valid source IP within a rolling ten-minute window for
one organization. The rule emits a **medium-severity, moderate-confidence
investigation lead** with the exact event IDs used as evidence.

The evaluator is deterministic and does not label an organization, user, or
host as compromised. It does not execute response actions. Malformed source IP
values are ignored by this rule rather than trusted or guessed. During event
ingestion, qualifying results are persisted in the same transaction as the
event and its audit record.

## Trust and isolation boundaries

- The caller supplies the authenticated organization ID; the evaluator ignores
  events whose organization ID differs.
- Event payloads are untrusted input. Only the validated `source_ip` string
  is consumed by this rule.
- Event timestamps must be timezone-aware and are normalized to UTC.
- Evidence references point to stored event IDs; raw payloads are not copied
  into the alert summary.
- Fingerprints are deterministic grouping identifiers scoped to one organization
  and source IP; they are not cryptographic proof that source telemetry is authentic.
- Evidence is stored as event UUID references, not copied raw payloads.
- Alert creation produces a system-attributed audit record in the ingestion transaction.
- `GET /v1/alerts` is available to owners, admins, and security operators and is
  scoped to the authenticated organization. Auditors do not receive alert access.

## Current limitations

This initial rule requires a source IP and groups observations by that address.
It does not yet persist alerts, maintain cross-request correlation state, apply
allowlists, enrich indicators, or deduplicate alerts across ingestion batches.
Alert persistence, evidence references, ingestion-time evaluation, and a
tenant-protected read API are now implemented. Alert acknowledgement, same-tenant assignment, documented resolution, analyst notes, and chronological audit-backed activity are implemented. Alert retention policy, cross-agent correlation beyond the current source-IP rule, and concurrent ingestion race hardening remain future work. Severity and
confidence are rule outputs, not calibrated probabilities.

Automated remediation remains disabled. Human investigation and approval
controls must be implemented and tested before any production-impacting action.
