# Broker Recovery Planning Policy

## Purpose

`aegis_cloud.broker_recovery_coordinator` converts durable broker job facts and
an optional verified recovery inventory into an immutable operator-facing plan.
It is a policy layer, not a recovery worker.

## Decisions

| Plan action | Required basis | Meaning |
| --- | --- | --- |
| `no_dispatch_confirmed` | Queued job, no committed dispatch intent, no launch attempt | The durable record supports that dispatch did not begin |
| `preserve_active_resources` | Existing classifier confirms an active resource observation | Preserve resources; do not reap or adopt them automatically |
| `terminal_evidence_accepted` | Existing classifier accepts fresh, identity-bound terminal evidence | Evidence supports the already-recorded terminal outcome |
| `quarantine_recommended` | Matching, fresh inventory is incomplete or has ambiguous/non-matching ownership | Recommend host quarantine for a separate authorized operator workflow |
| `manual_review_required` | Missing, stale, mismatched or otherwise inconclusive facts | Stop and request independent review |

## Identity and freshness

An optional inventory must match the durable tenant, job, launch-attempt and
expected-host identities. Both its observation and verification timestamps must
be timezone-aware, not future-dated relative to the broker check, and within the
observation's configured evidence-age bound.

An inventory for another job or host is not evidence about this job. It results
in manual review; it is not used to infer absence or ownership.

## Side-effect boundary

Every plan explicitly sets all of the following to false:

- dispatch a workload;
- change durable job state;
- signal or adopt a host process;
- delete or detach a resource;
- clear host quarantine.

A quarantine recommendation is not an instruction executed by this module. It
does not create a quarantine record or prove that host isolation is enforced.
Lease acquisition/fencing, durable quarantine persistence, operator
authorization, reconciliation execution and independent post-action evidence
remain separate implementation work.

## Validation strategy without a Linux host

The policy tests use immutable Pydantic evidence models and synthetic timestamps.
They exercise identity mismatch, stale evidence, incomplete inventory and
ambiguous ownership without opening sockets or touching host resources. This is
suitable for ordinary Python CI on Windows or Linux. It does not validate procfs,
cgroups, sysfs, systemd credentials, KVM, Firecracker or host isolation.
