# Attestation challenge abuse controls

## Scope

The authenticated `POST /v1/attestation/challenges` endpoint issues short-lived,
single-use challenges. Because an authenticated but compromised agent could
otherwise create unbounded challenge rows, issuance has a dedicated quota that
is independent of telemetry ingestion quotas.

## Default limits

- 5 challenge requests per agent per minute.
- 30 challenge requests per agent per day.
- HTTP 429 includes `Retry-After` when a quota is exceeded.
- Quota backend errors return HTTP 503; the request is not allowed through.
- Production uses the shared Redis-backed atomic fixed-window script. Production
  configuration already requires TLS Redis, so the quota is consistent across
  API instances.
- Local development and tests use a process-local fixed-window limiter. This is
  not a multi-process production substitute.

The values are configurable with
`AEGIS_ATTESTATION_CHALLENGE_PER_MINUTE` and
`AEGIS_ATTESTATION_CHALLENGE_PER_DAY`. Both must be positive integers.

## Identity and isolation

The quota identity comes only from the agent bearer credential resolved by
server-side authentication. The client cannot choose an agent ID or tenant ID
for quota accounting. Each agent receives an independent challenge quota;
these counters do not consume or change telemetry ingestion quota counters.

## Remaining controls

This change limits authenticated challenge creation; it does not add a
hardware evidence submission endpoint. Evidence verification quotas, audit
records for accepted/rejected evidence, transactional key registration,
hardware trust-chain validation, and hardware-in-the-loop tests remain
prerequisites before a production attestation endpoint can be exposed.
