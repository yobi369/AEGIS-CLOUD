# Host Runtime Broker Security Contract

**Status:** Partial non-privileged IPC admission adapter implemented. The Linux Unix-domain socket service authenticates local peers and durably admits approved jobs; it does not execute host actions. No privileged executor or Firecracker process manager is implemented.

## 1. Objective

Define the narrow security boundary between the unprivileged AEGIS control plane and a future host-local service that manages Firecracker microVM resources. The broker is a small privileged trusted-computing-base component. It must not become a remote shell, general-purpose process launcher, or tenant-controlled host API.

The existing Linux probe and admission evaluator are read-only diagnostics. An eligible report is not authorization to launch a VM and is not proof that controls are enforced.

## 2. Process and privilege separation

- Run the AEGIS API/control plane as an unprivileged identity with no access to `/dev/kvm`, TAP administration, host cgroup delegation, or broker-owned directories.
- Run the broker as a dedicated service identity with only the capabilities and filesystem permissions required for its selected resource-management design.
- Do not run the broker as root by default. If a narrowly scoped privileged helper is unavoidable, isolate it behind a fixed, auditable interface and document each required capability.
- Keep Firecracker and jailer execution under a per-job unprivileged identity and jailer boundary.
- Do not share credentials, writable directories, process namespaces, or environment variables between the API and broker.
- The broker must not load application plugins or model-generated code.

The broker's privilege inventory must be explicit, reviewed, and tested. Avoid ambient capabilities and broad group membership.

## 3. IPC authentication and request integrity

The initial deployment target is a local Unix domain socket.

- Socket parent directory is broker-owned and not writable by the API identity or tenants.
- Enforce restrictive socket and directory permissions; authenticate the connecting peer using operating-system peer credentials.
- Allow only the configured API service identity. Peer identity is necessary but not sufficient: every request must also carry a short-lived, integrity-protected authorization envelope.
- Bind authorization to tenant ID, request ID, proposal ID, action type, target reference, policy version, expiry, and a unique nonce.
- Reject expired, replayed, mismatched, malformed, oversized, or unknown-field requests.
- Use a bounded message format with strict schemas and version negotiation. No pickle, executable serialization, or permissive polymorphic deserialization.
- Do not expose the socket over TCP or a remotely reachable network interface.
- Fail closed when peer identity, signature/MAC verification, replay protection, or policy lookup is unavailable.

The signing key must be unavailable to tenants and guest workloads. Key provisioning, rotation, revocation, and recovery require a separate reviewed design; do not hardcode secrets or place them in source control.

## 4. Request contract

The broker accepts only the existing typed sandbox job specification and a separately authenticated authorization envelope. The initial action allowlist remains exactly `agent.revoke` as a simulation workload.

The broker must reject:
- arbitrary executable names, command strings, shell fragments, or process arguments;
- caller-supplied host paths, mount points, device names, namespace names, cgroup paths, or TAP names;
- arbitrary URLs, DNS names, IP destinations, port forwards, or network policies other than deny-all;
- environment variables, credentials, secret values, cloud metadata access, or host file descriptors;
- unpinned image references, malformed digests, unknown action types, and unsupported protocol versions;
- resource requests outside broker-owned policy bounds.

All host identifiers, paths, process arguments, and resource names are generated internally from validated opaque identifiers. Never interpolate request data into a shell command. Use fixed executable paths and argument-vector process invocation with explicit environment, working directory, file descriptors, output limits, and deadlines.

## 5. Independent policy checks

The broker is not a blind executor of API decisions. Before allocating resources it independently verifies:

1. authorization envelope integrity, audience, expiry, and nonce uniqueness;
2. tenant/request/proposal/action/target binding;
3. exact action allowlist and policy version;
4. fresh host admission evidence and host health;
5. pinned VMM, jailer, kernel, initrd, and rootfs artifact digests;
6. concurrency, CPU, memory, disk, process, and wall-clock quotas;
7. deny-all network policy;
8. absence of an existing job with the same idempotency key.

A missing, stale, contradictory, or unverifiable check rejects the request. The API's prior dry-run or simulation result is not a substitute for broker-side validation.

## 6. Job state machine and idempotency

The broker owns the authoritative provider lifecycle. Suggested states:

`accepted -> allocating -> starting -> running -> terminating -> terminated`

Failure states include `rejected`, `failed`, and `indeterminate`.

- State transitions are monotonic and persisted before returning success to the caller.
- Duplicate requests with the same tenant-scoped idempotency key return the existing job handle and never create a second VMM.
- A conflicting request reusing a key with different canonical request content is rejected.
- Every transition records a broker-generated event ID, UTC timestamp, host identity, job ID, and reason code.
- A crash during allocation or teardown leaves the job indeterminate until reconciliation completes.
- No guest-reported state can advance the broker's authoritative lifecycle.
- Only the broker can assert `terminated`, after positive cleanup evidence.

The broker's durable state store must be unavailable to the API and guest. Its corruption or unavailability blocks new jobs.

## 7. Resource ownership and cleanup

The broker owns all job resources and creates them from fixed templates:

- unique job directory with restrictive ownership and permissions;
- cgroup v2 subtree with validated CPU, memory, process, and I/O limits;
- isolated network namespace and TAP device with deny-all host firewall policy;
- Firecracker/jailer process identity and bounded file descriptors;
- read-only base artifacts and job-scoped writable overlays;
- bounded quarantine storage for output artifacts.

Cleanup is a verified transaction, not a best-effort script. The broker must confirm VMM exit, empty job cgroup, removal of network namespace and TAP device, and deletion or secure disposal of writable job state. If any check is inconclusive, mark the job indeterminate and quarantine the host from new high-assurance jobs.

Broker restart recovery is a gated reconciliation protocol, not a retry loop:

1. Start in recovery-only mode; reject new high-assurance jobs until reconciliation completes.
2. Load durable job records and the last committed lifecycle revision. If the durable store is unavailable or inconsistent, keep admission closed.
3. Treat any job with a persisted dispatch/allocation intent but no positively committed terminal outcome as `indeterminate`. A lost response, expired lease, missing PID, or timeout is not proof that a VMM stopped.
4. Enumerate only resources beneath broker-owned, integrity-checked namespaces/directories/cgroups. Correlate each resource using broker-generated host identity, job ID, launch-attempt ID, and process start identity; never adopt or delete an unrecognized resource.
5. Persist observations and reconciliation evidence before changing authoritative state. Evidence must include observer identity, observation time, host identity, job/attempt identity, resource inventory, and integrity-protected evidence digest.
6. If ownership or lifecycle remains ambiguous, retain `indeterminate`, quarantine the host from new high-assurance work, and require operator investigation. Do not launch the same job on another host.
7. Only a separately authorized reconciliation path may release quarantine after independent evidence establishes the actual runtime outcome and cleanup state. Generic state-transition APIs must not move an indeterminate job.
8. Resume admission only after every owned resource is accounted for, stale dispatch intents are resolved, and an auditable recovery report is committed.

The current code deliberately freezes `indeterminate` jobs. A PostgreSQL hash-chained recovery-evidence ledger, fenced recovery leases, signed inventory verification, and a read-only startup gate exist. A local systemd-credential signer is available for recovery-observer attestations. A read-only Linux inventory collector library now exists, but no independently deployed observer service, real-host validation, durable host-quarantine controller, restart scanner/recovery worker, or evidence-authorized state reconciliation is implemented.

## 8. Audit and observability

Emit structured, append-only broker events for request acceptance/rejection, authorization checks, allocation, VMM lifecycle, resource enforcement, timeout, artifact quarantine, cleanup, and reconciliation.

- Never log authorization tokens, signing keys, secrets, guest memory, or unrestricted artifact contents.
- Use stable reason codes and bounded fields; sanitize control characters and untrusted strings.
- Correlate broker events with AEGIS audit IDs without trusting tenant-supplied correlation values.
- Protect broker logs from API and guest modification.
- Define retention, access, integrity protection, and export before production use.

Broker logs are operational evidence, not independent proof of kernel enforcement.

## 9. Failure and containment rules

Fail closed and reject new work when:
- broker identity or IPC authentication fails;
- durable state or replay protection is unavailable;
- host admission is stale or any prerequisite fails;
- policy, artifact, or executable verification fails;
- resource controls or deny-all network policy cannot be applied;
- process lifecycle becomes ambiguous;
- cleanup cannot be positively confirmed;
- broker detects an orphan or unexpected privileged resource.

On an indeterminate job, quarantine the host from new high-assurance work. Do not automatically retry the same job on another host. Keep the job frozen in durable state; a future evidence-backed reconciliation operation must be separately authorized, audited, and tested before it can change that state. A fresh authorization decision is required before any new dispatch.

## 10. Verification gates before implementation

Before writing privileged code, produce and review:
- threat model and privilege/capability inventory;
- IPC schema, authentication, replay, and key lifecycle specification;
- canonical request signing and idempotency rules;
- resource ownership and crash-recovery state machine;
- host firewall and network namespace enforcement design;
- artifact quarantine format and filesystem threat model;
- broker deployment, upgrade, rollback, logging, and incident runbook.

Before any production-impacting action is enabled, independently test on a dedicated Linux/KVM host: unauthorized peer rejection, replay rejection, malformed request rejection, tenant binding, concurrent job isolation, host-enforced egress denial, quota enforcement, broker crash recovery, orphan reconciliation, artifact attacks, and complete teardown. Obtain an independent security review.

## 11. Explicit non-goals

This contract does not implement or claim:
- a privileged host executor or recovery worker;
- privileged operations, namespace or cgroup creation;
- Firecracker or jailer process execution;
- network isolation or enforced quotas;
- artifact collection or quarantine;
- production response execution, rollback, or independent verification.

A bounded, concurrent, gracefully stoppable admission-only service now wraps the socket adapter. It uses a fixed worker limit, accepts only while a worker slot is available, creates a fresh database session per connection, and drains accepted handlers on SIGTERM/SIGINT. A systemd hardening template and operations guidance are included. Stronger crash-recovery orchestration, health/metrics integration, and host-mutating code remain separate work; host mutation requires a dedicated Linux/KVM environment and reviewed privilege design.

### Implemented non-privileged protocol primitives

The current protocol package validates the typed request envelope, audience,
tenant/request/action/target/policy bindings, bounded authorization lifetime,
clock skew, signature, and nonce consumption through injected interfaces.
Ed25519 verification is available through
`Ed25519AuthorizationVerifier`, which accepts a caller-provisioned map of
trusted public-key IDs to raw public keys. It does not load or persist private
keys.

The verified signature covers the canonical **complete request**, including
all sandbox job fields (pinned image digest, resource limits, timeout and
deny-egress setting) and the idempotency key, in addition to the authorization
claims. Signing only the envelope claims would leave job resource parameters
mutable after approval; that weaker construction is not accepted by the
request validator.

The replay interface has a durable, atomic PostgreSQL implementation;
unit-test replay fixtures are not production replay protection. The Linux
Unix-socket adapter and kernel peer-credential checks are implemented as
non-privileged admission infrastructure. The admission daemon and systemd service template exist. Broker request-signing private-key custody through a KMS/HSM and all host-mutating operations remain separate gates.

### Durable replay-store implementation

Migration `0012_broker_authorization_nonces` adds a PostgreSQL nonce table keyed
by signing key ID and nonce. `SqlBrokerReplayStore` uses a single
`INSERT ... ON CONFLICT DO NOTHING RETURNING` operation, so concurrent
consumers have at most one winner. It rejects non-PostgreSQL backends, naive
expiry timestamps, and already-expired records. The caller owns the transaction
and must commit the nonce before any external side effect.

Nonce rows can be pruned through a bounded PostgreSQL cleanup operation that
uses row locks with SKIP LOCKED, deletes at most 10,000 rows per batch, and
retains a 24-hour grace period after expiry. Cleanup is caller-triggered and
transaction-owned; no scheduler or operational retention job is deployed. The database remains a trusted component: administrators
can alter records, and this store is not externally anchored. Tenant-scoped public-key
registration/revocation, OS peer authentication, the admission-only broker daemon,
and its singleton lock are implemented. Private-key custody for broker request
signing and independent external anchoring remain deployment gates.

### Atomic request admission boundary

`admit_broker_request` now composes three gates before returning a durable
reservation: an injected verifier must confirm that the exact tenant-scoped
proposal is currently approved; the complete request must pass signature,
claim, time-window, and durable nonce checks; and the tenant-scoped job store
must reserve the idempotency key. The nonce insertion and reservation share a
database savepoint, so a failed reservation does not leave a consumed nonce.
The caller still owns the outer transaction and must commit before any external
side effect.

The SQL proposal verifier now loads the proposal and current tenant state from
the database. Migration `0013_proposal_broker_request_binding` adds a unique
request ID and policy version to each proposal. The verifier requires exact
tenant, proposal, request, action, target, and current-policy matches; an
unexpired approved proposal; a distinct requester and approver; active
organization, requester, approver, target agent, and incident; and an active
approver membership that still holds `remediation.approve`. The current policy
version is injected by the caller and must be explicitly configured. New
proposals currently default to `policy-v1`; deployments must advance that
version deliberately when policy changes.

This database verifier is still a non-execution admission component. It does
not issue or sign authorization envelopes, manage private keys, or enable a
host broker. The end-to-end admission path remains gated on production broker-request signing-key
custody and independent security review; IPC peer authentication is implemented.

### Tenant-scoped trusted public-key registry

Migration `0014_broker_auth_keys` adds a tenant-scoped Ed25519 public-key
registry. The SQL verifier requires the exact tenant, key ID, audience, issue
time, and request expiry to fit the registered key's validity window, and
rejects revoked or unknown keys. The protocol also exposes a signer interface
and helper that asks an external signer to sign the complete canonical request;
it rejects malformed Ed25519 signature lengths and never handles private keys. The key-management store permits only
`operator.manage` actors in the same tenant to register or revoke keys.
Registration is audited, key material and metadata are immutable in PostgreSQL,
and revocation is one-way. The creator is also protected by a composite foreign key requiring an operator
membership in the same tenant. Authenticated `operator.manage` API routes now
list, register, revoke, and atomically rotate public keys. Registration requires a proof-of-possession
signature over the exact tenant, key ID, audience, public-key hash, and validity
window. The API accepts only a 32-byte base64url public key, never private
material, and does not return key bytes. The current maximum
registered key lifetime is 90 days, and registrations cannot be backdated beyond
a 30-second tolerance.

Only raw Ed25519 public keys are stored. Private signing keys are never accepted
by this registry and must remain in a separately administered KMS/HSM or
equivalent signing service. Automated scheduled rotation, a recovery procedure,
and production deployment of broker-request signing-key custody remain outstanding.
The separate recovery-observer signer adapter uses systemd credentials and does
not replace a KMS/HSM. The PostgreSQL trigger protects against ordinary
database roles; database owners/superusers can still bypass it.

### Bounded local IPC protocol primitives

The non-privileged `broker_ipc_protocol` module now defines a 4-byte
big-endian length-prefixed JSON frame with a 64 KiB maximum, strict UTF-8,
duplicate-key and non-finite-number rejection, exact frame-length checks, and
typed `BrokerJobRequest` validation. It also provides a pure peer-credential
policy that requires the exact configured UID and optional GID allowlist.

These parser and policy primitives are joined by `linux_broker_ipc_server`.
The Linux adapter binds an absolute Unix socket path only beneath an existing
root- or service-owned directory that is not group/world writable. It refuses
to replace an existing path, applies socket mode `0660`, and removes only the
socket inode it created. On connection, it reads `SO_PEERCRED` and validates
the configured UID and optional GID allowlist before reading any request bytes.
It then reads one bounded frame, calls the existing human-approval/signature/
replay/job-reservation admission path, commits the transaction, and only then
returns a bounded acceptance response. Admission or commit failure rolls back
and returns a generic rejection; unauthenticated peers receive no response.
The adapter never dispatches or executes a job.

`serve_linux_broker_once` remains a low-level single-connection helper. The
`linux_broker_service` module supplies the process loop with a fixed-size
worker pool, bounded accept backpressure, per-connection database sessions,
client timeouts, graceful signal-driven shutdown, and draining of accepted
handlers. The process holds a PostgreSQL session-level advisory singleton lock
and checks its pinned backend PID during the accept loop; a lost/reconnected
lock session stops the service. A systemd template applies a dedicated non-root
identity, an empty capability set, filesystem/kernel hardening, and a restricted
address-family policy. Operational health/metrics integration, independent observer service deployment,
real-host collector validation, durable host quarantine, restart reconciliation,
and privileged resource setup remain unimplemented. A lost response after a successful commit is an
uncertain-delivery case. The API-side `linux_broker_ipc_client.submit_broker_request`
helper authenticates the broker's kernel-reported UID before sending, validates
the bounded acknowledgement, and, after any uncertain write/read outcome, opens
a fresh database session and looks up the exact tenant + idempotency key. It
compares the canonical request fingerprint and returns the existing durable job
receipt only on an exact match. Explicit rejection and pre-send connection failure
are not treated as uncertain delivery. A missing record or unavailable database
raises `BrokerDeliveryUnknown`; the helper never retries admission or consumes
another nonce. A timeout is not permission to resubmit a host action.

### Signed recovery resource inventory evidence

`broker_recovery_inventory_attestation` verifies short-lived Ed25519 attestations from an independently trusted host observer. The signature covers tenant, job, launch-attempt, host, observer, challenge, timestamps, all required resource probes, and each resource ownership claim. Verification requires the exact outstanding identity and one-time challenge, a fresh inventory, all six required probe namespaces, and a trusted public key explicitly bound to the expected observer identity. `SqlBrokerRecoveryInventoryChallengeStore` commits challenge consumption through the existing PostgreSQL replay-nonce table using a dedicated session. Incomplete probes or resources without exact ownership remain ambiguous; a complete empty inventory can report resource absence, but it does not authorize state transition or resource cleanup. A local SystemdCredentialEd25519Signer can sign with read-only systemd runtime
credentials selected by key ID; it rejects symlinks, unsafe ownership/permissions,
non-regular files, and keys not exactly 32 bytes. It is a host-local credential
adapter, not a KMS/HSM/TPM or remote signing service. The read-only
LinuxRecoveryInventoryCollector scans configured broker-owned roots but is not
independently deployed or host-validated and does not authorize cleanup or recovery.

### Signed host preflight evidence

`host_preflight_attestation` adds a signed envelope around the read-only
`HostPreflightSnapshot`. An injected Ed25519 attestor signs the canonical
snapshot, host reference, caller-generated challenge, key ID, issue time, and
expiry. Verification requires an independently provisioned trusted public key,
the expected host identity and exact outstanding challenge,
a fresh snapshot (five-minute maximum age), an unexpired attestation, and a
short validity window (five minutes maximum). A valid signature and fresh
snapshot are necessary but not sufficient: `eligible` remains false whenever
any deterministic host prerequisite fails.

This authenticates the snapshot's origin and integrity only. It does not prove
that KVM, cgroups, seccomp, network isolation, or teardown controls are actually
enforced. The collector, its signing-key custody, key rotation/revocation, and
independent host-level verification must be reviewed separately. No host
runtime is enabled by this attestation.

The preflight model also requires separate verification of the pinned seccomp
profile, deny-egress network policy, read-only guest artifact storage, and
teardown/residual-resource cleanup policy. The current read-only Linux probe
does not claim to verify these controls and leaves their fields false; therefore
a snapshot from that probe remains ineligible until a separately reviewed
collector supplies evidence for each control. This is intentional fail-closed
behavior, not a missing default that can be overridden by the control plane.
