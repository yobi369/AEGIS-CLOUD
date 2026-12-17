# Broker signing-key custody and lifecycle contract

**Status:** Required production design; not implemented. The current broker verifies signatures against tenant-scoped public keys in PostgreSQL. It does not hold private keys, call a KMS/HSM, issue signatures, rotate keys automatically, or recover from key-service outages.

## Security objective

Keep broker signing private keys outside the AEGIS application database, source tree, deployment bundle, environment variables, logs, and ordinary application process memory. The broker must be able to verify signed requests without gaining permission to export or administer the private key.

## Target trust boundary

- **Key authority:** An independently administered KMS/HSM-backed service creates and retains non-exportable Ed25519 signing keys where the selected service supports that algorithm. If the provider cannot protect Ed25519 keys, do not silently substitute a weaker or incompatible signing format; approve a separately versioned algorithm and threat model first.
- **Signing workload identity:** The broker authenticates to the key authority using a workload identity bound to the deployment, environment, and audience. Long-lived static cloud credentials are not acceptable.
- **AEGIS control plane:** Stores only public key material, key identifiers, validity windows, tenant/audience bindings, revocation state, and audit references.
- **Verifier:** Accepts only public keys registered for the exact tenant and broker audience and checks issuance/expiry and revocation on every authorization decision.

## Required signing contract

A signing request must include an immutable key ID and a bounded, canonical payload. The key authority must sign only the exact bytes supplied; it must not construct or reinterpret authorization claims. AEGIS must independently validate the full typed request, approval binding, tenant, action, target, expiry, and idempotency identity before any host-side effect.

The signed payload must bind at minimum:

- format and algorithm version;
- tenant, broker audience, requester, approver, and approval reference;
- request, proposal, job, and launch-attempt identifiers where applicable;
- exact typed job specification and immutable artifact digests;
- permitted action and target;
- resource limits, execution timeout, and network policy;
- issuance and expiry timestamps;
- idempotency key and policy version.

Canonical serialization must be deterministic, bounded, versioned, and reject unknown fields. Do not sign a hash while allowing the verifier to reconstruct a different semantic object.

## Key lifecycle

1. Provision a key through an independently authenticated administrative workflow. Record the key ID, tenant, audience, algorithm, creation time, activation time, and public key.
2. Register the public key using the existing audited tenant-scoped registry. Registration must be performed by an authorized operator with separation of duties.
3. Verify a challenge signature and a non-production canary request before enabling the key for production authorization.
4. Activate the new key and retain the previous public key only for the explicitly bounded overlap period needed to validate already-issued requests.
5. Revoke the old key through the existing one-way revocation path. Revocation must take effect at the verifier, not merely at the signer.
6. Record the rotation event, operator identity, reason, old/new key IDs, and independent key-authority audit reference. Never record private key bytes or secret-bearing request material.

The overlap window must be short and policy-defined. New requests must use the active key. Requests signed by a revoked key, unknown key, wrong tenant, wrong audience, or outside the registered validity window must fail closed.

## Failure and recovery rules

- KMS/HSM unavailable, timeout, throttling, identity failure, signature error, or ambiguous signing result: reject new admission. Do not fall back to a local file, environment variable, cached private key, or alternate unreviewed signer.
- A signing timeout with unknown outcome must not cause the broker to assume a signature was or was not produced. Request identity and idempotency must make retries safe without repeating a host side effect.
- Public-key registry unavailable or revocation state uncertain: reject authorization.
- Suspected key compromise: revoke the key, close broker admission, preserve audit evidence, rotate under a new key ID, and investigate all requests signed during the exposure window.
- KMS/HSM backup, disaster recovery, administrative access, and break-glass procedures must be owned by the key authority and independently tested. AEGIS must not export private keys as a recovery shortcut.

## Required acceptance evidence before production

- Threat model and selected KMS/HSM service reviewed.
- Non-exportability and workload-identity policy verified in the provider account.
- Cross-tenant and wrong-audience signing attempts denied.
- Key rotation overlap, revocation propagation, rollback, and concurrent rotation tested.
- Signer outage, timeout, throttling, and ambiguous-response tests fail closed.
- Independent key-authority audit events retained and correlated with AEGIS audit records.
- No private key material appears in repository history, build artifacts, environment dumps, logs, database rows, or support bundles.
- Operational runbook and break-glass ownership approved.

This contract does not assert that any KMS/HSM integration currently exists.
