# Dedicated KVM host validation

The normal CI suite validates the broker's non-privileged Linux IPC and PostgreSQL behavior. It does not validate a Firecracker guest or host-enforced isolation.

## Runner requirements

Provision a dedicated, disposable Linux x86_64 self-hosted runner. Register it with labels self-hosted, linux, x64, and aegis-kvm. Do not use a shared workstation or a runner that has production credentials, deployment tokens, or access to production networks. The runner must execute the workflow as a non-root user.

Configure the repository Actions variables:

- AEGIS_FIRECRACKER_SHA256: approved SHA-256 digest of the pinned Firecracker executable.
- AEGIS_JAILER_SHA256: approved SHA-256 digest of the pinned jailer executable.

The workflow is manual-only and has read-only repository permissions. It does not run on pull requests and does not execute privileged lifecycle operations.

## First gate: read-only preflight

Run the Host KVM preflight workflow using workflow_dispatch after the runner and both digest pins are configured. The script checks Linux, accessible /dev/kvm and /dev/net/tun, required cgroup v2 controllers, seccomp availability, pinned Firecracker/jailer executable digests, and non-root execution.

A failed check blocks progression. Do not weaken a check to make a runner pass. A successful preflight means only that the reported prerequisites are present; it is not evidence that guest isolation is enforced.

## Second gate: lifecycle and enforcement tests

Only after the preflight passes should a separately reviewed harness be added to create a disposable microVM. It must use a dedicated test image with no secrets and no production connectivity. Tests must independently observe:

1. VMM and jailer process identity, executable digest, arguments, and lifecycle.
2. Guest isolation from host files, credentials, metadata services, and other jobs.
3. Host-enforced CPU, memory, process, disk, and wall-clock limits.
4. Deny-egress from the host network boundary, not just guest configuration.
5. Timeout, forced termination, crash, and runner-restart behavior.
6. Cleanup of the VMM process, cgroup, network namespace, TAP device, overlay, and job directory.
7. Fail-closed behavior and host quarantine when any cleanup result is unknown.

The lifecycle harness is intentionally not included in this change: the repository currently has contracts and preflight evaluation, not a reviewed Firecracker resource manager. Do not mistake a preflight pass for a lifecycle test.

## Safety boundary

The preflight script is read-only. It does not open /dev/kvm, create TAP devices, change cgroups, load seccomp filters, launch Firecracker, create guests, or mutate host state. A real lifecycle harness requires a separate threat-model and code review before it is allowed to perform those operations.