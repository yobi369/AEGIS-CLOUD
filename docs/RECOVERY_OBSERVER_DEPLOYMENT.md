# Linux recovery inventory collector contract

**Status:** Read-only Python collector library and deterministic tests are implemented. It is not an independently deployed observer service and has not been validated on a real Linux/KVM host.

## Scope

The LinuxRecoveryInventoryCollector reads six explicitly configured broker-owned resource namespaces:

1. Processes, including PID and kernel process start-time identity.
2. cgroup v2 directories and membership files.
3. Network namespace handles.
4. TAP devices identified by the sysfs tun_flags entry.
5. Broker job directories.
6. Writable overlay files/directories.

It does not execute shell commands, signal processes, create/remove resources, change permissions, mount namespaces, modify cgroups, or perform cleanup. It returns typed probes for the existing signed inventory attestation module. collect_for_job filters resources whose complete owner identity proves they belong to a different job; resources with incomplete ownership and resources for the target job with a mismatched host identity remain in the inventory and therefore fail closed. LinuxRecoveryObserver binds the collector and signer to deployment-pinned observer_id, key_id, and host_ref, then signs a challenge-bound target-job inventory. The authenticated coordinator must still fetch and supply the challenge and submit the signed result to the independent verifier.

## Expected root layout

Configure each root explicitly; do not accept paths from tenant requests.

| Probe | Read-only root | Ownership metadata |
|---|---|---|
| cgroups | Dedicated cgroup v2 subtree, e.g. /sys/fs/cgroup/aegis.slice | .aegis-owner.json inside each cgroup directory; cgroup.procs is read |
| processes | /proc | PID must still belong to the exact expected cgroup path; /proc/PID/stat supplies start time |
| network namespaces | Dedicated broker namespace directory, e.g. /run/netns | Sidecar name.json in a separate metadata directory |
| TAP devices | /sys/class/net | Sidecar name.json in a separate metadata directory; only entries with tun_flags are treated as TAP |
| job directories | Broker-owned jobs root | .aegis-owner.json inside each job directory |
| writable overlays | Broker-owned overlay root | .aegis-owner.json inside overlay directories or name.aegis-owner.json beside regular overlay files |

The default cgroup path prefix is /aegis.slice. Configure it to match the actual unified cgroup path shown in /proc/PID/cgroup. The collector verifies the process membership path again before accepting the process start identity.

## Ownership metadata format

Filesystem-backed resource IDs include a readable name plus a digest of the observed device, inode, and file type, so a path/name reused for a different filesystem object does not silently retain the same identity. Process records additionally bind PID to the kernel start-time value and exact cgroup membership. These identities are evidence identifiers, not authorization to mutate or delete the resource.

Each ownership metadata file must contain exactly these JSON fields:

    {
      "tenant_id": "UUID",
      "job_id": "UUID",
      "launch_attempt_id": "UUID",
      "host_ref": "stable-host-reference"
    }

Metadata files must be regular files, owned by the configured expected metadata UID, no more than 4 KiB, and not group/world writable. Broker-owned roots (cgroup subtree, namespace root and its metadata root, TAP metadata root, job root, and overlay root) must be owned by the configured expected broker UID and not group/world writable. Procfs and the sysfs network-device root are kernel-managed and are checked for safe path/link behavior rather than broker ownership. Individual broker-owned cgroup/job/overlay directories and network namespace handles are also checked for broker ownership and no group/world write access. Resource identifiers include a readable label plus a digest of the observed device/inode/type identity so same-named recreated resources do not collapse into one identity. The observer service account should have read-only access to the roots and metadata; it must not own or mutate the broker resource directories.

Configure expected_metadata_uid and expected_broker_uid explicitly in production. Both default to the effective UID for development/tests; a non-root observer reading root-owned broker resources should set both to the UID that owns those resources (commonly 0), and the service must still have read-only access.

Missing metadata does not make a resource disappear. The collector emits the resource with unknown ownership, and the verifier marks the inventory ownership as ambiguous. Malformed metadata, symlinks, unreadable roots, process membership changes, and read races produce incomplete probes.

## Fail-closed and resource bounds

- Exactly one probe is returned for each of the six required namespaces.
- Nested cgroup resource IDs preserve the full relative path and include a stable filesystem identity digest.
- TAP sysfs links are followed only when their resolved target remains inside the configured sysfs root.
- Each probe is bounded by the attestation model's 256-resource maximum.
- Directory enumeration stops after the configured bound plus one entry.
- Process membership, procfs metadata, and ownership metadata reads are size-bounded.
- Overflow returns an incomplete probe with resource_limit_exceeded; it is never silently truncated into a complete inventory.
- A missing or inaccessible root returns an incomplete probe, not a complete empty inventory.
- An unowned resource remains visible and ambiguous.
- A complete empty inventory can establish absence only after the independent verifier checks the signature, freshness, expected identities, all six complete probes, and one-time challenge.

## Service deployment requirements

A later dedicated observer unit should:

- Run under a dedicated non-root identity with no host mutation capabilities.
- Receive only read-only access to the configured procfs/cgroup/sysfs and broker-owned inventory roots.
- Receive the signing credential through systemd credentials, not environment variables or source-controlled configuration.
- Pin host_ref and observer_id from deployment configuration, never from an untrusted request.
- Use a short-lived challenge issued by the recovery coordinator and sign only the matching outstanding job/attempt inventory.
- Send the signed attestation to the verifier over an authenticated control channel.
- Export bounded health and failure metrics without logging key material or sensitive process arguments.
- Stop or report incomplete evidence when any required root cannot be read.

Do not run this collector with the privileged executor or grant it permission to create, delete, signal, or reconfigure host resources. The inventory is evidence for a separate recovery decision, not permission to perform one.

## Not yet implemented or validated

- Observer service entry point, systemd unit, challenge-fetch transport, and authenticated report submission.
- Real host ownership metadata creation and lifecycle maintenance by the broker.
- Real-host procfs/cgroup/sysfs behavior, permission and race tests, and independent observer separation.
- Durable host quarantine controller and recovery coordinator.
- Automatic cleanup, terminal state transition, or quarantine release.

The later Linux/KVM practical phase must validate the configured roots, actual systemd credential permissions, process/cgroup races, namespace/TAP enumeration, observer isolation, and rotation/recovery procedures. No production isolation claim follows from the unit tests.
