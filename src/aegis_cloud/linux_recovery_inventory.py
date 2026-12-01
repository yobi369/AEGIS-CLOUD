"""Read-only Linux collection for signed broker recovery inventories.

The collector scans only explicitly configured broker-owned roots. It never
creates, removes, signals, or changes host resources. Missing roots, permission
errors, races, malformed ownership metadata, and resource-limit overflow produce
incomplete probes; they are never converted into a complete empty inventory.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from aegis_cloud.broker_recovery_inventory_attestation import (
    BrokerRecoveryInventoryAttestation,
    MAX_RECOVERY_INVENTORY_RESOURCES_PER_PROBE,
    RecoveryInventoryProbe,
    RecoveryInventoryResource,
    RecoveryInventorySigner,
    RecoveryProbeKind,
    create_broker_recovery_inventory_attestation,
)

_OWNER_METADATA = ".aegis-owner.json"
_MAX_OWNER_METADATA_BYTES = 4096
_RESOURCE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")


@dataclass(frozen=True)
class LinuxRecoveryInventoryPaths:
    """Explicit broker-owned roots and read-only kernel views."""

    cgroup_root: Path
    proc_root: Path
    network_namespace_root: Path
    network_namespace_metadata_root: Path
    tap_device_root: Path
    tap_metadata_root: Path
    job_directory_root: Path
    writable_overlay_root: Path
    cgroup_procfs_prefix: str = "/aegis.slice"

    def __post_init__(self) -> None:
        for name, path in vars(self).items():
            if name == "cgroup_procfs_prefix":
                if (
                    not isinstance(path, str)
                    or not path.startswith("/")
                    or ".." in path.split("/")
                ):
                    raise ValueError("cgroup_procfs_prefix must be a safe absolute cgroup path")
                continue
            if not isinstance(path, Path) or not path.is_absolute():
                raise ValueError(f"{name} must be an absolute path")


@dataclass(frozen=True)
class _Owner:
    tenant_id: UUID | None
    job_id: UUID | None
    launch_attempt_id: UUID | None
    host_ref: str | None

    def resource(self, *, resource_id: str, process_start_identity: str | None = None):
        return RecoveryInventoryResource(
            resource_id=resource_id,
            owner_tenant_id=self.tenant_id,
            owner_job_id=self.job_id,
            owner_launch_attempt_id=self.launch_attempt_id,
            owner_host_ref=self.host_ref,
            process_start_identity=process_start_identity,
        )


_UNKNOWN_OWNER = _Owner(None, None, None, None)


class _InventoryLimitExceeded(ValueError):
    """Raised when a directory or file exceeds the configured inventory bound."""


class LinuxRecoveryInventoryCollector:
    """Collect six bounded namespaces without invoking commands or mutating state."""

    def __init__(
        self,
        paths: LinuxRecoveryInventoryPaths,
        *,
        max_resources_per_probe: int = MAX_RECOVERY_INVENTORY_RESOURCES_PER_PROBE,
        expected_metadata_uid: int | None = None,
        expected_broker_uid: int | None = None,
    ) -> None:
        if (
            isinstance(max_resources_per_probe, bool)
            or not isinstance(max_resources_per_probe, int)
            or not 1 <= max_resources_per_probe <= MAX_RECOVERY_INVENTORY_RESOURCES_PER_PROBE
        ):
            raise ValueError("max_resources_per_probe is outside the supported bound")
        if expected_metadata_uid is not None and (
            isinstance(expected_metadata_uid, bool)
            or not isinstance(expected_metadata_uid, int)
            or expected_metadata_uid < 0
        ):
            raise ValueError("expected_metadata_uid must be a non-negative integer")
        if expected_broker_uid is not None and (
            isinstance(expected_broker_uid, bool)
            or not isinstance(expected_broker_uid, int)
            or expected_broker_uid < 0
        ):
            raise ValueError("expected_broker_uid must be a non-negative integer")
        self._paths = paths
        self._limit = max_resources_per_probe
        self._metadata_uid = (
            os.geteuid() if expected_metadata_uid is None else expected_metadata_uid
        )
        self._broker_uid = (
            os.geteuid() if expected_broker_uid is None else expected_broker_uid
        )

    def collect(self) -> tuple[RecoveryInventoryProbe, ...]:
        """Return exactly one probe for every required resource namespace."""
        cgroups, cgroup_owners, cgroup_error = self._collect_cgroups()
        processes, process_error = self._collect_processes(cgroup_owners)
        network_namespaces, network_error = self._collect_named_root(
            self._paths.network_namespace_root,
            self._paths.network_namespace_metadata_root,
            "network_namespace_root_unavailable",
        )
        tap_devices, tap_error = self._collect_tap_devices()
        job_directories, job_error = self._collect_directory_root(
            self._paths.job_directory_root, "job_directory_root_unavailable"
        )
        overlays, overlay_error = self._collect_overlay_root()

        return (
            self._probe(RecoveryProbeKind.PROCESSES, processes, process_error),
            self._probe(RecoveryProbeKind.CGROUPS, cgroups, cgroup_error),
            self._probe(
                RecoveryProbeKind.NETWORK_NAMESPACES, network_namespaces, network_error
            ),
            self._probe(RecoveryProbeKind.TAP_DEVICES, tap_devices, tap_error),
            self._probe(RecoveryProbeKind.JOB_DIRECTORIES, job_directories, job_error),
            self._probe(RecoveryProbeKind.WRITABLE_OVERLAYS, overlays, overlay_error),
        )

    def collect_for_job(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        launch_attempt_id: UUID,
    ) -> tuple[RecoveryInventoryProbe, ...]:
        """Keep target-job resources and unknown ownership; omit known unrelated jobs."""
        probes = self.collect()
        target = (tenant_id, job_id, launch_attempt_id)
        filtered = []
        for probe in probes:
            resources = []
            for resource in probe.resources:
                owner = (
                    resource.owner_tenant_id,
                    resource.owner_job_id,
                    resource.owner_launch_attempt_id,
                )
                if all(value is not None for value in owner) and owner != target:
                    continue
                resources.append(resource)
            filtered.append(
                RecoveryInventoryProbe(
                    kind=probe.kind,
                    complete=probe.complete,
                    resources=tuple(resources),
                    error_code=probe.error_code,
                )
            )
        return tuple(filtered)

    def _probe(self, kind, resources, error_code):
        return RecoveryInventoryProbe(
            kind=kind,
            complete=error_code is None,
            resources=tuple(resources[: self._limit]),
            error_code=error_code,
        )

    def _check_owned_path(
        self, path: Path, *, expected_owner_uid: int, require_directory: bool = False
    ) -> None:
        if path.is_symlink():
            raise OSError("broker-owned inventory resource may not be a symlink")
        metadata = path.stat(follow_symlinks=False)
        valid_type = (
            stat.S_ISDIR(metadata.st_mode)
            if require_directory
            else stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
        )
        if (
            not valid_type
            or metadata.st_uid != expected_owner_uid
            or metadata.st_mode & 0o022
        ):
            raise OSError("broker-owned inventory resource ownership or permissions are unsafe")

    def _check_root(self, root: Path, *, expected_owner_uid: int | None = None) -> None:
        if root.is_symlink() or not root.is_dir():
            raise OSError("configured inventory root is missing or unsafe")
        if expected_owner_uid is not None:
            self._check_owned_path(
                root, expected_owner_uid=expected_owner_uid, require_directory=True
            )

    def _entries(self, root: Path, *, expected_owner_uid: int | None = None):
        self._check_root(root, expected_owner_uid=expected_owner_uid)
        entries = []
        for entry in root.iterdir():
            entries.append(entry)
            if len(entries) > self._limit:
                raise _InventoryLimitExceeded("inventory directory exceeds resource limit")
        return sorted(entries, key=lambda item: item.name)

    @staticmethod
    def _read_bounded_ascii(path: Path, maximum_bytes: int) -> str:
        with path.open("rb") as stream:
            raw = stream.read(maximum_bytes + 1)
        if len(raw) > maximum_bytes:
            raise _InventoryLimitExceeded("inventory metadata exceeds read bound")
        return raw.decode("ascii")

    def _resource_name(self, value: str) -> str:
        if _RESOURCE_NAME.fullmatch(value) is None:
            raise ValueError("resource name is not a safe bounded identifier")
        return value

    def _stable_resource_id(self, name: str, path: Path) -> str:
        """Bind a readable resource label to its observed filesystem identity."""
        metadata = path.stat(follow_symlinks=False)
        identity = (
            f"{name}\0{metadata.st_dev}\0{metadata.st_ino}\0"
            f"{stat.S_IFMT(metadata.st_mode)}"
        ).encode("utf-8")
        digest = hashlib.sha256(identity).hexdigest()[:24]
        return f"{name[:160]}@{digest}"

    def _resource_path(self, value: str) -> str:
        parts = value.split("/")
        if (
            len(value) > 256
            or not parts
            or any(_RESOURCE_NAME.fullmatch(part) is None for part in parts)
        ):
            raise ValueError("resource path is not a safe bounded identifier")
        return value

    def _read_owner(self, metadata_path: Path) -> _Owner:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(metadata_path, flags)
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != self._metadata_uid
                or metadata.st_mode & 0o022
                or metadata.st_size < 2
                or metadata.st_size > _MAX_OWNER_METADATA_BYTES
            ):
                raise ValueError("ownership metadata file is not bounded regular data")
            raw = bytearray()
            while len(raw) <= _MAX_OWNER_METADATA_BYTES:
                chunk = os.read(descriptor, _MAX_OWNER_METADATA_BYTES + 1 - len(raw))
                if not chunk:
                    break
                raw.extend(chunk)
            if len(raw) > _MAX_OWNER_METADATA_BYTES:
                raise ValueError("ownership metadata exceeds the size limit")
            payload = json.loads(raw.decode("utf-8"))
        finally:
            os.close(descriptor)

        if not isinstance(payload, dict) or set(payload) != {
            "tenant_id",
            "job_id",
            "launch_attempt_id",
            "host_ref",
        }:
            raise ValueError("ownership metadata has an invalid schema")
        host_ref = payload["host_ref"]
        if not isinstance(host_ref, str) or not host_ref or len(host_ref) > 160:
            raise ValueError("ownership metadata host identity is invalid")
        try:
            return _Owner(
                tenant_id=UUID(payload["tenant_id"]),
                job_id=UUID(payload["job_id"]),
                launch_attempt_id=UUID(payload["launch_attempt_id"]),
                host_ref=host_ref,
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("ownership metadata identity is invalid") from exc

    def _owner_or_unknown(self, path: Path):
        if path.is_symlink():
            raise ValueError("ownership metadata may not be a symlink")
        if not path.exists():
            return _UNKNOWN_OWNER
        return self._read_owner(path)

    def _collect_cgroups(self):
        resources = []
        owners = {}
        try:
            root_entries = self._entries(
                self._paths.cgroup_root, expected_owner_uid=self._broker_uid
            )
            pending = list(root_entries)
            discovered = len(pending)
            while pending:
                directory = pending.pop(0)
                if directory.is_symlink():
                    raise ValueError("cgroup resource may not be a symlink")
                if not directory.is_dir():
                    continue
                self._check_root(directory, expected_owner_uid=self._broker_uid)
                relative = directory.relative_to(self._paths.cgroup_root).as_posix()
                resource_id = self._resource_path(relative)
                owner = self._owner_or_unknown(directory / _OWNER_METADATA)
                procs_file = directory / "cgroup.procs"
                if not procs_file.is_file() or procs_file.is_symlink():
                    raise OSError("cgroup process membership is unavailable")
                owners[relative] = (owner, procs_file)
                resources.append(
                    owner.resource(
                        resource_id=self._stable_resource_id(resource_id, directory)
                    )
                )
                children = self._entries(
                    directory, expected_owner_uid=self._broker_uid
                )
                if discovered + len(children) > self._limit:
                    return resources[: self._limit], owners, "resource_limit_exceeded"
                discovered += len(children)
                pending.extend(children)
                if len(resources) > self._limit:
                    return resources[: self._limit], owners, "resource_limit_exceeded"
            return resources, owners, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], owners, "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return resources[: self._limit], owners, "cgroup_inventory_incomplete"

    def _process_start_identity(self, pid: str, expected_cgroup: str) -> str:
        if not pid.isdigit() or len(pid) > 10:
            raise ValueError("cgroup process ID is invalid")
        process_root = self._paths.proc_root / pid
        cgroup_lines = self._read_bounded_ascii(
            process_root / "cgroup", 4096
        ).splitlines()
        memberships = [
            line.split(":", 2)[2]
            for line in cgroup_lines
            if line.startswith("0::") and line.count(":") >= 2
        ]
        if memberships != [expected_cgroup]:
            raise ValueError("process cgroup membership changed during inventory")
        stat_path = process_root / "stat"
        raw = self._read_bounded_ascii(stat_path, 4096)
        closing = raw.rfind(")")
        if closing < 0:
            raise ValueError("process stat record is malformed")
        fields_after_comm = raw[closing + 1 :].split()
        if len(fields_after_comm) <= 19:
            raise ValueError("process stat record is incomplete")
        start_ticks = fields_after_comm[19]
        if not start_ticks.isdigit():
            raise ValueError("process start identity is invalid")
        return f"pid:{pid}:start:{start_ticks}"

    def _collect_processes(self, cgroup_owners):
        resources = []
        try:
            prefix = self._paths.cgroup_procfs_prefix.rstrip("/")
            for relative, (owner, procs_file) in cgroup_owners.items():
                expected_cgroup = (
                    f"{prefix}/{relative}" if prefix else f"/{relative}"
                )
                pids = self._read_bounded_ascii(
                    procs_file, self._limit * 12
                ).splitlines()
                for raw_pid in pids:
                    pid = raw_pid.strip()
                    if not pid:
                        continue
                    start_identity = self._process_start_identity(pid, expected_cgroup)
                    resources.append(
                        owner.resource(
                            resource_id=self._resource_name(f"pid-{pid}"),
                            process_start_identity=start_identity,
                        )
                    )
                    if len(resources) > self._limit:
                        return resources[: self._limit], "resource_limit_exceeded"
            return resources, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError):
            return resources[: self._limit], "process_inventory_incomplete"

    def _collect_named_root(self, root, metadata_root, missing_code):
        resources = []
        try:
            self._check_root(metadata_root, expected_owner_uid=self._broker_uid)
            for entry in self._entries(root, expected_owner_uid=self._broker_uid):
                if entry.is_symlink():
                    raise ValueError("network namespace entry may not be a symlink")
                self._check_owned_path(entry, expected_owner_uid=self._broker_uid)
                name = self._resource_name(entry.name)
                owner = self._owner_or_unknown(metadata_root / f"{name}.json")
                resources.append(
                    owner.resource(resource_id=self._stable_resource_id(name, entry))
                )
                if len(resources) > self._limit:
                    return resources[: self._limit], "resource_limit_exceeded"
            return resources, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return resources[: self._limit], missing_code

    def _collect_tap_devices(self):
        resources = []
        try:
            self._check_root(
                self._paths.tap_metadata_root, expected_owner_uid=self._broker_uid
            )
            sysfs_root = self._paths.tap_device_root.parents[1].resolve(strict=True)
            for entry in self._entries(self._paths.tap_device_root):
                if entry.is_symlink():
                    target = entry.resolve(strict=True)
                    if not target.is_relative_to(sysfs_root):
                        raise ValueError("network interface sysfs link escapes sysfs root")
                else:
                    target = entry
                if not target.is_dir():
                    continue
                tun_flags = target / "tun_flags"
                if not tun_flags.is_file():
                    continue
                name = self._resource_name(entry.name)
                owner = self._owner_or_unknown(
                    self._paths.tap_metadata_root / f"{name}.json"
                )
                resources.append(
                    owner.resource(resource_id=self._stable_resource_id(name, target))
                )
                if len(resources) > self._limit:
                    return resources[: self._limit], "resource_limit_exceeded"
            return resources, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return resources[: self._limit], "tap_inventory_incomplete"

    def _collect_directory_root(self, root, missing_code):
        resources = []
        try:
            for entry in self._entries(root, expected_owner_uid=self._broker_uid):
                if entry.is_symlink() or not entry.is_dir():
                    raise ValueError("job directory entry is not a safe directory")
                self._check_root(entry, expected_owner_uid=self._broker_uid)
                name = self._resource_name(entry.name)
                owner = self._owner_or_unknown(entry / _OWNER_METADATA)
                resources.append(
                    owner.resource(resource_id=self._stable_resource_id(name, entry))
                )
                if len(resources) > self._limit:
                    return resources[: self._limit], "resource_limit_exceeded"
            return resources, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return resources[: self._limit], missing_code

    def _collect_overlay_root(self):
        resources = []
        try:
            for entry in self._entries(
                self._paths.writable_overlay_root,
                expected_owner_uid=self._broker_uid,
            ):
                if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
                    raise ValueError("overlay entry is not a safe file or directory")
                self._check_owned_path(entry, expected_owner_uid=self._broker_uid)
                name = self._resource_name(entry.name)
                metadata = (
                    entry / _OWNER_METADATA
                    if entry.is_dir()
                    else self._paths.writable_overlay_root / f"{name}.aegis-owner.json"
                )
                owner = self._owner_or_unknown(metadata)
                resources.append(
                    owner.resource(resource_id=self._stable_resource_id(name, entry))
                )
                if len(resources) > self._limit:
                    return resources[: self._limit], "resource_limit_exceeded"
            return resources, None
        except _InventoryLimitExceeded:
            return resources[: self._limit], "resource_limit_exceeded"
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return resources[: self._limit], "overlay_inventory_incomplete"



class LinuxRecoveryObserver:
    """Bind a read-only collector and signer to deployment-pinned host identity."""

    def __init__(
        self,
        *,
        collector: LinuxRecoveryInventoryCollector,
        signer: RecoveryInventorySigner,
        observer_id: str,
        key_id: str,
        host_ref: str,
    ) -> None:
        if not observer_id or len(observer_id) > 120:
            raise ValueError("recovery observer ID is invalid")
        if not key_id or len(key_id) > 120:
            raise ValueError("recovery observer key ID is invalid")
        if not host_ref or len(host_ref) > 160:
            raise ValueError("recovery observer host reference is invalid")
        self._collector = collector
        self._signer = signer
        self._observer_id = observer_id
        self._key_id = key_id
        self._host_ref = host_ref

    def attest(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        launch_attempt_id: UUID,
        challenge: UUID,
    ) -> BrokerRecoveryInventoryAttestation:
        """Collect and sign one challenge-bound, target-job inventory.

        The challenge must come from the authenticated recovery coordinator.
        This method does not fetch challenges, submit attestations, mutate host
        resources, or authorize recovery transitions.
        """
        probes = self._collector.collect_for_job(
            tenant_id=tenant_id,
            job_id=job_id,
            launch_attempt_id=launch_attempt_id,
        )
        observed_at = datetime.now(UTC)
        issued_at = datetime.now(UTC)
        return create_broker_recovery_inventory_attestation(
            tenant_id=tenant_id,
            job_id=job_id,
            launch_attempt_id=launch_attempt_id,
            host_ref=self._host_ref,
            observer_id=self._observer_id,
            key_id=self._key_id,
            challenge=challenge,
            probes=probes,
            signer=self._signer,
            observed_at=observed_at,
            issued_at=issued_at,
        )
