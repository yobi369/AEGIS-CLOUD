"""Tests for read-only Linux recovery inventory collection."""

import base64
import json
import os
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.broker_recovery_inventory_attestation import (
    RecoveryProbeKind,
    canonical_recovery_inventory_payload,
)
from aegis_cloud.linux_recovery_inventory import (
    LinuxRecoveryInventoryCollector,
    LinuxRecoveryInventoryPaths,
    LinuxRecoveryObserver,
)


def make_paths(tmp_path):
    roots = {}
    for name in (
        "cgroups",
        "proc",
        "netns",
        "netns-meta",
        "sys-net",
        "tap-meta",
        "jobs",
        "overlays",
    ):
        path = tmp_path / name
        path.mkdir()
        roots[name] = path
    return LinuxRecoveryInventoryPaths(
        cgroup_root=roots["cgroups"],
        proc_root=roots["proc"],
        network_namespace_root=roots["netns"],
        network_namespace_metadata_root=roots["netns-meta"],
        tap_device_root=roots["sys-net"],
        tap_metadata_root=roots["tap-meta"],
        job_directory_root=roots["jobs"],
        writable_overlay_root=roots["overlays"],
    ), roots


def owner_payload():
    return {
        "tenant_id": str(uuid4()),
        "job_id": str(uuid4()),
        "launch_attempt_id": str(uuid4()),
        "host_ref": "host-observer-01",
    }


def write_owner(path: Path, payload=None):
    path.write_text(json.dumps(payload or owner_payload()), encoding="utf-8")


def by_kind(probes):
    return {probe.kind: probe for probe in probes}


def test_empty_roots_produce_complete_empty_inventory(tmp_path):
    paths, _ = make_paths(tmp_path)
    probes = by_kind(LinuxRecoveryInventoryCollector(paths).collect())
    assert set(probes) == set(RecoveryProbeKind)
    assert all(probe.complete and not probe.resources for probe in probes.values())


def test_collects_all_six_namespaces_and_process_start_identity(tmp_path):
    paths, roots = make_paths(tmp_path)
    cgroup = roots["cgroups"] / "job-a"
    cgroup.mkdir()
    write_owner(cgroup / ".aegis-owner.json")
    (cgroup / "cgroup.procs").write_text("4242\n", encoding="ascii")

    process = roots["proc"] / "4242"
    process.mkdir()
    # /proc/PID/stat: fields after the final ')' start with field 3;
    # starttime is field 22, i.e. offset 19 in that remainder.
    (process / "cgroup").write_text("0::/aegis.slice/job-a\n", encoding="ascii")
    (process / "stat").write_text(
        "4242 (a process name) S " + " ".join(["0"] * 18 + ["9001"]),
        encoding="ascii",
    )

    (roots["netns"] / "ns-a").touch()
    write_owner(roots["netns-meta"] / "ns-a.json")

    tap = roots["sys-net"] / "tap-a"
    tap.mkdir()
    (tap / "tun_flags").write_text("0x1001", encoding="ascii")
    write_owner(roots["tap-meta"] / "tap-a.json")

    job_dir = roots["jobs"] / "job-a"
    job_dir.mkdir()
    write_owner(job_dir / ".aegis-owner.json")

    overlay = roots["overlays"] / "overlay-a.raw"
    overlay.write_bytes(b"overlay")
    write_owner(roots["overlays"] / "overlay-a.raw.aegis-owner.json")

    probes = by_kind(LinuxRecoveryInventoryCollector(paths).collect())
    assert all(probe.complete for probe in probes.values())
    assert probes[RecoveryProbeKind.CGROUPS].resources[0].resource_id.startswith("job-a@")
    process_resource = probes[RecoveryProbeKind.PROCESSES].resources[0]
    assert process_resource.resource_id == "pid-4242"
    assert process_resource.process_start_identity == "pid:4242:start:9001"
    assert probes[RecoveryProbeKind.NETWORK_NAMESPACES].resources[0].resource_id.startswith("ns-a@")
    assert probes[RecoveryProbeKind.TAP_DEVICES].resources[0].resource_id.startswith("tap-a@")
    assert probes[RecoveryProbeKind.JOB_DIRECTORIES].resources[0].resource_id.startswith("job-a@")
    assert (
        probes[RecoveryProbeKind.WRITABLE_OVERLAYS]
        .resources[0]
        .resource_id.startswith("overlay-a.raw@")
    )


def test_missing_owner_metadata_is_reported_as_unowned_not_absent(tmp_path):
    paths, roots = make_paths(tmp_path)
    namespace = roots["netns"] / "orphan-ns"
    namespace.touch()
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert probe.complete
    assert len(probe.resources) == 1
    assert probe.resources[0].owner_job_id is None


def test_missing_probe_root_is_incomplete_not_empty(tmp_path):
    paths, roots = make_paths(tmp_path)
    roots["netns"].rmdir()
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert not probe.complete
    assert probe.error_code == "network_namespace_root_unavailable"


def test_symlink_network_namespace_fails_closed(tmp_path):
    paths, roots = make_paths(tmp_path)
    target = tmp_path / "target"
    target.touch()
    (roots["netns"] / "linked-ns").symlink_to(target)
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert not probe.complete


def test_invalid_owner_metadata_makes_namespace_probe_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    (roots["netns"] / "ns-a").touch()
    (roots["netns-meta"] / "ns-a.json").write_text(
        '{"unexpected": true}', encoding="utf-8"
    )
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert not probe.complete


def test_resource_limit_overflow_is_not_silently_truncated(tmp_path):
    paths, roots = make_paths(tmp_path)
    for name in ("ns-a", "ns-b", "ns-c"):
        (roots["netns"] / name).touch()
    probes = by_kind(
        LinuxRecoveryInventoryCollector(paths, max_resources_per_probe=2).collect()
    )
    probe = probes[RecoveryProbeKind.NETWORK_NAMESPACES]
    assert not probe.complete
    assert probe.error_code == "resource_limit_exceeded"
    assert probe.resources == ()


def test_missing_process_stat_makes_process_probe_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    cgroup = roots["cgroups"] / "job-a"
    cgroup.mkdir()
    write_owner(cgroup / ".aegis-owner.json")
    (cgroup / "cgroup.procs").write_text("9876\n", encoding="ascii")
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.PROCESSES
    ]
    assert not probe.complete
    assert probe.error_code == "process_inventory_incomplete"


def test_tap_interfaces_are_filtered_by_tun_flags(tmp_path):
    paths, roots = make_paths(tmp_path)
    ethernet = roots["sys-net"] / "eth0"
    ethernet.mkdir()
    (ethernet / "ifindex").write_text("2", encoding="ascii")
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.TAP_DEVICES
    ]
    assert probe.complete
    assert probe.resources == ()


def test_overlay_symlink_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    target = roots["overlays"] / "real.raw"
    target.write_bytes(b"overlay")
    (roots["overlays"] / "alias.raw").symlink_to(target)
    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.WRITABLE_OVERLAYS
    ]
    assert not probe.complete


def test_process_moved_out_of_expected_cgroup_makes_inventory_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    cgroup = roots["cgroups"] / "job-a"
    cgroup.mkdir()
    write_owner(cgroup / ".aegis-owner.json")
    (cgroup / "cgroup.procs").write_text("4242\n", encoding="ascii")
    process = roots["proc"] / "4242"
    process.mkdir()
    (process / "cgroup").write_text("0::/other.slice/job-a\n", encoding="ascii")
    (process / "stat").write_text(
        "4242 (a process name) S " + " ".join(["0"] * 18 + ["9001"]),
        encoding="ascii",
    )

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.PROCESSES
    ]
    assert not probe.complete
    assert probe.error_code == "process_inventory_incomplete"


def test_symlink_owner_metadata_makes_probe_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    (roots["netns"] / "ns-a").touch()
    target = roots["netns-meta"] / "trusted.json"
    write_owner(target)
    (roots["netns-meta"] / "ns-a.json").symlink_to(target)

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert not probe.complete


def test_cgroup_procfs_prefix_rejects_parent_traversal(tmp_path):
    paths, _ = make_paths(tmp_path)
    with pytest.raises(ValueError, match="safe absolute cgroup path"):
        LinuxRecoveryInventoryPaths(
            **{
                **vars(paths),
                "cgroup_procfs_prefix": "/aegis.slice/../other",
            }
        )


def test_world_writable_broker_inventory_root_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    (roots["netns"] / "ns-a").touch()
    roots["netns"].chmod(0o777)

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.NETWORK_NAMESPACES
    ]
    assert not probe.complete
    assert probe.error_code == "network_namespace_root_unavailable"


def test_tap_sysfs_symlink_is_followed_only_inside_sysfs_root(tmp_path):
    sysfs_root = tmp_path / "sys"
    tap_root = sysfs_root / "class" / "net"
    target = sysfs_root / "devices" / "virtual" / "net" / "tap-a"
    metadata_root = tmp_path / "tap-meta"
    tap_root.mkdir(parents=True)
    target.mkdir(parents=True)
    metadata_root.mkdir()
    (target / "tun_flags").write_text("0x1001", encoding="ascii")
    (tap_root / "tap-a").symlink_to(target)
    write_owner(metadata_root / "tap-a.json")

    roots = {}
    for name in ("cgroups", "proc", "netns", "netns-meta", "jobs", "overlays"):
        root = tmp_path / name
        root.mkdir()
        roots[name] = root
    paths = LinuxRecoveryInventoryPaths(
        cgroup_root=roots["cgroups"],
        proc_root=roots["proc"],
        network_namespace_root=roots["netns"],
        network_namespace_metadata_root=roots["netns-meta"],
        tap_device_root=tap_root,
        tap_metadata_root=metadata_root,
        job_directory_root=roots["jobs"],
        writable_overlay_root=roots["overlays"],
    )

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.TAP_DEVICES
    ]
    assert probe.complete
    assert probe.resources[0].resource_id.startswith("tap-a@")


def test_tap_sysfs_symlink_escape_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    sysfs_root = tmp_path / "sys"
    tap_root = sysfs_root / "class" / "net"
    tap_root.mkdir(parents=True)
    outside = tmp_path / "outside-tap"
    outside.mkdir()
    (outside / "tun_flags").write_text("0x1001", encoding="ascii")
    (tap_root / "tap-escape").symlink_to(outside)
    paths = LinuxRecoveryInventoryPaths(
        **{**vars(paths), "tap_device_root": tap_root}
    )

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.TAP_DEVICES
    ]
    assert not probe.complete
    assert probe.error_code == "tap_inventory_incomplete"

@pytest.mark.parametrize("uid", [-1, True, "1000"])
def test_rejects_invalid_expected_broker_uid(tmp_path, uid):
    paths, _ = make_paths(tmp_path)
    with pytest.raises(ValueError, match="expected_broker_uid"):
        LinuxRecoveryInventoryCollector(paths, expected_broker_uid=uid)


def test_collects_with_explicit_broker_uid(tmp_path):
    paths, _ = make_paths(tmp_path)
    uid = os.geteuid()
    probes = LinuxRecoveryInventoryCollector(
        paths,
        expected_broker_uid=uid,
        expected_metadata_uid=uid,
    ).collect()
    assert len(probes) == len(RecoveryProbeKind)
    assert all(probe.complete for probe in probes)


def test_nested_cgroup_paths_keep_distinct_resource_identity(tmp_path):
    paths, roots = make_paths(tmp_path)
    parent = roots["cgroups"] / "job-a"
    child = parent / "worker"
    child.mkdir(parents=True)
    write_owner(parent / ".aegis-owner.json")
    write_owner(child / ".aegis-owner.json")
    (parent / "cgroup.procs").write_text("", encoding="ascii")
    (child / "cgroup.procs").write_text("", encoding="ascii")

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.CGROUPS
    ]
    assert probe.complete
    assert {resource.resource_id.split("@", 1)[0] for resource in probe.resources} == {
        "job-a",
        "job-a/worker",
    }
    assert all("@" in resource.resource_id for resource in probe.resources)

def test_nested_cgroup_enumeration_is_bounded(tmp_path):
    paths, roots = make_paths(tmp_path)
    parent = roots["cgroups"] / "parent"
    parent.mkdir()
    write_owner(parent / ".aegis-owner.json")
    (parent / "cgroup.procs").write_text("", encoding="ascii")
    for name in ("child-a", "child-b", "child-c"):
        child = parent / name
        child.mkdir()
        write_owner(child / ".aegis-owner.json")
        (child / "cgroup.procs").write_text("", encoding="ascii")

    probes = by_kind(
        LinuxRecoveryInventoryCollector(paths, max_resources_per_probe=2).collect()
    )
    probe = probes[RecoveryProbeKind.CGROUPS]
    assert not probe.complete
    assert probe.error_code == "resource_limit_exceeded"


def test_group_writable_cgroup_resource_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    cgroup = roots["cgroups"] / "job-a"
    cgroup.mkdir()
    write_owner(cgroup / ".aegis-owner.json")
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    cgroup.chmod(0o770)

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.CGROUPS
    ]
    assert not probe.complete
    assert probe.error_code == "cgroup_inventory_incomplete"


def test_world_writable_job_directory_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    job = roots["jobs"] / "job-a"
    job.mkdir()
    write_owner(job / ".aegis-owner.json")
    job.chmod(0o777)

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.JOB_DIRECTORIES
    ]
    assert not probe.complete
    assert probe.error_code == "job_directory_root_unavailable"


def test_group_writable_overlay_file_is_incomplete(tmp_path):
    paths, roots = make_paths(tmp_path)
    overlay = roots["overlays"] / "overlay.raw"
    overlay.write_bytes(b"overlay")
    write_owner(roots["overlays"] / "overlay.raw.aegis-owner.json")
    overlay.chmod(0o660)

    probe = by_kind(LinuxRecoveryInventoryCollector(paths).collect())[
        RecoveryProbeKind.WRITABLE_OVERLAYS
    ]
    assert not probe.complete
    assert probe.error_code == "overlay_inventory_incomplete"

def test_resource_identity_distinguishes_same_label_on_distinct_objects(tmp_path):
    paths, _ = make_paths(tmp_path)
    first = tmp_path / "first-resource"
    second = tmp_path / "second-resource"
    first.touch()
    second.touch()
    collector = LinuxRecoveryInventoryCollector(paths)
    assert collector._stable_resource_id("same-label", first) != (
        collector._stable_resource_id("same-label", second)
    )


def test_collect_for_job_filters_known_unrelated_resources_but_keeps_ambiguity(tmp_path):
    paths, roots = make_paths(tmp_path)
    target = owner_payload()
    other = owner_payload()
    for name, payload in (
        ("target-ns", target),
        ("other-ns", other),
        ("wrong-host-ns", {**target, "host_ref": "different-host"}),
    ):
        (roots["netns"] / name).touch()
        write_owner(roots["netns-meta"] / f"{name}.json", payload)
    (roots["netns"] / "unknown-ns").touch()

    probes = by_kind(
        LinuxRecoveryInventoryCollector(paths).collect_for_job(
            tenant_id=UUID(target["tenant_id"]),
            job_id=UUID(target["job_id"]),
            launch_attempt_id=UUID(target["launch_attempt_id"]),
        )
    )
    resources = probes[RecoveryProbeKind.NETWORK_NAMESPACES].resources
    assert {resource.resource_id.split("@", 1)[0] for resource in resources} == {
        "target-ns",
        "wrong-host-ns",
        "unknown-ns",
    }
    assert all("@" in resource.resource_id for resource in resources)
    assert probes[RecoveryProbeKind.NETWORK_NAMESPACES].complete


def test_linux_recovery_observer_signs_pinned_identity_and_job_inventory(tmp_path):
    paths, _ = make_paths(tmp_path)
    private_key = Ed25519PrivateKey.generate()

    class TestSigner:
        def sign(self, *, key_id: str, payload: bytes) -> bytes:
            assert key_id == "observer-key-v1"
            return private_key.sign(payload)

    tenant_id, job_id, attempt_id, challenge = uuid4(), uuid4(), uuid4(), uuid4()
    observer = LinuxRecoveryObserver(
        collector=LinuxRecoveryInventoryCollector(paths),
        signer=TestSigner(),
        observer_id="observer-host-01",
        key_id="observer-key-v1",
        host_ref="host-ref-01",
    )
    attestation = observer.attest(
        tenant_id=tenant_id,
        job_id=job_id,
        launch_attempt_id=attempt_id,
        challenge=challenge,
    )
    assert attestation.tenant_id == tenant_id
    assert attestation.job_id == job_id
    assert attestation.launch_attempt_id == attempt_id
    assert attestation.challenge == challenge
    assert attestation.host_ref == "host-ref-01"
    assert attestation.observer_id == "observer-host-01"
    assert attestation.key_id == "observer-key-v1"

    payload = canonical_recovery_inventory_payload(
        tenant_id=attestation.tenant_id,
        job_id=attestation.job_id,
        launch_attempt_id=attestation.launch_attempt_id,
        host_ref=attestation.host_ref,
        observer_id=attestation.observer_id,
        key_id=attestation.key_id,
        challenge=attestation.challenge,
        observed_at=attestation.observed_at,
        issued_at=attestation.issued_at,
        expires_at=attestation.expires_at,
        probes=attestation.probes,
    )
    signature = base64.urlsafe_b64decode(attestation.signature + "==")
    private_key.public_key().verify(signature, payload)
