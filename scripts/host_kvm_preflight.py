#!/usr/bin/env python3
"""Read-only admission probe for a dedicated AEGIS Firecracker/KVM runner.

This script never creates namespaces, cgroups, TAP devices, VMs, or host files.
It reports observed prerequisites; it does not prove that runtime isolation works.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import sys
from pathlib import Path


def digest_file(path: str) -> str:
    value = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def check_binary(name: str, expected_digest: str | None) -> dict[str, object]:
    resolved = shutil.which(name)
    if not resolved:
        return {"name": name, "passed": False, "detail": "binary not found on PATH"}
    path = Path(resolved).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        return {
            "name": name,
            "passed": False,
            "detail": "resolved path is not an executable regular file",
        }
    actual = digest_file(str(path))
    if not expected_digest:
        return {
            "name": name,
            "passed": False,
            "detail": "pinned SHA-256 environment value is not configured",
        }
    passed = actual == expected_digest.lower()
    return {
        "name": name,
        "passed": passed,
        "detail": (
            "binary digest matches configured pin"
            if passed
            else "binary digest does not match configured pin"
        ),
        "path": str(path),
        "sha256": actual,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()

    checks: list[dict[str, object]] = []
    checks.append({
        "name": "linux",
        "passed": platform.system() == "Linux",
        "detail": f"platform={platform.system()}",
    })

    kvm = Path("/dev/kvm")
    kvm_ok = (
        kvm.exists()
        and stat.S_ISCHR(kvm.stat().st_mode)
        and os.access(kvm, os.R_OK | os.W_OK)
    )
    checks.append({
        "name": "kvm_device",
        "passed": kvm_ok,
        "detail": (
            "character device exists and is readable/writable"
            if kvm_ok
            else "/dev/kvm missing, not a character device, or inaccessible"
        ),
    })

    tun = Path("/dev/net/tun")
    tun_ok = (
        tun.exists()
        and stat.S_ISCHR(tun.stat().st_mode)
        and os.access(tun, os.R_RDWR)
    )
    checks.append({
        "name": "tap_tun_device",
        "passed": tun_ok,
        "detail": (
            "/dev/net/tun character device is accessible"
            if tun_ok
            else "/dev/net/tun missing or inaccessible"
        ),
    })

    cgroup_controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    controllers = cgroup_controllers.read_text().split() if cgroup_controllers.is_file() else []
    required = {"cpu", "memory", "pids"}
    missing = sorted(required - set(controllers))
    checks.append({
        "name": "cgroup_v2",
        "passed": cgroup_controllers.is_file() and not missing,
        "detail": (
            "required controllers available"
            if not missing and cgroup_controllers.is_file()
            else f"missing cgroup v2 controllers: {missing}"
        ),
        "controllers": controllers,
    })

    status = Path("/proc/self/status").read_text() if Path("/proc/self/status").is_file() else ""
    seccomp_line = next((line for line in status.splitlines() if line.startswith("Seccomp:")), "")
    seccomp_mode = int(seccomp_line.split(":", 1)[1].strip()) if seccomp_line else 0
    seccomp_actions = Path("/proc/sys/kernel/seccomp/actions_avail")
    checks.append({
        "name": "seccomp",
        "passed": seccomp_mode in (1, 2) and seccomp_actions.is_file(),
        "detail": (
            f"process_seccomp_mode={seccomp_mode}; "
            f"kernel_actions_available={seccomp_actions.is_file()}"
        ),
    })

    checks.append(check_binary("firecracker", os.environ.get("AEGIS_FIRECRACKER_SHA256")))
    checks.append(check_binary("jailer", os.environ.get("AEGIS_JAILER_SHA256")))

    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    checks.append({
        "name": "unprivileged_runner",
        "passed": uid != 0,
        "detail": f"effective_uid={uid}; runner must not execute as root",
    })

    report = {
        "schema_version": 1,
        "probe": "aegis-read-only-kvm-preflight",
        "host_kernel": platform.release(),
        "architecture": platform.machine(),
        "checks": checks,
        "eligible_for_lifecycle_tests": all(bool(item["passed"]) for item in checks),
        "limitations": [
            "read-only prerequisite inventory only",
            "does not launch Firecracker or a guest",
            "does not verify cgroup, seccomp, network, or teardown enforcement",
            "does not create or remove host resources",
        ],
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for item in checks:
            result = "PASS" if item["passed"] else "FAIL"
            print(f"{result} {item['name']}: {item['detail']}")
    return 0 if report["eligible_for_lifecycle_tests"] else 2


if __name__ == "__main__":
    sys.exit(main())
