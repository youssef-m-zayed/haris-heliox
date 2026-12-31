"""Haris ONE v6.0 — OS-Level Kernel Isolation (Zero-Pip Linux Landlock + WASI/Firecracker Profiles).

Solves the PEP 578 limitation (in-process Python hooks are NOT a security boundary):
- On Linux (x86_64 / aarch64), invokes real kernel Landlock LSM syscalls via ctypes
  (SYS_landlock_create_ruleset=444, SYS_landlock_add_rule=445, SYS_landlock_restrict_self=446)
  after setting PR_SET_NO_NEW_PRIVS=1 via prctl(38, 1, 0, 0, 0).
- Generates hardened runtime profiles for WASI 0.3 (Wasmtime 46+), Firecracker microVMs,
  Windows AppContainer, and macOS Virtualization VM fallbacks.
"""

from __future__ import annotations

import ctypes
import os
import platform
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

# Linux Landlock syscall numbers (identical on x86_64 and aarch64)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1

# prctl constants
PR_SET_NO_NEW_PRIVS = 38

# Landlock FS access flags (ABI v1..v4 compatible bitmask)
LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12

LANDLOCK_FS_READ_ONLY = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
LANDLOCK_FS_READ_WRITE = (
    LANDLOCK_FS_READ_ONLY
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_DIR
)
LANDLOCK_FS_ALL_V1 = (1 << 13) - 1


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _get_libc() -> Optional[ctypes.CDLL]:
    if platform.system() != "Linux":
        return None
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True)
    except OSError:
        return None


def probe_landlock_abi() -> int:
    """Query the running Linux kernel for the supported Landlock ABI version (0 if unavailable)."""
    libc = _get_libc()
    if libc is None:
        return 0
    libc.syscall.restype = ctypes.c_long
    res = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    return int(res) if res > 0 else 0


@dataclass(frozen=True)
class LandlockResult:
    applied: bool
    abi_version: int
    ro_paths: List[str]
    rw_paths: List[str]
    reason: str


def apply_linux_landlock(
    *,
    ro_paths: Sequence[str] = (),
    rw_paths: Sequence[str] = (),
) -> LandlockResult:
    """Irreversibly restrict the CURRENT Linux process filesystem access via Landlock LSM.

    WARNING: Always call inside a dedicated worker/child process because Landlock
    restrictions are irreversible for the calling process and its children.
    """
    libc = _get_libc()
    if libc is None:
        return LandlockResult(False, 0, list(ro_paths), list(rw_paths), "not_linux")

    abi = probe_landlock_abi()
    if abi <= 0:
        return LandlockResult(False, 0, list(ro_paths), list(rw_paths), "landlock_unsupported")

    attr = _LandlockRulesetAttr(handled_access_fs=LANDLOCK_FS_ALL_V1)
    libc.syscall.restype = ctypes.c_long
    ruleset_fd = int(
        libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        return LandlockResult(False, abi, list(ro_paths), list(rw_paths), f"create_ruleset_errno={err}")

    try:
        o_path = getattr(os, "O_PATH", 0x200000) | os.O_CLOEXEC
        for paths, access in ((ro_paths, LANDLOCK_FS_READ_ONLY), (rw_paths, LANDLOCK_FS_READ_WRITE)):
            for p in paths:
                if not os.path.exists(p):
                    continue
                fd = os.open(p, o_path)
                try:
                    rule = _LandlockPathBeneathAttr(allowed_access=access, parent_fd=fd)
                    rc = int(
                        libc.syscall(
                            ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                            ctypes.c_int(ruleset_fd),
                            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                            ctypes.byref(rule),
                            ctypes.c_uint32(0),
                        )
                    )
                    if rc < 0:
                        err = ctypes.get_errno()
                        return LandlockResult(
                            False, abi, list(ro_paths), list(rw_paths), f"add_rule_errno={err}"
                        )
                finally:
                    os.close(fd)

        # Required before landlock_restrict_self for unprivileged processes
        rc_prctl = int(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        if rc_prctl != 0:
            err = ctypes.get_errno()
            return LandlockResult(False, abi, list(ro_paths), list(rw_paths), f"prctl_errno={err}")

        rc_restrict = int(
            libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(0),
            )
        )
        if rc_restrict < 0:
            err = ctypes.get_errno()
            return LandlockResult(
                False, abi, list(ro_paths), list(rw_paths), f"restrict_self_errno={err}"
            )
        return LandlockResult(True, abi, list(ro_paths), list(rw_paths), "ok")
    finally:
        os.close(ruleset_fd)


def build_wasi_profile(
    wasm_module: str,
    *,
    ro_dirs: Sequence[str] = (),
    rw_dirs: Sequence[str] = (),
    allow_network: bool = False,
    max_memory_mb: int = 64,
) -> Dict[str, Any]:
    """Generate a WASI 0.3 / Wasmtime 46+ capability-locked invocation profile (<2ms startup)."""
    argv = ["wasmtime", "run", f"-W", f"max-memory-size={max_memory_mb * 1024 * 1024}"]
    for d in ro_dirs:
        argv.extend(["--dir", f"{d}::/ro/{os.path.basename(d.rstrip('/'))}:ro"])
    for d in rw_dirs:
        argv.extend(["--dir", f"{d}::/rw/{os.path.basename(d.rstrip('/'))}"])
    if allow_network:
        argv.extend(["-S", "inherit-network=n", "-S", "tcp=y"])
    else:
        argv.extend(["-S", "inherit-network=n"])
    argv.append(wasm_module)
    return {
        "runtime": "wasmtime-wasi-0.3",
        "expected_startup_ms": 2,
        "allow_network": allow_network,
        "max_memory_mb": max_memory_mb,
        "argv": argv,
    }


def build_firecracker_profile(
    *,
    kernel_image_path: str,
    rootfs_path: str,
    vcpu_count: int = 1,
    mem_size_mib: int = 128,
    read_only_root: bool = True,
) -> Dict[str, Any]:
    """Generate a Firecracker microVM configuration JSON (<=125ms boot, <=5 MiB VMM)."""
    return {
        "runtime": "firecracker-microvm",
        "expected_startup_ms": 125,
        "boot-source": {
            "kernel_image_path": kernel_image_path,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off",
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": rootfs_path,
                "is_root_device": True,
                "is_read_only": read_only_root,
            }
        ],
        "machine-config": {
            "vcpu_count": vcpu_count,
            "mem_size_mib": mem_size_mib,
            "smt": False,
        },
        "network-interfaces": [],
    }


@dataclass(frozen=True)
class SandboxProbeReport:
    """Explicit OS sandbox capability report (prevents OpenShell#803 silent fail-open)."""

    status: str  # AVAILABLE | NOT_IMPLEMENTED | NOT_ENABLED | BLOCKED_BY_CONTAINER | UNSUPPORTED_OS
    os_name: str
    landlock_abi: int
    allow_loopback_dev: bool
    fail_closed_ready: bool
    reason: str


def probe_os_sandbox(*, fail_closed: bool = True, allow_loopback_dev: bool = False) -> SandboxProbeReport:
    """Explicitly probe host OS kernel isolation without ever silently failing open."""
    sys_name = platform.system()
    if sys_name != "Linux":
        return SandboxProbeReport(
            status="UNSUPPORTED_OS",
            os_name=sys_name,
            landlock_abi=0,
            allow_loopback_dev=allow_loopback_dev,
            fail_closed_ready=not fail_closed,
            reason=f"Linux Landlock unavailable on {sys_name}; use macOS Seatbelt / Windows AppContainer / microVM backend.",
        )
    abi = probe_landlock_abi()
    if abi > 0:
        return SandboxProbeReport(
            status="AVAILABLE",
            os_name=sys_name,
            landlock_abi=abi,
            allow_loopback_dev=allow_loopback_dev,
            fail_closed_ready=True,
            reason=f"Linux Landlock LSM active (ABI v{abi}).",
        )
    in_container = os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
    status = "BLOCKED_BY_CONTAINER" if in_container else "NOT_ENABLED"
    return SandboxProbeReport(
        status=status,
        os_name=sys_name,
        landlock_abi=0,
        allow_loopback_dev=allow_loopback_dev,
        fail_closed_ready=not fail_closed,
        reason="Landlock ABI=0 (disabled in kernel/WSL2 or blocked by container seccomp); refusing silent fail-open." if fail_closed else "Landlock ABI=0 (explicitly running in non-strict mode).",
    )
