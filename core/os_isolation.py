"""Haris ONE v7.0 — OS-Level Kernel Isolation (Win32 Job Objects + Linux Landlock + WASI/Firecracker Profiles).

Solves the PEP 578 limitation (in-process Python hooks are NOT a security boundary):
- On Linux (x86_64 / aarch64), invokes real kernel Landlock LSM syscalls via ctypes
  (SYS_landlock_create_ruleset=444, SYS_landlock_add_rule=445, SYS_landlock_restrict_self=446)
  after setting PR_SET_NO_NEW_PRIVS=1 via prctl(38, 1, 0, 0, 0).
- On Windows (x64 / x86), enforces real Win32 Kernel Job Objects (`CreateJobObjectW` +
  `SetInformationJobObject`) via ctypes stdlib with `KILL_ON_JOB_CLOSE`, active process
  tree caps, per-process memory limits, and `JOBOBJECT_BASIC_UI_RESTRICTIONS` blocking
  clipboard reads/writes, display changes, global atoms, and Windows shutdown.
- Generates hardened runtime profiles for WASI 0.3 (Wasmtime 46+), Firecracker microVMs,
  and AppContainer fallbacks.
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
    """Explicit OS sandbox capability report (prevents silent fail-open)."""

    status: str  # AVAILABLE | NOT_IMPLEMENTED | NOT_ENABLED | BLOCKED_BY_CONTAINER | UNSUPPORTED_OS
    os_name: str
    landlock_abi: int
    allow_loopback_dev: bool
    fail_closed_ready: bool
    reason: str
    backend: str = "none"


# ---------------------------------------------------------------------------
# Windows Kernel Job Object + Basic UI Restrictions (Pure Stdlib ctypes)
# ---------------------------------------------------------------------------

_WIN32_JOB_EXTENDED_LIMIT_CLASS = 9
_WIN32_JOB_BASIC_UI_CLASS = 4
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

_JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
_JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
_JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
_JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
_JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
_JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080

if os.name == "nt":
    from ctypes import wintypes as _wintypes

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", _wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", _wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", _wintypes.DWORD),
            ("SchedulingClass", _wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", _wintypes.DWORD)]


class Win32JobSandbox:
    """Kernel-enforced Windows Job Object isolating child process trees, memory, and UI/clipboard."""

    def __init__(
        self,
        *,
        max_processes: int = 8,
        max_memory_mb: int = 256,
        restrict_ui: bool = True,
        kill_on_close: bool = True,
    ) -> None:
        self.max_processes = max(1, int(max_processes))
        self.max_memory_mb = max(32, int(max_memory_mb))
        self.restrict_ui = bool(restrict_ui)
        self.kill_on_close = bool(kill_on_close)
        self._handle: Any = None
        self._kernel32: Any = None
        self.active: bool = False
        self.reason: str = "not_initialized"

    def start(self) -> bool:
        if os.name != "nt":
            self.reason = "not_windows"
            return False
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = _wintypes.HANDLE
        k32.AssignProcessToJobObject.argtypes = [_wintypes.HANDLE, _wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = _wintypes.BOOL
        k32.SetInformationJobObject.argtypes = [_wintypes.HANDLE, _wintypes.DWORD, ctypes.c_void_p, _wintypes.DWORD]
        k32.SetInformationJobObject.restype = _wintypes.BOOL
        k32.CloseHandle.argtypes = [_wintypes.HANDLE]
        k32.CloseHandle.restype = _wintypes.BOOL

        handle = k32.CreateJobObjectW(None, None)
        if not handle:
            self.reason = f"CreateJobObjectW_err={ctypes.get_last_error()}"
            return False

        ext = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = _JOB_OBJECT_LIMIT_ACTIVE_PROCESS | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
        if self.kill_on_close:
            flags |= _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ext.BasicLimitInformation.LimitFlags = flags
        ext.BasicLimitInformation.ActiveProcessLimit = self.max_processes
        ext.ProcessMemoryLimit = self.max_memory_mb * 1024 * 1024

        if not k32.SetInformationJobObject(
            handle, _WIN32_JOB_EXTENDED_LIMIT_CLASS, ctypes.byref(ext), ctypes.sizeof(ext)
        ):
            err = ctypes.get_last_error()
            k32.CloseHandle(handle)
            self.reason = f"SetExtendedLimit_err={err}"
            return False

        if self.restrict_ui:
            ui = _JOBOBJECT_BASIC_UI_RESTRICTIONS(
                UIRestrictionsClass=(
                    _JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | _JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | _JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | _JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | _JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | _JOB_OBJECT_UILIMIT_EXITWINDOWS
                )
            )
            if not k32.SetInformationJobObject(
                handle, _WIN32_JOB_BASIC_UI_CLASS, ctypes.byref(ui), ctypes.sizeof(ui)
            ):
                err = ctypes.get_last_error()
                k32.CloseHandle(handle)
                self.reason = f"SetBasicUI_err={err}"
                return False

        self._kernel32 = k32
        self._handle = handle
        self.active = True
        self.reason = "win32_job_object_ui_guard"
        return True

    def assign_process_handle(self, proc_handle: int) -> tuple[bool, str]:
        if not self.active or not self._handle or not self._kernel32:
            return False, self.reason
        ok = bool(self._kernel32.AssignProcessToJobObject(self._handle, _wintypes.HANDLE(int(proc_handle))))
        if not ok:
            return False, f"AssignProcessToJobObject_err={ctypes.get_last_error()}"
        return True, "assigned"

    def close(self) -> None:
        if self._handle and self._kernel32:
            try:
                self._kernel32.CloseHandle(self._handle)
            finally:
                self._handle = None
                self.active = False

    def __enter__(self) -> "Win32JobSandbox":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def probe_os_sandbox(*, fail_closed: bool = True, allow_loopback_dev: bool = False) -> SandboxProbeReport:
    """Explicitly probe host OS kernel isolation without ever silently failing open."""
    sys_name = platform.system()
    if sys_name == "Windows":
        job = Win32JobSandbox(max_processes=4, max_memory_mb=128, restrict_ui=True, kill_on_close=True)
        try:
            if job.start():
                return SandboxProbeReport(
                    status="AVAILABLE",
                    os_name=sys_name,
                    landlock_abi=0,
                    allow_loopback_dev=allow_loopback_dev,
                    fail_closed_ready=True,
                    reason=(
                        "Windows Win32 Kernel Job Object active "
                        "(KILL_ON_JOB_CLOSE + ActiveProcessLimit + ProcessMemoryLimit + UI Clipboard/Shutdown isolation)."
                    ),
                    backend="win32_job_object_ui_guard",
                )
            return SandboxProbeReport(
                status="NOT_ENABLED",
                os_name=sys_name,
                landlock_abi=0,
                allow_loopback_dev=allow_loopback_dev,
                fail_closed_ready=not fail_closed,
                reason=f"Windows Win32 Job Object unavailable ({job.reason}).",
                backend="none",
            )
        finally:
            job.close()

    if sys_name != "Linux":
        return SandboxProbeReport(
            status="UNSUPPORTED_OS",
            os_name=sys_name,
            landlock_abi=0,
            allow_loopback_dev=allow_loopback_dev,
            fail_closed_ready=not fail_closed,
            reason=f"Linux Landlock / Win32 JobObject unavailable on {sys_name}; use macOS Seatbelt / WASI / microVM backend.",
            backend="none",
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
            backend=f"linux_landlock_v{abi}",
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
        backend="none",
    )
