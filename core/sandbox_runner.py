# SPDX-License-Identifier: MIT
"""Haris ONE OS-Level Subprocess Sandbox Hand (N14).

Pure Python stdlib, fail-closed OS process isolation Hand:
  - Strictly argv-only (`shell=False`); rejects executables containing path
    separators (`/`, `\\`) and resolves binaries strictly via `shutil.which`
    against trusted system dirs (`/usr/local/bin`, `/usr/bin`, `/bin`).
  - Default allowlist contains only safe read-only/dev utilities (no shells,
    no network tools, no `python3` unless explicitly opted in via policy).
  - Per-binary GTFOBins argument firewall: blocks `find -exec/-delete/...`
    and `git -c/--config-env/--exec-path/--pager/--upload-pack/...`.
  - Full environment scrubbing + case-insensitive hard-deny list for
    `LD_PRELOAD`, `PYTHONPATH`, `GIT_SSH_COMMAND`, `BASH_ENV`, `PATH`, etc.
  - POSIX kernel resource limits (`resource.setrlimit`) + process-group
    isolation (`start_new_session=True`) + `SIGKILL` on wall timeout.
  - Bounded streaming pipe capture (`selectors`) keeping parent RAM at
    `O(max_output_bytes)` + Pre-Egress `redact_payload` on stdout/stderr.
"""
from __future__ import annotations

import math
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from core.os_isolation import Win32JobSandbox
from core.redactor import redact_payload

try:
    import resource as _resource
except ImportError:  # Windows fallback
    _resource = None

if os.name == "nt":
    _SYS_ROOT = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
    _NT_CANDIDATE_DIRS = [
        _SYS_ROOT / "System32",
        _SYS_ROOT,
        Path(r"C:\Program Files\Git\cmd"),
        Path(r"C:\Program Files\Git\usr\bin"),
    ]
    _NT_DIRS = [p.resolve() for p in _NT_CANDIDATE_DIRS if p.exists()]
    _SAFE_PATH = os.pathsep.join(str(p) for p in _NT_DIRS)
    _TRUSTED_BIN_DIRS = tuple(_NT_DIRS)
    _PYTHON_TRUSTED_DIR = Path(sys.executable).resolve().parent
else:
    _SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
    _POSIX_DIRS = [
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/lib/cargo/bin",
        "/usr/lib/git-core",
        "/usr/libexec",
    ]
    _TRUSTED_BIN_DIRS = tuple(Path(d).resolve() for d in _POSIX_DIRS if Path(d).exists())
    _PYTHON_TRUSTED_DIR = Path(sys.executable).resolve().parent

_FORBIDDEN_BINARIES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
    "sudo", "su", "doas", "pkexec", "chroot", "mount", "umount",
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "telnet",
    "rm", "rmdir", "dd", "mkfs", "fdisk", "parted", "chmod", "chown", "kill", "killall", "pkill",
})

# Pure read-only / inspection utilities by default; interpreters require explicit policy opt-in.
_DEFAULT_ALLOWED_BINARIES = frozenset({
    "git", "ls", "cat", "head", "tail", "wc", "grep", "find", "echo", "pwd", "diff",
})

_SECRET_ENV_SUBSTRINGS = (
    "KEY", "TOKEN", "SECRET", "PASS", "PWD", "AUTH", "CRED", "COOKIE", "SESSION", "PRIVATE", "DSN",
)

_FORBIDDEN_ENV_VARS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT", "PYTHONUSERBASE",
    "BASH_ENV", "ENV", "IFS", "CDPATH", "SHELLOPTS", "BASHOPTS",
    "PATH", "HOME", "TMPDIR", "HARIS_SANDBOX",
    "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_PAGER", "GIT_ASKPASS",
    "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_TEMPLATE_DIR", "GIT_DIR", "GIT_WORK_TREE", "GIT_EXTERNAL_DIFF",
})
_FORBIDDEN_ENV_PREFIXES = ("LD_", "DYLD_", "GIT_CONFIG_", "BASH_FUNC_")

_FIND_BLOCKED_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fls", "-fprint", "-fprint0", "-fprintf",
})

_GIT_BLOCKED_FLAGS = frozenset({
    "-c", "--config-env", "--exec-path", "--git-dir", "--work-tree",
    "--pager", "--upload-pack", "--receive-pack", "-o",
})


def _is_within(root: Path, target: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class SandboxPolicy:
    allowed_binaries: frozenset[str] = _DEFAULT_ALLOWED_BINARIES
    timeout_sec: float = 5.0
    cpu_limit_sec: int = 5
    max_file_bytes: int = 2 * 1024 * 1024
    max_open_files: int = 64
    max_output_bytes: int = 32 * 1024
    max_memory_mb: int = 256
    max_processes: int = 8
    enforce_os_job: bool = True
    redact_output: bool = True
    redact_pii: bool = False
    extra_env_allowlist: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.timeout_sec, (int, float)) or isinstance(self.timeout_sec, bool) or not math.isfinite(self.timeout_sec) or self.timeout_sec <= 0:
            raise ValueError("timeout_sec must be a finite positive number")
        if not isinstance(self.cpu_limit_sec, int) or isinstance(self.cpu_limit_sec, bool) or self.cpu_limit_sec < 1:
            raise ValueError("cpu_limit_sec must be an integer >= 1")
        if not isinstance(self.max_file_bytes, int) or isinstance(self.max_file_bytes, bool) or self.max_file_bytes < 0:
            raise ValueError("max_file_bytes must be an integer >= 0")
        if not isinstance(self.max_open_files, int) or isinstance(self.max_open_files, bool) or self.max_open_files < 8:
            raise ValueError("max_open_files must be an integer >= 8")
        if not isinstance(self.max_output_bytes, int) or isinstance(self.max_output_bytes, bool) or self.max_output_bytes < 0:
            raise ValueError("max_output_bytes must be an integer >= 0")
        if not isinstance(self.max_memory_mb, int) or isinstance(self.max_memory_mb, bool) or self.max_memory_mb < 32:
            raise ValueError("max_memory_mb must be an integer >= 32")
        if not isinstance(self.max_processes, int) or isinstance(self.max_processes, bool) or self.max_processes < 1:
            raise ValueError("max_processes must be an integer >= 1")


@dataclass(frozen=True)
class SandboxResult:
    ok: bool
    verdict: str
    reason: str
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    elapsed_ms: float = 0.0
    redaction_count: int = 0
    timed_out: bool = False
    argv: list[str] = field(default_factory=list)
    os_isolation_backend: str = "none"


class HarisSandboxRunner:
    """Fail-closed OS subprocess sandbox confined to a workspace directory."""

    def __init__(self, workspace_root: str | os.PathLike, *, policy: SandboxPolicy | None = None):
        self.root = Path(workspace_root).resolve()
        if not self.root.is_dir():
            raise ValueError(f"workspace_root must be an existing directory: {self.root}")
        self.policy = policy or SandboxPolicy()

    def _validate_cwd(self, rel_cwd: str | None) -> Path:
        if rel_cwd is None or rel_cwd == "" or rel_cwd == ".":
            return self.root
        if not isinstance(rel_cwd, str) or "\x00" in rel_cwd:
            raise PermissionError("invalid cwd")
        raw = Path(rel_cwd)
        if raw.is_absolute():
            raise PermissionError("absolute cwd forbidden")
        candidate = self.root / raw
        for part in [candidate, *candidate.parents]:
            if part == self.root:
                break
            if part.is_symlink() and not _is_within(self.root, part.resolve()):
                raise PermissionError(f"cwd symlink escape blocked: {rel_cwd}")
        resolved = candidate.resolve()
        if not _is_within(self.root, resolved) or not resolved.is_dir():
            raise PermissionError(f"cwd escape or non-directory blocked: {rel_cwd}")
        return resolved

    def _validate_binary_args(self, base: str, args: list[str]) -> tuple[bool, str]:
        if base == "find":
            for a in args:
                al = a.lower()
                if al in _FIND_BLOCKED_FLAGS or al.startswith(("-exec", "-ok", "-fprint")):
                    return False, f"gtfobins_find_flag_blocked:{a}"
        elif base == "git":
            for a in args:
                al = a.lower()
                flag_head = al.split("=", 1)[0]
                if flag_head in _GIT_BLOCKED_FLAGS:
                    return False, f"gtfobins_git_flag_blocked:{a}"
        return True, "ok"

    def _validate_argv(self, argv: object) -> tuple[bool, str, list[str]]:
        if not isinstance(argv, (list, tuple)) or len(argv) == 0:
            return False, "argv_must_be_non_empty_list", []
        cleaned: list[str] = []
        for item in argv:
            if not isinstance(item, str) or "\x00" in item:
                return False, "argv_contains_non_string_or_nul", []
            cleaned.append(item)
        exe = cleaned[0].strip()
        if not exe:
            return False, "empty_executable", []
        # Block path-based binary spoofing (`/tmp/evil/python3`, `./git`, `../python3`)
        if "/" in exe or "\\" in exe or Path(exe).name != exe:
            return False, f"path_based_binary_spoofing_blocked:{exe}", []
        base = exe.lower()
        if base in _FORBIDDEN_BINARIES:
            return False, f"forbidden_binary_blocked:{base}", []
        if base not in self.policy.allowed_binaries:
            return False, f"binary_not_allowlisted:{base}", []

        args_ok, args_reason = self._validate_binary_args(base, cleaned[1:])
        if not args_ok:
            return False, args_reason, []

        is_py = base in ("python", "python3")
        safe_path = _SAFE_PATH
        trusted_dirs = _TRUSTED_BIN_DIRS
        if is_py and _PYTHON_TRUSTED_DIR.exists():
            safe_path = (f"{_PYTHON_TRUSTED_DIR}{os.pathsep}{_SAFE_PATH}") if _SAFE_PATH else str(_PYTHON_TRUSTED_DIR)
            trusted_dirs = _TRUSTED_BIN_DIRS + (_PYTHON_TRUSTED_DIR,)

        if os.name == "nt" and base == "python3":
            resolved = sys.executable if Path(sys.executable).exists() else shutil.which("python", path=safe_path)
        else:
            resolved = shutil.which(exe, path=safe_path)
        if not resolved:
            return False, f"binary_not_found_in_safe_path:{exe}", []
        real_bin = Path(resolved).resolve()
        if _is_within(self.root, real_bin):
            return False, f"binary_inside_workspace_blocked:{real_bin}", []
        if trusted_dirs and not any(_is_within(d, real_bin) for d in trusted_dirs):
            return False, f"binary_outside_trusted_system_dirs:{real_bin}", []

        cleaned[0] = str(real_bin)
        return True, "ok", cleaned

    def _build_scrubbed_env(self, sandbox_home: str, extra_env: dict[str, str] | None) -> dict[str, str]:
        env = {
            "PATH": _SAFE_PATH,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": sandbox_home,
            "TMPDIR": sandbox_home,
            "HARIS_SANDBOX": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_ALLOW_PROTOCOL": "file",
        }
        if os.name == "nt":
            env["SystemRoot"] = os.environ.get("SystemRoot", r"C:\Windows")
            env["TEMP"] = sandbox_home
            env["TMP"] = sandbox_home
            env["USERPROFILE"] = sandbox_home
        if extra_env:
            allow_upper = {k.upper() for k in self.policy.extra_env_allowlist}
            for k, v in extra_env.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    continue
                ku = k.upper()
                if ku in _FORBIDDEN_ENV_VARS or any(ku.startswith(p) for p in _FORBIDDEN_ENV_PREFIXES):
                    continue
                if any(s in ku for s in _SECRET_ENV_SUBSTRINGS):
                    continue
                if k in self.policy.extra_env_allowlist or ku in allow_upper:
                    env[k] = v
        return env

    def _make_preexec(self):
        if _resource is None or os.name != "posix":
            return None
        pol = self.policy

        def _apply_limits():
            try:
                _resource.setrlimit(_resource.RLIMIT_CPU, (pol.cpu_limit_sec, pol.cpu_limit_sec))
            except (ValueError, OSError):
                pass
            try:
                _resource.setrlimit(_resource.RLIMIT_FSIZE, (pol.max_file_bytes, pol.max_file_bytes))
            except (ValueError, OSError):
                pass
            try:
                _resource.setrlimit(_resource.RLIMIT_CORE, (0, 0))
            except (ValueError, OSError):
                pass
            try:
                soft, hard = _resource.getrlimit(_resource.RLIMIT_NOFILE)
                lim = min(pol.max_open_files, hard) if hard != _resource.RLIM_INFINITY else pol.max_open_files
                _resource.setrlimit(_resource.RLIMIT_NOFILE, (lim, lim))
            except (ValueError, OSError):
                pass

        return _apply_limits

    def _kill_proc_group(self, proc: subprocess.Popen) -> None:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def _stream_bounded_pipes(self, proc: subprocess.Popen) -> tuple[bytes, bytes, bool]:
        """Read stdout/stderr in O(max_output_bytes) RAM with cross-platform deadline kill."""
        cap = self.policy.max_output_bytes
        deadline = time.monotonic() + self.policy.timeout_sec
        out_buf = bytearray()
        err_buf = bytearray()
        timed_out = False

        if os.name == "nt":
            # Windows select() only supports sockets, not pipes; drain via bounded reader threads.
            def _drain(stream, buf: bytearray) -> None:
                if stream is None:
                    return
                try:
                    while True:
                        chunk = stream.read(8192)
                        if not chunk:
                            break
                        room = cap - len(buf)
                        if room > 0:
                            buf.extend(chunk[:room])
                except OSError:
                    pass
                finally:
                    try:
                        stream.close()
                    except OSError:
                        pass

            t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
            t_out.start()
            t_err.start()

            while proc.poll() is None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    timed_out = True
                    self._kill_proc_group(proc)
                    break
                time.sleep(min(rem, 0.05))

            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_proc_group(proc)
                proc.wait(timeout=1.0)

            t_out.join(timeout=0.5)
            t_err.join(timeout=0.5)
            return bytes(out_buf), bytes(err_buf), timed_out

        sel = selectors.DefaultSelector()
        try:
            if proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                sel.register(proc.stdout, selectors.EVENT_READ, data=out_buf)
            if proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
                sel.register(proc.stderr, selectors.EVENT_READ, data=err_buf)

            while sel.get_map():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    timed_out = True
                    self._kill_proc_group(proc)
                    break
                events = sel.select(timeout=min(rem, 0.1))
                for key, _mask in events:
                    fd = key.fileobj.fileno()
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    buf: bytearray = key.data
                    room = cap - len(buf)
                    if room > 0:
                        buf.extend(chunk[:room])
        finally:
            for key in list(sel.get_map().values()):
                sel.unregister(key.fileobj)
                try:
                    key.fileobj.close()
                except OSError:
                    pass
            sel.close()

        rem_wait = max(0.05, deadline - time.monotonic())
        try:
            proc.wait(timeout=rem_wait if not timed_out else 1.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_proc_group(proc)
            proc.wait(timeout=1.0)

        return bytes(out_buf), bytes(err_buf), timed_out

    def run(
        self,
        argv: list[str],
        *,
        rel_cwd: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> SandboxResult:
        ok, reason, clean_argv = self._validate_argv(argv)
        if not ok:
            return SandboxResult(False, "blocked", reason, argv=clean_argv)

        try:
            cwd = self._validate_cwd(rel_cwd)
        except PermissionError as exc:
            return SandboxResult(False, "blocked", f"cwd_blocked:{exc}", argv=clean_argv)

        t0 = time.perf_counter()
        iso_backend = "posix_rlimit_pgroup" if os.name == "posix" else "windows_process"
        win_job: Win32JobSandbox | None = None
        with tempfile.TemporaryDirectory(prefix="haris_sbx_") as sbx_home:
            env = self._build_scrubbed_env(sbx_home, extra_env)
            if os.name == "nt" and self.policy.enforce_os_job:
                win_job = Win32JobSandbox(
                    max_processes=self.policy.max_processes,
                    max_memory_mb=self.policy.max_memory_mb,
                    restrict_ui=True,
                    kill_on_close=True,
                )
                if not win_job.start():
                    win_job = None
            try:
                proc = subprocess.Popen(
                    clean_argv,
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    start_new_session=True,
                    preexec_fn=self._make_preexec(),
                )
                if win_job is not None and hasattr(proc, "_handle"):
                    assigned, _assign_msg = win_job.assign_process_handle(int(proc._handle))
                    if assigned:
                        iso_backend = "win32_job_object_ui_guard"
                raw_out, raw_err, timed_out = self._stream_bounded_pipes(proc)
            except FileNotFoundError:
                return SandboxResult(False, "blocked", f"binary_not_found:{clean_argv[0]}", argv=clean_argv, os_isolation_backend=iso_backend)
            except OSError as exc:
                return SandboxResult(False, "blocked", f"spawn_failed:{exc}", argv=clean_argv, os_isolation_backend=iso_backend)
            finally:
                if win_job is not None:
                    win_job.close()

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        out_txt = raw_out.decode("utf-8", errors="replace")
        err_txt = raw_err.decode("utf-8", errors="replace")

        redactions = 0
        if self.policy.redact_output:
            out_txt, r1 = redact_payload(out_txt, redact_pii=self.policy.redact_pii)
            err_txt, r2 = redact_payload(err_txt, redact_pii=self.policy.redact_pii)
            redactions = r1.total + r2.total

        if timed_out:
            return SandboxResult(
                ok=False,
                verdict="blocked",
                reason="sandbox_timeout_killed",
                returncode=proc.returncode,
                stdout=out_txt,
                stderr=err_txt,
                elapsed_ms=elapsed_ms,
                redaction_count=redactions,
                timed_out=True,
                argv=clean_argv,
                os_isolation_backend=iso_backend,
            )

        return SandboxResult(
            ok=(proc.returncode == 0),
            verdict="allowed",
            reason="completed" if proc.returncode == 0 else f"nonzero_exit:{proc.returncode}",
            returncode=proc.returncode,
            stdout=out_txt,
            stderr=err_txt,
            elapsed_ms=elapsed_ms,
            redaction_count=redactions,
            timed_out=False,
            argv=clean_argv,
            os_isolation_backend=iso_backend,
        )
