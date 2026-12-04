"""Full process memory dumps through `MiniDumpWriteDump`, the API ProcDump calls.

ROADMAP Step 5 (3 Dec): ProcDump is under the Sysinternals EULA, so it cannot
ship, and every installation has had to fetch it. This writes the same dump
itself, with the flags ProcDump's `-ma` uses, so the three readers of a dump
(the carver, the module-integrity check and the memory YARA pass) take it
unchanged.

**Why ProcDump was chosen in the first place, and why that no longer holds.**
`memory_dump.py` chose ProcDump because "a 64-bit Python dumping a 32-bit
target through the raw API produces a truncated dump that looks valid and scans
badly". Measured on 3 Dec on Windows 11 (build 26300), dumping the 32-bit and
64-bit `ping.exe` from the 64-bit venv Python and reading both back with
`dynamic_analysis.minidump`:

* the 32-bit target's dump lists **21 modules: the 64-bit WOW64 layer
  (`ntdll`, `wow64*.dll`) and all 13 of the 32-bit ones**, at their `SysWOW64`
  paths; the 64-bit target's lists 14;
* both were 18.9 MB and took about half a second.

So the carver's module index and the integrity check both see the 32-bit
modules. What differs from ProcDump's 32-bit dump is the dump's own machine
view: `SystemInfo` says x64 and the thread contexts are 64-bit. Nothing in the
pipeline reads either (checked: only `minidump.py` itself and the guest
research scripts do). `tests/test_process_dump.py` pins the module-list
property on a real 32-bit process, so a dbghelp that stopped listing the
32-bit modules would fail there rather than in a carver full of "unlisted"
DLLs.

**It runs as a child process, like ProcDump.** The session suspends the target
around the dump and resumes it in a `finally`. An in-process
`MiniDumpWriteDump` that hung would never reach that `finally`, and the sample
would stay frozen for the rest of the run; a crash in dbghelp would take the
orchestrator down. As a child it gets the same timeout ProcDump had, and a hang
or a crash costs one dump. The child is `python.exe` from a checkout and
`ringforge.exe dump-process` from a frozen build; `findings.py` names both as
the analyzer's own.

**A failed dump leaves no file.** The session decides success by the artifact,
as it had to for ProcDump, so a half-written file must not survive a failed
call.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Optional, Protocol, Sequence

#: ProcDump `-ma`: full memory, handle data, unloaded modules, full memory info
#: (every region's protection and type, which the carver reads) and thread info.
MiniDumpWithFullMemory = 0x00000002
MiniDumpWithHandleData = 0x00000004
MiniDumpWithUnloadedModules = 0x00000020
MiniDumpWithFullMemoryInfo = 0x00000800
MiniDumpWithThreadInfo = 0x00001000
MINIDUMP_FLAGS = (MiniDumpWithFullMemory | MiniDumpWithHandleData
                  | MiniDumpWithUnloadedModules | MiniDumpWithFullMemoryInfo
                  | MiniDumpWithThreadInfo)

#: What `MiniDumpWriteDump` needs, and no more: memory reads, the process's
#: basic information, and handle duplication for the handle stream.
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_DUP_HANDLE = 0x0040
_PROCESS_ACCESS = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE

#: The subcommand a frozen `ringforge.exe` answers with this module's `main`.
FROZEN_SUBCOMMAND = "dump-process"


class Api(Protocol):
    """The Windows calls this makes, injectable so the logic runs anywhere."""

    def enable_debug_privilege(self) -> bool: ...
    def open_process(self, pid: int) -> tuple[Optional[int], int]: ...
    def is_wow64(self, process: int) -> Optional[bool]: ...
    def create_file(self, path: str) -> tuple[Optional[int], int]: ...
    def minidump(self, process: int, pid: int, file: int, flags: int) -> tuple[bool, int]: ...
    def close(self, handle: int) -> None: ...


class Win32:
    """The real calls, through ctypes. Constructed only where they exist."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes as wt

        self._ctypes = ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)

        k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k32.OpenProcess.restype = wt.HANDLE
        k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                    wt.DWORD, wt.DWORD, wt.HANDLE]
        k32.CreateFileW.restype = wt.HANDLE
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.GetCurrentProcess.restype = wt.HANDLE
        k32.IsWow64Process.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
        k32.IsWow64Process.restype = wt.BOOL
        dbghelp.MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, wt.DWORD,
                                              ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        dbghelp.MiniDumpWriteDump.restype = wt.BOOL
        advapi.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        advapi.OpenProcessToken.restype = wt.BOOL
        advapi.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p]
        advapi.LookupPrivilegeValueW.restype = wt.BOOL
        advapi.AdjustTokenPrivileges.argtypes = [wt.HANDLE, wt.BOOL, ctypes.c_void_p, wt.DWORD,
                                                 ctypes.c_void_p, ctypes.c_void_p]
        advapi.AdjustTokenPrivileges.restype = wt.BOOL

        self._k32, self._advapi, self._dbghelp, self._wt = k32, advapi, dbghelp, wt

    def enable_debug_privilege(self) -> bool:
        """SeDebugPrivilege, which ProcDump enables too. An elevated token has it,
        disabled; without it a process of another user or session cannot be
        opened. Best effort: a token without it still dumps the user's own."""
        ctypes, wt = self._ctypes, self._wt

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wt.DWORD), ("Luid", LUID), ("Attributes", wt.DWORD)]

        token = wt.HANDLE()
        # TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        if not self._advapi.OpenProcessToken(self._k32.GetCurrentProcess(), 0x0020 | 0x0008,
                                             ctypes.byref(token)):
            return False
        try:
            luid = LUID()
            if not self._advapi.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return False
            privileges = TOKEN_PRIVILEGES(1, luid, 0x00000002)  # SE_PRIVILEGE_ENABLED
            self._advapi.AdjustTokenPrivileges(token, False, ctypes.byref(privileges), 0, None, None)
            # AdjustTokenPrivileges succeeds without assigning anything it does
            # not hold, and says so only through the last error.
            return ctypes.get_last_error() == 0
        finally:
            self._k32.CloseHandle(token)

    def open_process(self, pid: int) -> tuple[Optional[int], int]:
        handle = self._k32.OpenProcess(_PROCESS_ACCESS, False, int(pid))
        return (handle or None), self._ctypes.get_last_error()

    def is_wow64(self, process: int) -> Optional[bool]:
        flag = self._wt.BOOL()
        if not self._k32.IsWow64Process(process, self._ctypes.byref(flag)):
            return None
        return bool(flag.value)

    def create_file(self, path: str) -> tuple[Optional[int], int]:
        # GENERIC_WRITE, no sharing, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL
        handle = self._k32.CreateFileW(path, 0x40000000, 0, None, 2, 0x80, None)
        invalid = handle is None or handle == self._ctypes.c_void_p(-1).value
        return (None if invalid else handle), self._ctypes.get_last_error()

    def minidump(self, process: int, pid: int, file: int, flags: int) -> tuple[bool, int]:
        ok = bool(self._dbghelp.MiniDumpWriteDump(process, int(pid), file, flags, None, None, None))
        return ok, (0 if ok else self._ctypes.get_last_error())

    def close(self, handle: int) -> None:
        self._k32.CloseHandle(handle)


def describe_error(code: int) -> str:
    """`win32 error 5 (Access is denied.)`, or the HRESULT dbghelp sometimes
    leaves in the last error instead (`0x8007012b`, a partial copy)."""
    if not code:
        return "no error code"
    if code > 0xFFFF:
        return f"error 0x{code & 0xFFFFFFFF:08x}"
    text = ""
    if os.name == "nt":
        import ctypes
        text = ctypes.FormatError(code).strip()
    return f"win32 error {code}" + (f" ({text})" if text else "")


def write_dump(pid: int, out_path: str | Path, api: Optional[Api] = None) -> dict[str, Any]:
    """Dump one process to `out_path`. Never raises; the dict says what happened."""
    out_path = Path(out_path)
    result: dict[str, Any] = {
        "pid": int(pid),
        "path": str(out_path),
        "backend": "native",
        "success": False,
        "error": "",
        "win32_error": 0,
        "wow64": None,
        "debug_privilege": False,
        "size": 0,
        "seconds": 0.0,
    }
    started = time.monotonic()
    try:
        api = api or Win32()
        result["debug_privilege"] = bool(api.enable_debug_privilege())
        process, error = api.open_process(pid)
        if not process:
            result["win32_error"] = error
            result["error"] = f"OpenProcess failed: {describe_error(error)}"
            return result
        try:
            result["wow64"] = api.is_wow64(process)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            file, error = api.create_file(str(out_path))
            if not file:
                result["win32_error"] = error
                result["error"] = f"could not create the dump file: {describe_error(error)}"
                return result
            try:
                ok, error = api.minidump(process, pid, file, MINIDUMP_FLAGS)
            finally:
                api.close(file)
            if not ok:
                result["win32_error"] = error
                result["error"] = f"MiniDumpWriteDump failed: {describe_error(error)}"
                # The session reads a file as a dump; a partial one must not be.
                try:
                    out_path.unlink()
                except OSError:
                    pass
                return result
            result["success"] = True
            result["size"] = out_path.stat().st_size if out_path.exists() else 0
            if not result["size"]:
                result["success"] = False
                result["error"] = "MiniDumpWriteDump reported success and wrote nothing"
        finally:
            api.close(process)
    except Exception as error:                          # noqa: BLE001
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        result["seconds"] = round(time.monotonic() - started, 2)
    return result


def dump_command(pid: int, out_path: str | Path) -> list[str]:
    """The child process that writes one dump: see the module docstring.

    **This file, by path, in isolated mode (`-I`)** -- not `-m
    dynamic_analysis.process_dump`. `-m` imports whichever copy of the package
    the interpreter has installed, which need not be the one running: found 3
    Dec, when a worktree's run spawned the venv's older install, which had no
    such module, and the dump failed with nothing on stdout. By path the child
    always runs the parent's code, and it needs only the standard library.
    `-I` also keeps the working directory and `PYTHON*` variables out of it.

    Frozen, `sys.executable` is whichever of the two executables is running --
    the GUI has no console and no `-m` -- so it is the CLI beside it."""
    if getattr(sys, "frozen", False):
        from ringforge.resources import app_root
        return [str(app_root() / "ringforge.exe"), FROZEN_SUBCOMMAND, str(int(pid)), str(out_path)]
    return [sys.executable, "-I", str(Path(__file__).resolve()), str(int(pid)), str(out_path)]


def native_dump_status() -> dict[str, Any]:
    """Whether this machine can write a dump itself: Windows, with dbghelp."""
    if os.name != "nt":
        return {"available": False, "note": "Process memory dumps need Windows."}
    try:
        Win32()
    except Exception as error:                          # noqa: BLE001
        return {"available": False, "note": f"dbghelp could not be loaded: {error}"}
    return {"available": True, "note": ""}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="process_dump.py",
        description="Write a full memory dump of one process, as ProcDump -ma does. "
                    "Prints the outcome as JSON; exits 0 only when a dump was written.")
    parser.add_argument("pid", type=int)
    parser.add_argument("out")
    args = parser.parse_args(argv)
    result = write_dump(args.pid, args.out)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
