"""The kernel trace the ETW activity backend records: ROADMAP Step 5.

`dynamic_activity_backend = "etw"` replaces Procmon with a kernel trace,
recorded here for the run's length and turned into Procmon's CSV afterwards by
`etw_activity`. This module only starts and stops the recording.

**A private kernel session, not "NT Kernel Logger".** That session is one per
machine, and Procmon itself uses it for network events. Windows 8 and later
allow up to eight more kernel sessions with
``EVENT_TRACE_SYSTEM_LOGGER_MODE``; one of those ran beside Procmon on 4 Dec
for the side-by-side, 1,246,024 events with none lost, in exactly this
configuration (1 MB buffers, 64 to 512 of them, a sequential file).

**A session outlives the process that started it.** So the orchestrator stops
it in its teardown, and a start that finds the name already taken -- a run that
died before its teardown -- stops that session and starts again, rather than
fail or leave it writing for ever.

Needs Administrator, as Procmon does.
"""
from __future__ import annotations

import ctypes
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Optional, Protocol

#: Who records the activity the pipeline reads as Procmon's CSV.
ACTIVITY_BACKENDS = ("procmon", "etw")
#: Procmon until a guest comparison, and then only on the user's word.
DEFAULT_ACTIVITY_BACKEND = "procmon"
#: Who records the events the pipeline reads as Sysmon's: Sysmon, or the
#: kernel trace and `ProviderTrace` turned into Sysmon's events by
#: `etw_sysmon`. Sysmon until a guest comparison, likewise.
SYSMON_BACKENDS = ("sysmon", "etw")
DEFAULT_SYSMON_BACKEND = "sysmon"

SESSION_NAME = "RingForge Kernel Trace"

#: The classic kernel flags, by logman's names (`logman query providers
#: "Windows Kernel Trace"`). The converter reads processes, images, file
#: creates, writes, renames and their completions, file and registry-key
#: names, registry operations and TCP/UDP; threads cost little and make a
#: trace readable by other tools.
KERNEL_FLAGS = {
    "process": 0x00000001, "thread": 0x00000002, "img": 0x00000004,
    "file": 0x00000200, "net": 0x00010000, "registry": 0x00020000,
    "fileiocompletion": 0x02000000, "fileio": 0x04000000,
}
ACTIVITY_FLAGS = sum(KERNEL_FLAGS.values())                        # 0x6030207

EVENT_TRACE_FILE_MODE_SEQUENTIAL = 0x00000001
EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_CONTROL_STOP = 1

ERROR_ACCESS_DENIED = 5
ERROR_BAD_LENGTH = 24
ERROR_INVALID_PARAMETER = 87
ERROR_ALREADY_EXISTS = 183
ERROR_NO_SYSTEM_RESOURCES = 1450
ERROR_WMI_INSTANCE_NOT_FOUND = 4201

NAME_CHARS = 1024


class EtwSessionError(RuntimeError):
    """The kernel trace could not be started or stopped."""


def describe(status: int) -> str:
    known = {
        ERROR_ACCESS_DENIED: "access denied -- a kernel trace needs Administrator",
        ERROR_ALREADY_EXISTS: "a session of that name is already running",
        ERROR_BAD_LENGTH: "the trace properties were the wrong size",
        ERROR_INVALID_PARAMETER: "a trace property was refused (Windows 8 or later is needed "
                                 "for a private kernel session)",
        ERROR_NO_SYSTEM_RESOURCES: "no kernel session is free (Windows allows eight besides "
                                   "\"NT Kernel Logger\")",
        ERROR_WMI_INSTANCE_NOT_FOUND: "no session of that name is running",
    }
    return f"{known.get(status, 'Windows error')} ({status})"


# ---------------------------------------------------------------------------
# EVENT_TRACE_PROPERTIES, sized and laid out as the SDK's (120 bytes on x64)
# ---------------------------------------------------------------------------

class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8)]


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", ctypes.c_uint32), ("ProviderId", ctypes.c_uint32),
                ("HistoricalContext", ctypes.c_uint64), ("TimeStamp", ctypes.c_int64), ("Guid", GUID),
                ("ClientContext", ctypes.c_uint32), ("Flags", ctypes.c_uint32)]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", ctypes.c_uint32), ("MinimumBuffers", ctypes.c_uint32),
                ("MaximumBuffers", ctypes.c_uint32), ("MaximumFileSize", ctypes.c_uint32),
                ("LogFileMode", ctypes.c_uint32), ("FlushTimer", ctypes.c_uint32),
                ("EnableFlags", ctypes.c_uint32), ("AgeLimit", ctypes.c_int32),
                ("NumberOfBuffers", ctypes.c_uint32), ("FreeBuffers", ctypes.c_uint32),
                ("EventsLost", ctypes.c_uint32), ("BuffersWritten", ctypes.c_uint32),
                ("LogBuffersLost", ctypes.c_uint32), ("RealTimeBuffersLost", ctypes.c_uint32),
                ("LoggerThreadId", ctypes.c_void_p), ("LogFileNameOffset", ctypes.c_uint32),
                ("LoggerNameOffset", ctypes.c_uint32)]


def properties(etl: Optional[Path] = None, flags: int = 0, system_logger: bool = True) -> ctypes.Array:
    """The properties block StartTrace and ControlTrace both take, with room
    after it for the session's and the file's names. `system_logger` makes it
    a private kernel session; without it, a session for manifest providers."""
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 2 * NAME_CHARS * ctypes.sizeof(ctypes.c_wchar)
    buffer = (ctypes.c_ubyte * size)()
    props = EVENT_TRACE_PROPERTIES.from_buffer(buffer)
    props.Wnode.BufferSize = size
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1                                   # QueryPerformanceCounter
    ctypes.memmove(ctypes.byref(props.Wnode.Guid), uuid.uuid4().bytes_le, 16)
    props.BufferSize = 1024                                         # KB
    props.MinimumBuffers = 64
    props.MaximumBuffers = 512
    props.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL | (EVENT_TRACE_SYSTEM_LOGGER_MODE if system_logger else 0)
    props.EnableFlags = flags
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    props.LogFileNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + NAME_CHARS * ctypes.sizeof(ctypes.c_wchar)
    if etl is not None:
        text = str(Path(etl).resolve())
        if len(text) >= NAME_CHARS:
            raise EtwSessionError(f"the trace's path is longer than {NAME_CHARS - 1} characters: {text}")
        ctypes.memmove(ctypes.addressof(buffer) + props.LogFileNameOffset,
                       ctypes.create_unicode_buffer(text), (len(text) + 1) * ctypes.sizeof(ctypes.c_wchar))
    return buffer


# ---------------------------------------------------------------------------
# The two calls, behind a seam the tests replace
# ---------------------------------------------------------------------------

class Api(Protocol):
    def start_trace(self, name: str, buffer: ctypes.Array) -> tuple[int, int]: ...
    def control_trace(self, handle: int, name: Optional[str], buffer: ctypes.Array, code: int) -> int: ...
    def enable_provider(self, handle: int, provider: str, level: int, any_keyword: int) -> int: ...


EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_VERBOSE = 5


class Win32:
    def __init__(self):
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p, ctypes.c_void_p]
        advapi.StartTraceW.restype = ctypes.c_uint32
        advapi.ControlTraceW.argtypes = [ctypes.c_uint64, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
        advapi.ControlTraceW.restype = ctypes.c_uint32
        advapi.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_ubyte,
                                          ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p]
        advapi.EnableTraceEx2.restype = ctypes.c_uint32
        self._advapi = advapi

    def enable_provider(self, handle, provider, level, any_keyword):
        guid = GUID()
        ctypes.memmove(ctypes.byref(guid), uuid.UUID(provider).bytes_le, 16)
        return self._advapi.EnableTraceEx2(handle, ctypes.byref(guid), EVENT_CONTROL_CODE_ENABLE_PROVIDER, level,
                                           any_keyword, 0, 0, None)

    def start_trace(self, name, buffer):
        handle = ctypes.c_uint64(0)
        status = self._advapi.StartTraceW(ctypes.byref(handle), name, buffer)
        return status, handle.value

    def control_trace(self, handle, name, buffer, code):
        return self._advapi.ControlTraceW(handle, name, buffer, code)


class KernelTrace:
    """One run's kernel trace, to `etl_path`."""

    def __init__(self, etl_path: str | Path, name: str = SESSION_NAME, flags: int = ACTIVITY_FLAGS,
                 api: Optional[Api] = None):
        self.etl_path = Path(etl_path)
        self.name = name
        self.flags = flags
        self._api = api
        self.handle = 0
        self.running = False

    def _calls(self) -> Api:
        if self._api is None:
            if os.name != "nt":
                raise EtwSessionError("a kernel trace can only be recorded on Windows")
            self._api = Win32()
        return self._api

    what = "the kernel trace"
    system_logger = True

    def _properties(self) -> ctypes.Array:
        return properties(self.etl_path, self.flags, self.system_logger)

    def start(self) -> dict[str, Any]:
        api = self._calls()
        self.etl_path.parent.mkdir(parents=True, exist_ok=True)
        status, handle = api.start_trace(self.name, self._properties())
        stale = None
        if status == ERROR_ALREADY_EXISTS:
            # A run that died before its teardown left its session writing.
            stale = self._stop_by_name()
            status, handle = api.start_trace(self.name, self._properties())
        if status != 0:
            raise EtwSessionError(f"{self.what} did not start: {describe(status)}")
        self.handle, self.running = handle, True
        result = {"started": True, "session": self.name, "etl": str(self.etl_path), "flags": hex(self.flags),
                  "stale_session_stopped": stale}
        result.update(self._after_start())
        return result

    def _after_start(self) -> dict[str, Any]:
        return {}

    def _stop_by_name(self) -> dict[str, Any]:
        buffer = properties()
        status = self._calls().control_trace(0, self.name, buffer, EVENT_TRACE_CONTROL_STOP)
        return _stop_result(status, buffer)

    def stop(self) -> dict[str, Any]:
        """Stop and flush. Safe to call twice; the second call does nothing."""
        if not self.running:
            return {"stopped": False, "note": "the trace was not running"}
        buffer = properties()
        status = self._calls().control_trace(self.handle, None, buffer, EVENT_TRACE_CONTROL_STOP)
        if status == ERROR_INVALID_PARAMETER:
            # The handle is no good (another process stopped and restarted the
            # session); the name still finds whatever is running.
            status = self._calls().control_trace(0, self.name, buffer, EVENT_TRACE_CONTROL_STOP)
        self.running = False
        result = _stop_result(status, buffer)
        if status != 0:
            raise EtwSessionError(f"{self.what} did not stop cleanly: {describe(status)}")
        result["etl_bytes"] = self.etl_path.stat().st_size if self.etl_path.exists() else 0
        return result


#: The manifest providers that stand in for Sysmon's events the kernel trace
#: does not carry, each with the keyword that selects only what is read.
#: Layouts read from the installed manifests on 4 Dec (TDH).
#: * DNS-Client: 3006/3008 in the asking process, 3020 from the cache service
#:   with `ClientPID` -- Sysmon's event 22.
#: * Kernel-Audit-API-Calls: 5 OpenProcess (`TargetProcessId`,
#:   `DesiredAccess`) -- Sysmon's 10, which the bench's config never
#:   collected; 4 SetContextThread, a hollowing step; 7/8 driver loads. Its
#:   events carry no keyword, so all are enabled.
#: * WMI-Activity: 5860 a temporary subscription, 5861 a permanent consumer
#:   binding -- Sysmon's 19 to 21.
#: Not Kernel-Registry, though its SetValueKey declares the value data Sysmon's
#: 13 carries: in 174 of them recorded on 4 Dec, `CapturedDataSize` and
#: `KeyName` were empty every time. Only the deferred-stage diagnostics read
#: that data, nothing scored.
SYSMON_PROVIDERS = {
    "Microsoft-Windows-DNS-Client": ("1c95126e-7eea-49a9-a3fe-a378b03ddb4d", 0x8000000000000000),
    "Microsoft-Windows-Kernel-Audit-API-Calls": ("e02a841c-75a3-4fa7-afc8-ae09cf9b7f23", 0),
    "Microsoft-Windows-WMI-Activity": ("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa", 0x4000000000000000),
}
PROVIDER_SESSION_NAME = "RingForge Provider Trace"


class ProviderTrace(KernelTrace):
    """A session of manifest providers, to `etl_path`: the Sysmon stand-in's
    second half. Started, stopped and replaced like the kernel trace; each
    provider is enabled after the start, and one that will not enable is
    recorded rather than fatal, so a Windows without one loses only that."""

    what = "the provider trace"
    system_logger = False

    def __init__(self, etl_path: str | Path, name: str = PROVIDER_SESSION_NAME,
                 providers: Optional[dict[str, tuple[str, int]]] = None, api: Optional[Api] = None):
        super().__init__(etl_path, name=name, flags=0, api=api)
        self.providers = dict(SYSMON_PROVIDERS if providers is None else providers)

    def _after_start(self) -> dict[str, Any]:
        enabled = {}
        for name, (guid, keyword) in self.providers.items():
            status = self._calls().enable_provider(self.handle, guid, TRACE_LEVEL_VERBOSE, keyword)
            enabled[name] = "enabled" if status == 0 else describe(status)
        if not any(value == "enabled" for value in enabled.values()):
            self.stop()
            raise EtwSessionError(f"no provider could be enabled: {enabled}")
        return {"providers": enabled}


def _stop_result(status: int, buffer: ctypes.Array) -> dict[str, Any]:
    props = EVENT_TRACE_PROPERTIES.from_buffer(buffer)
    return {"stopped": status == 0, "status": status, "events_lost": props.EventsLost,
            "buffers_written": props.BuffersWritten, "log_buffers_lost": props.LogBuffersLost,
            "realtime_buffers_lost": props.RealTimeBuffersLost}


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def kernel_trace_status(admin: Optional[bool] = None) -> dict[str, Any]:
    """Can this run record a kernel trace? For the summary and the preflight."""
    if os.name != "nt":
        return {"available": False, "note": "A kernel trace can only be recorded on Windows."}
    version = sys.getwindowsversion()
    if (version.major, version.minor) < (6, 2):
        return {"available": False, "note": "A private kernel session needs Windows 8 or later."}
    elevated = _is_admin() if admin is None else admin
    if not elevated:
        return {"available": False, "note": "A kernel trace needs Administrator, as Procmon does."}
    return {"available": True, "note": "The kernel trace replaces Procmon for this run (ETW activity backend)."}
