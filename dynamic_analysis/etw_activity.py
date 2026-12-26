"""The kernel trace as Procmon's rows: ROADMAP Step 5, ETW for Procmon.

Procmon gives the pipeline one thing, a CSV of seven columns -- time of day,
process name, PID, operation, path, result, detail -- read by
`procmon_parser.parse_procmon_csv`. This module writes the same CSV from a
kernel trace (an ETL recorded with the classic kernel logger's process, image,
file, file I/O and completion, registry and network flags), so nothing after
the CSV has to change.

What the rows carry, and where each part comes from. Measured on 4 Dec against
Procmon on the same scripted workload, in one elevated run on the host (the
side-by-side in `G:\\ringforge-artifacts\\step5-etw-20261203`):

* **Process Create** -- under the creating process (the header's PID), the
  child's executable as the path, and Detail ``PID: <child>, Command line:
  <...>``: the two things the lineage reads. The executable is the first image
  the child loads, which was its `.exe` for all 96 processes started during
  that trace. Process Start and Process Exit come from the same events, with
  no environment and no current directory, which the kernel does not log.
* **CreateFile** -- the path from the create itself, the result from its
  completion (matched by IRP), and the disposition from the top byte of
  `CreateOptions`, written as Procmon writes it (``Disposition: OverwriteIf``):
  the field that separates a drop from an open. Desired access is not in the
  kernel's event and is left out.
* **WriteFile, SetRenameInformationFile, SetDisposition...** -- the path from
  the file object's create, else from the kernel's file-key names.
* **Registry** -- the kernel names a key by its control block; the block's full
  name comes from its create, its delete or the rundown at the trace's end,
  whichever brackets the event, so a key opened before the trace still gets
  its name. Roots are written as Procmon writes them: HKLM, HKCU for the user
  decoding the trace, HKU for other users, HKCR, and ``CurrentControlSet``
  for the control set in use (Procmon never showed ``ControlSet001``).
  Registry Detail is empty: the kernel's events carry no access, type or data,
  and nothing in the pipeline reads them.
* **Load Image, TCP and UDP** -- path and PID from the event's own fields.
  Addresses are numeric; Procmon looked names up, and nothing reads them.

Rows then pass the same filter the run's Procmon config would have applied
(`procmon_config.read_filter_rules`), so the pipeline sees the operations it
always saw.
"""
from __future__ import annotations

import bisect
import csv
import ctypes
import datetime
import functools
import gc
import heapq
import marshal
import operator
import re
import socket
import struct
import sys
import tempfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from dynamic_analysis import etw_reader

PROCMON_COLUMNS = ("Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail")

PROCESS_GUID = "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c"
IMAGE_GUID = "2cb15d1d-5fc1-11d2-abe1-00a0c911f518"
FILEIO_GUID = "90cbdc39-4a3e-11d1-84f4-0000f80464e3"
REGISTRY_GUID = "ae53722e-c863-11d2-8659-00c04fa321a1"
TCPIP_GUID = "9a280ac0-c8e0-11d1-84e2-00c04fb998a2"
UDPIP_GUID = "bf3a50c5-a9c9-4988-a005-2df0b7c80f80"

NO_PID = 0xFFFFFFFF
FILETIME_UNIX_EPOCH = 116444736000000000

# ---------------------------------------------------------------------------
# Procmon's words
# ---------------------------------------------------------------------------

#: NTSTATUS to Procmon's Result. Every result in the side-by-side's Procmon
#: export is here; an unknown status is written as hex.
RESULTS = {
    0x00000000: "SUCCESS",
    0x00000104: "REPARSE",
    0x00000105: "MORE ENTRIES",
    0x00000368: "REPARSE GLOBAL",
    0x80000005: "BUFFER OVERFLOW",
    0x80000006: "NO MORE FILES",
    0x8000001A: "NO MORE ENTRIES",
    0xC0000001: "UNSUCCESSFUL",
    0xC0000002: "NOT IMPLEMENTED",
    0xC0000008: "INVALID HANDLE",
    0xC000000D: "INVALID PARAMETER",
    0xC000000F: "NO SUCH FILE",
    0xC0000010: "INVALID DEVICE REQUEST",
    0xC0000011: "END OF FILE",
    0xC0000022: "ACCESS DENIED",
    0xC0000023: "BUFFER TOO SMALL",
    0xC0000024: "OBJECT TYPE MISMATCH",
    0xC0000033: "NAME INVALID",
    0xC0000034: "NAME NOT FOUND",
    0xC0000035: "NAME COLLISION",
    0xC000003A: "PATH NOT FOUND",
    0xC0000043: "SHARING VIOLATION",
    0xC0000054: "FILE LOCK CONFLICT",
    0xC0000056: "DELETE PENDING",
    0xC0000061: "PRIVILEGE NOT HELD",
    0xC000007F: "DISK FULL",
    0xC00000BA: "IS DIRECTORY",
    0xC00000BB: "NOT SUPPORTED",
    0xC0000101: "DIRECTORY NOT EMPTY",
    0xC0000103: "NOT A DIRECTORY",
    0xC0000120: "CANCELLED",
    0xC0000121: "CANNOT DELETE",
    0xC0000225: "NOT FOUND",
    0xC01C0004: "FAST IO DISALLOWED",                 # STATUS_FLT_DISALLOW_FAST_IO
}

DISPOSITIONS = {0: "Supersede", 1: "Open", 2: "Create", 3: "OpenIf", 4: "Overwrite", 5: "OverwriteIf"}

CREATE_OPTIONS = (
    (0x00000001, "Directory"), (0x00000002, "Write Through"), (0x00000004, "Sequential Access"),
    (0x00000008, "No Buffering"), (0x00000010, "Synchronous IO Alert"),
    (0x00000020, "Synchronous IO Non-Alert"), (0x00000040, "Non-Directory File"),
    (0x00000080, "Create Tree Connection"), (0x00000100, "Complete If Oplocked"),
    (0x00000200, "No EA Knowledge"), (0x00000400, "Open For Recovery"), (0x00000800, "Random Access"),
    (0x00001000, "Delete On Close"), (0x00002000, "Open By ID"), (0x00004000, "Open For Backup"),
    (0x00008000, "No Compression"), (0x00010000, "Open Requiring Oplock"),
    (0x00100000, "Reserve OpFilter"), (0x00200000, "Open Reparse Point"), (0x00400000, "Open No Recall"),
    (0x00800000, "Open For Free Space Query"),
)

ATTRIBUTES = ((0x1, "R"), (0x2, "H"), (0x4, "S"), (0x10, "D"), (0x20, "A"), (0x80, "N"), (0x100, "T"),
              (0x200, "SF"), (0x400, "RP"), (0x800, "C"), (0x1000, "O"), (0x2000, "NCI"), (0x4000, "E"))

SHARE_MODES = ((0x1, "Read"), (0x2, "Write"), (0x4, "Delete"))

OPEN_RESULTS = {0: "Superseded", 1: "Opened", 2: "Created", 3: "Overwritten", 4: "Exists", 5: "DoesNotExist"}

REGISTRY_OPERATIONS = {
    10: "RegCreateKey", 11: "RegOpenKey", 12: "RegDeleteKey", 13: "RegQueryKey", 14: "RegSetValue",
    15: "RegDeleteValue", 16: "RegQueryValue", 17: "RegEnumKey", 18: "RegEnumValue",
    19: "RegQueryMultipleValueKey", 20: "RegSetInfoKey", 21: "RegFlushKey", 27: "RegCloseKey",
    28: "RegSetKeySecurity", 29: "RegQueryKeySecurity",
}
REGISTRY_VALUE_OPERATIONS = {14, 15, 16}
REGISTRY_KEY_OPENS = {10, 11}
KCB_CREATE, KCB_DELETE, KCB_RUNDOWN_BEGIN, KCB_RUNDOWN_END = 22, 23, 24, 25

TCP_OPERATIONS = {10: "TCP Send", 11: "TCP Receive", 12: "TCP Connect", 13: "TCP Disconnect",
                  14: "TCP Retransmit", 15: "TCP Accept", 16: "TCP Reconnect", 18: "TCP TCPCopy"}
TCP_OPERATIONS.update({opcode + 16: name for opcode, name in list(TCP_OPERATIONS.items())})   # the IPv6 ones
UDP_OPERATIONS = {10: "UDP Send", 11: "UDP Receive", 26: "UDP Send", 27: "UDP Receive"}
NETWORK_ADDRESS_FIELDS = {"PID", "size", "daddr", "saddr", "dport", "sport"}

# FileIo opcodes.
FILE_NAME, FILE_CREATE_NAME, FILE_DELETE_NAME, FILE_RUNDOWN = 0, 32, 35, 36
FILE_CREATE, FILE_CLOSE, FILE_WRITE, FILE_SET_INFO = 64, 66, 68, 69
FILE_DELETE, FILE_RENAME, FILE_OPERATION_END, FILE_DELETE_PATH, FILE_RENAME_PATH = 70, 71, 76, 79, 80

#: SetInfo classes Procmon names, by FILE_INFORMATION_CLASS.
SET_INFORMATION_OPERATIONS = {
    4: "SetBasicInformationFile", 10: "SetRenameInformationFile", 11: "SetLinkInformationFile",
    13: "SetDispositionInformationFile", 14: "SetPositionInformationFile",
    19: "SetAllocationInformationFile", 20: "SetEndOfFileInformationFile",
    39: "SetValidDataLengthInformationFile", 64: "SetDispositionInformationEx",
    # FileRenameInformationEx. Procmon does not call it SetRenameInformationFile:
    # on 4 Dec the trace held four class-65 renames and Procmon's export, with
    # SetRenameInformationFile included, held none of them. So it is a rename
    # neither backend shows the pipeline until the config includes it.
    65: "SetRenameInformationEx",
}

IO_FLAGS = ((0x1, "Non-cached"), (0x2, "Paging I/O"), (0x40, "Synchronous Paging I/O"))

#: What each operation is, for Procmon's Event Class filter column.
EVENT_CLASSES = {"Process": "Process", "Load Image": "Process", "TCP": "Network", "UDP": "Network",
                 "Reg": "Registry"}


#: How many answers each of the caches below keeps. A run's trace makes millions
#: of rows from a few thousand paths, results and seconds, so the same few
#: questions are asked again and again; the bound is for the trace that differs.
CACHED = 1 << 16


@functools.lru_cache(maxsize=CACHED)
def event_class(operation: str) -> str:
    for prefix, name in EVENT_CLASSES.items():
        if operation.startswith(prefix):
            return name
    return "File System"


def _flags(value: int, table) -> list[str]:
    return [name for bit, name in table if value & bit]


@functools.lru_cache(maxsize=CACHED)
def result_text(status: Optional[int]) -> str:
    if status is None:
        return ""
    status &= 0xFFFFFFFF
    return RESULTS.get(status, f"0x{status:08X}")


@functools.lru_cache(maxsize=CACHED)
def _second_of_day(seconds: int) -> tuple[str, str]:
    """The parts of `time_of_day` that a whole second shares."""
    moment = datetime.datetime.fromtimestamp(seconds)
    hour = moment.hour % 12 or 12
    return f"{hour}:{moment.minute:02d}:{moment.second:02d}.", " AM" if moment.hour < 12 else " PM"


def time_of_day(filetime: int) -> str:
    """Procmon's `Time of Day`: local, 12-hour, to the 100 ns."""
    seconds, hundreds = divmod(filetime - FILETIME_UNIX_EPOCH, 10_000_000)
    clock, half = _second_of_day(seconds)
    return f"{clock}{hundreds:07d}{half}"


@functools.lru_cache(maxsize=CACHED)
def _create_detail(options: int, file_attributes: int, share_access: int) -> str:
    """A CreateFile's Detail, but for the OpenResult its completion brings."""
    disposition = DISPOSITIONS.get(options >> 24, str(options >> 24))
    attributes = _flags(file_attributes, ATTRIBUTES)
    share = _flags(share_access, SHARE_MODES)
    return (f"Disposition: {disposition}, "
            f"Options: {', '.join(_flags(options & 0xFFFFFF, CREATE_OPTIONS))}, "
            f"Attributes: {''.join(attributes) or 'n/a'}, "
            f"ShareMode: {', '.join(share) or 'None'}")


def _ipv4(value: Any) -> str:
    return socket.inet_ntoa(struct.pack("<I", int(value) & 0xFFFFFFFF))


def _address(value: Any) -> str:
    if isinstance(value, int):
        return _ipv4(value)
    text = str(value or "")
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return text
    if len(raw) == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if len(raw) == 4:
        return socket.inet_ntoa(raw)
    return text


def _port(value: Any) -> int:
    value = int(value or 0) & 0xFFFF
    return ((value & 0xFF) << 8) | (value >> 8)


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def _under(path: str, prefix: str) -> Optional[str]:
    """The rest of `path` below `prefix`, case-insensitively, on a boundary."""
    if len(path) < len(prefix) or path[:len(prefix)].lower() != prefix.lower():
        return None
    rest = path[len(prefix):]
    if rest and not rest.startswith("\\"):
        return None
    return rest


class PathTranslator:
    """Kernel names to the names Procmon shows.

    `devices` maps an NT device (``\\Device\\HarddiskVolume3``) to its drive
    (``C:``); `user_sid` is the user whose hive Procmon calls HKCU; and
    `control_set` is the number of the control set ``CurrentControlSet``
    points at. `for_this_machine` reads all three here, which is right when the
    trace is decoded on the machine that recorded it, as the workbench does.
    """

    def __init__(self, devices: Optional[dict[str, str]] = None, user_sid: str = "", control_set: int = 1,
                 classes_root: bool = True):
        # Longest first, so \Device\HarddiskVolume10 is not taken for volume 1.
        self.devices = sorted((devices or {}).items(), key=lambda item: -len(item[0]))
        self.user_sid = user_sid
        self.control_set = int(control_set or 1)
        # Procmon writes HKCR and HKCU; Sysmon writes HKLM and HKU\<SID> for
        # both (`etw_sysmon` passes no SID and classes_root=False).
        roots = [(r"\REGISTRY\MACHINE\SOFTWARE\Classes", "HKCR")] if classes_root else []
        roots += [(fr"\REGISTRY\MACHINE\SYSTEM\ControlSet{self.control_set:03d}", r"HKLM\SYSTEM\CurrentControlSet"),
                  (r"\REGISTRY\MACHINE", "HKLM")]
        if user_sid:
            roots += [(fr"\REGISTRY\USER\{user_sid}_Classes", r"HKCU\Software\Classes"),
                      (fr"\REGISTRY\USER\{user_sid}", "HKCU")]
        roots.append((r"\REGISTRY\USER", "HKU"))
        self.registry_roots = roots
        self.file = functools.lru_cache(maxsize=CACHED)(self._file)
        self.registry = functools.lru_cache(maxsize=CACHED)(self._registry)
        self.registry_key = functools.lru_cache(maxsize=CACHED)(self._registry_key)

    @classmethod
    def for_this_machine(cls) -> "PathTranslator":
        return cls(local_devices(), current_user_sid(), current_control_set())

    def _file(self, path: str) -> str:
        if not path:
            return ""
        trailing = path.endswith("\\")
        if trailing and len(path) > 1:
            path = path[:-1]
        if path.startswith("\\??\\"):
            path = path[4:]
        for device, drive in self.devices:
            rest = _under(path, device)
            if rest is not None:
                return drive + (rest or ("\\" if trailing else ""))
        rest = _under(path, r"\Device\Mup")
        if rest is not None:
            return "\\" + rest
        return path

    def _registry(self, path: str) -> str:
        if not path:
            return ""
        for prefix, root in self.registry_roots:
            rest = _under(path, prefix)
            if rest is not None:
                return root + rest
        return path

    def _registry_key(self, path: str) -> str:
        """A key's kernel name as Procmon shows it."""
        return self._registry(key_path(path))


def key_path(path: str) -> str:
    """A registry key's name as Procmon writes it: one backslash between
    components and none at the end. The kernel passes on what callers asked
    for -- ``...\\Dnscache\\`` and ``...\\Dnscache\\\\InterfaceSpecificParameters``
    both occurred -- and Procmon showed neither form."""
    return re.sub(r"\\{2,}", r"\\", path).rstrip("\\")


def local_devices() -> dict[str, str]:
    """`\\Device\\HarddiskVolumeN` -> `C:` for every drive letter here."""
    if not hasattr(ctypes, "WinDLL"):
        return {}
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    mask = kernel32.GetLogicalDrives()
    found = {}
    buffer = ctypes.create_unicode_buffer(1024)
    for index in range(26):
        if not mask & (1 << index):
            continue
        drive = f"{chr(ord('A') + index)}:"
        if kernel32.QueryDosDeviceW(drive, buffer, len(buffer)):
            found[buffer.value] = drive
    return found


def current_user_sid() -> str:
    """The SID of the user running this process, as text."""
    if not hasattr(ctypes, "WinDLL"):
        return ""
    import ctypes.wintypes as wt
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wt.HANDLE
    advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD,
                                             ctypes.POINTER(wt.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    token = wt.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):   # TOKEN_QUERY
        return ""
    try:
        needed = wt.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))                       # TokenUser
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            return ""
        sid = ctypes.c_void_p.from_buffer(buffer).value
        text = wt.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return ""
        try:
            return text.value or ""
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)


def current_control_set() -> int:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\Select") as key:
            return int(winreg.QueryValueEx(key, "Current")[0])
    except (ImportError, OSError, ValueError):
        return 1


# ---------------------------------------------------------------------------
# Names over time
# ---------------------------------------------------------------------------

class Names:
    """What a kernel object was called, over the trace.

    A key (a registry control block, a file key, a PID) is named when it is
    made, when it goes and, for the ones still alive, at the trace's end. An
    event is given the name the key had at that point: the last naming before
    it, or -- for an object that existed before the trace began -- the first
    after it, provided that is the object going rather than a new one.
    """

    MADE, GONE, END = "made", "gone", "end"

    def __init__(self):
        self._sequences: dict[Any, list[int]] = {}
        self._entries: dict[Any, list[tuple[str, str]]] = {}

    def add(self, key: Any, sequence: int, kind: str, name: str) -> None:
        sequences = self._sequences.setdefault(key, [])
        index = bisect.bisect_right(sequences, sequence)
        sequences.insert(index, sequence)
        self._entries.setdefault(key, []).insert(index, (kind, name))

    def name_at(self, key: Any, sequence: int) -> Optional[str]:
        sequences = self._sequences.get(key)
        if not sequences:
            return None
        index = bisect.bisect_right(sequences, sequence)
        entries = self._entries[key]
        if index > 0:
            return entries[index - 1][1]
        kind, name = entries[0]
        return name if kind in (self.GONE, self.END) else None


# ---------------------------------------------------------------------------
# The converter
# ---------------------------------------------------------------------------

#: Rows held in memory before the settled ones go to disk. A usual run makes
#: one to five million; on 25 Dec a trace of 52.9 million events ran the 12 GB
#: guest out of memory (`9936dcddd134`), and the shadow was lost.
SPILL_ROWS = 4_000_000
#: Rows packed together on disk, and so read back together.
SPILL_BLOCK = 4096


class _Row:
    __slots__ = ("sequence", "timestamp", "pid", "operation", "path", "ref", "result", "detail", "open_result",
                 "fallback")

    def __init__(self, sequence, timestamp, pid, operation, path="", ref=None, result="", detail=""):
        self.sequence, self.timestamp, self.pid, self.operation = sequence, timestamp, pid, operation
        self.path, self.ref, self.result, self.detail = path, ref, result, detail
        self.open_result: Optional[int] = None
        self.fallback = ""

    def packed(self) -> tuple:
        return (self.sequence, self.timestamp, self.pid, self.operation, self.path, self.ref, self.result,
                self.detail, self.open_result, self.fallback)

    @classmethod
    def unpacked(cls, values: tuple) -> "_Row":
        row = cls(*values[:8])
        row.open_result, row.fallback = values[8:]
        return row


class Converter:
    """Feed it a kernel trace's events in order, then take the rows.

    `operations`, when given, is the set of Procmon operations worth making
    rows for -- the ones the run's config includes. The rest are skipped
    before they are decoded, except the events that name things.
    """

    def __init__(self, paths: PathTranslator, operations: Optional[Iterable[str]] = None,
                 spill_rows: int = SPILL_ROWS):
        self.paths = paths
        self.operations = set(operations) if operations is not None else None
        self.rows: list[_Row] = []
        self.kcbs = Names()
        self.file_keys = Names()
        self.processes = Names()
        self.file_objects: dict[int, str] = {}
        self.pending: dict[int, _Row] = {}
        # Windows reuses a PID within seconds, so a process is known by its
        # PID and the sequence it started at: the first image each start loaded,
        # and each PID's latest start. By PID alone, a reused one kept the old
        # program's name (1,467 of 1,838 on the held-out malware, 26 Dec).
        self.first_image: dict[int, str] = {}
        self.started: dict[int, int] = {}
        self.spill_rows = self._spill_at = spill_rows
        self._spilled: Any = None
        self._chunks: list[list[tuple[int, int]]] = []
        self.sequence = 0
        self.counts: Counter = Counter()

    # Which events to decode at all. Most of a trace is reads, closes and
    # queries the pipeline never sees.
    def want(self, provider_id: str, number: int, version: int) -> bool:
        if provider_id == FILEIO_GUID:
            if number in (FILE_NAME, FILE_CREATE_NAME, FILE_DELETE_NAME, FILE_RUNDOWN, FILE_CLOSE,
                          FILE_OPERATION_END, FILE_DELETE_PATH, FILE_RENAME_PATH):
                return True
            sets = self.operations is None or any(op.startswith("Set") for op in self.operations)
            if number == FILE_CREATE:
                # Also the source of the path for writes and set-informations.
                return self._making("CreateFile") or self._making("WriteFile") or sets
            if number == FILE_WRITE:
                return self._making("WriteFile")
            if number in (FILE_SET_INFO, FILE_DELETE, FILE_RENAME):
                return sets
            return False
        if provider_id == REGISTRY_GUID:
            if number in (KCB_CREATE, KCB_DELETE, KCB_RUNDOWN_BEGIN, KCB_RUNDOWN_END):
                return True
            return number in REGISTRY_OPERATIONS and self._making(REGISTRY_OPERATIONS[number])
        if provider_id == PROCESS_GUID:
            return True
        if provider_id == IMAGE_GUID:
            return number == 10                                   # Load; the rundowns name nothing needed

        if provider_id == TCPIP_GUID:
            return number in TCP_OPERATIONS and self._making(TCP_OPERATIONS[number])
        if provider_id == UDPIP_GUID:
            return number in UDP_OPERATIONS and self._making(UDP_OPERATIONS[number])
        return False

    def _making(self, operation: str) -> bool:
        return self.operations is None or operation in self.operations

    def _row(self, event: etw_reader.EtwEvent, pid: int, operation: str, **kwargs) -> Optional[_Row]:
        if not self._making(operation):
            return None
        if len(self.rows) >= self._spill_at:
            self._spill()
        row = _Row(self.sequence, event.timestamp, pid, operation, **kwargs)
        self.rows.append(row)
        return row

    # -- rows on disk --------------------------------------------------------

    def _spill(self) -> None:
        """Move the settled rows to a temporary file, deleted when closed.

        A file operation still waiting for its completion stays, since the
        completion writes its result into the row. Each chunk is in sequence
        order, what stayed being older than what came after it, so the rows
        come back in order by merging the chunks."""
        waiting = {id(row) for row in self.pending.values()}
        settled = [row for row in self.rows if id(row) not in waiting]
        self.rows = [row for row in self.rows if id(row) in waiting]
        self._spill_at = len(self.rows) + self.spill_rows
        if self._spilled is None:
            self._spilled = tempfile.TemporaryFile(prefix="ringforge-rows-")
        self._spilled.seek(0, 2)
        chunk = []
        for index in range(0, len(settled), SPILL_BLOCK):
            block = zlib.compress(marshal.dumps([row.packed() for row in settled[index:index + SPILL_BLOCK]]), 1)
            chunk.append((self._spilled.tell(), len(block)))
            self._spilled.write(block)
        self._chunks.append(chunk)
        self.counts["rows_spilled"] += len(settled)

    def _chunk_rows(self, chunk: list[tuple[int, int]]) -> Iterator[_Row]:
        for offset, size in chunk:
            self._spilled.seek(offset)
            yield from map(_Row.unpacked, marshal.loads(zlib.decompress(self._spilled.read(size))))

    def _in_order(self) -> Iterable[_Row]:
        if not self._chunks:
            return self.rows
        return heapq.merge(*map(self._chunk_rows, self._chunks), self.rows, key=operator.attrgetter("sequence"))

    def close(self) -> None:
        """Let go of the rows, on disk and in memory."""
        self.rows, self._chunks = [], []
        if self._spilled is not None:
            self._spilled.close()
            self._spilled = None

    def feed(self, event: etw_reader.EtwEvent) -> None:
        self.sequence += 1
        provider = event.provider_id
        if provider == FILEIO_GUID:
            self._file(event)
        elif provider == REGISTRY_GUID:
            self._registry(event)
        elif provider == PROCESS_GUID:
            self._process(event)
        elif provider == IMAGE_GUID:
            self._image(event)
        elif provider in (TCPIP_GUID, UDPIP_GUID):
            self._network(event)

    # -- processes and images ------------------------------------------------

    def _process(self, event) -> None:
        fields, opcode = event.fields, event.opcode
        pid = int(fields.get("ProcessId", NO_PID) or 0)
        name = str(fields.get("ImageFileName", "") or "")
        if opcode == 1:                                           # Start
            self.processes.add(pid, self.sequence, Names.MADE, name)
            self.started[pid] = self.sequence
            parent = int(fields.get("ParentId", 0) or 0)
            creator = event.process_id if event.process_id not in (NO_PID, pid) else parent
            command_line = str(fields.get("CommandLine", "") or "")
            row = self._row(event, creator, "Process Create", ref=("image", self.sequence),
                            result="SUCCESS", detail=f"PID: {pid}, Command line: {command_line}")
            if row is not None:
                row.fallback = name
            self._row(event, pid, "Process Start", result="SUCCESS",
                      detail=f"Parent PID: {parent}, Command line: {command_line}")
        elif opcode == 3:                                         # DCStart
            # Alive when the trace began, so named from its first event: the
            # rundown is logged a little after events of the processes it lists
            # (782 rows were nameless on 4 Dec before this).
            self.processes.add(pid, 0, Names.MADE, name)
        elif opcode == 2:                                         # End
            self._row(event, pid, "Process Exit", result="SUCCESS",
                      detail=f"Exit Status: {fields.get('ExitStatus', '')}")
            self.processes.add(pid, self.sequence, Names.GONE, name)
        elif opcode == 4:                                         # DCEnd
            self.processes.add(pid, self.sequence, Names.END, name)

    def _image(self, event) -> None:
        if event.opcode != 10:                                    # Load
            return
        fields = event.fields
        pid = int(fields.get("ProcessId", 0) or 0)
        path = self.paths.file(str(fields.get("FileName", "") or ""))
        start = self.started.get(pid)
        if start is not None and start not in self.first_image:
            self.first_image[start] = path
        base, size = int(fields.get("ImageBase", 0) or 0), int(fields.get("ImageSize", 0) or 0)
        self._row(event, pid, "Load Image", path=path, result="SUCCESS",
                  detail=f"Image Base: 0x{base:x}, Image Size: 0x{size:x}")

    # -- files ---------------------------------------------------------------

    def _file_path(self, fields) -> tuple[str, Optional[tuple]]:
        path = self.file_objects.get(fields.get("FileObject"))
        if path is not None:
            return path, None
        return "", ("file_key", fields.get("FileKey"))

    def _file(self, event) -> None:
        fields, opcode = event.fields, event.opcode
        if opcode in (FILE_NAME, FILE_CREATE_NAME):
            self.file_keys.add(fields.get("FileObject"), self.sequence, Names.MADE,
                               self.paths.file(str(fields.get("FileName", "") or "")))
        elif opcode == FILE_DELETE_NAME:
            self.file_keys.add(fields.get("FileObject"), self.sequence, Names.GONE,
                               self.paths.file(str(fields.get("FileName", "") or "")))
        elif opcode == FILE_RUNDOWN:
            self.file_keys.add(fields.get("FileObject"), self.sequence, Names.END,
                               self.paths.file(str(fields.get("FileName", "") or "")))
        elif opcode == FILE_CREATE:
            path = self.paths.file(str(fields.get("OpenPath", "") or ""))
            self.file_objects[fields.get("FileObject")] = path
            options = int(fields.get("CreateOptions", 0) or 0)
            row = self._row(event, event.process_id, "CreateFile", path=path)
            if row is not None:
                row.detail = _create_detail(options, int(fields.get("FileAttributes", 0) or 0),
                                            int(fields.get("ShareAccess", 0) or 0))
                self.pending[fields.get("IrpPtr")] = row
        elif opcode == FILE_CLOSE:
            self.file_objects.pop(fields.get("FileObject"), None)
        elif opcode == FILE_WRITE:
            path, ref = self._file_path(fields)
            flags = _flags(int(fields.get("IoFlags", 0) or 0), IO_FLAGS)
            detail = f"Offset: {int(fields.get('Offset', 0) or 0):,}, Length: {int(fields.get('IoSize', 0) or 0):,}"
            if flags:
                detail += f", I/O Flags: {', '.join(flags)}"
            row = self._row(event, event.process_id, "WriteFile", path=path, ref=ref, detail=detail)
            if row is not None:
                self.pending[fields.get("IrpPtr")] = row
        elif opcode in (FILE_SET_INFO, FILE_DELETE, FILE_RENAME):
            info_class = int(fields.get("InfoClass", 0) or 0)
            operation = SET_INFORMATION_OPERATIONS.get(info_class)
            if operation is None:
                self.counts["set_information_unnamed"] += 1
                return
            path, ref = self._file_path(fields)
            row = self._row(event, event.process_id, operation, path=path, ref=ref)
            if row is not None:
                if opcode == FILE_DELETE:
                    row.detail = f"Delete: {'True' if fields.get('ExtraInfo') else 'False'}"
                self.pending[fields.get("IrpPtr")] = row
        elif opcode in (FILE_RENAME_PATH, FILE_DELETE_PATH):
            row = self.pending.get(fields.get("IrpPtr"))
            name = self.paths.file(str(fields.get("FileName", "") or ""))
            if row is None:
                return
            if opcode == FILE_RENAME_PATH:
                row.detail = f"FileName: {name}"
            elif not row.path and name:
                row.path, row.ref = name, None
        elif opcode == FILE_OPERATION_END:
            row = self.pending.pop(fields.get("IrpPtr"), None)
            if row is None:
                return
            row.result = result_text(int(fields.get("NtStatus", 0) or 0))
            if row.operation == "CreateFile":
                row.open_result = int(fields.get("ExtraInfo", 0) or 0)

    # -- registry ------------------------------------------------------------

    def _registry(self, event) -> None:
        fields, opcode = event.fields, event.opcode
        handle = int(fields.get("KeyHandle", 0) or 0)
        name = str(fields.get("KeyName", "") or "")
        if opcode == KCB_CREATE:
            self.kcbs.add(handle, self.sequence, Names.MADE, name)
            return
        if opcode == KCB_RUNDOWN_BEGIN:
            self.kcbs.add(handle, 0, Names.MADE, name)
            return
        if opcode == KCB_DELETE:
            self.kcbs.add(handle, self.sequence, Names.GONE, name)
            return
        if opcode == KCB_RUNDOWN_END:
            self.kcbs.add(handle, self.sequence, Names.END, name)
            return
        operation = REGISTRY_OPERATIONS.get(opcode)
        if operation is None:
            return
        result = result_text(int(fields.get("Status", 0) or 0))
        if opcode in REGISTRY_KEY_OPENS:
            if handle == 0:
                self._row(event, event.process_id, operation, path=self.paths.registry_key(name),
                          result=result)
            else:
                self._row(event, event.process_id, operation, ref=("kcb", handle, name), result=result)
        elif opcode in REGISTRY_VALUE_OPERATIONS:
            self._row(event, event.process_id, operation, ref=("kcb", handle, name or "(Default)"), result=result)
        else:
            self._row(event, event.process_id, operation, ref=("kcb", handle, ""), result=result)

    # -- network -------------------------------------------------------------

    def _network(self, event) -> None:
        table = TCP_OPERATIONS if event.provider_id == TCPIP_GUID else UDP_OPERATIONS
        operation = table.get(event.opcode)
        if operation is None:
            return
        fields = event.fields
        pid = int(fields.get("PID", NO_PID) or 0)
        path = (f"{_address(fields.get('saddr'))}:{_port(fields.get('sport'))} -> "
                f"{_address(fields.get('daddr'))}:{_port(fields.get('dport'))}")
        extra = ", ".join(f"{key}: {value}" for key, value in fields.items() if key not in NETWORK_ADDRESS_FIELDS)
        detail = f"Length: {int(fields.get('size', 0) or 0):,}" + (f", {extra}" if extra else "")
        self._row(event, pid, operation, path=path, result="SUCCESS", detail=detail)

    # -- the rows ------------------------------------------------------------

    def _resolve(self, row: _Row) -> str:
        kind = row.ref[0]
        if kind == "kcb":
            _, handle, rest = row.ref
            key = self.kcbs.name_at(handle, row.sequence)
            if key is None:
                self.counts["registry_key_unnamed"] += 1
                key = f"\\REGISTRY\\<key 0x{handle:x}>"
            if row.operation in ("RegCreateKey", "RegOpenKey"):
                return self.paths.registry_key(key + "\\" + rest)
            # A value's name is kept as it is: it may hold backslashes.
            return self.paths.registry_key(key) + ("\\" + rest if rest else "")
        if kind == "file_key":
            name = self.file_keys.name_at(row.ref[1], row.sequence)
            if name is None:
                self.counts["file_unnamed"] += 1
                return ""
            return name
        if kind == "image":
            found = self.first_image.get(row.ref[1])
            if found is None:
                self.counts["process_create_without_image"] += 1
                return row.fallback
            return found
        return ""

    def finish(self) -> list[dict[str, str]]:
        """The rows, in event order, as Procmon's columns."""
        return list(self.finished())

    def finished(self) -> Iterator[dict[str, str]]:
        """`finish`, a row at a time: a run's trace can make five million, and
        as dictionaries they need far more memory than as `_Row`s."""
        for row in self._in_order():
            path = self._resolve(row) if row.ref is not None else row.path
            detail = row.detail
            if row.open_result is not None and row.result == "SUCCESS":
                detail += f", OpenResult: {OPEN_RESULTS.get(row.open_result, row.open_result)}"
            if row.operation in ("CreateFile", "WriteFile") or row.operation.startswith("Set"):
                if not row.result:
                    self.counts["file_result_missing"] += 1
            name = self.processes.name_at(row.pid, row.sequence)
            if name is None:
                self.counts["process_unnamed"] += 1
                name = ""
            yield {
                "Time of Day": time_of_day(row.timestamp),
                "Process Name": name,
                "PID": str(row.pid),
                "Operation": row.operation,
                "Path": path,
                "Result": row.result,
                "Detail": detail,
                # Not a Procmon column (the CSV writes only those): the event's
                # own time, for `etw_sysmon` to line rows up with other traces.
                "_filetime": row.timestamp,
            }


# ---------------------------------------------------------------------------
# Procmon's filter
# ---------------------------------------------------------------------------

#: procmon_config's column ids to this module's row keys.
_FILTER_COLUMNS = {40053: "Process Name", 40055: "Operation", 40056: "Result", 40071: "Path", 40082: "Event Class"}


def _matches(relation: int, expected: str, actual: str) -> bool:
    """One rule's comparison, both sides already lower case."""
    if relation == 0:
        return actual == expected
    if relation == 1:
        return actual != expected
    if relation == 4:
        return actual.startswith(expected)
    if relation == 5:
        return actual.endswith(expected)
    if relation == 6:
        return expected in actual
    if relation == 7:
        return expected not in actual
    return False


class RowFilter:
    """Procmon's rule: no exclude rule matches, and for each column that has
    include rules, one of them does.

    So each column answers for itself, from its own rules and the row's value
    in it, and a row passes when every column says yes. The answers are kept
    per value, because the same few names, operations and paths come in
    millions of rows.

    One measured exception to keep in mind: the shipped configs exclude
    results beginning ``FAST IO``, yet Procmon's export on 4 Dec held five
    ``FAST IO DISALLOWED`` writes. The kernel trace has no fast-I/O failures to
    filter, so the difference cannot arise here.
    """

    def __init__(self, rules: Iterable):
        by_column: dict[str, list[tuple[bool, int, str]]] = {}
        for rule in rules:
            column = _FILTER_COLUMNS.get(rule.column)
            if column is not None:
                by_column.setdefault(column, []).append((rule.action == 0, rule.relation, str(rule.value).lower()))
        self._columns = [(column, functools.lru_cache(maxsize=CACHED)(functools.partial(self._allows, column, tests)))
                         for column, tests in by_column.items()]

    @staticmethod
    def _allows(column: str, tests: list[tuple[bool, int, str]], value: str) -> bool:
        """`value` is the row's, or for the event class, the row's operation."""
        actual = (event_class(value) if column == "Event Class" else value).lower()
        included: Optional[bool] = None
        for excludes, relation, expected in tests:
            matched = _matches(relation, expected, actual)
            if excludes:
                if matched:
                    return False
            else:
                included = bool(included) or matched
        return included is not False

    def passes(self, row: dict[str, str]) -> bool:
        for column, allows in self._columns:
            if not allows(row["Operation"] if column == "Event Class" else row.get(column, "")):
                return False
        return True


def passes_filter(rules, row: dict[str, str]) -> bool:
    """`RowFilter` for one row."""
    return RowFilter(rules).passes(row)


# ---------------------------------------------------------------------------
# The whole job
# ---------------------------------------------------------------------------

def _converted(etl_path: str | Path, rules: Optional[list], paths: Optional[PathTranslator],
               take: Callable[[Iterator[dict[str, str]]], Any]) -> tuple[Any, dict[str, Any]]:
    """What `take` makes of the rows that pass `rules`, handed over one at a
    time, and the conversion's counts."""
    from dynamic_analysis import procmon_config

    rules = list(rules or [])
    included = procmon_config.included_operations(rules) if rules else []
    converter = Converter(paths or PathTranslator.for_this_machine(), included or None)
    summary = etw_reader.read_etl(etl_path, converter.feed, want=converter.want)
    passes = RowFilter(rules).passes
    made = 0
    operations: Counter = Counter()

    def kept() -> Iterator[dict[str, str]]:
        nonlocal made
        for row in converter.finished():
            made += 1
            if passes(row):
                operations[row["Operation"]] += 1
                yield row

    # The rows are all alive and hold no cycles: nothing for the collector to
    # find, and millions of objects for it to look at (`etw_reader.read_etl`).
    collecting = gc.isenabled()
    gc.disable()
    try:
        taken = take(kept())
    finally:
        converter.close()
        if collecting:
            gc.enable()
    stats = {
        "events": summary["events"],
        "decoded": summary["decoded"],
        "skipped": summary["skipped"],
        "events_lost": summary["events_lost"],
        "buffers_lost": summary["buffers_lost"],
        "callback_errors": summary["callback_errors"],
        "rows_made": made,
        "rows_kept": sum(operations.values()),
        "operations": dict(operations),
        **dict(converter.counts),
    }
    return taken, stats


def convert(etl_path: str | Path, rules: Optional[list] = None,
            paths: Optional[PathTranslator] = None) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Rows from a kernel trace, through `rules` (procmon_config.FilterRule)."""
    return _converted(etl_path, rules, paths, list)


def write_csv(rows: Iterable[dict[str, str]], csv_path: str | Path) -> None:
    """As Procmon's /SaveAs writes it: UTF-8 with a BOM, every field quoted, CRLF."""
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
        writer.writerow(PROCMON_COLUMNS)
        writer.writerows(map(operator.itemgetter(*PROCMON_COLUMNS), rows))


def etl_to_procmon_csv(etl_path: str | Path, csv_path: str | Path,
                       config_path: str | Path | None = None) -> dict[str, Any]:
    """Write `csv_path` from `etl_path`, filtered as `config_path` would filter Procmon."""
    from dynamic_analysis import procmon_config

    rules = procmon_config.read_filter_rules(config_path) if config_path else []
    _, stats = _converted(etl_path, rules, None, lambda rows: write_csv(rows, csv_path))
    stats["config"] = str(config_path or "")
    return stats


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="A kernel ETL as Procmon's CSV.")
    parser.add_argument("etl")
    parser.add_argument("csv")
    parser.add_argument("--config", help="a Procmon .pmc whose filter the rows pass")
    args = parser.parse_args(argv)
    print(json.dumps(etl_to_procmon_csv(args.etl, args.csv, args.config)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
