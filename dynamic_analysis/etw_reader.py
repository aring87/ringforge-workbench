"""Read an ETL file: every event's header and its decoded fields.

ROADMAP Step 5, ETW for Procmon (HANDOFF, *ETW for Procmon*). The run records
a kernel trace to an ETL, and this reads it afterwards, the way Procmon's PML
is exported after a run. It is the generic half: it knows ETL and TDH, and
nothing about Procmon. `etw_activity` (to come) turns these events into
Procmon's seven-field rows.

**How.** `OpenTraceW` and `ProcessTraceW` from advapi32 call back once per
event with an `EVENT_RECORD`. The field layout of each kind of event comes from
TDH (`TdhGetEventInformation`) -- the manifest for modern providers, the MOF
class for the classic kernel ones -- and is cached, because asking TDH for
every event is the slow part. The fields are then read from the event's bytes
here, by their TDH input type. `TdhFormatProperty` is not used per event; the
tests use it to check this reading.

Reading an ETL needs no elevation; recording one does.

Nothing here raises on one malformed event: a field that cannot be read ends
that event's decoding, which is recorded on the event, and reading goes on.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import struct
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

# ---------------------------------------------------------------------------
# Structures (x64 layouts; sizes checked in the tests against the SDK's)
# ---------------------------------------------------------------------------


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]

    def text(self) -> str:
        return str(uuid.UUID(bytes_le=bytes(self)))


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Id", wt.USHORT), ("Version", ctypes.c_ubyte), ("Channel", ctypes.c_ubyte),
                ("Level", ctypes.c_ubyte), ("Opcode", ctypes.c_ubyte), ("Task", wt.USHORT),
                ("Keyword", ctypes.c_uint64)]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [("Size", wt.USHORT), ("HeaderType", wt.USHORT), ("Flags", wt.USHORT),
                ("EventProperty", wt.USHORT), ("ThreadId", wt.ULONG), ("ProcessId", wt.ULONG),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID), ("EventDescriptor", EVENT_DESCRIPTOR),
                ("ProcessorTime", ctypes.c_uint64), ("ActivityId", GUID)]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [("ProcessorNumber", ctypes.c_ubyte), ("Alignment", ctypes.c_ubyte), ("LoggerId", wt.USHORT)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", wt.USHORT), ("UserDataLength", wt.USHORT),
                ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p)]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [("Size", wt.USHORT), ("FieldTypeFlags", wt.USHORT), ("Version", wt.ULONG),
                ("ThreadId", wt.ULONG), ("ProcessId", wt.ULONG), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ProcessorTime", ctypes.c_uint64)]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", wt.ULONG), ("ParentInstanceId", wt.ULONG),
                ("ParentGuid", GUID), ("MofData", ctypes.c_void_p), ("MofLength", wt.ULONG),
                ("ClientContext", wt.ULONG)]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [("Bias", wt.LONG), ("StandardName", wt.WCHAR * 32), ("StandardDate", wt.WORD * 8),
                ("StandardBias", wt.LONG), ("DaylightName", wt.WCHAR * 32), ("DaylightDate", wt.WORD * 8),
                ("DaylightBias", wt.LONG)]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wt.ULONG), ("Version", wt.ULONG), ("ProviderVersion", wt.ULONG),
                ("NumberOfProcessors", wt.ULONG), ("EndTime", ctypes.c_int64), ("TimerResolution", wt.ULONG),
                ("MaximumFileSize", wt.ULONG), ("LogFileMode", wt.ULONG), ("BuffersWritten", wt.ULONG),
                ("StartBuffers", wt.ULONG), ("PointerSize", wt.ULONG), ("EventsLost", wt.ULONG),
                ("CpuSpeedInMHz", wt.ULONG), ("LoggerName", ctypes.c_void_p), ("LogFileName", ctypes.c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_int64), ("PerfFreq", ctypes.c_int64),
                ("StartTime", ctypes.c_int64), ("ReservedFlags", wt.ULONG), ("BuffersLost", wt.ULONG)]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))
BUFFER_CALLBACK = ctypes.WINFUNCTYPE(wt.ULONG, ctypes.c_void_p)


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [("LogFileName", wt.LPWSTR), ("LoggerName", wt.LPWSTR), ("CurrentTime", ctypes.c_int64),
                ("BuffersRead", wt.ULONG), ("ProcessTraceMode", wt.ULONG), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", ctypes.c_void_p),
                ("BufferSize", wt.ULONG), ("Filled", wt.ULONG), ("EventsLost", wt.ULONG),
                ("EventRecordCallback", EVENT_RECORD_CALLBACK), ("IsKernelTrace", wt.ULONG),
                ("Context", ctypes.c_void_p)]


PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
EVENT_HEADER_FLAG_32_BIT_HEADER = 0x0020
EVENT_HEADER_FLAG_64_BIT_HEADER = 0x0040
ERROR_INSUFFICIENT_BUFFER = 122

# TRACE_EVENT_INFO field offsets, and EVENT_PROPERTY_INFO's (24 bytes each).
_TEI_PROVIDER_NAME = 52
_TEI_TASK_NAME = 68
_TEI_OPCODE_NAME = 72
_TEI_EVENT_NAME = 92
_TEI_PROPERTY_COUNT = 100
_TEI_TOP_LEVEL_COUNT = 104
_TEI_PROPERTIES = 112
_EPI_SIZE = 24

PROPERTY_STRUCT = 0x1
PROPERTY_PARAM_LENGTH = 0x2
PROPERTY_PARAM_COUNT = 0x4
PROPERTY_PARAM_FIXED_LENGTH = 0x10
PROPERTY_PARAM_FIXED_COUNT = 0x20

# TDH input types.
T_NULL, T_UNICODESTRING, T_ANSISTRING = 0, 1, 2
T_INT8, T_UINT8, T_INT16, T_UINT16, T_INT32, T_UINT32, T_INT64, T_UINT64 = 3, 4, 5, 6, 7, 8, 9, 10
T_FLOAT, T_DOUBLE, T_BOOLEAN, T_BINARY, T_GUID, T_POINTER = 11, 12, 13, 14, 15, 16
T_FILETIME, T_SYSTEMTIME, T_SID, T_HEXINT32, T_HEXINT64 = 17, 18, 19, 20, 21
T_COUNTEDSTRING, T_COUNTEDANSISTRING, T_REVERSEDCOUNTEDSTRING = 300, 301, 302
T_REVERSEDCOUNTEDANSISTRING, T_NONNULLTERMINATEDSTRING, T_NONNULLTERMINATEDANSISTRING = 303, 304, 305
T_UNICODECHAR, T_ANSICHAR, T_SIZET, T_HEXDUMP, T_WBEMSID = 306, 307, 308, 309, 310

_FIXED = {T_INT8: "<b", T_UINT8: "<B", T_INT16: "<h", T_UINT16: "<H", T_INT32: "<i", T_UINT32: "<I",
          T_INT64: "<q", T_UINT64: "<Q", T_FLOAT: "<f", T_DOUBLE: "<d", T_BOOLEAN: "<I",
          T_HEXINT32: "<I", T_HEXINT64: "<Q", T_FILETIME: "<Q"}

advapi = ctypes.WinDLL("advapi32", use_last_error=True) if hasattr(ctypes, "WinDLL") else None
tdh = ctypes.WinDLL("tdh", use_last_error=True) if hasattr(ctypes, "WinDLL") else None
if advapi is not None:
    advapi.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
    advapi.OpenTraceW.restype = ctypes.c_uint64
    advapi.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wt.ULONG, ctypes.c_void_p, ctypes.c_void_p]
    advapi.ProcessTrace.restype = wt.ULONG
    advapi.CloseTrace.argtypes = [ctypes.c_uint64]
    advapi.CloseTrace.restype = wt.ULONG
    tdh.TdhGetEventInformation.argtypes = [ctypes.POINTER(EVENT_RECORD), wt.ULONG, ctypes.c_void_p,
                                           ctypes.c_void_p, ctypes.POINTER(wt.ULONG)]
    tdh.TdhGetEventInformation.restype = wt.ULONG


class EtlError(RuntimeError):
    """The file could not be opened or read as a trace."""


# ---------------------------------------------------------------------------
# Schemas: one TDH lookup per kind of event
# ---------------------------------------------------------------------------

class Field:
    __slots__ = ("name", "in_type", "flags", "count", "length", "struct_start", "struct_members")

    def __init__(self, name, in_type, flags, count, length, struct_start, struct_members):
        self.name, self.in_type, self.flags = name, in_type, flags
        self.count, self.length = count, length
        self.struct_start, self.struct_members = struct_start, struct_members


class Schema:
    __slots__ = ("provider", "task", "opcode_name", "event_name", "fields", "top_level")

    def __init__(self, provider, task, opcode_name, event_name, fields, top_level):
        self.provider, self.task, self.opcode_name = provider, task, opcode_name
        self.event_name, self.fields, self.top_level = event_name, fields, top_level


def _wstr(buffer: bytes, offset: int) -> str:
    if not offset or offset >= len(buffer):
        return ""
    end = offset
    while end + 1 < len(buffer) and buffer[end:end + 2] != b"\0\0":
        end += 2
    return buffer[offset:end].decode("utf-16-le", errors="replace").strip()


def _schema(record: EVENT_RECORD) -> Optional[Schema]:
    size = wt.ULONG(0)
    rc = tdh.TdhGetEventInformation(ctypes.byref(record), 0, None, None, ctypes.byref(size))
    if rc != ERROR_INSUFFICIENT_BUFFER or not size.value:
        return None
    raw = (ctypes.c_ubyte * size.value)()
    rc = tdh.TdhGetEventInformation(ctypes.byref(record), 0, None, raw, ctypes.byref(size))
    if rc != 0:
        return None
    data = bytes(raw)
    provider = _wstr(data, struct.unpack_from("<I", data, _TEI_PROVIDER_NAME)[0])
    task = _wstr(data, struct.unpack_from("<I", data, _TEI_TASK_NAME)[0])
    opcode_name = _wstr(data, struct.unpack_from("<I", data, _TEI_OPCODE_NAME)[0])
    event_name = _wstr(data, struct.unpack_from("<I", data, _TEI_EVENT_NAME)[0])
    count = struct.unpack_from("<I", data, _TEI_PROPERTY_COUNT)[0]
    top = struct.unpack_from("<I", data, _TEI_TOP_LEVEL_COUNT)[0]
    fields = []
    for index in range(count):
        base = _TEI_PROPERTIES + index * _EPI_SIZE
        flags, name_offset = struct.unpack_from("<II", data, base)
        if flags & PROPERTY_STRUCT:
            start, members = struct.unpack_from("<HH", data, base + 8)
            in_type = None
        else:
            in_type = struct.unpack_from("<H", data, base + 8)[0]
            start = members = 0
        count_value, length_value = struct.unpack_from("<HH", data, base + 16)
        fields.append(Field(_wstr(data, name_offset), in_type, flags, count_value, length_value, start, members))
    return Schema(provider, task, opcode_name, event_name, fields, top)


# ---------------------------------------------------------------------------
# Reading fields from an event's bytes
# ---------------------------------------------------------------------------

class _Truncated(Exception):
    pass


def _read_value(data: bytes, offset: int, in_type: int, length: int, pointer: int) -> tuple[Any, int]:
    """(value, next offset) for one scalar or string at `offset`."""
    if in_type in _FIXED:
        fmt = _FIXED[in_type]
        size = struct.calcsize(fmt)
        if offset + size > len(data):
            raise _Truncated
        value = struct.unpack_from(fmt, data, offset)[0]
        if in_type == T_BOOLEAN:
            value = bool(value)
        return value, offset + size
    if in_type in (T_POINTER, T_SIZET):
        if offset + pointer > len(data):
            raise _Truncated
        return int.from_bytes(data[offset:offset + pointer], "little"), offset + pointer
    if in_type == T_UNICODESTRING:
        if length:
            raw = data[offset:offset + 2 * length]
            return raw.decode("utf-16-le", errors="replace").split("\0", 1)[0], offset + 2 * length
        end = offset
        while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
            end += 2
        if end + 1 >= len(data):  # unterminated: the rest of the event
            return data[offset:].decode("utf-16-le", errors="replace"), len(data)
        return data[offset:end].decode("utf-16-le", errors="replace"), end + 2
    if in_type == T_ANSISTRING:
        if length:
            raw = data[offset:offset + length]
            return raw.split(b"\0", 1)[0].decode("latin-1"), offset + length
        end = data.find(b"\0", offset)
        if end < 0:
            return data[offset:].decode("latin-1"), len(data)
        return data[offset:end].decode("latin-1"), end + 1
    if in_type in (T_COUNTEDSTRING, T_REVERSEDCOUNTEDSTRING):
        if offset + 2 > len(data):
            raise _Truncated
        fmt = "<H" if in_type == T_COUNTEDSTRING else ">H"
        size = struct.unpack_from(fmt, data, offset)[0]
        return data[offset + 2:offset + 2 + size].decode("utf-16-le", errors="replace"), offset + 2 + size
    if in_type == T_GUID:
        if offset + 16 > len(data):
            raise _Truncated
        return str(uuid.UUID(bytes_le=data[offset:offset + 16])), offset + 16
    if in_type == T_SID:
        return _read_sid(data, offset)
    if in_type == T_WBEMSID:
        # A TOKEN_USER (two pointers) and then the SID -- or, for a token with
        # no user, only the first pointer's worth of zeros.
        if offset + pointer > len(data):
            raise _Truncated
        if not any(data[offset:offset + pointer]):
            return "", offset + pointer
        return _read_sid(data, offset + 2 * pointer)
    if in_type in (T_BINARY, T_HEXDUMP):
        return data[offset:offset + length].hex(), offset + length
    if in_type == T_UNICODECHAR:
        return data[offset:offset + 2].decode("utf-16-le", errors="replace"), offset + 2
    if in_type == T_ANSICHAR:
        return data[offset:offset + 1].decode("latin-1"), offset + 1
    if in_type == T_SYSTEMTIME:
        return data[offset:offset + 16].hex(), offset + 16
    raise _Truncated  # a type this reader does not know: stop here, keep what was read


def _read_sid(data: bytes, offset: int) -> tuple[str, int]:
    if offset + 8 > len(data):
        raise _Truncated
    revision, count = data[offset], data[offset + 1]
    authority = int.from_bytes(data[offset + 2:offset + 8], "big")
    end = offset + 8 + 4 * count
    if end > len(data):
        raise _Truncated
    subs = struct.unpack_from("<" + "I" * count, data, offset + 8)
    return "S-%d-%d%s" % (revision, authority, "".join(f"-{s}" for s in subs)), end


def decode_fields(schema: Schema, data: bytes, pointer: int) -> tuple[dict[str, Any], bool]:
    """The top-level fields of one event, and whether every one was read."""
    values: dict[str, Any] = {}
    offset = 0
    fields = schema.fields
    try:
        for index in range(schema.top_level):
            offset = _read_field(fields, index, data, offset, pointer, values)
    except _Truncated:
        return values, False
    return values, True


def _resolved(field: Field, values: dict[str, Any], fields: list[Field], attribute: str) -> int:
    number = getattr(field, attribute)
    by_index = PROPERTY_PARAM_LENGTH if attribute == "length" else PROPERTY_PARAM_COUNT
    if field.flags & by_index:
        referenced = fields[number].name if number < len(fields) else ""
        value = values.get(referenced, 0)
        return int(value) if isinstance(value, (int, bool)) else 0
    return number


def _read_field(fields: list[Field], index: int, data: bytes, offset: int, pointer: int,
                values: dict[str, Any]) -> int:
    field = fields[index]
    # **A fixed count need not carry its flag.** Classic MOF events give a
    # fixed array as a plain count with no flag at all: the trace header's
    # TimeZoneInformation is 176 UINT8s with flags 0, and reading it as one
    # byte shifted every field after it. So a count above one is honoured
    # whether or not PROPERTY_PARAM_FIXED_COUNT is set.
    count = _resolved(field, values, fields, "count")
    is_array = count != 1 or bool(field.flags & (PROPERTY_PARAM_COUNT | PROPERTY_PARAM_FIXED_COUNT))
    length = _resolved(field, values, fields, "length")
    if is_array and field.in_type in (T_UINT8, T_INT8) and not field.flags & PROPERTY_STRUCT:
        if offset + count > len(data):
            raise _Truncated
        values[field.name] = data[offset:offset + count].hex()
        return offset + count
    if field.flags & PROPERTY_STRUCT:
        items = []
        for _ in range(max(count, 1)):
            member_values: dict[str, Any] = {}
            for member in range(field.struct_start, field.struct_start + field.struct_members):
                offset = _read_field(fields, member, data, offset, pointer, member_values)
            items.append(member_values)
        values[field.name] = items if count != 1 else items[0]
        return offset
    if is_array:
        items = []
        for _ in range(count):
            item, offset = _read_value(data, offset, field.in_type, length, pointer)
            items.append(item)
        values[field.name] = items
        return offset
    value, offset = _read_value(data, offset, field.in_type, length, pointer)
    values[field.name] = value
    return offset


# ---------------------------------------------------------------------------
# Reading a file
# ---------------------------------------------------------------------------

class EtwEvent:
    """One event: its header, its kind's names and its decoded fields."""
    __slots__ = ("provider_id", "provider", "task", "opcode_name", "event_name", "event_id", "version",
                 "opcode", "process_id", "thread_id", "timestamp", "fields", "complete")

    def as_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__slots__}


def read_etl(path: str | Path, on_event: Callable[[EtwEvent], None],
             want: Optional[Callable[[str, int, int], bool]] = None) -> dict[str, Any]:
    """Call `on_event` for every event in the file, in order.

    `want(provider_id, event_id_or_opcode, version)` may skip events before
    they are decoded, which is most of the cost. Returns counts and the file's
    header facts.
    """
    if advapi is None:
        raise EtlError("ETL files can only be read on Windows")
    path = Path(path)
    if not path.is_file():
        raise EtlError(f"no such trace: {path}")

    schemas: dict[tuple, Optional[Schema]] = {}
    counts = {"events": 0, "decoded": 0, "incomplete": 0, "no_schema": 0, "skipped": 0, "callback_errors": 0}
    error_seen: list[str] = []

    def callback(record_pointer):
        try:
            record = record_pointer.contents
            header = record.EventHeader
            descriptor = header.EventDescriptor
            counts["events"] += 1
            provider_id = header.ProviderId.text()
            # Classic (MOF) events are told apart by opcode and version, manifest
            # ones by event id and version; the key covers both.
            key = (provider_id, descriptor.Id, descriptor.Opcode, descriptor.Version)
            if want is not None and not want(provider_id, descriptor.Id or descriptor.Opcode, descriptor.Version):
                counts["skipped"] += 1
                return
            if key not in schemas:
                schemas[key] = _schema(record)
            schema = schemas[key]
            event = EtwEvent()
            event.provider_id = provider_id
            event.event_id, event.version, event.opcode = descriptor.Id, descriptor.Version, descriptor.Opcode
            event.process_id, event.thread_id = header.ProcessId, header.ThreadId
            event.timestamp = header.TimeStamp
            if schema is None:
                counts["no_schema"] += 1
                event.provider = event.task = event.opcode_name = event.event_name = ""
                event.fields, event.complete = {}, False
            else:
                event.provider, event.task = schema.provider, schema.task
                event.opcode_name, event.event_name = schema.opcode_name, schema.event_name
                pointer = 4 if header.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER else 8
                data = ctypes.string_at(record.UserData, record.UserDataLength) if record.UserDataLength else b""
                event.fields, event.complete = decode_fields(schema, data, pointer)
                counts["decoded" if event.complete else "incomplete"] += 1
            on_event(event)
        except Exception as error:  # noqa: BLE001 -- one event must not end the file
            counts["callback_errors"] += 1
            if len(error_seen) < 5:
                error_seen.append(f"{type(error).__name__}: {error}")

    logfile = EVENT_TRACE_LOGFILEW()
    logfile.LogFileName = str(path)
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD
    keep_alive = EVENT_RECORD_CALLBACK(callback)
    logfile.EventRecordCallback = keep_alive
    handle = advapi.OpenTraceW(ctypes.byref(logfile))
    if handle == INVALID_PROCESSTRACE_HANDLE:
        raise EtlError(f"OpenTrace failed for {path}: win32 error {ctypes.get_last_error()}")
    try:
        handles = (ctypes.c_uint64 * 1)(handle)
        status = advapi.ProcessTrace(handles, 1, None, None)
    finally:
        advapi.CloseTrace(handle)
    header = logfile.LogfileHeader
    return {
        "path": str(path),
        "status": status,
        **counts,
        "callback_error_examples": error_seen,
        "kinds": len(schemas),
        "pointer_size": header.PointerSize,
        "events_lost": header.EventsLost,
        "buffers_lost": header.BuffersLost,
        "start_time": header.StartTime,
        "end_time": header.EndTime,
        "perf_freq": header.PerfFreq,
        "is_kernel_trace": bool(logfile.IsKernelTrace),
    }


def events(path: str | Path, **kwargs) -> tuple[list[EtwEvent], dict[str, Any]]:
    """Every event in the file as a list, for small traces and tests."""
    out: list[EtwEvent] = []
    summary = read_etl(path, out.append, **kwargs)
    return out, summary
