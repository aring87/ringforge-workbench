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

**Fast enough for a run's trace** (23 Dec). A guest run records 6 to 20 million
events, so what each one costs is the cost of the whole conversion:

* the callback takes the record's address and reads the few header bytes it
  needs, instead of building a `ctypes` object for every nested structure;
* everything that is the same for one kind of event -- whether it is wanted,
  its layout, its names -- is looked up once and kept under the header's own
  bytes, so an unwanted event costs one dictionary lookup;
* each layout is turned into a few `struct` reads (`compile_fields`). Anything
  those cannot read, a truncated event above all, goes to `decode_fields`,
  which reads every layout and says what a decoded event is. The tests hold
  the two to the same answer.

Reading an ETL needs no elevation; recording one does.

Nothing here raises on one malformed event: a field that cannot be read ends
that event's decoding, which is recorded on the event, and reading goes on.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import gc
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


# The record as an address: `read_etl` reads the bytes it wants from there.
EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p)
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


def _read_wide(data: bytes, offset: int) -> tuple[str, int]:
    """A null-terminated UTF-16 string at `offset`, and the offset after it."""
    end = data.find(b"\0\0", offset)
    while end >= 0 and (end - offset) & 1:      # the high byte of one character and the low byte of the next
        end = data.find(b"\0\0", end + 1)
    if end < 0:                                 # unterminated: the rest of the event
        return data[offset:].decode("utf-16-le", errors="replace"), len(data)
    return data[offset:end].decode("utf-16-le", errors="replace"), end + 2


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
        return _read_wide(data, offset)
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


def _plain(field: Field) -> bool:
    """One value of a type, with nothing about it taken from another field."""
    return field.count == 1 and not field.flags & (PROPERTY_STRUCT | PROPERTY_PARAM_COUNT
                                                   | PROPERTY_PARAM_FIXED_COUNT | PROPERTY_PARAM_LENGTH)


def compile_fields(schema: Schema, pointer: int) -> Callable[[bytes], Optional[dict[str, Any]]]:
    """A reader for one layout: an event's bytes to its fields, or None.

    Neighbouring fixed-size fields are read by one `struct`, and a
    null-terminated wide string by `_read_wide`: between them, every event the
    converters take in bulk. Any other field is read as `decode_fields` reads
    it. None means this event has to go to `decode_fields`, which keeps what a
    truncated event does hold.
    """
    codes = {kind: fmt[1] for kind, fmt in _FIXED.items() if kind != T_BOOLEAN}
    codes[T_POINTER] = codes[T_SIZET] = {4: "I", 8: "Q"}[pointer]
    fields = schema.fields
    steps: list[tuple] = []                     # (names, struct's unpack_from, size) or (name or None, None, index)
    index = 0
    while index < schema.top_level:
        run = index
        while run < schema.top_level and _plain(fields[run]) and fields[run].in_type in codes:
            run += 1
        if run > index:
            fixed = struct.Struct("<" + "".join(codes[field.in_type] for field in fields[index:run]))
            steps.append((tuple(field.name for field in fields[index:run]), fixed.unpack_from, fixed.size))
            index = run
            continue
        field = fields[index]
        wide = _plain(field) and field.in_type == T_UNICODESTRING and not field.length
        steps.append((field.name if wide else None, None, index))
        index += 1

    def decode(data: bytes) -> Optional[dict[str, Any]]:
        values: dict[str, Any] = {}
        offset, end = 0, len(data)
        for names, unpack, size in steps:
            if unpack is not None:
                if offset + size > end:
                    return None
                values.update(zip(names, unpack(data, offset)))
                offset += size
            elif names is not None:
                values[names], offset = _read_wide(data, offset)
            else:
                try:
                    offset = _read_field(fields, size, data, offset, pointer, values)
                except _Truncated:
                    return None
        return values

    return decode


# ---------------------------------------------------------------------------
# Reading a file
# ---------------------------------------------------------------------------

# Where `read_etl` finds things in an EVENT_RECORD (x64; the tests check these
# against the structures above). The kind is the provider and the start of the
# descriptor: id, version, channel, level and opcode.
_KIND = slice(24, 46)
_KIND_PARTS = struct.Struct("<16sHBBBB")
# Flags; thread, process, time; the length and address of the event's data.
_RECORD = struct.Struct("<4xH2xIIq62xH8xQ")


class _Kind:
    """What is the same for every event of one kind."""
    __slots__ = ("wanted", "provider_id", "event_id", "version", "opcode", "schema", "decoders")

    def __init__(self, provider_id, event_id, version, opcode, wanted):
        self.provider_id, self.event_id, self.version, self.opcode = provider_id, event_id, version, opcode
        self.wanted = wanted
        self.schema: Optional[Schema] = None
        self.decoders: dict[int, Callable[[bytes], Optional[dict[str, Any]]]] = {}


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
    they are decoded, which is most of the cost. It is asked once for each kind
    of event, so its answer has to depend on nothing but its arguments. Returns
    counts and the file's header facts.
    """
    if advapi is None:
        raise EtlError("ETL files can only be read on Windows")
    path = Path(path)
    if not path.is_file():
        raise EtlError(f"no such trace: {path}")

    schemas: dict[tuple, Optional[Schema]] = {}
    kinds: dict[bytes, _Kind] = {}
    views: dict[int, Any] = {}
    counts = {"events": 0, "decoded": 0, "incomplete": 0, "no_schema": 0, "skipped": 0, "callback_errors": 0}
    error_seen: list[str] = []
    events = skipped = decoded = 0              # counted here, not in the dictionary: they are every event's

    def new_kind(raw: bytes, address: int) -> _Kind:
        provider, event_id, version, _channel, _level, opcode = _KIND_PARTS.unpack(raw)
        provider_id = str(uuid.UUID(bytes_le=provider))
        kind = _Kind(provider_id, event_id, version, opcode,
                     want is None or bool(want(provider_id, event_id or opcode, version)))
        if kind.wanted:
            # Classic (MOF) events are told apart by opcode and version, manifest
            # ones by event id and version; the key covers both.
            key = (provider_id, event_id, opcode, version)
            if key not in schemas:
                schemas[key] = _schema(EVENT_RECORD.from_address(address))
            kind.schema = schemas[key]
        kinds[raw] = kind
        return kind

    def callback(address):
        nonlocal events, skipped, decoded
        try:
            events += 1
            # The same record is filled in again for each event, so its few
            # addresses are kept as views of whatever is there now.
            record = views.get(address)
            if record is None:
                if len(views) >= 64:
                    views.clear()
                record = views[address] = (ctypes.c_char * ctypes.sizeof(EVENT_RECORD)).from_address(address)
            raw = record[_KIND]
            kind = kinds.get(raw) or new_kind(raw, address)
            if not kind.wanted:
                skipped += 1
                return
            flags, thread_id, process_id, timestamp, length, user_data = _RECORD.unpack_from(record)
            schema = kind.schema
            event = EtwEvent()
            event.provider_id = kind.provider_id
            event.event_id, event.version, event.opcode = kind.event_id, kind.version, kind.opcode
            event.process_id, event.thread_id = process_id, thread_id
            event.timestamp = timestamp
            if schema is None:
                counts["no_schema"] += 1
                event.provider = event.task = event.opcode_name = event.event_name = ""
                event.fields, event.complete = {}, False
            else:
                event.provider, event.task = schema.provider, schema.task
                event.opcode_name, event.event_name = schema.opcode_name, schema.event_name
                pointer = 4 if flags & EVENT_HEADER_FLAG_32_BIT_HEADER else 8
                decode = kind.decoders.get(pointer)
                if decode is None:
                    decode = kind.decoders[pointer] = compile_fields(schema, pointer)
                data = ctypes.string_at(user_data, length) if length else b""
                fields = decode(data)
                if fields is not None:
                    event.fields, event.complete = fields, True
                    decoded += 1
                else:
                    event.fields, event.complete = decode_fields(schema, data, pointer)
                    if event.complete:
                        decoded += 1
                    else:
                        counts["incomplete"] += 1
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
    # A run's trace leaves millions of rows behind and no cycles among them, so
    # the collector would walk them again and again and free nothing.
    collecting = gc.isenabled()
    gc.disable()
    try:
        handles = (ctypes.c_uint64 * 1)(handle)
        status = advapi.ProcessTrace(handles, 1, None, None)
    finally:
        if collecting:
            gc.enable()
        advapi.CloseTrace(handle)
    counts.update(events=events, skipped=skipped, decoded=decoded)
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
