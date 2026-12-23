"""The ETL reader: OpenTrace/ProcessTrace, TDH layouts, and fields read by type.

ROADMAP Step 5, ETW for Procmon. Two kinds of test.

* **A real ETL, made here, unelevated.** A process may record its own events in
  a private in-process session without Administrator (measured 3 Dec), so the
  test records one: the session writes the classic MOF trace header itself --
  23 fields of seven types, among them the 176-byte time-zone array that once
  shifted every field after it -- and an event of this test's own. Each header
  field the session knows independently (its name, its file, its start time)
  is checked against the decoding.
* **Bytes built by hand** for the field reader, so each type and each way TDH
  gives a count or a length is exercised on its own.
"""

from __future__ import annotations

import ctypes
import gc
import os
import random
import struct
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from dynamic_analysis import etw_reader as r


def _record_private_etl(path: Path, message: str) -> tuple[str, str]:
    """Record `message` from this process into `path`; (session name, provider id)."""
    import ctypes.wintypes as wt

    class WNODE_HEADER(ctypes.Structure):
        _fields_ = [("BufferSize", wt.ULONG), ("ProviderId", wt.ULONG), ("HistoricalContext", ctypes.c_uint64),
                    ("TimeStamp", ctypes.c_int64), ("Guid", r.GUID), ("ClientContext", wt.ULONG),
                    ("Flags", wt.ULONG)]

    class PROPERTIES(ctypes.Structure):
        _fields_ = [("Wnode", WNODE_HEADER)] + [(name, wt.ULONG) for name in (
            "BufferSize", "MinimumBuffers", "MaximumBuffers", "MaximumFileSize", "LogFileMode", "FlushTimer",
            "EnableFlags", "AgeLimit", "NumberOfBuffers", "FreeBuffers", "EventsLost", "BuffersWritten",
            "LogBuffersLost", "RealTimeBuffersLost")] + [
            ("LoggerThreadId", wt.HANDLE), ("LogFileNameOffset", wt.ULONG), ("LoggerNameOffset", wt.ULONG)]

    provider = uuid.uuid4()
    name = "rf-test-" + provider.hex[:12]
    size = ctypes.sizeof(PROPERTIES) + 2 * 1024 * 2

    def properties(with_file: bool):
        buffer = (ctypes.c_ubyte * size)()
        props = PROPERTIES.from_buffer(buffer)
        props.Wnode.BufferSize = size
        props.Wnode.Flags = 0x00020000                     # WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 1
        ctypes.memmove(ctypes.byref(props.Wnode.Guid), provider.bytes_le, 16)
        # Sequential file, private logger, in-process: no elevation needed.
        props.LogFileMode = 0x1 | 0x800 | 0x20000
        props.BufferSize, props.MinimumBuffers, props.MaximumBuffers = 64, 4, 16
        props.LoggerNameOffset = ctypes.sizeof(PROPERTIES)
        props.LogFileNameOffset = ctypes.sizeof(PROPERTIES) + 2048
        if with_file:
            text = str(path)
            ctypes.memmove(ctypes.addressof(buffer) + props.LogFileNameOffset,
                           ctypes.create_unicode_buffer(text), (len(text) + 1) * 2)
        return buffer

    advapi = ctypes.WinDLL("advapi32")
    advapi.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wt.LPCWSTR, ctypes.c_void_p]
    advapi.ControlTraceW.argtypes = [ctypes.c_uint64, wt.LPCWSTR, ctypes.c_void_p, wt.ULONG]
    advapi.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.c_void_p, wt.ULONG, ctypes.c_ubyte,
                                      ctypes.c_uint64, ctypes.c_uint64, wt.ULONG, ctypes.c_void_p]
    advapi.EventRegister.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.POINTER(ctypes.c_uint64)]
    advapi.EventWriteString.argtypes = [ctypes.c_uint64, ctypes.c_ubyte, ctypes.c_uint64, wt.LPCWSTR]
    advapi.EventUnregister.argtypes = [ctypes.c_uint64]

    handle = ctypes.c_uint64(0)
    status = advapi.StartTraceW(ctypes.byref(handle), name, properties(True))
    if status:
        raise unittest.SkipTest(f"a private trace session could not be started here: {status}")
    guid = r.GUID.from_buffer_copy(provider.bytes_le)
    try:
        advapi.EnableTraceEx2(handle.value, ctypes.byref(guid), 1, 5, 0, 0, 0, None)
        registration = ctypes.c_uint64(0)
        advapi.EventRegister(ctypes.byref(guid), None, None, ctypes.byref(registration))
        advapi.EventWriteString(registration.value, 4, 0, message)
        advapi.EventUnregister(registration.value)
    finally:
        advapi.ControlTraceW(handle.value, None, properties(False), 1)   # EVENT_TRACE_CONTROL_STOP
    return name, str(provider)


@unittest.skipUnless(os.name == "nt", "ETL files are a Windows format")
class RealEtlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = Path(tempfile.mkdtemp()) / "private.etl"
        cls.thread = threading.get_native_id()
        cls.session, cls.provider = _record_private_etl(cls.path, "ringforge etw reader test")
        cls.events, cls.summary = r.events(cls.path)

    def test_the_structures_are_the_sdks_sizes(self):
        self.assertEqual(ctypes.sizeof(r.EVENT_HEADER), 80)
        self.assertEqual(ctypes.sizeof(r.EVENT_RECORD), 112)
        self.assertEqual(ctypes.sizeof(r.EVENT_TRACE), 88)
        self.assertEqual(ctypes.sizeof(r.TRACE_LOGFILE_HEADER), 280)
        self.assertEqual(ctypes.sizeof(r.EVENT_TRACE_LOGFILEW), 448)

    def test_the_file_reads_whole(self):
        self.assertEqual(self.summary["status"], 0)
        self.assertEqual(self.summary["callback_errors"], 0, self.summary["callback_error_examples"])
        self.assertEqual(self.summary["pointer_size"], 8)

    def test_this_process_event_has_its_header(self):
        ours = [e for e in self.events if e.provider_id == self.provider]
        self.assertEqual(len(ours), 1)
        self.assertEqual(ours[0].process_id, os.getpid())
        self.assertEqual(ours[0].thread_id, self.thread)

    def test_the_mof_trace_header_decodes_field_for_field(self):
        header = next(e for e in self.events if "SessionNameString" in e.fields)
        fields = header.fields
        self.assertTrue(header.complete)
        self.assertEqual(fields["SessionNameString"], self.session)
        self.assertEqual(fields["LogFileNameString"].lower(), str(self.path).lower())
        self.assertEqual(fields["StartTime"], self.summary["start_time"])
        self.assertEqual(fields["PointerSize"], 8)
        self.assertEqual(len(fields["TimeZoneInformation"]), 176 * 2, "176 bytes, as hex")
        self.assertGreater(fields["PerfFreq"], 0)
        self.assertLess(fields["BootTime"], fields["StartTime"])

    def test_want_skips_before_decoding(self):
        seen = []
        summary = r.read_etl(self.path, seen.append, want=lambda provider, number, version: provider == self.provider)
        self.assertEqual([e.provider_id for e in seen], [self.provider])
        self.assertEqual(summary["skipped"], summary["events"] - 1)

    def test_want_is_asked_once_for_each_kind(self):
        asked = []
        summary = r.read_etl(self.path, lambda event: None, want=lambda *kind: asked.append(kind) or False)
        self.assertEqual(len(asked), len(set(asked)))
        self.assertEqual(summary["skipped"], summary["events"])
        self.assertEqual(summary["kinds"], 0, "an unwanted kind's layout is never asked for")

    def test_an_event_that_fails_is_counted_and_reading_goes_on(self):
        seen = []

        def on_event(event):
            seen.append(event)
            raise ValueError("no")

        summary = r.read_etl(self.path, on_event)
        self.assertEqual(len(seen), summary["events"])
        self.assertEqual(summary["callback_errors"], summary["events"])
        self.assertEqual(summary["callback_error_examples"][0], "ValueError: no")

    def test_the_collector_is_left_as_it_was_found(self):
        during = []
        r.read_etl(self.path, lambda event: during.append(gc.isenabled()))
        self.assertEqual(set(during), {False})
        self.assertTrue(gc.isenabled())
        gc.disable()
        try:
            r.read_etl(self.path, lambda event: None)
            self.assertFalse(gc.isenabled())
        finally:
            gc.enable()

    def test_the_offsets_read_are_the_structures(self):
        record = r.EVENT_RECORD()
        header = record.EventHeader
        header.Flags, header.ThreadId, header.ProcessId, header.TimeStamp = 0x20, 11, 0xFFFFFFFF, 1 << 60
        ctypes.memmove(ctypes.byref(header.ProviderId), bytes(range(16)), 16)
        descriptor = header.EventDescriptor
        descriptor.Id, descriptor.Version, descriptor.Channel = 5861, 3, 9
        descriptor.Level, descriptor.Opcode = 4, 64
        record.UserDataLength, record.UserData = 77, 0x1122334455667788
        raw = bytes(record)
        self.assertEqual(r._RECORD.unpack_from(raw), (0x20, 11, 0xFFFFFFFF, 1 << 60, 77, 0x1122334455667788))
        self.assertEqual(r._KIND_PARTS.unpack(raw[r._KIND]), (bytes(range(16)), 5861, 3, 9, 4, 64))

    def test_a_missing_file_is_an_error(self):
        with self.assertRaises(r.EtlError):
            r.events(self.path.with_name("nothing.etl"))


def _field(name, in_type, flags=0, count=1, length=0, start=0, members=0):
    return r.Field(name, in_type, flags, count, length, start, members)


def _schema(*fields, top=None):
    return r.Schema("P", "", "", "", list(fields), top if top is not None else len(fields))


class FieldTests(unittest.TestCase):
    def test_scalars_pointers_and_strings(self):
        data = (struct.pack("<IQ", 7, 0xDEADBEEF) + "C:\\a.exe".encode("utf-16-le") + b"\0\0"
                + b"img.exe\0" + struct.pack("<i", -1))
        values, complete = r.decode_fields(_schema(
            _field("Pid", r.T_UINT32), _field("Key", r.T_POINTER), _field("Path", r.T_UNICODESTRING),
            _field("Name", r.T_ANSISTRING), _field("Status", r.T_INT32)), data, 8)
        self.assertTrue(complete)
        self.assertEqual(values, {"Pid": 7, "Key": 0xDEADBEEF, "Path": "C:\\a.exe", "Name": "img.exe", "Status": -1})

    def test_a_fixed_count_without_its_flag(self):
        data = bytes(range(6)) + struct.pack("<I", 9)
        values, _ = r.decode_fields(_schema(_field("Blob", r.T_UINT8, count=6), _field("After", r.T_UINT32)), data, 8)
        self.assertEqual(values, {"Blob": "000102030405", "After": 9})

    def test_a_length_taken_from_another_field(self):
        data = struct.pack("<H", 3) + b"abc" + struct.pack("<I", 5)
        values, _ = r.decode_fields(_schema(
            _field("Size", r.T_UINT16),
            _field("Data", r.T_BINARY, flags=r.PROPERTY_PARAM_LENGTH, length=0),
            _field("After", r.T_UINT32)), data, 8)
        self.assertEqual(values, {"Size": 3, "Data": "616263", "After": 5})

    def test_a_wbem_sid_and_an_empty_one(self):
        sid = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)      # S-1-5-18
        data = b"\x01" + b"\0" * 15 + sid + b"x\0"
        values, _ = r.decode_fields(_schema(_field("User", r.T_WBEMSID), _field("Image", r.T_ANSISTRING)), data, 8)
        self.assertEqual(values, {"User": "S-1-5-18", "Image": "x"})
        values, _ = r.decode_fields(_schema(_field("User", r.T_WBEMSID), _field("Image", r.T_ANSISTRING)),
                                    b"\0" * 8 + b"y\0", 8)
        self.assertEqual(values, {"User": "", "Image": "y"})

    def test_a_32_bit_pointer(self):
        values, _ = r.decode_fields(_schema(_field("Key", r.T_POINTER), _field("N", r.T_UINT16)),
                                    struct.pack("<IH", 0x1234, 2), 4)
        self.assertEqual(values, {"Key": 0x1234, "N": 2})

    def test_a_truncated_event_keeps_what_it_read(self):
        values, complete = r.decode_fields(_schema(_field("A", r.T_UINT32), _field("B", r.T_UINT64)),
                                           struct.pack("<I", 1) + b"\0\0", 8)
        self.assertFalse(complete)
        self.assertEqual(values, {"A": 1})

    def test_a_wide_string_ends_on_a_character(self):
        # U+0100 then U+0041 puts two zero bytes side by side, across characters.
        data = "\u4100\u0041\u0100".encode("utf-16-le")
        self.assertIn(b"\0\0", "a\u0100".encode("utf-16-le"))
        for text in ("", "a", "a\u0100b", "\u0100", "a\u0100"):
            with self.subTest(text=text):
                raw = b"\x07" + text.encode("utf-16-le") + b"\0\0" + b"zz"
                self.assertEqual(r._read_wide(raw, 1), (text, len(raw) - 2))
        self.assertEqual(r._read_wide(data, 0), ("\u4100\u0041\u0100", len(data)), "unterminated: all of it")
        self.assertEqual(r._read_wide(b"ab", 5), ("", 2))


class CompiledFieldTests(unittest.TestCase):
    """`compile_fields` is only a faster way to `decode_fields`' answer."""

    def check(self, schema, data, pointer=8):
        slow, complete = r.decode_fields(schema, data, pointer)
        fast = r.compile_fields(schema, pointer)(data)
        if complete:
            self.assertEqual(repr(list(fast.items())), repr(list(slow.items())))
        else:
            self.assertIsNone(fast, "an event cut short goes to decode_fields")
        return complete

    def test_the_kernels_own_layouts(self):
        create = _schema(_field("IrpPtr", r.T_POINTER), _field("FileObject", r.T_POINTER), _field("TTID", r.T_UINT32),
                         _field("CreateOptions", r.T_UINT32), _field("FileAttributes", r.T_UINT32),
                         _field("ShareAccess", r.T_UINT32), _field("OpenPath", r.T_UNICODESTRING))
        for pointer, code in ((8, "Q"), (4, "I")):
            data = struct.pack(f"<{code}{code}IIII", 1, 2, 3, 4, 5, 6) + "C:\\a".encode("utf-16-le") + b"\0\0"
            self.assertTrue(self.check(create, data, pointer))
            for cut in range(0, len(data) - 2):
                self.check(create, data[:cut], pointer)

    def test_a_boolean_stays_a_boolean(self):
        schema = _schema(_field("A", r.T_UINT32), _field("On", r.T_BOOLEAN), _field("B", r.T_UINT16))
        data = struct.pack("<IIH", 1, 2, 3)
        self.assertTrue(self.check(schema, data))
        self.assertIs(r.compile_fields(schema, 8)(data)["On"], True)

    def test_layouts_of_every_type_at_random(self):
        rng = random.Random(20261223)
        kinds = [value for name, value in vars(r).items() if name.startswith("T_") and isinstance(value, int)]
        complete = 0
        for _ in range(4000):
            fields = []
            for index in range(rng.randint(1, 7)):
                kind = rng.choice(kinds if rng.random() < 0.4 else [r.T_UINT32, r.T_POINTER, r.T_UNICODESTRING])
                count = 1 if rng.random() < 0.85 else rng.randint(0, 3)
                flags = r.PROPERTY_PARAM_FIXED_COUNT if rng.random() < 0.05 else 0
                fields.append(_field(f"F{index % 5}", kind, flags=flags, count=count,
                                     length=rng.choice((0, 0, 0, 2, 5))))
            data = bytes(rng.choice((0, 0, 1, 65, 255)) for _ in range(rng.randint(0, 90)))
            complete += self.check(_schema(*fields), data, rng.choice((4, 8)))
        self.assertGreater(complete, 500, "both outcomes have to be exercised")
        self.assertLess(complete, 3500)


if __name__ == "__main__":
    unittest.main()
