"""The kernel trace as Procmon's rows (etw_activity).

The events here are built by hand in the shapes the kernel logged them on
4 Dec, side by side with Procmon on a scripted workload: the same opcodes and
field names, with made-up paths, SIDs and addresses. That run is where every
expectation below was measured; recording a kernel trace needs Administrator,
which the test suite does not have.
"""

from __future__ import annotations

import datetime
import itertools
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from dynamic_analysis import etw_activity as ea
from dynamic_analysis import etw_reader, procmon_config, procmon_parser

SID = "S-1-5-21-111-222-333-1001"
VOLUME = r"\Device\HarddiskVolume3"
TEMP = VOLUME + r"\Users\analyst\AppData\Local\Temp"
CONFIG = Path(__file__).resolve().parents[2] / "ringforge" / "_data" / "procmon-configs" / "dynamic_registry_reads.pmc"


def paths() -> ea.PathTranslator:
    return ea.PathTranslator({VOLUME: "C:", r"\Device\HarddiskVolume10": "G:"}, SID, 1)


def ip(text: str) -> int:
    return struct.unpack("<I", socket.inet_aton(text))[0]


def port(number: int) -> int:
    return ((number & 0xFF) << 8) | (number >> 8)


class Trace:
    """Events in order, as `read_etl` would hand them over."""

    def __init__(self):
        self.events = []
        self.clock = 134408632460000000

    def add(self, provider, opcode, pid=100, **fields):
        event = etw_reader.EtwEvent()
        event.provider_id, event.opcode, event.event_id, event.version = provider, opcode, 0, 2
        event.process_id, event.thread_id = pid, 1
        self.clock += 1000
        event.timestamp = self.clock
        event.fields = fields
        event.provider = event.task = event.opcode_name = event.event_name = ""
        event.complete = True
        self.events.append(event)
        return self

    def rows(self, operations=None, translator=None):
        converter = ea.Converter(translator or paths(), operations)
        for event in self.events:
            if converter.want(event.provider_id, event.opcode, event.version):
                converter.feed(event)
        return converter.finish(), converter


def workload() -> Trace:
    """The 4 Dec workload's actions, as the kernel logged them."""
    t = Trace()
    p, f, r = ea.PROCESS_GUID, ea.FILEIO_GUID, ea.REGISTRY_GUID
    t.add(p, 3, pid=0xFFFFFFFF, ProcessId=100, ParentId=4, ImageFileName="analyst.exe", CommandLine="analyst.exe")
    # A process create: logged in the creator, the child's image loaded after.
    t.add(p, 1, pid=100, ProcessId=200, ParentId=100, ImageFileName="cmd.exe",
          CommandLine="cmd.exe /c rem marker")
    t.add(ea.IMAGE_GUID, 10, pid=200, ProcessId=200, FileName=VOLUME + r"\Windows\System32\cmd.exe",
          ImageBase=0x7FF600000000, ImageSize=0x60000)
    t.add(ea.IMAGE_GUID, 10, pid=200, ProcessId=200, FileName=VOLUME + r"\Windows\System32\ntdll.dll",
          ImageBase=0x7FFA00000000, ImageSize=0x200000)
    t.add(p, 2, pid=200, ProcessId=200, ExitStatus=0, ImageFileName="cmd.exe")
    # A drop: create, write, completion.
    t.add(f, 64, IrpPtr=0x1000, FileObject=0xA, CreateOptions=(2 << 24) | 0x60, FileAttributes=0x80,
          ShareAccess=3, OpenPath=TEMP + r"\drop.exe")
    t.add(f, 32, pid=0xFFFFFFFF, FileObject=0xF1, FileName=TEMP + r"\drop.exe")
    t.add(f, 76, pid=0xFFFFFFFF, IrpPtr=0x1000, NtStatus=0, ExtraInfo=2)
    t.add(f, 68, IrpPtr=0x1001, FileObject=0xA, FileKey=0xF1, Offset=0, IoSize=4096, IoFlags=0)
    t.add(f, 76, IrpPtr=0x1001, NtStatus=0, ExtraInfo=4096)
    t.add(f, 66, IrpPtr=0x1002, FileObject=0xA, FileKey=0xF1)
    # The closed object's address used again by a stream with no create of its
    # own: its file key, not the old create, says what it is.
    t.add(f, 68, IrpPtr=0x1007, FileObject=0xA, FileKey=0xF2, Offset=0, IoSize=64, IoFlags=0x2)
    t.add(f, 76, IrpPtr=0x1007, NtStatus=0, ExtraInfo=64)
    # The same file overwritten, then renamed through an open with Delete.
    t.add(f, 64, IrpPtr=0x1003, FileObject=0xB, CreateOptions=(5 << 24) | 0x60, FileAttributes=0x80,
          ShareAccess=3, OpenPath=TEMP + r"\drop.exe")
    t.add(f, 76, IrpPtr=0x1003, NtStatus=0, ExtraInfo=3)
    t.add(f, 71, IrpPtr=0x1004, FileObject=0xB, FileKey=0xF1, InfoClass=10, ExtraInfo=0)
    t.add(f, 80, IrpPtr=0x1004, FileObject=0xB, FileKey=0xF1, InfoClass=10, FileName=TEMP + r"\renamed.exe")
    t.add(f, 76, IrpPtr=0x1004, NtStatus=0, ExtraInfo=0)
    # Something not there.
    t.add(f, 64, IrpPtr=0x1005, FileObject=0xC, CreateOptions=(1 << 24) | 0x60, FileAttributes=0x80,
          ShareAccess=3, OpenPath=TEMP + r"\missing.dll")
    t.add(f, 76, IrpPtr=0x1005, NtStatus=0xC0000034, ExtraInfo=0)
    # A write to a file opened before the trace, named only by the rundown at its end.
    t.add(f, 68, IrpPtr=0x1006, FileObject=0xD, FileKey=0xF2, Offset=8192, IoSize=512, IoFlags=0x2)
    t.add(f, 76, IrpPtr=0x1006, NtStatus=0, ExtraInfo=512)
    # The registry: a key made under HKCU, a value set, read, deleted, the key deleted.
    t.add(r, 22, KeyHandle=0x600, KeyName=fr"\REGISTRY\USER\{SID}\SOFTWARE\RINGFORGETEST", Status=0)
    t.add(r, 10, KeyHandle=0x500, KeyName=r"Software\RingForgeTest", Status=0)
    t.add(r, 14, KeyHandle=0x600, KeyName="Payload", Status=0)
    t.add(r, 16, KeyHandle=0x600, KeyName="", Status=0x80000005)
    t.add(r, 15, KeyHandle=0x600, KeyName="Payload", Status=0)
    t.add(r, 12, KeyHandle=0x600, KeyName="", Status=0)
    t.add(r, 23, KeyHandle=0x600, KeyName=fr"\REGISTRY\USER\{SID}\SOFTWARE\RINGFORGETEST", Status=0)
    # Reads a sandbox check makes: absolute, relative to a root, and by a handle
    # whose name the kernel gives as the control set itself.
    t.add(r, 11, KeyHandle=0, KeyName="\\Registry\\Machine\\System\\CurrentControlSet\\Control\\FileSystem\\",
          Status=0)
    t.add(r, 11, KeyHandle=0x700, KeyName=r"SYSTEM\CurrentControlSet\Services\VBoxGuest", Status=0xC0000034)
    t.add(r, 16, KeyHandle=0x800, KeyName="Start", Status=0)
    t.add(r, 27, KeyHandle=0x800, KeyName="", Status=0)
    t.add(ea.TCPIP_GUID, 12, pid=0xFFFFFFFF, PID=100, size=0, daddr=ip("10.0.0.5"), saddr=ip("10.0.0.9"),
          dport=port(443), sport=port(50000), mss=1460)
    # The rundowns at the trace's end.
    t.add(r, 25, KeyHandle=0x500, KeyName=fr"\REGISTRY\USER\{SID}", Status=0)
    t.add(r, 25, KeyHandle=0x700, KeyName=r"\REGISTRY\MACHINE", Status=0)
    t.add(r, 25, KeyHandle=0x800, KeyName=r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Dnscache", Status=0)
    t.add(f, 36, pid=0xFFFFFFFF, FileObject=0xF2, FileName=VOLUME + r"\Users\analyst\old.log")
    return t


def find(rows, operation, path=None):
    found = [row for row in rows if row["Operation"] == operation and (path is None or row["Path"] == path)]
    assert found, f"no {operation} {path or ''} in {[(r['Operation'], r['Path']) for r in rows]}"
    return found[0]


class WorkloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.converter = workload().rows()

    def test_a_process_create_carries_the_lineage(self):
        create = find(self.rows, "Process Create")
        self.assertEqual((create["PID"], create["Process Name"]), ("100", "analyst.exe"))
        self.assertEqual(create["Path"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(create["Detail"], "PID: 200, Command line: cmd.exe /c rem marker")
        start = find(self.rows, "Process Start")
        self.assertEqual((start["PID"], start["Process Name"]), ("200", "cmd.exe"))
        self.assertTrue(start["Detail"].startswith("Parent PID: 100, Command line: cmd.exe"))
        self.assertNotIn("Environment", start["Detail"])
        exit_row = find(self.rows, "Process Exit")
        self.assertEqual((exit_row["PID"], exit_row["Detail"]), ("200", "Exit Status: 0"))

    def test_the_lineage_reads_back_through_the_parser(self):
        from dynamic_analysis import findings
        create = procmon_parser.normalize_procmon_row(find(self.rows, "Process Create"))
        self.assertEqual(create["category"], "process_create")
        self.assertEqual(findings._child_pid_from_detail(create["detail"]), 200)

    def test_creates_carry_the_disposition_that_separates_a_drop(self):
        from dynamic_analysis import findings
        creates = [row for row in self.rows if row["Operation"] == "CreateFile"]
        drop, overwrite, missing = creates
        self.assertEqual(drop["Path"], r"C:\Users\analyst\AppData\Local\Temp\drop.exe")
        self.assertEqual(drop["Result"], "SUCCESS")
        self.assertEqual(drop["Detail"], "Disposition: Create, Options: Synchronous IO Non-Alert, "
                                         "Non-Directory File, Attributes: N, ShareMode: Read, Write, "
                                         "OpenResult: Created")
        self.assertIn("Disposition: OverwriteIf,", overwrite["Detail"])
        self.assertTrue(overwrite["Detail"].endswith("OpenResult: Overwritten"))
        self.assertFalse(findings._is_mere_file_open(drop["Operation"], drop["Detail"]))
        self.assertFalse(findings._is_mere_file_open(overwrite["Operation"], overwrite["Detail"]))
        self.assertEqual(missing["Result"], "NAME NOT FOUND")
        self.assertNotIn("OpenResult", missing["Detail"])
        self.assertTrue(findings._is_mere_file_open(missing["Operation"], missing["Detail"]))

    def test_writes_and_renames_find_their_file(self):
        writes = [row for row in self.rows if row["Operation"] == "WriteFile"]
        self.assertEqual(writes[0]["Path"], r"C:\Users\analyst\AppData\Local\Temp\drop.exe")
        self.assertEqual(writes[0]["Detail"], "Offset: 0, Length: 4,096")
        # A closed object's address reused: the file key decides.
        self.assertEqual(writes[1]["Path"], r"C:\Users\analyst\old.log")
        # Opened before the trace began: named by the rundown at its end.
        self.assertEqual(writes[2]["Path"], r"C:\Users\analyst\old.log")
        self.assertEqual(writes[2]["Detail"], "Offset: 8,192, Length: 512, I/O Flags: Paging I/O")
        rename = find(self.rows, "SetRenameInformationFile")
        self.assertEqual(rename["Path"], r"C:\Users\analyst\AppData\Local\Temp\drop.exe")
        self.assertEqual(rename["Detail"], r"FileName: C:\Users\analyst\AppData\Local\Temp\renamed.exe")
        self.assertEqual(rename["Result"], "SUCCESS")

    def test_registry_keys_get_their_full_names(self):
        self.assertEqual(find(self.rows, "RegCreateKey")["Path"], r"HKCU\Software\RingForgeTest")
        self.assertEqual(find(self.rows, "RegSetValue")["Path"], r"HKCU\SOFTWARE\RINGFORGETEST\Payload")
        query = find(self.rows, "RegQueryValue", r"HKCU\SOFTWARE\RINGFORGETEST\(Default)")
        self.assertEqual(query["Result"], "BUFFER OVERFLOW")
        self.assertEqual(find(self.rows, "RegDeleteValue")["Path"], r"HKCU\SOFTWARE\RINGFORGETEST\Payload")
        self.assertEqual(find(self.rows, "RegDeleteKey")["Path"], r"HKCU\SOFTWARE\RINGFORGETEST")

    def test_registry_reads_read_as_procmon_writes_them(self):
        opens = [row for row in self.rows if row["Operation"] == "RegOpenKey"]
        self.assertEqual(opens[0]["Path"], r"HKLM\System\CurrentControlSet\Control\FileSystem")
        self.assertEqual((opens[1]["Path"], opens[1]["Result"]),
                         (r"HKLM\SYSTEM\CurrentControlSet\Services\VBoxGuest", "NAME NOT FOUND"))
        self.assertEqual(find(self.rows, "RegQueryValue", r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Start")
                         ["Result"], "SUCCESS")

    def test_network_rows_belong_to_the_pid_in_the_event(self):
        connect = find(self.rows, "TCP Connect")
        self.assertEqual((connect["PID"], connect["Process Name"]), ("100", "analyst.exe"))
        self.assertEqual(connect["Path"], "10.0.0.9:50000 -> 10.0.0.5:443")
        self.assertEqual(connect["Detail"], "Length: 0, mss: 1460")

    def test_image_loads(self):
        load = find(self.rows, "Load Image")
        self.assertEqual((load["PID"], load["Path"]), ("200", r"C:\Windows\System32\cmd.exe"))
        self.assertEqual(load["Detail"], "Image Base: 0x7ff600000000, Image Size: 0x60000")
        self.assertEqual(len([row for row in self.rows if row["Operation"] == "Load Image"]), 2)

    def test_a_process_running_when_the_trace_began_is_named_from_its_first_event(self):
        # The rundown is logged a little after events of the processes it lists.
        t = Trace()
        t.add(ea.REGISTRY_GUID, 11, pid=300, KeyHandle=0, KeyName=r"\Registry\Machine\Software", Status=0)
        t.add(ea.PROCESS_GUID, 3, pid=0xFFFFFFFF, ProcessId=300, ParentId=4, ImageFileName="early.exe")
        rows, converter = t.rows()
        self.assertEqual(rows[0]["Process Name"], "early.exe")
        self.assertEqual(converter.counts.get("process_unnamed", 0), 0)

    def test_a_create_is_logged_under_the_creator(self):
        # With the parent named by PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, the
        # event's own context is the process that called CreateProcess.
        # Procmon's row sits there too; not measured, as no such case ran.
        t = Trace()
        t.add(ea.PROCESS_GUID, 3, pid=0xFFFFFFFF, ProcessId=100, ParentId=4, ImageFileName="spoofer.exe")
        t.add(ea.PROCESS_GUID, 3, pid=0xFFFFFFFF, ProcessId=700, ParentId=4, ImageFileName="explorer.exe")
        t.add(ea.PROCESS_GUID, 1, pid=100, ProcessId=800, ParentId=700, ImageFileName="child.exe",
              CommandLine="child.exe")
        rows, _ = t.rows()
        create = find(rows, "Process Create")
        self.assertEqual((create["PID"], create["Process Name"], create["Path"]), ("100", "spoofer.exe", "child.exe"))
        self.assertEqual(find(rows, "Process Start")["Detail"], "Parent PID: 700, Command line: child.exe")

    def test_a_pid_used_again_names_the_new_process(self):
        # 9868 on 8b3a7a5aaad5: a WerFault that ended, then Windows Terminal,
        # which was written down as a second WerFault.
        t = Trace()
        t.add(ea.PROCESS_GUID, 3, pid=0xFFFFFFFF, ProcessId=100, ParentId=4, ImageFileName="analyst.exe")
        for name in ("first.exe", "second.exe"):
            t.add(ea.PROCESS_GUID, 1, pid=100, ProcessId=200, ParentId=100, ImageFileName=name, CommandLine=name)
            t.add(ea.IMAGE_GUID, 10, pid=200, ProcessId=200, FileName=VOLUME + "\\" + name, ImageBase=1, ImageSize=1)
            t.add(ea.IMAGE_GUID, 10, pid=200, ProcessId=200, FileName=VOLUME + r"\ntdll.dll", ImageBase=2, ImageSize=1)
            t.add(ea.PROCESS_GUID, 2, pid=200, ProcessId=200, ExitStatus=0, ImageFileName=name)
        # And a third that never loaded an image: its own name, not another's.
        t.add(ea.PROCESS_GUID, 1, pid=100, ProcessId=200, ParentId=100, ImageFileName="third.exe", CommandLine="third")
        rows, converter = t.rows()
        self.assertEqual([row["Path"] for row in rows if row["Operation"] == "Process Create"],
                         [r"C:\first.exe", r"C:\second.exe", "third.exe"])
        self.assertEqual(converter.counts["process_create_without_image"], 1)

    def test_everything_was_named(self):
        self.assertEqual(self.converter.counts.get("registry_key_unnamed", 0), 0)
        self.assertEqual(self.converter.counts.get("file_unnamed", 0), 0)
        self.assertTrue(all(row["Process Name"] for row in self.rows))
        self.assertTrue(all(row["Result"] for row in self.rows))

    def test_the_csv_reads_as_procmons(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "etw.csv"
            ea.write_csv(self.rows, path)
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf\"Time of Day\",\"Process Name\",\"PID\""))
            self.assertIn(b"\r\n", raw)
            parsed = procmon_parser.parse_procmon_csv(path)
        self.assertEqual(len(parsed), len(self.rows))
        summary = procmon_parser.summarize_procmon_events(parsed)
        self.assertEqual(summary["process_create"], 1)
        self.assertEqual(summary["file_create"], 3)
        self.assertEqual(summary["registry_set"], 1)
        self.assertEqual(summary["network"], 1)


class FilterTests(unittest.TestCase):
    """Through the config Procmon ran with, the pipeline sees what it always saw."""

    @classmethod
    def setUpClass(cls):
        cls.rules = procmon_config.read_filter_rules(CONFIG)
        operations = procmon_config.included_operations(cls.rules)
        rows, cls.converter = workload().rows(operations)
        cls.rows = [row for row in rows if ea.passes_filter(cls.rules, row)]

    def test_only_included_operations_are_made(self):
        operations = {row["Operation"] for row in self.rows}
        self.assertNotIn("RegCloseKey", operations)
        self.assertLessEqual(operations, set(procmon_config.included_operations(self.rules)))
        self.assertIn("CreateFile", operations)
        self.assertIn("RegOpenKey", operations)

    def test_reads_closes_and_queries_are_skipped_before_decoding(self):
        want = self.converter.want
        self.assertFalse(want(ea.FILEIO_GUID, 67, 3))                 # Read
        self.assertFalse(want(ea.REGISTRY_GUID, 27, 2))               # Close
        self.assertTrue(want(ea.REGISTRY_GUID, ea.KCB_RUNDOWN_END, 2))
        self.assertTrue(want(ea.FILEIO_GUID, ea.FILE_RUNDOWN, 2))

    def test_a_create_is_decoded_for_its_path_when_only_writes_are_wanted(self):
        converter = ea.Converter(paths(), {"WriteFile"})
        self.assertTrue(converter.want(ea.FILEIO_GUID, ea.FILE_CREATE, 3))
        rows, _ = workload().rows({"WriteFile"})
        self.assertEqual({row["Operation"] for row in rows}, {"WriteFile"})
        self.assertEqual(rows[0]["Path"], r"C:\Users\analyst\AppData\Local\Temp\drop.exe")

    def test_the_configs_exclusions_apply(self):
        def row(**changes):
            base = {"Process Name": "sample.exe", "Operation": "CreateFile", "Path": r"C:\x.exe", "Result": "SUCCESS"}
            base.update(changes)
            return base

        self.assertTrue(ea.passes_filter(self.rules, row()))
        self.assertFalse(ea.passes_filter(self.rules, row(**{"Process Name": "Procmon64.exe"})))
        self.assertFalse(ea.passes_filter(self.rules, row(**{"Process Name": "System"})))
        self.assertFalse(ea.passes_filter(self.rules, row(Path=r"C:\pagefile.sys")))
        self.assertFalse(ea.passes_filter(self.rules, row(Path=r"C:\$Recycle.Bin\S-1\x.exe")))
        self.assertFalse(ea.passes_filter(self.rules, row(Operation="ReadFile")))
        self.assertFalse(ea.passes_filter(self.rules, row(Operation="RegCloseKey")))
        self.assertTrue(ea.passes_filter([], row(Operation="ReadFile")))

    def test_the_filter_is_procmons_rule_row_by_row(self):
        """Every config's rules, each row asked of the rule as it is written
        down, and of one `RowFilter` that has answered for the others."""
        def matches(rule, actual):
            expected = str(rule.value).lower()
            return {0: actual == expected, 1: actual != expected, 4: actual.startswith(expected),
                    5: actual.endswith(expected), 6: expected in actual,
                    7: expected not in actual}.get(rule.relation, False)

        def plainly(rules, row):
            including: dict = {}
            for rule in rules:
                column = ea._FILTER_COLUMNS.get(rule.column)
                if column is None:
                    continue
                value = ea.event_class(row["Operation"]) if column == "Event Class" else row.get(column, "")
                if rule.action == 0:
                    if matches(rule, value.lower()):
                        return False
                else:
                    including[column] = including.get(column, False) or matches(rule, value.lower())
            return all(including.values())

        names = ("sample.exe", "Procmon64.exe", "PROCMON64.EXE", "System", "")
        operations = ("CreateFile", "ReadFile", "RegSetValue", "RegCloseKey", "Process Create", "TCP Connect",
                      "Load Image", "Nonsense")
        places = (r"C:\x.exe", r"C:\pagefile.sys", r"C:\$Recycle.Bin\S-1\x.exe", r"HKLM\SOFTWARE\X", "")
        results = ("SUCCESS", "NAME NOT FOUND", "FAST IO DISALLOWED", "")
        answers = set()
        for config in sorted(CONFIG.parent.glob("*.pmc")):
            rules = procmon_config.read_filter_rules(config)
            one = ea.RowFilter(rules)
            for name, operation, place, result in itertools.product(names, operations, places, results):
                row = {"Process Name": name, "Operation": operation, "Path": place, "Result": result}
                expected = plainly(rules, row)
                answers.add(expected)
                self.assertEqual(one.passes(row), expected, (config.name, row))
                self.assertEqual(one.passes(row), expected, "asked again")
        self.assertEqual(answers, {True, False})

    def test_an_include_and_an_exclude_on_one_column(self):
        rule = lambda action, relation, value: type("Rule", (), {          # noqa: E731
            "column": 40071, "action": action, "relation": relation, "value": value})()
        both = [rule(1, 4, "C:\\"), rule(0, 5, ".tmp"), rule(1, 4, "HKLM")]
        for path, passes in ((r"C:\a.exe", True), (r"C:\a.TMP", False), (r"hklm\x", True), (r"D:\a.exe", False)):
            self.assertEqual(ea.passes_filter(both, {"Operation": "CreateFile", "Path": path}), passes, path)


class RowsOneAtATimeTests(unittest.TestCase):
    def test_finished_gives_finishs_rows(self):
        rows, _ = workload().rows()
        _, converter = workload().rows()
        self.assertEqual(list(converter.finished()), rows)

    def spilled(self, trace, spill_rows):
        converter = ea.Converter(paths(), None, spill_rows=spill_rows)
        for event in trace.events:
            if converter.want(event.provider_id, event.opcode, event.version):
                converter.feed(event)
        self.addCleanup(converter.close)
        return converter

    def test_rows_that_went_to_disk_come_back_the_same_and_in_order(self):
        rows, plain = workload().rows()
        for spill_rows in (1, 2, 3, 7):
            converter = self.spilled(workload(), spill_rows)
            self.assertGreater(converter.counts["rows_spilled"], 0)
            self.assertLess(len(converter.rows), len(rows))
            self.assertEqual(converter.finish(), rows, spill_rows)
            counts = dict(converter.counts)
            counts.pop("rows_spilled")
            self.assertEqual(counts, dict(plain.counts))

    def test_a_row_waiting_for_its_result_is_not_sent_without_it(self):
        # The create's completion comes after fifty other rows, and one that
        # never completes holds nothing up.
        t = Trace()
        for irp, name in ((0x1, "slow.exe"), (0x2, "never.exe")):
            t.add(ea.FILEIO_GUID, 64, IrpPtr=irp, FileObject=irp, CreateOptions=(2 << 24), FileAttributes=0,
                  ShareAccess=0, OpenPath=VOLUME + "\\" + name)
        for index in range(50):
            t.add(ea.REGISTRY_GUID, 11, KeyHandle=0, KeyName=rf"\REGISTRY\MACHINE\K{index}", Status=0)
        t.add(ea.FILEIO_GUID, 76, IrpPtr=0x1, NtStatus=0, ExtraInfo=2)
        converter = self.spilled(t, 5)
        rows = converter.finish()
        self.assertGreater(converter.counts["rows_spilled"], 40)
        self.assertEqual([(row["Path"], row["Result"]) for row in rows[:2]],
                         [(r"C:\slow.exe", "SUCCESS"), (r"C:\never.exe", "")])
        self.assertEqual([row["Path"] for row in rows[2:]], [rf"HKLM\K{index}" for index in range(50)])

    def test_a_usual_trace_stays_in_memory_and_close_lets_go(self):
        _, converter = workload().rows()
        self.assertIsNone(converter._spilled)
        self.assertNotIn("rows_spilled", converter.counts)
        converter = self.spilled(workload(), 2)
        held = converter._spilled
        converter.close()
        self.assertTrue(held.closed)
        self.assertEqual(converter.finish(), [])

    def test_translators_do_not_share_their_answers(self):
        path = VOLUME + r"\a.exe"
        self.assertEqual(paths().file(path), r"C:\a.exe")
        self.assertEqual(ea.PathTranslator({VOLUME: "E:"}).file(path), r"E:\a.exe")
        self.assertEqual(paths().registry(rf"\REGISTRY\USER\{SID}\X"), r"HKCU\X")
        self.assertEqual(ea.PathTranslator().registry(rf"\REGISTRY\USER\{SID}\X"), rf"HKU\{SID}\X")


class NameTests(unittest.TestCase):
    def test_a_name_holds_from_when_it_is_made(self):
        names = ea.Names()
        names.add(1, 10, ea.Names.MADE, "first")
        names.add(1, 20, ea.Names.GONE, "first")
        names.add(1, 30, ea.Names.MADE, "second")
        self.assertIsNone(names.name_at(1, 5))
        self.assertEqual(names.name_at(1, 15), "first")
        self.assertEqual(names.name_at(1, 35), "second")
        self.assertIsNone(names.name_at(2, 15))

    def test_an_object_from_before_the_trace_is_named_by_its_going_or_the_rundown(self):
        names = ea.Names()
        names.add(1, 50, ea.Names.GONE, "old")
        names.add(2, 90, ea.Names.END, "still here")
        self.assertEqual(names.name_at(1, 10), "old")
        self.assertEqual(names.name_at(2, 10), "still here")

    def test_entries_may_arrive_out_of_order(self):
        names = ea.Names()
        names.add(1, 40, ea.Names.GONE, "process")
        names.add(1, 0, ea.Names.MADE, "process")
        self.assertEqual(names.name_at(1, 5), "process")

    def test_an_unnamed_key_is_counted_not_dropped(self):
        t = Trace().add(ea.REGISTRY_GUID, 11, KeyHandle=0x999, KeyName="Sub", Status=0)
        rows, converter = t.rows()
        self.assertEqual(converter.counts["registry_key_unnamed"], 1)
        self.assertEqual(rows[0]["Path"], "\\REGISTRY\\<key 0x999>\\Sub")


class PathTests(unittest.TestCase):
    def test_files(self):
        p = paths()
        self.assertEqual(p.file(VOLUME + r"\Windows\System32\ntdll.dll"), r"C:\Windows\System32\ntdll.dll")
        self.assertEqual(p.file(VOLUME + "\\Users\\x\\"), r"C:\Users\x")
        self.assertEqual(p.file(VOLUME + "\\"), "C:\\")
        self.assertEqual(p.file(VOLUME), "C:")
        self.assertEqual(p.file(r"\Device\HarddiskVolume10\data\a.txt"), r"G:\data\a.txt")
        self.assertEqual(p.file(r"\Device\HarddiskVolume31\a"), r"\Device\HarddiskVolume31\a")
        self.assertEqual(p.file(r"\??\C:\Windows\x.exe"), r"C:\Windows\x.exe")
        self.assertEqual(p.file(r"\Device\Mup\server\share\f.exe"), r"\\server\share\f.exe")
        self.assertEqual(p.file(r"\Device\NamedPipe\pipe"), r"\Device\NamedPipe\pipe")

    def test_registry_roots(self):
        p = paths()
        self.assertEqual(p.registry(r"\REGISTRY\MACHINE\SOFTWARE\Microsoft"), r"HKLM\SOFTWARE\Microsoft")
        self.assertEqual(p.registry(r"\REGISTRY\MACHINE\SOFTWARE\Classes\CLSID"), r"HKCR\CLSID")
        self.assertEqual(p.registry(fr"\REGISTRY\USER\{SID}\Software\Run"), r"HKCU\Software\Run")
        self.assertEqual(p.registry(fr"\REGISTRY\USER\{SID}_Classes\CLSID"), r"HKCU\Software\Classes\CLSID")
        self.assertEqual(p.registry(r"\REGISTRY\USER\S-1-5-18_Classes"), r"HKU\S-1-5-18_Classes")
        self.assertEqual(p.registry(r"\REGISTRY\USER\.DEFAULT\Software"), r"HKU\.DEFAULT\Software")
        self.assertEqual(p.registry(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\X"),
                         r"HKLM\SYSTEM\CurrentControlSet\Services\X")
        self.assertEqual(p.registry(r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Services\X"),
                         r"HKLM\SYSTEM\ControlSet002\Services\X")
        self.assertEqual(p.registry(r"\REGISTRY\MACHINEX\a"), r"\REGISTRY\MACHINEX\a")
        self.assertEqual(p.registry(r"\REGISTRY\WC\Silo0000user_sid\Software"), r"\REGISTRY\WC\Silo0000user_sid\Software")
        self.assertEqual(p.registry(r"\Registry\Machine\System"), r"HKLM\System")

    def test_key_paths_lose_doubled_and_trailing_backslashes(self):
        self.assertEqual(ea.key_path("\\REGISTRY\\MACHINE\\Dnscache\\\\Interface\\"),
                         r"\REGISTRY\MACHINE\Dnscache\Interface")


class FormatTests(unittest.TestCase):
    def filetime(self, moment: datetime.datetime, hundreds: int) -> int:
        return int(moment.timestamp()) * 10_000_000 + ea.FILETIME_UNIX_EPOCH + hundreds

    def test_time_of_day_is_procmons(self):
        day = datetime.datetime(2026, 12, 4)
        self.assertEqual(ea.time_of_day(self.filetime(day.replace(hour=8, minute=7, second=26), 6371091)),
                         "8:07:26.6371091 AM")
        self.assertEqual(ea.time_of_day(self.filetime(day.replace(hour=20, minute=0, second=5), 7)),
                         "8:00:05.0000007 PM")
        self.assertEqual(ea.time_of_day(self.filetime(day.replace(hour=0, minute=5), 0)), "12:05:00.0000000 AM")
        self.assertEqual(ea.time_of_day(self.filetime(day.replace(hour=12), 0)), "12:00:00.0000000 PM")

    def test_results(self):
        self.assertEqual(ea.result_text(0), "SUCCESS")
        self.assertEqual(ea.result_text(0xC0000034), "NAME NOT FOUND")
        self.assertEqual(ea.result_text(-1073741772), "NAME NOT FOUND")      # the same status, signed
        self.assertEqual(ea.result_text(0xC01C0004), "FAST IO DISALLOWED")
        self.assertEqual(ea.result_text(0xC0001234), "0xC0001234")
        self.assertEqual(ea.result_text(None), "")

    def test_addresses_and_ports_are_in_network_order(self):
        self.assertEqual(ea._address(16777343), "127.0.0.1")
        self.assertEqual(ea._port(28255), 24430)
        self.assertEqual(ea._address(socket.inet_pton(socket.AF_INET6, "2606:4700::1").hex()), "2606:4700::1")

    def test_options_and_attributes(self):
        self.assertEqual(ea._flags(0x200020, ea.CREATE_OPTIONS), ["Synchronous IO Non-Alert", "Open Reparse Point"])
        self.assertEqual(ea._flags(0x90, ea.ATTRIBUTES), ["D", "N"])
        self.assertEqual(ea.event_class("RegOpenKey"), "Registry")
        self.assertEqual(ea.event_class("TCP Connect"), "Network")
        self.assertEqual(ea.event_class("Load Image"), "Process")
        self.assertEqual(ea.event_class("WriteFile"), "File System")


if __name__ == "__main__":
    unittest.main()
