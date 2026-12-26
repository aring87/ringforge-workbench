"""Sysmon's events from ETW (etw_sysmon).

The events are built by hand in the shapes the host run of 4 Dec recorded --
the kernel's thread, image and process events and the DNS-Client and
Kernel-Audit-API-Calls ones -- with made-up paths, SIDs and PIDs. That run is
where each expectation was measured: the remote thread came back with its
exact thread id and start address, and the unmapped image was unloaded
before its process's termination, in the context of the process that did it.
"""

from __future__ import annotations

import socket
import struct
import unittest

from dynamic_analysis import etw_activity as ea
from dynamic_analysis import etw_reader
from dynamic_analysis import etw_sysmon as es
from dynamic_analysis.memory_dump import sample_descendant_pids
from dynamic_analysis.sysmon_collector import summarize_sysmon_events

SID = "S-1-5-21-111-222-333-1001"
VOLUME = r"\Device\HarddiskVolume3"
SYSTEM32 = VOLUME + r"\Windows\System32"
SAMPLE = VOLUME + r"\Users\analyst\Desktop\sample.exe"
NO_PID = 0xFFFFFFFF


def paths() -> ea.PathTranslator:
    return ea.PathTranslator({VOLUME: "C:"}, "", 1, classes_root=False)


def ip(text: str) -> int:
    return struct.unpack("<I", socket.inet_aton(text))[0]


class Trace:
    def __init__(self):
        self.kernel, self.providers = [], []
        self.clock = 134408632460000000

    def _event(self, provider, opcode, event_id, pid, tid, fields):
        event = etw_reader.EtwEvent()
        event.provider_id, event.opcode, event.event_id, event.version = provider, opcode, event_id, 0
        event.process_id, event.thread_id = pid, tid
        self.clock += 1000
        event.timestamp = self.clock
        event.fields = fields
        event.provider = event.task = event.opcode_name = event.event_name = ""
        event.complete = True
        return event

    def k(self, provider, opcode, pid=100, tid=1, **fields):
        self.kernel.append(self._event(provider, opcode, 0, pid, tid, fields))
        return self

    def p(self, provider, event_id, pid=100, tid=1, **fields):
        self.providers.append(self._event(provider, 0, event_id, pid, tid, fields))
        return self

    def events(self):
        converter = es.SysmonConverter(paths())
        for event in self.kernel:
            if converter.want_kernel(event.provider_id, event.event_id or event.opcode, event.version):
                converter.feed_kernel(event)
        for event in self.providers:
            if converter.want_providers(event.provider_id, event.event_id or event.opcode, event.version):
                converter.feed_providers(event)
        return converter.finish(), converter


def with_processes() -> Trace:
    """A sample (100) running when the trace began, and lsass (600)."""
    t = Trace()
    t.k(ea.PROCESS_GUID, 3, pid=NO_PID, ProcessId=100, ParentId=4, ImageFileName="sample.exe")
    t.k(ea.IMAGE_GUID, 3, pid=NO_PID, ProcessId=100, FileName=SAMPLE)
    t.k(ea.PROCESS_GUID, 3, pid=NO_PID, ProcessId=600, ParentId=4, ImageFileName="lsass.exe")
    t.k(ea.IMAGE_GUID, 3, pid=NO_PID, ProcessId=600, FileName=SYSTEM32 + r"\lsass.exe")
    return t


def child(t: Trace, pid: int, image: str, name: str, parent: int = 100, first_thread: int = 9000) -> Trace:
    """A process the sample starts: the create, its first thread (made by
    the parent) and its image."""
    t.k(ea.PROCESS_GUID, 1, pid=parent, ProcessId=pid, ParentId=parent, ImageFileName=name,
        CommandLine=f"{name} /marker")
    t.k(es.THREAD_GUID, 1, pid=parent, ProcessId=pid, TThreadId=first_thread, Win32StartAddr=0x7FF600001000)
    t.k(ea.IMAGE_GUID, 10, pid=pid, ProcessId=pid, FileName=image, ImageBase=0x7FF600000000, ImageSize=0x1000)
    return t


def only(events, event_id):
    return [event for event in events if event["event_id"] == event_id]


class InjectionTests(unittest.TestCase):
    def test_a_thread_made_in_another_process_is_a_remote_thread(self):
        t = child(with_processes(), 200, SYSTEM32 + r"\notepad.exe", "notepad.exe")
        # A DLL loaded after the executable is not the process's image.
        t.k(ea.IMAGE_GUID, 10, pid=200, ProcessId=200, FileName=SYSTEM32 + r"\ntdll.dll", ImageBase=1, ImageSize=1)
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=200, TThreadId=2076, Win32StartAddr=0x7FFA9ECE0E50)
        events, converter = t.events()
        threads = only(events, 8)
        self.assertEqual(len(threads), 1, "the child's first thread is its creator's, not an injection")
        data = threads[0]["data"]
        self.assertEqual((data["SourceProcessId"], data["TargetProcessId"]), ("100", "200"))
        self.assertEqual(data["SourceImage"], r"C:\Users\analyst\Desktop\sample.exe")
        self.assertEqual(data["TargetImage"], r"C:\Windows\System32\notepad.exe")
        self.assertEqual((data["NewThreadId"], data["StartAddress"]), ("2076", "0x00007FFA9ECE0E50"))
        self.assertEqual(converter.counts["remote_threads"], 1)

    def test_a_process_running_before_the_trace_has_no_first_thread_to_leave_out(self):
        t = with_processes().k(es.THREAD_GUID, 1, pid=100, ProcessId=600, TThreadId=5, Win32StartAddr=1)
        self.assertEqual(len(only(t.events()[0], 8)), 1)

    def test_threads_of_and_by_the_system_and_its_own_are_not(self):
        t = with_processes()
        t.k(es.THREAD_GUID, 1, pid=4, ProcessId=100, TThreadId=1, Win32StartAddr=1)
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=4, TThreadId=2, Win32StartAddr=1)
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=100, TThreadId=3, Win32StartAddr=1)
        self.assertEqual(only(t.events()[0], 8), [])

    def test_an_image_unloaded_from_a_live_process_is_tampering(self):
        t = child(with_processes(), 300, SYSTEM32 + r"\cmd.exe", "cmd.exe")
        # Unloaded in the hollower's context, before the process terminates.
        t.k(ea.IMAGE_GUID, 2, pid=100, ProcessId=300, FileName=SYSTEM32 + r"\cmd.exe")
        t.k(ea.PROCESS_GUID, 11, pid=100, ProcessId=300)
        t.k(ea.IMAGE_GUID, 2, pid=300, ProcessId=300, FileName=SYSTEM32 + r"\cmd.exe")
        events, converter = t.events()
        tampered = only(events, 25)
        self.assertEqual(len(tampered), 1, "the unload after the termination is an ordinary exit")
        data = tampered[0]["data"]
        self.assertEqual((data["ProcessId"], data["Image"], data["Type"]),
                         ("300", r"C:\Windows\System32\cmd.exe", "Image is replaced"))
        self.assertEqual(data["TamperingProcessId"], "100")
        self.assertEqual(data["TamperingImage"], r"C:\Users\analyst\Desktop\sample.exe")

    def test_a_dll_unloaded_is_not(self):
        t = child(with_processes(), 300, SYSTEM32 + r"\cmd.exe", "cmd.exe")
        t.k(ea.IMAGE_GUID, 2, pid=300, ProcessId=300, FileName=SYSTEM32 + r"\kernel32.dll")
        self.assertEqual(only(t.events()[0], 25), [])

    def hollowed(self, *, parent_context=100, running=0.0, wait=0.01, image=SYSTEM32 + r"\vbc.exe", name="vbc.exe"):
        """A child, `running` seconds before its creator sets a thread's
        context if not 0, and `wait` seconds after the create."""
        t = child(with_processes(), 300, image, name)
        t.k(ea.IMAGE_GUID, 10, pid=300, ProcessId=300, FileName=SYSTEM32 + r"\ntdll.dll", ImageBase=1, ImageSize=1)
        if running:
            t.k(ea.IMAGE_GUID, 10, pid=300, ProcessId=300, FileName=SYSTEM32 + r"\kernel32.dll", ImageBase=2,
                ImageSize=1)
        t.clock += int((running or wait) * 10_000_000)
        t.p(es.AUDIT_GUID, 4, pid=parent_context, tid=7, ReturnCode=0)
        return t

    def test_a_context_set_in_a_child_that_has_not_run_is_tampering(self):
        t = self.hollowed()
        t.p(es.AUDIT_GUID, 4, pid=100, tid=7, ReturnCode=0)            # a second call, the same child
        events, converter = t.events()
        tampered = only(events, 25)
        self.assertEqual(len(tampered), 1)
        data = tampered[0]["data"]
        self.assertEqual((data["ProcessId"], data["Image"], data["Type"], data["TamperingProcessId"]),
                         ("300", r"C:\Windows\System32\vbc.exe", es.CONTEXT_TYPE, "100"))
        self.assertEqual(data["TamperingImage"], r"C:\Users\analyst\Desktop\sample.exe")
        self.assertEqual(converter.counts["contexts_set_in_a_new_child"], 1)
        summary = summarize_sysmon_events(events, descendant_pids={100, 300})
        self.assertEqual([(h["title"], h["severity"]) for h in summary["highlights"]],
                         [("Process tampering / hollowing", "high")])

    def test_a_context_set_once_the_child_runs_is_not(self):
        # .NET sets the contexts of its own threads: an installer that has just
        # started a helper must not read as hollowing it.
        self.assertEqual(only(self.hollowed(running=1.0).events()[0], 25), [])
        # Within the two sessions' slack it cannot be told apart, and counts.
        self.assertEqual(len(only(self.hollowed(running=0.02).events()[0], 25)), 1)

    def test_a_context_set_by_another_process_or_too_late_or_after_the_end_is_not(self):
        self.assertEqual(only(self.hollowed(parent_context=600).events()[0], 25), [])
        self.assertEqual(only(self.hollowed(wait=31).events()[0], 25), [])
        t = child(with_processes(), 300, SYSTEM32 + r"\vbc.exe", "vbc.exe")
        t.k(ea.PROCESS_GUID, 2, pid=300, ProcessId=300, ExitStatus=0, ImageFileName="vbc.exe")
        t.clock += 10_000_000
        t.p(es.AUDIT_GUID, 4, pid=100, tid=7, ReturnCode=0)
        self.assertEqual(only(t.events()[0], 25), [])

    def test_an_image_seen_replaced_is_not_told_twice(self):
        t = child(with_processes(), 300, SYSTEM32 + r"\cmd.exe", "cmd.exe")
        t.k(ea.IMAGE_GUID, 2, pid=100, ProcessId=300, FileName=SYSTEM32 + r"\cmd.exe")
        t.p(es.AUDIT_GUID, 4, pid=100, tid=7, ReturnCode=0)
        self.assertEqual([event["data"]["Type"] for event in only(t.events()[0], 25)], ["Image is replaced"])

    def test_threads_of_the_memory_compression_process_are_windows_own(self):
        t = with_processes()
        t.k(ea.PROCESS_GUID, 3, pid=NO_PID, ProcessId=2300, ParentId=4, ImageFileName="MemCompression")
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=2300, TThreadId=5, Win32StartAddr=1)
        events, converter = t.events()
        self.assertEqual(only(events, 8), [])
        self.assertEqual(converter.counts["compression_threads_left_out"], 1)
        # The name alone is not enough: that would be somewhere to hide.
        t = child(with_processes(), 300, SYSTEM32 + r"\MemCompression", "MemCompression")
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=300, TThreadId=6, Win32StartAddr=1)
        self.assertEqual(len(only(t.events()[0], 8)), 1)

    def test_set_thread_context_is_counted_and_never_highlighted(self):
        t = with_processes().p(es.AUDIT_GUID, 4, pid=100, tid=7, ReturnCode=0)
        t.p(es.AUDIT_GUID, 4, pid=100, tid=7, ReturnCode=5)
        events, _ = t.events()
        calls = only(events, 1001)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["event_name"], "SetThreadContext")
        summary = summarize_sysmon_events(events, descendant_pids={100})
        self.assertEqual(summary["counts"]["SetThreadContext"], 1)
        self.assertEqual(summary["highlights"], [])


class ProviderTests(unittest.TestCase):
    def test_dns_from_the_asking_process(self):
        t = with_processes()
        dns = dict(QueryType=1, QueryOptions=0)
        t.p(es.DNS_GUID, 3008, pid=100, QueryName="example.com", QueryStatus=87, QueryResults="", **dns)
        t.p(es.DNS_GUID, 3008, pid=100, QueryName="example.com", QueryStatus=0, QueryResults="192.0.2.1;", **dns)
        t.p(es.DNS_GUID, 3008, pid=100, QueryName="example.com", QueryStatus=0, QueryResults="192.0.2.1;", **dns)
        t.p(es.DNS_GUID, 3008, pid=100, QueryName="nothing.invalid", QueryStatus=9003, QueryResults="", **dns)
        queries = only(t.events()[0], 22)
        self.assertEqual([(q["data"]["QueryName"], q["data"]["QueryStatus"]) for q in queries],
                         [("example.com", "0"), ("nothing.invalid", "9003")])
        self.assertEqual(queries[0]["data"]["Image"], r"C:\Users\analyst\Desktop\sample.exe")
        self.assertEqual(queries[0]["data"]["ProcessId"], "100")

    def test_only_an_open_of_lsass_becomes_a_process_access(self):
        t = child(with_processes(), 200, SYSTEM32 + r"\notepad.exe", "notepad.exe")
        t.p(es.AUDIT_GUID, 5, pid=100, tid=7, TargetProcessId=600, DesiredAccess=0x1010, ReturnCode=0)
        t.p(es.AUDIT_GUID, 5, pid=100, tid=7, TargetProcessId=200, DesiredAccess=0x1FFFFF, ReturnCode=0)
        t.p(es.AUDIT_GUID, 5, pid=100, tid=7, TargetProcessId=600, DesiredAccess=0x1410, ReturnCode=5)
        events, converter = t.events()
        opens = only(events, 10)
        self.assertEqual(len(opens), 1)
        data = opens[0]["data"]
        self.assertEqual((data["SourceProcessId"], data["SourceThreadId"], data["TargetImage"], data["GrantedAccess"]),
                         ("100", "7", r"C:\Windows\System32\lsass.exe", "0x1010"))
        self.assertEqual(converter.counts["process_opens_left_out"], 1)
        summary = summarize_sysmon_events(events, descendant_pids={100})
        self.assertEqual(summary["high_severity_count"], 1)
        self.assertIn("LSASS", summary["highlights"][0]["title"])

    def test_a_wmi_binding(self):
        t = with_processes().p(es.WMI_GUID, 5861, pid=1500, Namespace="//./root/subscription",
                               ESS="Filter1", CONSUMER="CommandLineEventConsumer=\"evil\"", PossibleCause="")
        binding = only(t.events()[0], 21)[0]["data"]
        self.assertEqual((binding["Consumer"], binding["Filter"]), ('CommandLineEventConsumer="evil"', "Filter1"))
        self.assertEqual(binding["Name"], binding["Consumer"])


class ActivityTests(unittest.TestCase):
    """The kernel events `etw_activity` already reads, re-labelled."""

    @classmethod
    def setUpClass(cls):
        t = child(with_processes(), 200, SYSTEM32 + r"\cmd.exe", "cmd.exe")
        f, r = ea.FILEIO_GUID, ea.REGISTRY_GUID
        t.k(f, 64, pid=100, IrpPtr=1, FileObject=0xA, CreateOptions=(2 << 24) | 0x60, FileAttributes=0x80,
            ShareAccess=3, OpenPath=VOLUME + r"\Users\analyst\AppData\Roaming\drop.exe")
        t.k(f, 76, pid=100, IrpPtr=1, NtStatus=0, ExtraInfo=2)
        t.k(f, 64, pid=100, IrpPtr=2, FileObject=0xB, CreateOptions=(1 << 24) | 0x60, FileAttributes=0x80,
            ShareAccess=3, OpenPath=SYSTEM32 + r"\ntdll.dll")
        t.k(f, 76, pid=100, IrpPtr=2, NtStatus=0, ExtraInfo=1)
        t.k(r, 22, pid=100, KeyHandle=0x600, KeyName=fr"\REGISTRY\USER\{SID}\Software\Run1", Status=0)
        t.k(r, 10, pid=100, KeyHandle=0x500, KeyName=r"Software\Run1", Status=0)
        t.k(r, 14, pid=100, KeyHandle=0x600, KeyName="Updater", Status=0)
        t.k(r, 14, pid=100, KeyHandle=0x600, KeyName="Refused", Status=0xC0000022)        # ACCESS DENIED
        t.k(r, 15, pid=100, KeyHandle=0x600, KeyName="Updater", Status=0)
        t.k(r, 12, pid=100, KeyHandle=0x600, KeyName="", Status=0)
        t.k(r, 11, pid=100, KeyHandle=0x700, KeyName=r"SOFTWARE\Classes\CLSID\{X}", Status=0)
        t.k(ea.TCPIP_GUID, 12, pid=NO_PID, PID=100, size=0, daddr=ip("10.0.0.5"), saddr=ip("10.0.0.9"),
            dport=0xBB01, sport=0x50C3)
        t.k(ea.TCPIP_GUID, 15, pid=NO_PID, PID=100, size=0, daddr=ip("10.0.0.7"), saddr=ip("10.0.0.9"),
            dport=0x901F, sport=0x2B01)
        for _ in range(2):
            t.k(ea.UDPIP_GUID, 10, pid=NO_PID, PID=100, size=40, daddr=ip("10.0.0.53"), saddr=ip("10.0.0.9"),
                dport=0x3500, sport=0x1027)
        t.k(ea.IMAGE_GUID, 10, pid=4, ProcessId=0, FileName=SYSTEM32 + r"\drivers\evil.sys", SignatureLevel=1)
        t.k(ea.PROCESS_GUID, 2, pid=200, ProcessId=200, ExitStatus=0, ImageFileName="cmd.exe")
        t.k(r, 25, pid=NO_PID, KeyHandle=0x500, KeyName=fr"\REGISTRY\USER\{SID}", Status=0)
        t.k(r, 25, pid=NO_PID, KeyHandle=0x700, KeyName=r"\REGISTRY\MACHINE", Status=0)
        cls.events, _ = t.events()

    def test_a_process_create_and_its_exit(self):
        create = only(self.events, 1)[0]["data"]
        self.assertEqual((create["ProcessId"], create["ParentProcessId"]), ("200", "100"))
        self.assertEqual(create["Image"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(create["ParentImage"], r"C:\Users\analyst\Desktop\sample.exe")
        self.assertEqual(create["CommandLine"], "cmd.exe /marker")
        self.assertEqual(only(self.events, 5)[0]["data"]["ProcessId"], "200")

    def test_the_parent_is_the_one_named_not_the_caller(self):
        # PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: the sample (100) creates a
        # child under lsass (600). Sysmon's ParentProcessId is the parent named.
        t = with_processes()
        t.k(ea.PROCESS_GUID, 1, pid=100, ProcessId=700, ParentId=600, ImageFileName="x.exe", CommandLine="x.exe")
        create = only(t.events()[0], 1)[0]
        self.assertEqual(create["data"]["ParentProcessId"], "600")
        self.assertEqual(create["data"]["ParentImage"], r"C:\Windows\System32\lsass.exe")
        self.assertEqual(create["execution_process_id"], "100")

    def test_the_tree_reads_from_them(self):
        self.assertEqual(sample_descendant_pids(self.events, 100, "sample.exe"), {100, 200})

    def test_a_pid_used_again_keeps_both_processes(self):
        # 779401e8c1b4: the payload's PID went to ProcDump 22 s later, whose
        # create took the payload's place, and the payload's lookup read as
        # another process's.
        t = child(with_processes(), 200, SYSTEM32 + r"\stage.exe", "stage.exe")
        child(t, 300, SYSTEM32 + r"\payload.exe", "payload.exe", parent=200)
        t.p(es.DNS_GUID, 3008, pid=300, QueryName="c2.example", QueryStatus=0, QueryResults="192.0.2.1;")
        t.k(ea.PROCESS_GUID, 2, pid=300, ProcessId=300, ExitStatus=0, ImageFileName="payload.exe")
        t.k(ea.PROCESS_GUID, 2, pid=200, ProcessId=200, ExitStatus=0, ImageFileName="stage.exe")
        child(t, 200, SYSTEM32 + r"\tool.exe", "tool.exe", parent=600)
        child(t, 300, SYSTEM32 + r"\procdump64.exe", "procdump64.exe", parent=600)
        events, _ = t.events()
        made = [(e["data"]["ProcessId"], e["data"]["Image"].rsplit("\\", 1)[-1], e["data"]["ParentProcessId"],
                 e["data"]["ParentImage"].rsplit("\\", 1)[-1], e["data"]["ParentCommandLine"])
                for e in only(events, 1)]
        self.assertEqual(made, [("200", "stage.exe", "100", "sample.exe", ""),
                                ("300", "payload.exe", "200", "stage.exe", "stage.exe /marker"),
                                ("200", "tool.exe", "600", "lsass.exe", ""),
                                ("300", "procdump64.exe", "600", "lsass.exe", "")])
        pids = sample_descendant_pids(events, sample_pid=100, sample_name="sample.exe")
        self.assertIn(300, pids)
        self.assertEqual(summarize_sysmon_events(events, descendant_pids=pids)["dns_queries"], ["c2.example"])

    def test_a_file_made_is_a_file_create_and_an_open_is_not(self):
        creates = only(self.events, 11)
        self.assertEqual([c["data"]["TargetFilename"] for c in creates],
                         [r"C:\Users\analyst\AppData\Roaming\drop.exe"])

    def test_registry_writes_in_sysmons_roots(self):
        twelve = [(e["data"]["EventType"], e["data"]["TargetObject"]) for e in only(self.events, 12)]
        self.assertIn(("CreateKey", fr"HKU\{SID}\Software\Run1"), twelve)
        self.assertIn(("DeleteValue", fr"HKU\{SID}\Software\Run1\Updater"), twelve)
        self.assertIn(("DeleteKey", fr"HKU\{SID}\Software\Run1"), twelve)
        self.assertNotIn("CreateKey", [kind for kind, path in twelve if "CLSID" in path],
                         "an open is not a create")
        values = only(self.events, 13)
        self.assertEqual(len(values), 1, "a refused write changed nothing")
        value = values[0]["data"]
        self.assertEqual((value["EventType"], value["TargetObject"], value["Details"]),
                         ("SetValue", fr"HKU\{SID}\Software\Run1\Updater", ""))

    def test_connects_and_the_first_udp_send_per_flow(self):
        connects = only(self.events, 3)
        self.assertEqual([(c["data"]["Protocol"], c["data"]["DestinationIp"], c["data"]["DestinationPort"])
                          for c in connects],
                         [("tcp", "10.0.0.5", "443"), ("tcp", "10.0.0.7", "8080"), ("udp", "10.0.0.53", "53")])
        self.assertEqual([c["data"]["Initiated"] for c in connects], ["true", "false", "true"])
        self.assertEqual(connects[0]["data"]["Image"], r"C:\Users\analyst\Desktop\sample.exe")

    def test_a_driver_load(self):
        driver = only(self.events, 6)[0]["data"]
        self.assertEqual((driver["ImageLoaded"], driver["Signed"]), (r"C:\Windows\System32\drivers\evil.sys", "false"))

    def test_every_event_has_sysmons_shape(self):
        for event in self.events:
            self.assertEqual(set(event) >= {"event_id", "event_name", "timestamp", "process_id",
                                            "execution_process_id", "data", "image", "user"}, True)
            self.assertRegex(event["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$")
            self.assertRegex(event["data"]["UtcTime"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}$")
        self.assertEqual([e["timestamp"] for e in self.events], sorted(e["timestamp"] for e in self.events))


class SummaryTests(unittest.TestCase):
    def test_the_host_runs_shape_reads_as_sysmons_would(self):
        """Remote thread, hollowed child, DNS: two high events, one injection."""
        t = child(with_processes(), 200, SYSTEM32 + r"\notepad.exe", "notepad.exe")
        t.k(es.THREAD_GUID, 1, pid=100, ProcessId=200, TThreadId=2076, Win32StartAddr=0x7FFA9ECE0E50)
        child(t, 300, SYSTEM32 + r"\cmd.exe", "cmd.exe")
        t.k(ea.IMAGE_GUID, 2, pid=100, ProcessId=300, FileName=SYSTEM32 + r"\cmd.exe")
        t.p(es.DNS_GUID, 3008, pid=100, QueryName="example.com", QueryStatus=0, QueryResults="192.0.2.1;",
            QueryType=1, QueryOptions=0)
        events, _ = t.events()
        tree = sample_descendant_pids(events, 100, "sample.exe")
        summary = summarize_sysmon_events(events, descendant_pids=tree)
        self.assertEqual(summary["high_severity_count"], 2)
        self.assertEqual(len(summary["injection_events"]), 1)
        self.assertEqual(summary["dns_queries"], ["example.com"])
        titles = {h["title"] for h in summary["highlights"]}
        self.assertIn("Process injection (CreateRemoteThread)", titles)
        self.assertIn("Process tampering / hollowing", titles)

    def test_times(self):
        filetime = 134408725714844031
        self.assertEqual(es.iso_time(filetime), "2026-12-04T15:42:51.4844031Z")
        self.assertEqual(es.utc_time(filetime), "2026-12-04 15:42:51.484")


if __name__ == "__main__":
    unittest.main()
