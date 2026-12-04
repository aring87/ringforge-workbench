"""The ETW activity backend's kernel trace, and how a run uses it.

The session calls go through a seam the tests replace, so the start, the
stale-session restart and the stop are exercised without Administrator. One
real test checks that an unelevated start fails as it should; one more records
a real trace, only when the suite runs elevated.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from dynamic_analysis import etw_session as es
from dynamic_analysis import orchestrator


class FakeApi:
    """StartTraceW and ControlTraceW, scripted."""

    def __init__(self, starts=(0,), stops=(0,), events_lost=0, enables=None):
        self.starts, self.stops = list(starts), list(stops)
        self.events_lost = events_lost
        self.enables = dict(enables or {})
        self.calls = []

    def enable_provider(self, handle, provider, level, any_keyword):
        self.calls.append(("enable", handle, provider, level, any_keyword))
        return self.enables.get(provider, 0)

    def start_trace(self, name, buffer):
        props = es.EVENT_TRACE_PROPERTIES.from_buffer(buffer)
        self.calls.append(("start", name, props.LogFileMode, props.EnableFlags))
        return self.starts.pop(0), 0xABC

    def control_trace(self, handle, name, buffer, code):
        self.calls.append(("stop", handle, name, code))
        es.EVENT_TRACE_PROPERTIES.from_buffer(buffer).EventsLost = self.events_lost
        return self.stops.pop(0)


class PropertiesTests(unittest.TestCase):
    def test_the_layout_is_the_sdks(self):
        expected = 120 if ctypes.sizeof(ctypes.c_void_p) == 8 else 116
        self.assertEqual(ctypes.sizeof(es.EVENT_TRACE_PROPERTIES), expected)

    def test_a_private_sequential_session_with_the_flags_of_4_dec(self):
        self.assertEqual(es.ACTIVITY_FLAGS, 0x6030207)
        buffer = es.properties(Path("C:/cases/x/procmon/kernel.etl"), es.ACTIVITY_FLAGS)
        props = es.EVENT_TRACE_PROPERTIES.from_buffer(buffer)
        self.assertEqual(props.LogFileMode, es.EVENT_TRACE_FILE_MODE_SEQUENTIAL | es.EVENT_TRACE_SYSTEM_LOGGER_MODE)
        self.assertEqual((props.BufferSize, props.MinimumBuffers, props.MaximumBuffers), (1024, 64, 512))
        self.assertEqual(props.Wnode.BufferSize, len(buffer))
        name = ctypes.wstring_at(ctypes.addressof(buffer) + props.LogFileNameOffset)
        self.assertTrue(name.lower().endswith("kernel.etl"))

    def test_a_path_too_long_for_the_block_is_refused(self):
        with self.assertRaises(es.EtwSessionError):
            es.properties(Path("C:/" + "a" * 1100 + ".etl"))


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.etl = Path(tempfile.mkdtemp()) / "procmon" / "kernel.etl"

    def test_start_and_stop(self):
        api = FakeApi(events_lost=3)
        trace = es.KernelTrace(self.etl, api=api)
        started = trace.start()
        self.assertTrue(started["started"])
        self.assertIsNone(started["stale_session_stopped"])
        self.assertTrue(trace.running)
        self.assertTrue(self.etl.parent.is_dir())
        stopped = trace.stop()
        self.assertEqual(stopped["events_lost"], 3)
        self.assertFalse(trace.running)
        # Stopped by its own handle, not by name.
        self.assertEqual(api.calls[-1], ("stop", 0xABC, None, es.EVENT_TRACE_CONTROL_STOP))
        self.assertEqual(trace.stop()["stopped"], False)       # twice is harmless
        self.assertEqual(len(api.calls), 2)

    def test_a_session_left_by_a_dead_run_is_stopped_and_replaced(self):
        api = FakeApi(starts=(es.ERROR_ALREADY_EXISTS, 0), stops=(0,))
        started = es.KernelTrace(self.etl, api=api).start()
        self.assertEqual([c[0] for c in api.calls], ["start", "stop", "start"])
        self.assertEqual(api.calls[1][2], es.SESSION_NAME)
        self.assertTrue(started["stale_session_stopped"]["stopped"])

    def test_access_denied_says_administrator(self):
        with self.assertRaises(es.EtwSessionError) as caught:
            es.KernelTrace(self.etl, api=FakeApi(starts=(es.ERROR_ACCESS_DENIED,))).start()
        self.assertIn("Administrator", str(caught.exception))

    def test_a_bad_handle_falls_back_to_the_name(self):
        api = FakeApi(stops=(es.ERROR_INVALID_PARAMETER, 0))
        trace = es.KernelTrace(self.etl, api=api)
        trace.start()
        self.assertTrue(trace.stop()["stopped"])
        self.assertEqual(api.calls[-1][2], es.SESSION_NAME)

    def test_a_failed_stop_raises_and_is_not_retried(self):
        api = FakeApi(stops=(es.ERROR_WMI_INSTANCE_NOT_FOUND,))
        trace = es.KernelTrace(self.etl, api=api)
        trace.start()
        with self.assertRaises(es.EtwSessionError):
            trace.stop()
        self.assertFalse(trace.running)

    def test_status(self):
        if os.name != "nt":
            self.assertFalse(es.kernel_trace_status()["available"])
            return
        self.assertFalse(es.kernel_trace_status(admin=False)["available"])
        self.assertIn("Administrator", es.kernel_trace_status(admin=False)["note"])
        self.assertTrue(es.kernel_trace_status(admin=True)["available"])


class ProviderTraceTests(unittest.TestCase):
    """The Sysmon stand-in's second session: manifest providers, not the kernel."""

    def setUp(self):
        self.etl = Path(tempfile.mkdtemp()) / "sysmon" / "providers.etl"

    def test_a_plain_session_with_each_provider_enabled(self):
        api = FakeApi()
        started = es.ProviderTrace(self.etl, api=api).start()
        start = api.calls[0]
        self.assertEqual(start[1], es.PROVIDER_SESSION_NAME)
        self.assertEqual(start[2], es.EVENT_TRACE_FILE_MODE_SEQUENTIAL)            # no system-logger bit
        self.assertEqual(start[3], 0)                                               # no kernel flags
        enabled = [call for call in api.calls if call[0] == "enable"]
        self.assertEqual({call[2] for call in enabled}, {guid for guid, _ in es.SYSMON_PROVIDERS.values()})
        audit = next(call for call in enabled if call[2] == es.SYSMON_PROVIDERS[
            "Microsoft-Windows-Kernel-Audit-API-Calls"][0])
        self.assertEqual((audit[3], audit[4]), (es.TRACE_LEVEL_VERBOSE, 0))
        self.assertEqual(set(started["providers"].values()), {"enabled"})

    def test_a_provider_that_will_not_enable_costs_only_itself(self):
        dns = es.SYSMON_PROVIDERS["Microsoft-Windows-DNS-Client"][0]
        started = es.ProviderTrace(self.etl, api=FakeApi(enables={dns: es.ERROR_ACCESS_DENIED})).start()
        self.assertIn("access denied", started["providers"]["Microsoft-Windows-DNS-Client"])
        self.assertEqual(started["providers"]["Microsoft-Windows-WMI-Activity"], "enabled")

    def test_no_provider_at_all_stops_the_session_and_says_so(self):
        api = FakeApi(enables={guid: es.ERROR_ACCESS_DENIED for guid, _ in es.SYSMON_PROVIDERS.values()})
        trace = es.ProviderTrace(self.etl, api=api)
        with self.assertRaises(es.EtwSessionError) as caught:
            trace.start()
        self.assertIn("no provider", str(caught.exception))
        self.assertFalse(trace.running)
        self.assertEqual(api.calls[-1][0], "stop")

    def test_kernel_registry_is_left_out_for_its_empty_data(self):
        self.assertNotIn("Microsoft-Windows-Kernel-Registry", es.SYSMON_PROVIDERS)


class RunTests(unittest.TestCase):
    """The orchestrator's three steps for the ETW backend."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.lines = []

    def test_a_trace_that_will_not_start_is_a_gap_not_a_dead_run(self):
        result = {}
        factory = lambda path: es.KernelTrace(path, api=FakeApi(starts=(es.ERROR_ACCESS_DENIED,)))
        trace = orchestrator.start_kernel_trace(self.folder / "kernel.etl", result, self.lines.append, factory)
        self.assertIsNone(trace)
        self.assertFalse(result["start"]["started"])
        self.assertTrue(any("continuing without it" in line for line in self.lines))

    def test_start_then_stop_records_both(self):
        result = {}
        factory = lambda path: es.KernelTrace(path, api=FakeApi(starts=(es.ERROR_ALREADY_EXISTS, 0), stops=(0, 0),
                                                                events_lost=2))
        trace = orchestrator.start_kernel_trace(self.folder / "kernel.etl", result, self.lines.append, factory)
        self.assertTrue(result["start"]["started"])
        self.assertTrue(any("earlier run" in line for line in self.lines))
        orchestrator.stop_kernel_trace(trace, result, self.lines.append)
        self.assertEqual(result["stop"]["events_lost"], 2)
        self.assertTrue(any("lost 2 event" in line for line in self.lines))
        orchestrator.stop_kernel_trace(trace, result, self.lines.append)     # the teardown may run it again

    def test_a_stop_that_fails_is_recorded_not_raised(self):
        result = {}
        trace = es.KernelTrace(self.folder / "kernel.etl", api=FakeApi(stops=(es.ERROR_WMI_INSTANCE_NOT_FOUND,)))
        trace.start()
        orchestrator.stop_kernel_trace(trace, result, self.lines.append)
        self.assertFalse(result["stop"]["stopped"])

    def test_the_conversion_writes_the_csv_procmon_would_have(self):
        result = {}
        csv_path = self.folder / "export.csv"
        with mock.patch.object(orchestrator.etw_activity, "etl_to_procmon_csv",
                               return_value={"events": 10, "rows_kept": 4}) as convert:
            self.assertTrue(orchestrator.convert_kernel_trace(self.folder / "kernel.etl", csv_path, "cfg.pmc",
                                                              result, self.lines.append))
        convert.assert_called_once_with(self.folder / "kernel.etl", csv_path, "cfg.pmc")
        self.assertEqual(result["conversion"]["rows_kept"], 4)

    def test_a_conversion_that_fails_drops_the_activity_not_the_run(self):
        result = {}
        with mock.patch.object(orchestrator.etw_activity, "etl_to_procmon_csv", side_effect=MemoryError("big")):
            self.assertFalse(orchestrator.convert_kernel_trace(self.folder / "k.etl", self.folder / "e.csv", None,
                                                               result, self.lines.append))
        self.assertEqual(result["conversion"]["error"], "MemoryError: big")

    def test_capture_quality_names_the_recorder(self):
        quality = orchestrator._build_capture_quality(
            procmon_enabled=True, procmon_started=False, sample_launch_attempted=True, exit_code=0,
            procmon_summary={}, activity_label="kernel trace")
        details = [check["detail"] for check in quality["checks"]]
        self.assertIn("The kernel trace did not start.", details)
        self.assertIn("No kernel trace events were parsed.", details)
        names = [check["name"] for check in quality["checks"]]
        self.assertIn("procmon_started", names)
        default = orchestrator._build_capture_quality(
            procmon_enabled=True, procmon_started=True, sample_launch_attempted=True, exit_code=0,
            procmon_summary={"file_create": 3})
        self.assertIn("Procmon capture started.", [check["detail"] for check in default["checks"]])
        self.assertIn("Parsed 3 Procmon events.", [check["detail"] for check in default["checks"]])

    def test_an_unknown_backend_is_refused_before_anything_starts(self):
        # The run points its status log into the case folder before the check.
        self.addCleanup(orchestrator._reset_emit_clock)
        with self.assertRaises(ValueError) as caught:
            orchestrator.run_dynamic_analysis({"sample_path": str(self.folder / "s.exe"),
                                               "case_dir": str(self.folder), "activity_backend": "etv"})
        self.assertIn("activity_backend", str(caught.exception))


class SysmonBackendTests(unittest.TestCase):
    """`dynamic_sysmon_backend`: who records the events read as Sysmon's."""

    def test_which_recorders_run_for_every_setting(self):
        expected = {
            # (procmon on, activity, sysmon on, sysmon backend): procmon, kernel, provider, sysmon
            (True, "procmon", True, "sysmon"): (True, False, False, True),
            (True, "etw", True, "sysmon"): (False, True, False, True),
            # The case the teardown once got wrong: a kernel trace for Sysmon
            # beside Procmon, which must still be stopped and exported.
            (True, "procmon", True, "etw"): (True, True, True, False),
            (True, "etw", True, "etw"): (False, True, True, False),
            (False, "etw", True, "sysmon"): (False, False, False, True),
            (False, "procmon", True, "etw"): (False, True, True, False),
            (True, "etw", False, "etw"): (False, True, False, False),
            (False, "etw", False, "etw"): (False, False, False, False),
        }
        for (procmon, activity, sysmon, backend), wanted in expected.items():
            got = orchestrator.recorders_for(procmon, activity, sysmon, backend)
            self.assertEqual((got["procmon"], got["kernel_trace"], got["provider_trace"], got["sysmon"]), wanted,
                             (procmon, activity, sysmon, backend))

    def test_the_provider_trace_starts_and_stops_by_its_own_name(self):
        lines, result = [], {}
        factory = lambda path: es.ProviderTrace(path, api=FakeApi())
        trace = orchestrator.start_kernel_trace(Path(tempfile.mkdtemp()) / "providers.etl", result, lines.append,
                                                factory)
        self.assertIn("Starting the provider trace (ETW)...", lines)
        self.assertEqual(set(result["start"]["providers"].values()), {"enabled"})
        orchestrator.stop_kernel_trace(trace, result, lines.append)
        self.assertIn("Stopping the provider trace...", lines)

    def test_a_provider_trace_that_will_not_start_says_which(self):
        lines, result = [], {}
        factory = lambda path: es.ProviderTrace(path, api=FakeApi(starts=(es.ERROR_ACCESS_DENIED,)))
        self.assertIsNone(orchestrator.start_kernel_trace(Path(tempfile.mkdtemp()) / "p.etl", result,
                                                          lines.append, factory))
        self.assertTrue(any(line.startswith("The provider trace did not start") for line in lines))

    def test_the_conversion_is_shaped_like_sysmons_collection(self):
        result = {}
        events = [{"event_id": 1, "data": {"ProcessId": "5"}}]
        with mock.patch.object(orchestrator.etw_sysmon, "convert", return_value=(events, {"events": {"x": 1}})) as c:
            got, status = orchestrator.convert_sysmon_traces(Path("k.etl"), Path("p.etl"), result)
        c.assert_called_once_with(Path("k.etl"), Path("p.etl"))
        self.assertEqual(got, events)
        self.assertEqual((status["success"], status["backend"]), (True, "etw"))
        self.assertNotIn("diagnosis", status)
        self.assertEqual(result["conversion"], {"events": {"x": 1}})
        with mock.patch.object(orchestrator.etw_sysmon, "convert", return_value=([], {})):
            _, status = orchestrator.convert_sysmon_traces(Path("k.etl"), None, {})
        self.assertIn("provider trace did not run", status["diagnosis"])

    def test_run_config_defaults_to_sysmon_and_takes_etw(self):
        from dynamic_analysis.run_config import build_config
        self.assertEqual(build_config(Path("s.exe"), Path("c"), {})["sysmon_backend"], "sysmon")
        chosen = build_config(Path("s.exe"), Path("c"), {"dynamic_sysmon_backend": "etw"})
        self.assertEqual(chosen["sysmon_backend"], "etw")

    def test_an_unknown_sysmon_backend_is_refused_before_anything_starts(self):
        self.addCleanup(orchestrator._reset_emit_clock)
        folder = Path(tempfile.mkdtemp())
        with self.assertRaises(ValueError) as caught:
            orchestrator.run_dynamic_analysis({"sample_path": str(folder / "s.exe"), "case_dir": str(folder),
                                               "sysmon_backend": "etv"})
        self.assertIn("sysmon_backend", str(caught.exception))


class ShadowTests(unittest.TestCase):
    """ETW beside Procmon and Sysmon, for measuring the switch run by run."""

    def recorders(self, *args):
        got = orchestrator.recorders_for(*args)
        return {name for name, on in got.items() if on}

    def test_which_recorders_a_shadow_adds(self):
        self.assertEqual(self.recorders(True, "procmon", True, "sysmon", "etw", ""),
                         {"procmon", "kernel_trace", "sysmon", "activity_shadow"})
        self.assertEqual(self.recorders(True, "procmon", True, "sysmon", "", "etw"),
                         {"procmon", "kernel_trace", "provider_trace", "sysmon", "sysmon_shadow"})
        self.assertEqual(self.recorders(True, "procmon", True, "sysmon", "etw", "etw"),
                         {"procmon", "kernel_trace", "provider_trace", "sysmon", "activity_shadow", "sysmon_shadow"})

    def test_a_shadow_of_the_primary_or_of_a_switched_off_tool_is_none(self):
        self.assertEqual(self.recorders(True, "etw", True, "etw", "etw", "etw"),
                         {"kernel_trace", "provider_trace"})
        self.assertEqual(self.recorders(False, "procmon", False, "sysmon", "etw", "etw"), set())

    def test_the_settings_take_only_etw(self):
        self.assertEqual(orchestrator._shadow_backend({}, "activity_shadow_backend"), "")
        self.assertEqual(orchestrator._shadow_backend({"x": "ETW"}, "x"), "etw")
        with self.assertRaises(ValueError):
            orchestrator._shadow_backend({"x": "procmon"}, "x")
        from dynamic_analysis.run_config import build_config
        config = build_config(Path("s.exe"), Path("c"), {"dynamic_sysmon_shadow_backend": "etw"})
        self.assertEqual((config["activity_shadow_backend"], config["sysmon_shadow_backend"]), ("", "etw"))

    def test_the_activity_shadow_is_read_like_procmons(self):
        from dynamic_analysis import etw_activity
        folder = Path(tempfile.mkdtemp())
        rows = [
            {"Time of Day": "8:00:00.0000001 AM", "Process Name": "sample.exe", "PID": "100",
             "Operation": "Process Create", "Path": r"C:\Users\a\AppData\Roaming\x.exe", "Result": "SUCCESS",
             "Detail": "PID: 200, Command line: x.exe"},
            {"Time of Day": "8:00:00.0000002 AM", "Process Name": "x.exe", "PID": "200",
             "Operation": "CreateFile", "Path": r"C:\Users\a\AppData\Roaming\drop.exe", "Result": "SUCCESS",
             "Detail": "Disposition: Create, Options: , Attributes: N, ShareMode: None, OpenResult: Created"},
        ]

        def convert(etl, csv_path, config):
            etw_activity.write_csv(rows, csv_path)
            return {"events": 2, "rows_kept": 2}

        with mock.patch.object(orchestrator.etw_activity, "etl_to_procmon_csv", side_effect=convert):
            result = orchestrator.measure_activity_shadow(folder / "kernel.etl", folder / "export.etw.csv", None,
                                                          sample_pid=100, sample_name="sample.exe", out_dir=folder)
        self.assertNotIn("error", result)
        self.assertEqual(result["categories"]["process_create"], 1)
        self.assertEqual(result["interesting"]["file_create"], 1)
        self.assertIn(200, result["descendant_pids"])
        self.assertIn("drop.exe", result["dropped_candidates"])
        for kept in ("interesting_events.etw.json", "dynamic_findings.etw.json", "dropped_files.etw.json"):
            self.assertTrue((folder / kept).is_file(), kept)

    def test_a_shadow_that_fails_records_it_and_never_raises(self):
        folder = Path(tempfile.mkdtemp())
        with mock.patch.object(orchestrator.etw_activity, "etl_to_procmon_csv", side_effect=MemoryError("big")):
            result = orchestrator.measure_activity_shadow(folder / "k.etl", folder / "e.csv", None, sample_pid=None,
                                                          sample_name="s.exe", out_dir=folder)
        self.assertEqual(result["error"], "MemoryError: big")
        with mock.patch.object(orchestrator.etw_sysmon, "convert", side_effect=OSError("gone")):
            result = orchestrator.measure_sysmon_shadow(folder / "k.etl", None, sample_pid=None,
                                                        sample_name="s.exe", out_dir=folder)
        self.assertEqual(result["error"], "OSError: gone")

    def test_the_sysmon_shadow_is_summarised_like_sysmons(self):
        folder = Path(tempfile.mkdtemp())
        events = [
            {"event_id": 1, "event_name": "ProcessCreate", "timestamp": "2026-12-04T15:00:00.0000001Z",
             "process_id": "200", "execution_process_id": "100", "image": r"C:\x.exe", "user": "",
             "data": {"ProcessId": "200", "ParentProcessId": "100", "Image": r"C:\x.exe",
                      "ParentImage": r"C:\sample.exe", "CommandLine": "x.exe"}},
            {"event_id": 8, "event_name": "CreateRemoteThread", "timestamp": "2026-12-04T15:00:01.0000001Z",
             "process_id": "", "execution_process_id": "100", "image": "", "user": "",
             "data": {"SourceProcessId": "100", "SourceImage": r"C:\sample.exe", "TargetProcessId": "300",
                      "TargetImage": r"C:\Windows\explorer.exe"}},
        ]
        with mock.patch.object(orchestrator.etw_sysmon, "convert", return_value=(events, {"events": {}})):
            result = orchestrator.measure_sysmon_shadow(folder / "k.etl", folder / "p.etl", sample_pid=100,
                                                        sample_name="sample.exe", out_dir=folder)
        self.assertEqual((result["high_severity_count"], result["injection_events"]), (1, 1))
        self.assertEqual(result["highlights"][0][2], "Process injection (CreateRemoteThread)")
        self.assertTrue(result["provider_trace"])
        self.assertTrue((folder / "sysmon_events.etw.json").is_file())
        self.assertTrue((folder / "sysmon_summary.etw.json").is_file())

    def test_an_unknown_shadow_is_refused_before_anything_starts(self):
        self.addCleanup(orchestrator._reset_emit_clock)
        folder = Path(tempfile.mkdtemp())
        with self.assertRaises(ValueError) as caught:
            orchestrator.run_dynamic_analysis({"sample_path": str(folder / "s.exe"), "case_dir": str(folder),
                                               "sysmon_shadow_backend": "sysmon"})
        self.assertIn("sysmon_shadow_backend", str(caught.exception))


class NetworkShadowTests(unittest.TestCase):
    """pktmon beside dumpcap, and the other parser on the same capture."""

    def capture(self):
        from dynamic_analysis.tests import test_pcap_native as p
        frames = [p._eth(p._ipv4("10.0.0.9", "10.0.0.53", 17, p._udp(50000, 53, p._dns_query("shadow.example"))))]
        return Path(p._write(p._pcapng(frames)))

    def test_the_parser_shadow_reads_the_primary_capture(self):
        folder = Path(tempfile.mkdtemp())
        result = orchestrator.measure_network_shadow(self.capture(), "tshark", "native", None, {}, folder)
        self.assertNotIn("capture", result)
        parser = result["parser"]
        self.assertEqual(parser["parser"], "native")
        self.assertTrue(parser["parsed"])
        self.assertEqual(parser["dns_queries"], ["shadow.example"])
        self.assertIn("ioc_counts", parser)
        saved = json.loads((folder / "network_summary.native.json").read_text(encoding="utf-8"))
        self.assertIn("iocs", saved, "the swap rescored on the host needs the IOCs the score reads")

    def test_the_capture_shadow_is_read_with_the_primary_parser(self):
        folder = Path(tempfile.mkdtemp())
        result = orchestrator.measure_network_shadow(Path("unused.pcapng"), "native", "", self.capture(), {},
                                                     folder)
        self.assertEqual(result["capture"]["parser"], "native")
        self.assertEqual(result["capture"]["dns_queries"], ["shadow.example"])
        self.assertTrue((folder / "network_summary.pktmon.json").is_file())

    def test_a_missing_capture_is_recorded_not_raised(self):
        folder = Path(tempfile.mkdtemp())
        result = orchestrator.measure_network_shadow(folder / "none.pcapng", "tshark", "native",
                                                     folder / "none.pktmon.pcapng", {}, folder)
        self.assertIn("no capture file", result["parser"]["error"])
        self.assertIn("no capture file", result["capture"]["error"])

    def test_the_settings(self):
        from dynamic_analysis.run_config import build_config
        config = build_config(Path("s.exe"), Path("c"), {})
        self.assertEqual((config["capture_shadow_backend"], config["pcap_shadow_parser"]), ("", ""))
        self.addCleanup(orchestrator._reset_emit_clock)
        folder = Path(tempfile.mkdtemp())
        for key, value in (("capture_shadow_backend", "dumpcap"), ("pcap_shadow_parser", "wireshark")):
            with self.assertRaises(ValueError) as caught:
                orchestrator.run_dynamic_analysis({"sample_path": str(folder / "s.exe"), "case_dir": str(folder),
                                                   key: value})
            self.assertIn(key, str(caught.exception))


class SettingTests(unittest.TestCase):
    def test_run_config_defaults_to_procmon_and_takes_etw(self):
        from dynamic_analysis.run_config import build_config
        self.assertEqual(build_config(Path("s.exe"), Path("c"), {})["activity_backend"], "procmon")
        chosen = build_config(Path("s.exe"), Path("c"), {"dynamic_activity_backend": "etw"})
        self.assertEqual(chosen["activity_backend"], "etw")

    def test_the_preflight_does_not_ask_for_procmon_when_etw_records(self):
        from dynamic_analysis.preflight import run_preflight
        folder = Path(tempfile.mkdtemp())
        sample = folder / "s.exe"
        sample.write_bytes(b"MZ")
        common = dict(sample=sample, case_home=folder, dynamic_output=folder, procmon_enabled=True,
                      procmon_path=folder / "missing" / "Procmon64.exe", project_root=folder,
                      describe=lambda path: {"captures_registry_reads": True}, admin=False)
        procmon = run_preflight(**common)
        etw = run_preflight(**common, activity_backend="etw")
        self.assertTrue(any("Procmon is enabled" in issue for issue in procmon.issues))
        self.assertFalse(any("Procmon" in issue for issue in etw.issues))
        self.assertTrue(any("The kernel trace" in warning for warning in etw.warnings))


def _elevated() -> bool:
    return os.name == "nt" and es.kernel_trace_status()["available"]


@unittest.skipUnless(os.name == "nt", "a kernel trace is a Windows thing")
class RealSessionTests(unittest.TestCase):
    @unittest.skipIf(_elevated(), "elevated: the start would succeed")
    def test_unelevated_the_start_is_refused_cleanly(self):
        trace = es.KernelTrace(Path(tempfile.mkdtemp()) / "kernel.etl", name="RingForge test " + uuid.uuid4().hex[:8])
        with self.assertRaises(es.EtwSessionError) as caught:
            trace.start()
        self.assertIn("Administrator", str(caught.exception))
        self.assertFalse(trace.running)

    @unittest.skipUnless(_elevated(), "needs Administrator, as the run does")
    def test_elevated_a_real_trace_reads_back_as_procmons_rows(self):
        import winreg
        from dynamic_analysis import etw_activity

        folder = Path(tempfile.mkdtemp())
        # The trace holds a moment of the whole machine's activity: not kept.
        self.addCleanup(shutil.rmtree, folder, True)
        trace = es.KernelTrace(folder / "kernel.etl", name="RingForge test " + uuid.uuid4().hex[:8])
        trace.start()
        try:
            drop = folder / "etw-session-drop.exe"
            drop.write_bytes(b"MZ" + b"\0" * 4094)
            key = r"Software\RingForgeEtwSessionTest"
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
                winreg.SetValueEx(handle, "Payload", 0, winreg.REG_SZ, "x")
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
        finally:
            stopped = trace.stop()
        self.assertEqual(stopped["events_lost"], 0)
        rows, stats = etw_activity.convert(folder / "kernel.etl")
        mine = [row for row in rows if row["PID"] == str(os.getpid())]
        creates = [row for row in mine if row["Operation"] == "CreateFile"
                   and row["Path"].lower() == str(drop).lower()]
        self.assertTrue(any("Disposition: OverwriteIf," in row["Detail"] or "Disposition: Create," in row["Detail"]
                            for row in creates), creates)
        self.assertTrue(any(row["Operation"] == "WriteFile" and row["Path"].lower() == str(drop).lower()
                            for row in mine))
        self.assertTrue(any(row["Operation"] == "RegSetValue"
                            and row["Path"].lower() == r"hkcu\software\ringforgeetwsessiontest\payload"
                            for row in mine), [r["Path"] for r in mine if r["Operation"].startswith("Reg")][:20])

    @unittest.skipUnless(_elevated(), "needs Administrator, as the run does")
    def test_elevated_both_traces_read_back_as_sysmons_events(self):
        import socket
        import subprocess
        import sys
        from dynamic_analysis import etw_sysmon

        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        tag = uuid.uuid4().hex[:8]
        kernel = es.KernelTrace(folder / "kernel.etl", name="RingForge test kernel " + tag)
        providers = es.ProviderTrace(folder / "providers.etl", name="RingForge test providers " + tag)
        kernel.start()
        try:
            providers.start()
            try:
                child = subprocess.run([sys.executable, "-c", "pass"], capture_output=True)
                self.assertEqual(child.returncode, 0)
                try:
                    socket.getaddrinfo("localhost-ringforge-" + tag + ".invalid", 80)
                except socket.gaierror:
                    pass
            finally:
                providers.stop()
        finally:
            kernel.stop()
        events, stats = etw_sysmon.convert(folder / "kernel.etl", folder / "providers.etl")
        me = str(os.getpid())
        creates = [e for e in events if e["event_id"] == 1 and e["data"]["ParentProcessId"] == me]
        self.assertTrue(creates, stats)
        self.assertTrue(creates[0]["data"]["Image"].lower().endswith("python.exe"))
        queries = [e for e in events if e["event_id"] == 22 and e["data"]["ProcessId"] == me]
        self.assertTrue(any(tag in q["data"]["QueryName"] for q in queries), [q["data"] for q in queries])


if __name__ == "__main__":
    unittest.main()
