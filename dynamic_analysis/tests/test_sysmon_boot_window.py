"""The boot window: reading a stage no collector was started for.

A payload behind an `ONLOGON` task runs before the pipeline exists. The Procmon
answer to that has to be armed ahead of a boot and then win a race it lost by
3m51s on 31 Aug. Sysmon has no such problem -- its driver is boot-start -- so
the events were always there and the work is reading them correctly.

Three things can go wrong quietly, and each has a test here:

- **The window can start too late.** `GetTickCount64` excludes time spent
  suspended, so a guest restored from a saved state reports an uptime shorter
  than the wall clock and places the boot *after* the payload started. The
  earlier of the two sources wins for that reason.
- **The read can be truncated from the wrong end.** `wevtutil` is queried
  newest-first, so a capped result drops the *oldest* events -- the boot, the
  logon, the payload's first seconds. A round number of events is the only
  visible symptom, which is no symptom at all.
- **Nothing can be attributed.** A logon-triggered payload has no launched PID.
  Without lineage the summary is the machine's whole boot, and an ordinary boot
  is not quiet.
- **The window can be labelled `since-boot` and not cover the boot.** Measured
  on the guest 01 Sep: boot 14:25:07, first event 14:27:58. Sysmon's driver is
  boot-start, but its service was still starting for the first 171 seconds, and
  a payload beginning inside that hole would be missed with nothing in the
  output to say so. The payload started at 292s and was caught by a margin that
  came from a slow boot rather than from coverage.
- **The counts can be the machine's while the reader takes them for the
  payload's.** The same read reported `ProcessCreate=351, RegistrySetValue=171`
  for a payload that made exactly one process create. Both numbers were correct
  and neither was about the sample.
"""

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_analysis import sysmon_collector
from dynamic_analysis.sysmon_collector import (
    BOOT_TIME_TOLERANCE_SECONDS,
    collect_since_boot,
    descendants_from_sysmon,
    payload_activity,
    payload_appearance,
    recording_coverage,
    resolve_boot_time,
)


BOOT = datetime(2026, 8, 31, 21, 30, 0, tzinfo=timezone.utc)
BOOT_UTC = "2026-08-31T21:30:00.000Z"


def _create(pid, image, parent_pid, at_second):
    """A Sysmon ProcessCreate in the shape `_event_to_dict` produces."""
    stamp = (BOOT + timedelta(seconds=at_second)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    data = {
        "ProcessId": str(pid),
        "ParentProcessId": str(parent_pid),
        "Image": image,
        "ParentImage": "C:\\Windows\\System32\\svchost.exe",
    }
    return {
        "event_id": 1,
        "event_name": "ProcessCreate",
        "timestamp": stamp,
        "process_id": str(pid),
        "execution_process_id": "",
        "data_values": [],
        "image": image,
        "data": data,
    }


PAYLOAD = "C:\\Users\\analyst\\AppData\\Roaming\\PlatformRuntime\\PlatformRuntime.exe"


class ResolveBootTime(unittest.TestCase):
    def test_earlier_source_wins(self):
        """A late window is the failure that costs the finding, so it cannot happen.

        Too early collects background that lineage then attributes away. Too
        late removes the payload's first seconds and reports the rest as the
        whole story.
        """
        ticks = BOOT + timedelta(seconds=400)  # suspended time, unaccounted
        result = resolve_boot_time(ticks=ticks, cim=BOOT)

        self.assertEqual(result["since_utc"], BOOT_UTC)
        self.assertEqual(result["source"], "cim")

    def test_disagreement_beyond_tolerance_is_reported(self):
        ticks = BOOT + timedelta(seconds=BOOT_TIME_TOLERANCE_SECONDS + 60)
        result = resolve_boot_time(ticks=ticks, cim=BOOT)

        self.assertEqual(result["disagreement_seconds"], BOOT_TIME_TOLERANCE_SECONDS + 60)
        self.assertIn("saved state", result["note"])

    def test_small_disagreement_is_not_noise(self):
        result = resolve_boot_time(ticks=BOOT + timedelta(seconds=3), cim=BOOT)

        self.assertEqual(result["since_utc"], BOOT_UTC)
        self.assertEqual(result["note"], "")

    def test_a_single_source_says_nothing_cross_checks_it(self):
        result = resolve_boot_time(ticks=BOOT, cim=None)

        self.assertEqual(result["since_utc"], BOOT_UTC)
        self.assertIn("cross-check", result["note"])


    @unittest.skipUnless(sys.platform == "win32", "GetTickCount64 is Windows-only")
    def test_the_unstubbed_call_works_on_windows(self):
        """Every other test here injects both sources, so none of them touch
        `ctypes` or `powershell` -- and the first real call raised NameError on
        an import this module keeps inside a function. A test that stubs out
        everything it depends on proves the arithmetic and nothing else."""
        result = resolve_boot_time()

        self.assertTrue(result["since_utc"])
        self.assertGreater(result["uptime_seconds"], 0)


class Lineage(unittest.TestCase):
    def test_seeds_on_the_image_and_walks_the_tree(self):
        """Task Scheduler started it, so there is no launched PID to seed from."""
        events = [
            _create(4100, "C:\\Windows\\System32\\svchost.exe", 900, 5),
            _create(5200, PAYLOAD, 4100, 12),
            _create(5300, "C:\\Windows\\System32\\cmd.exe", 5200, 20),
            _create(5400, "C:\\Windows\\System32\\whoami.exe", 5300, 21),
            _create(6100, "C:\\Windows\\explorer.exe", 900, 30),
        ]

        pids = descendants_from_sysmon(events, "PlatformRuntime.exe")

        self.assertEqual(pids, {5200, 5300, 5400})

    def test_grandchild_recorded_before_its_parent_is_still_caught(self):
        """The fixed point exists for this; a single pass would drop 5400."""
        events = [
            _create(5400, "C:\\Windows\\System32\\whoami.exe", 5300, 21),
            _create(5300, "C:\\Windows\\System32\\cmd.exe", 5200, 20),
            _create(5200, PAYLOAD, 4100, 12),
        ]

        self.assertEqual(descendants_from_sysmon(events, "PlatformRuntime.exe"), {5200, 5300, 5400})

    def test_a_second_copy_of_the_payload_is_the_payload(self):
        events = [
            _create(5200, PAYLOAD, 4100, 12),
            _create(7700, "C:\\ProgramData\\PlatformRuntime.exe", 900, 400),
        ]

        self.assertEqual(descendants_from_sysmon(events, "PlatformRuntime.exe"), {5200, 7700})

    def test_absent_image_is_none_not_empty(self):
        """`None` is "the payload never appeared"; an empty set would read as
        "the payload ran and did nothing", which is the confusion this whole
        package exists to prevent."""
        events = [_create(6100, "C:\\Windows\\explorer.exe", 900, 30)]

        self.assertIsNone(descendants_from_sysmon(events, "PlatformRuntime.exe"))

    def test_no_image_given_is_none(self):
        self.assertIsNone(descendants_from_sysmon([_create(5200, PAYLOAD, 4100, 12)], ""))


class PayloadAppearance(unittest.TestCase):
    def test_measures_the_offset_the_capture_has_to_beat(self):
        events = [
            _create(4100, "C:\\Windows\\System32\\svchost.exe", 900, 5),
            _create(5200, PAYLOAD, 4100, 175),
        ]

        appearance = payload_appearance(events, "PlatformRuntime.exe", BOOT_UTC)

        self.assertTrue(appearance["seen"])
        self.assertEqual(appearance["seconds_after_boot"], 175)
        self.assertEqual(appearance["pids"], [5200])

    def test_earliest_start_wins_when_it_relaunches(self):
        events = [
            _create(7700, PAYLOAD, 900, 400),
            _create(5200, PAYLOAD, 4100, 175),
        ]

        appearance = payload_appearance(events, "PlatformRuntime.exe", BOOT_UTC)

        self.assertEqual(appearance["seconds_after_boot"], 175)
        self.assertEqual(appearance["process_creates"], 2)

    def test_not_seen_carries_no_offset(self):
        appearance = payload_appearance([], "PlatformRuntime.exe", BOOT_UTC)

        self.assertFalse(appearance["seen"])
        self.assertIsNone(appearance["seconds_after_boot"])


class CollectSinceBoot(unittest.TestCase):
    """`collect_since_boot` with the two Windows calls stubbed out."""

    def setUp(self):
        self.events = [
            _create(4100, "C:\\Windows\\System32\\svchost.exe", 900, 5),
            _create(5200, PAYLOAD, 4100, 12),
            _create(5300, "C:\\Windows\\System32\\cmd.exe", 5200, 20),
        ]
        self.attempts = [{"strategy": "timediff", "events": 3, "capped": False}]

        self._saved = {
            name: getattr(sysmon_collector, name)
            for name in (
                "resolve_boot_time", "export_evtx", "channel_record_count",
                "is_elevated", "query_events",
            )
        }

        sysmon_collector.resolve_boot_time = lambda: {
            "since_utc": BOOT_UTC, "source": "cim", "from_ticks": BOOT_UTC,
            "from_cim": BOOT_UTC, "disagreement_seconds": 0,
            "uptime_seconds": 3600, "note": "",
        }
        sysmon_collector.export_evtx = lambda path, since: {
            "success": True, "error": "", "path": str(path)
        }
        sysmon_collector.channel_record_count = lambda: 4212
        sysmon_collector.is_elevated = lambda: True

        def _query_events(since_utc, max_events=20000, attempts_out=None):
            if attempts_out is not None:
                attempts_out.extend(self.attempts)
            return self.events

        sysmon_collector.query_events = _query_events

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(sysmon_collector, name, value)

    def _collect(self, image="PlatformRuntime.exe", max_events=20000):
        with TemporaryDirectory() as tmp:
            events, summary, status = collect_since_boot(
                Path(tmp) / "sysmon_boot.evtx", image_name=image, max_events=max_events
            )
            return events, summary, status

    def test_resolves_lineage_and_the_payload_offset(self):
        _, summary, status = self._collect()

        self.assertTrue(status["success"])
        self.assertTrue(status["lineage_resolved"])
        self.assertTrue(summary["lineage_resolved"])
        self.assertEqual(status["payload"]["seconds_after_boot"], 12)

    def test_reads_are_declared_uncovered(self):
        """Sysmon has no read event. An absence here is not evidence about reads,
        and the manifest has to say so or the next reader will assume it is."""
        _, _, status = self._collect()

        self.assertFalse(status["reads_covered"])
        self.assertIn("no registry-read", status["reads_note"])

    def test_a_capped_read_says_the_oldest_events_were_dropped(self):
        """Newest-first truncation removes the payload's first seconds, and a
        round event count is the only other symptom."""
        self.attempts = [{"strategy": "timediff", "events": 20000, "capped": True}]

        _, _, status = self._collect()

        self.assertTrue(status["truncated"])
        self.assertIn("oldest events", status["truncation_note"])

    def test_an_uncapped_read_is_not_flagged(self):
        _, _, status = self._collect()

        self.assertFalse(status["truncated"])

    def test_a_payload_that_never_appears_is_named_as_such(self):
        self.events = [_create(6100, "C:\\Windows\\explorer.exe", 900, 30)]

        _, _, status = self._collect()

        self.assertFalse(status["lineage_resolved"])
        self.assertFalse(status["payload"]["seen"])
        self.assertIn("did not fire", status["lineage_note"])

    def test_no_image_reports_the_whole_boot_and_admits_it(self):
        _, summary, status = self._collect(image="")

        self.assertFalse(status["lineage_resolved"])
        self.assertFalse(summary["lineage_resolved"])
        self.assertIn("whole machine", status["lineage_note"])

    def test_an_unresolvable_boot_time_collects_nothing(self):
        sysmon_collector.resolve_boot_time = lambda: {
            "since_utc": "", "source": "", "from_ticks": "", "from_cim": "",
            "disagreement_seconds": 0, "uptime_seconds": 0,
            "note": "Neither source could be read.",
        }

        events, _, status = self._collect()

        self.assertEqual(events, [])
        self.assertFalse(status["success"])
        self.assertIn("boot time", status["error"])

    def test_the_manifest_is_serialisable(self):
        """It is written with `json.dumps`; a set of PIDs in it would raise at
        the end of a collection that had already succeeded."""
        _, summary, status = self._collect()

        json.dumps({"status": status, "summary": summary}, default=str)


def _event(event_id, data, at_second, name="Event"):
    stamp = (BOOT + timedelta(seconds=at_second)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {
        "event_id": event_id,
        "event_name": name,
        "timestamp": stamp,
        "process_id": str(data.get("ProcessId", "")),
        "execution_process_id": "",
        "data_values": [],
        "image": data.get("Image", ""),
        "data": data,
    }


class RecordingCoverage(unittest.TestCase):
    """Measured on the guest, 01 Sep: boot 14:25:07, first event 14:27:58.

    A 171-second hole at the start of a window the manifest calls `since-boot`.
    The payload started at 292s and was caught, but by a margin that came from
    a slow boot rather than from coverage -- and a payload starting inside that
    hole would be missed exactly the way the Procmon capture missed one, with
    nothing in the output to say so.
    """

    def test_the_hole_at_the_start_is_reported(self):
        events = [_event(4, {}, 171, name="SysmonServiceStateChange")]

        coverage = recording_coverage(events, BOOT_UTC)

        self.assertEqual(coverage["gap_seconds"], 171)
        self.assertIn("first 171s", coverage["note"])

    def test_a_service_start_explains_the_hole(self):
        """Event 4 is Sysmon saying it was starting. That is a different fact
        from Sysmon having been up and the machine having been quiet."""
        events = [_event(4, {}, 171, name="SysmonServiceStateChange")]

        self.assertIn("service-state change", recording_coverage(events, BOOT_UTC)["note"])

    def test_no_gap_is_no_note(self):
        events = [_create(4100, "C:\\Windows\\System32\\svchost.exe", 900, 0)]

        coverage = recording_coverage(events, BOOT_UTC)

        self.assertEqual(coverage["gap_seconds"], 0)
        self.assertEqual(coverage["note"], "")

    def test_an_empty_window_establishes_nothing(self):
        coverage = recording_coverage([], BOOT_UTC)

        self.assertIsNone(coverage["gap_seconds"])
        self.assertIn("cannot be established", coverage["note"])


class PayloadActivity(unittest.TestCase):
    """The counts in the summary are the machine's; these are the payload's.

    The 01 Sep guest read reported `ProcessCreate=351, RegistrySetValue=171`
    for a payload that had made exactly one process create. Both numbers were
    correct and neither was about the sample.
    """

    def setUp(self):
        self.events = [
            _create(5200, PAYLOAD, 4100, 292),
            _create(9000, "C:\\Windows\\explorer.exe", 900, 300),
            _event(13, {"ProcessId": "5200", "TargetObject": "HKCU\\...\\Run\\Updater",
                        "Details": "C:\\payload.exe"}, 295, name="RegistrySetValue"),
            _event(13, {"ProcessId": "9000", "TargetObject": "HKCU\\...\\Explorer\\Advanced",
                        "Details": "1"}, 301, name="RegistrySetValue"),
            _event(11, {"ProcessId": "5200",
                        "TargetFilename": "C:\\Users\\a\\AppData\\Roaming\\x.dat"}, 296,
                   name="FileCreate"),
            _event(22, {"ProcessId": "9000", "QueryName": "windowsupdate.com",
                        "QueryResults": "1.2.3.4"}, 305, name="DnsQuery"),
        ]

    def test_only_the_payload_s_events_are_counted(self):
        activity = payload_activity(self.events, {5200})

        self.assertTrue(activity["attributed"])
        self.assertEqual(activity["event_total"], 3)
        self.assertEqual(activity["counts"]["RegistrySetValue"], 1)
        self.assertNotIn("DnsQuery", activity["counts"])

    def test_it_names_what_the_payload_wrote(self):
        activity = payload_activity(self.events, {5200})

        self.assertEqual(len(activity["registry_values_set"]), 1)
        self.assertIn("Run\\Updater", activity["registry_values_set"][0])
        self.assertIn("x.dat", activity["files_created"][0])
        self.assertEqual(activity["dns_queries"], [])

    def test_an_injection_is_credited_to_the_injector_not_the_victim(self):
        """`CreateRemoteThread` names the actor in SourceProcessId and the
        victim in ProcessId. Reading ProcessId would file the payload's
        injection under the process it injected into -- and would file someone
        else's injection INTO the payload as the payload's own."""
        into_payload = _event(8, {"SourceProcessId": "9000", "ProcessId": "5200",
                                  "SourceImage": "C:\\other.exe",
                                  "TargetImage": PAYLOAD}, 310,
                              name="CreateRemoteThread")
        by_payload = _event(8, {"SourceProcessId": "5200", "ProcessId": "9000",
                                "SourceImage": PAYLOAD,
                                "TargetImage": "C:\\Windows\\explorer.exe"}, 311,
                            name="CreateRemoteThread")

        activity = payload_activity([into_payload, by_payload], {5200})

        self.assertEqual(activity["counts"].get("CreateRemoteThread"), 1)
        self.assertEqual(activity["event_total"], 1)

    def test_unresolved_lineage_reports_nothing_rather_than_everything(self):
        activity = payload_activity(self.events, None)

        self.assertFalse(activity["attributed"])
        self.assertEqual(activity["event_total"], 0)
        self.assertEqual(activity["counts"], {})


class CollectFromTraces(unittest.TestCase):
    """Step 5: the boot window from an ETW logon capture's own traces.

    The events are Sysmon-shaped (`etw_sysmon` writes them, tested there), so
    these check what is new: the window, the ordering the gate promises, and
    what the traces say they cannot see.
    """

    def setUp(self):
        self.events = [
            _create(4100, "C:\\Windows\\System32\\svchost.exe", 700, 200),
            _create(5200, PAYLOAD, 4100, 292),
            _create(5300, "C:\\Windows\\System32\\cmd.exe", 5200, 293),
            _event(22, {"ProcessId": "5300", "QueryName": "c2.example",
                        "QueryResults": "1.2.3.4"}, 296, name="DnsQuery"),
            _event(13, {"ProcessId": "5200", "TargetObject": "HKU\\S-1-5-21-1\\...\\Run\\Updater",
                        "Details": ""}, 295, name="RegistrySetValue"),
        ]
        self.manifest = {"backend": "etw", "boot_utc": "2026-08-31T21:30:00Z",
                         "ready_seconds_after_boot": 180}
        self.converted = []

    def convert(self, kernel, provider):
        self.converted.append((kernel, provider))
        return self.events, {"kernel_events": 1000}

    def read(self, tmp, *, provider=True, image="PlatformRuntime.exe", manifest=None):
        kernel = Path(tmp) / "logon_capture.etl"
        kernel.write_bytes(b"k")
        providers = Path(tmp) / "logon_providers.etl"
        if provider:
            providers.write_bytes(b"p")
        return sysmon_collector.collect_from_traces(
            kernel, providers, image, manifest or self.manifest, convert=self.convert)

    def test_the_payload_its_tree_and_its_dns_come_from_the_traces(self):
        with TemporaryDirectory() as tmp:
            events, summary, status = self.read(tmp)
            kernel, provider = self.converted[0]
            self.assertEqual(provider, Path(tmp) / "logon_providers.etl")

        self.assertTrue(status["success"])
        self.assertEqual(status["source"], "etw")
        self.assertEqual(status["window"], "logon capture")
        self.assertTrue(status["payload"]["seen"])
        self.assertEqual(status["payload"]["seconds_after_boot"], 292)
        self.assertTrue(status["lineage_resolved"])
        activity = status["payload_activity"]
        self.assertIn("c2.example -> 1.2.3.4", activity["dns_queries"])
        self.assertEqual(len(activity["processes_created"]), 2)
        self.assertEqual(len(events), 5)
        self.assertIn("c2.example", summary["dns_queries"])

    def test_the_gate_s_ordering_is_checked_from_the_capture_s_own_times(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp)
        self.assertEqual(status["ordering"], {"ready_seconds_after_boot": 180,
                                              "payload_seconds_after_boot": 292, "holds": True})

        late = dict(self.manifest, ready_seconds_after_boot=300)
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp, manifest=late)
        self.assertFalse(status["ordering"]["holds"])

    def test_the_window_starts_with_the_trace_and_says_so(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp)

        self.assertEqual(status["coverage"]["gap_seconds"], 200)
        self.assertIn("began 200s after boot", status["coverage"]["note"])

    def test_what_no_trace_carries_is_said_rather_than_empty(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp)

        self.assertEqual(set(status["not_collected"]), {"named_pipes", "registry_value_data"})
        self.assertFalse(status["reads_covered"])
        self.assertIn("logon_capture.csv", status["reads_note"])

    def test_no_provider_trace_means_no_dns_and_says_so(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp, provider=False)

        self.assertIsNone(self.converted[0][1])
        self.assertIn("no DNS queries", status["provider_note"])
        self.assertTrue(status["success"])

    def test_a_payload_that_never_started_is_not_an_empty_payload(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = self.read(tmp, image="NotThere.exe")

        self.assertFalse(status["payload"]["seen"])
        self.assertFalse(status["lineage_resolved"])
        self.assertIn("started inside the capture", status["lineage_note"])
        self.assertIsNone(status["ordering"]["holds"])

    def test_a_missing_kernel_trace_is_an_error_not_a_quiet_window(self):
        with TemporaryDirectory() as tmp:
            _events, _summary, status = sysmon_collector.collect_from_traces(
                Path(tmp) / "absent.etl", None, "x.exe", self.manifest, convert=self.convert)

        self.assertFalse(status["success"])
        self.assertIn("no kernel trace", status["error"])
        self.assertEqual(self.converted, [])

    def test_a_conversion_that_fails_is_reported(self):
        def broken(_kernel, _provider):
            raise RuntimeError("TDH could not decode")

        with TemporaryDirectory() as tmp:
            kernel = Path(tmp) / "logon_capture.etl"
            kernel.write_bytes(b"k")
            _events, _summary, status = sysmon_collector.collect_from_traces(
                kernel, None, "x.exe", self.manifest, convert=broken)

        self.assertFalse(status["success"])
        self.assertIn("TDH could not decode", status["error"])


class SinceBootScriptFromTrace(unittest.TestCase):
    """`sysmon_since_boot.py --from-trace`: the same file, with no Sysmon."""

    def load(self):
        import importlib.util

        path = Path(__file__).resolve().parents[2] / "scripts" / "sysmon_since_boot.py"
        spec = importlib.util.spec_from_file_location("sysmon_since_boot_script", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_it_writes_sysmon_boot_json_without_asking_for_sysmon(self):
        from unittest import mock

        script = self.load()
        status = {"success": True, "source": "etw", "boot_time": {"since_utc": BOOT_UTC},
                  "payload": {}, "not_collected": {"named_pipes": "none"}}
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "logon_capture.json").write_text(
                json.dumps({"backend": "etw", "backing_file": str(Path(tmp) / "logon_capture.etl")}),
                encoding="utf-8")
            with mock.patch.object(script, "collect_from_traces",
                                   return_value=([], {"counts": {}}, status)) as collect, \
                 mock.patch.object(script, "sysmon_status",
                                   side_effect=AssertionError("Sysmon was asked")), \
                 mock.patch("builtins.print"):
                code = script.main(["--out", tmp, "--image", "PlatformRuntime.exe", "--from-trace"])
            written = json.loads((Path(tmp) / "sysmon_boot.json").read_text(encoding="utf-8"))

        self.assertEqual(code, 0)
        self.assertEqual(written["status"]["source"], "etw")
        args = collect.call_args.args
        self.assertEqual(Path(args[0]).name, "logon_capture.etl")
        self.assertEqual(Path(args[1]).name, "logon_providers.etl")
        self.assertEqual(args[2], "PlatformRuntime.exe")

    def test_a_procmon_capture_is_refused(self):
        from unittest import mock

        script = self.load()
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "logon_capture.json").write_text(json.dumps({"backend": "procmon"}),
                                                           encoding="utf-8")
            with mock.patch("sys.stderr"):
                code = script.main(["--out", tmp, "--image", "x.exe", "--from-trace"])

        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
