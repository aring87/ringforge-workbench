import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from dynamic_analysis.logon_capture import (
    CAPTURE_BACKENDS,
    DEFAULT_WINDOW_SECONDS,
    LOGON_PROVIDER_ETL,
    LOGON_PROVIDER_TRACE_NAME,
    LOGON_TRACE_NAME,
    MAX_WINDOW_SECONDS,
    TASK_NAME,
    MAX_TR_LENGTH,
    arm,
    build_arm_argv,
    build_capture_argv,
    build_disarm_argv,
    check_blocking_prompts,
    empty_manifest,
    run_capture,
    write_capture_shim,
)

from ringforge.resources import procmon_configs_dir

REGISTRY_READS_PMC = procmon_configs_dir() / "dynamic_registry_reads.pmc"


class TaskCommandTests(unittest.TestCase):
    def test_the_task_triggers_on_start_not_on_logon(self) -> None:
        # ONSTART, but no longer for the reason first written here. That
        # reasoning -- "it runs before a session exists, so there is no
        # ordering to get right" -- was measured on 31 Aug and is false: the
        # task landed 3m51s after boot against a payload up 2s after the
        # logon. Task Scheduler delays boot-triggered tasks.
        #
        # ONSTART stays because the race is now removed rather than won. The
        # gate closes AutoAdminLogon, so the boot reaches no logon and no
        # ONLOGON task fires until the host drives one. Being late stops
        # mattering; being first does not.
        argv = build_arm_argv(r"C:\out\run_capture.cmd")

        self.assertIn("/sc", argv)
        self.assertEqual(argv[argv.index("/sc") + 1], "ONSTART")
        self.assertNotIn("ONLOGON", argv)

    def test_it_runs_as_system_and_elevated(self) -> None:
        # Procmon needs administrator to load its driver, and the capture has to
        # exist before any user logs on.
        argv = build_arm_argv(r"C:\out\run_capture.cmd")

        self.assertEqual(argv[argv.index("/ru") + 1], "SYSTEM")
        self.assertEqual(argv[argv.index("/rl") + 1], "HIGHEST")

    def test_rearming_replaces_rather_than_failing(self) -> None:
        self.assertIn("/f", build_arm_argv(r"C:\out\run_capture.cmd"))

    def test_the_task_name_is_not_disguised(self) -> None:
        # An analyzer artifact that hides from the analyzer is how a
        # contaminated run becomes an unexplainable one.
        self.assertIn(TASK_NAME, build_arm_argv(r"C:\out\run_capture.cmd"))
        self.assertIn(TASK_NAME, build_disarm_argv())

    def test_the_capture_command_carries_the_config_when_given(self) -> None:
        argv = build_capture_argv(
            "python.exe", "logon_capture.py", r"C:\out", r"C:\rf_trace64.exe",
            window_seconds=120, config_path=r"C:\reads.pmc",
        )

        self.assertIn("--capture", argv)
        self.assertEqual(argv[argv.index("--window") + 1], "120")
        self.assertEqual(argv[argv.index("--config") + 1], r"C:\reads.pmc")
        self.assertEqual(argv[argv.index("--procmon") + 1], r"C:\rf_trace64.exe")

    def test_no_config_means_no_config_flag(self) -> None:
        argv = build_capture_argv("python.exe", "s.py", r"C:\out", r"C:\p.exe")

        self.assertNotIn("--config", argv)


class ShimTests(unittest.TestCase):
    def test_the_task_points_at_a_shim_so_tr_stays_under_the_cap(self) -> None:
        # schtasks rejects a /tr over 261 characters and the real command is
        # five absolute paths in one string -- 297 on the first attempt, which
        # is how this was found: on the guest, at the arming step.
        with TemporaryDirectory() as tmp:
            argv = build_capture_argv(
                r"C:\Program Files\Python312\python.exe",
                r"C:\projects\RingForge_Analyzer\ringforge-workbench\scripts\logon_capture.py",
                r"C:\logon-capture",
                r"C:\projects\RingForge_Analyzer\ringforge-workbench\tools\rf_trace64.exe",
                300,
                r"C:\projects\RingForge_Analyzer\ringforge-workbench\tools\procmon-configs\dynamic_registry_reads.pmc",
            )
            self.assertGreater(len(subprocess.list2cmdline(argv)), MAX_TR_LENGTH)

            shim = write_capture_shim(tmp, argv)
            tr = build_arm_argv(str(shim))[-1]

            self.assertLessEqual(len(tr), MAX_TR_LENGTH)
            self.assertIn("--capture", shim.read_text(encoding="utf-8"))
            self.assertIn("rf_trace64.exe", shim.read_text(encoding="utf-8"))


class BlockingPromptTests(unittest.TestCase):
    """Procmon asks questions nobody in session 0 can answer, and `/Quiet`
    suppresses neither of them. Both cost a 300-second capture that reported
    success and recorded nothing."""

    def test_our_own_backing_file_is_removed(self) -> None:
        # "Okay to overwrite event log?" -- ours, so clear it and carry on.
        with TemporaryDirectory() as tmp:
            backing = Path(tmp) / "logon_capture.pml"
            backing.write_bytes(b"stale")
            missing_boot_log = Path(tmp) / "no-such-Procmon.pmb"

            result = check_blocking_prompts(backing, boot_log=missing_boot_log)

            self.assertTrue(result["removed_backing_file"])
            self.assertFalse(backing.exists())
            self.assertEqual(result["blocked_by"], "")

    def test_a_boot_log_is_refused_rather_than_deleted(self) -> None:
        # Not ours. It may be the only copy of a boot nobody can repeat, and it
        # is worth more than one capture.
        with TemporaryDirectory() as tmp:
            boot_log = Path(tmp) / "Procmon.pmb"
            boot_log.write_bytes(b"a boot nobody can repeat")

            result = check_blocking_prompts(Path(tmp) / "logon_capture.pml", boot_log=boot_log)

            self.assertIn("boot log", result["blocked_by"])
            self.assertIn(str(boot_log), result["remedy"])
            self.assertTrue(boot_log.exists())

    def test_a_blocked_capture_never_launches_procmon(self) -> None:
        with TemporaryDirectory() as tmp:
            boot_log = Path(tmp) / "Procmon.pmb"
            boot_log.write_bytes(b"x")

            with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture") as start:
                manifest = run_capture(tmp, r"C:\p.exe", window_seconds=1, boot_log=boot_log)

            start.assert_not_called()
            self.assertFalse(manifest["completed"])
            self.assertIn("boot log", manifest["reason"])
            self.assertIn("Remedy", manifest["reason"])


class SelfVerificationTests(unittest.TestCase):
    def test_a_procmon_that_writes_nothing_fails_fast_not_silently(self) -> None:
        # The first proving run slept its full 300 seconds against a dialog and
        # reported a capture. Procmon preallocates 256 MB, so a real start shows
        # a backing file within a second or two; no file means it is not
        # capturing, whatever the process table says.
        slept = []
        with TemporaryDirectory() as tmp:
            with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture"), \
                 mock.patch("dynamic_analysis.procmon_runner.terminate_procmon_capture") as stop, \
                 mock.patch("dynamic_analysis.procmon_runner.export_procmon_csv") as export:
                manifest = run_capture(
                    tmp, r"C:\p.exe", window_seconds=300,
                    sleep=slept.append, boot_log=Path(tmp) / "absent.pmb",
                )

        self.assertFalse(manifest["completed"])
        self.assertIn("no backing file", manifest["reason"])
        export.assert_not_called()
        stop.assert_called_once()
        # Never reached the window: the waits are the one-second polls only.
        self.assertNotIn(300, slept)

    def test_a_killed_capture_does_not_report_its_opening_placeholder(self) -> None:
        # `except Exception` never sees a KeyboardInterrupt, so the first
        # version wrote out `reason: "capture did not start"` -- its own initial
        # value -- as though it were a finding. It had in fact captured for five
        # minutes and been killed.
        with TemporaryDirectory() as tmp:
            backing = Path(tmp) / "logon_capture.pml"

            def start(*_args, **_kwargs):
                backing.write_bytes(b"x" * 4096)

            with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture", start), \
                 mock.patch("dynamic_analysis.procmon_runner.terminate_procmon_capture"), \
                 mock.patch("dynamic_analysis.procmon_runner.export_procmon_csv"):
                def killed(_seconds):
                    raise KeyboardInterrupt

                with self.assertRaises(KeyboardInterrupt):
                    run_capture(tmp, r"C:\p.exe", window_seconds=300,
                                sleep=killed, boot_log=Path(tmp) / "absent.pmb")

            written = json.loads((Path(tmp) / "logon_capture.json").read_text(encoding="utf-8"))

        self.assertFalse(written["completed"])
        self.assertIn("interrupted while", written["reason"])
        self.assertNotEqual(written["reason"], "capture did not start")
        self.assertEqual(written["backing_file_bytes"], 4096)


class UptimeTests(unittest.TestCase):
    def test_the_manifest_records_how_late_the_capture_was(self) -> None:
        # The whole ONSTART premise is a claim about this number and nothing was
        # measuring it. Measured 31 Aug: the payload ran at 21:32:55 and this
        # capture started at 21:36:46, so ONSTART is earlier than ONLOGON but it
        # is not early.
        with TemporaryDirectory() as tmp:
            boot_log = Path(tmp) / "absent.pmb"
            with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture"):
                manifest = run_capture(tmp, r"C:\p.exe", window_seconds=1,
                                       sleep=lambda _s: None, boot_log=boot_log)

        self.assertIn("seconds_after_boot", manifest)


class ManifestTests(unittest.TestCase):
    def test_a_capture_that_never_ran_says_so(self) -> None:
        # Not an empty event list that reads like a quiet boot. The distinction
        # this module exists to preserve at the run level it must also preserve
        # about itself.
        manifest = empty_manifest("task did not fire")

        self.assertFalse(manifest["completed"])
        self.assertEqual(manifest["reason"], "task did not fire")
        self.assertFalse(manifest["procmon_filter"]["captures_registry_reads"])

    def test_a_failed_capture_writes_a_manifest_rather_than_raising(self) -> None:
        # A scheduled task that dies leaves nothing behind, and nothing is
        # indistinguishable from a boot where the sample did nothing.
        with TemporaryDirectory() as tmp:
            with mock.patch(
                "dynamic_analysis.procmon_runner.start_procmon_capture",
                side_effect=OSError("Procmon not found"),
            ):
                manifest = run_capture(tmp, r"C:\missing.exe", window_seconds=1,
                                       boot_log=Path(tmp) / "absent.pmb")

            written = json.loads((Path(tmp) / "logon_capture.json").read_text(encoding="utf-8"))

        self.assertFalse(manifest["completed"])
        self.assertIn("Procmon not found", manifest["reason"])
        self.assertEqual(written["reason"], manifest["reason"])

    def test_the_manifest_records_whether_reads_could_have_been_seen(self) -> None:
        # Read from the file, not the filename. A capture that could not have
        # seen a registry read must never read as having seen none.
        calls = []
        with TemporaryDirectory() as tmp:
            # The mocked start creates the backing file, as a real Procmon does by
            # preallocating. The preflight has just deleted any stale one, so a
            # start that leaves no file is a start that is not capturing.
            def start(*_a, **_k):
                (Path(tmp) / "logon_capture.pml").write_bytes(b"x" * 4096)

            with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture", start), \
                 mock.patch("dynamic_analysis.procmon_runner.terminate_procmon_capture"), \
                 mock.patch("dynamic_analysis.procmon_runner.export_procmon_csv"):
                manifest = run_capture(
                    tmp, r"C:\rf_trace64.exe", window_seconds=5,
                    config_path=REGISTRY_READS_PMC, sleep=calls.append,
                    boot_log=Path(tmp) / "absent.pmb",
                )

        self.assertTrue(manifest["completed"])
        self.assertTrue(manifest["procmon_filter"]["captures_registry_reads"])
        self.assertEqual(calls, [5])

    def test_the_window_is_clamped(self) -> None:
        for asked, expected in ((0, 1), (-5, 1), (MAX_WINDOW_SECONDS * 10, MAX_WINDOW_SECONDS)):
            with self.subTest(asked=asked):
                calls = []
                with TemporaryDirectory() as tmp:
                    def start(*_a, **_k):
                        (Path(tmp) / "logon_capture.pml").write_bytes(b"x" * 4096)

                    with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture", start), \
                         mock.patch("dynamic_analysis.procmon_runner.terminate_procmon_capture"), \
                         mock.patch("dynamic_analysis.procmon_runner.export_procmon_csv"):
                        run_capture(tmp, r"C:\p.exe", window_seconds=asked,
                                    sleep=calls.append, boot_log=Path(tmp) / "absent.pmb")
                self.assertEqual(calls, [expected])

    def test_the_default_window_outlasts_a_first_beacon(self) -> None:
        # `ce0d08be...` started its payload 2 seconds after the logon, persisted
        # 12 seconds later, and beaconed on roughly 18 seconds.
        self.assertGreaterEqual(DEFAULT_WINDOW_SECONDS, 60)


class FakeTrace:
    """Stands in for `etw_session.KernelTrace`: writes its file on start, if told to."""

    def __init__(self, etl_path, name="", *, writes=True, start_error=None):
        self.etl_path = Path(etl_path)
        self.name = name
        self.writes = writes
        self.start_error = start_error
        self.running = False
        self.stops = 0

    def start(self):
        if self.start_error:
            raise self.start_error
        if self.writes:
            self.etl_path.write_bytes(b"e" * 8192)
        self.running = True
        return {"started": True, "session": self.name}

    def stop(self):
        if not self.running:
            return {"stopped": False, "note": "the trace was not running"}
        self.running = False
        self.stops += 1
        return {"stopped": True}


class EtwBackendTests(unittest.TestCase):
    """Step 5: the kernel trace in Procmon's place, for the logon capture too."""

    def capture(self, tmp, *, sleep=None, convert=None, provider_error=None, **trace_kwargs):
        made = []
        self.providers = []

        def factory(etl_path, name):
            made.append(FakeTrace(etl_path, name, **trace_kwargs))
            return made[-1]

        def provider_factory(etl_path, name):
            self.providers.append(FakeTrace(etl_path, name, start_error=provider_error))
            return self.providers[-1]

        def write_csv(_etl, csv_path, _config):
            Path(csv_path).write_text("Process Name,Operation\n", encoding="utf-8")
            return {"rows_kept": 0}

        with mock.patch("dynamic_analysis.procmon_runner.start_procmon_capture") as procmon, \
             mock.patch("dynamic_analysis.etw_activity.etl_to_procmon_csv",
                        side_effect=convert or write_csv) as converted:
            manifest = run_capture(
                tmp, None, window_seconds=7, config_path=REGISTRY_READS_PMC,
                sleep=sleep or (lambda _s: None), boot_log=Path(tmp) / "absent.pmb",
                backend="etw", trace_factory=factory, provider_factory=provider_factory,
            )
        procmon.assert_not_called()
        return manifest, made, converted

    def test_the_provider_trace_runs_beside_it_and_is_stopped(self) -> None:
        # DNS and the rest of the Sysmon stand-in's providers, so the boot
        # window can be read from this capture with no Sysmon.
        with TemporaryDirectory() as tmp:
            manifest, _made, _converted = self.capture(tmp)
            provider_etl = Path(tmp) / LOGON_PROVIDER_ETL

        self.assertTrue(manifest["completed"], manifest["reason"])
        self.assertEqual(self.providers[0].name, LOGON_PROVIDER_TRACE_NAME)
        self.assertEqual(self.providers[0].etl_path, provider_etl)
        self.assertEqual(manifest["provider_trace"], str(provider_etl))
        self.assertTrue(manifest["etw_provider_start"]["started"])
        self.assertTrue(manifest["etw_provider_stop"]["stopped"])
        self.assertEqual(self.providers[0].stops, 1)
        # Kept so the window can be read after a reboot, when asking the
        # machine would give the wrong boot.
        self.assertRegex(manifest["boot_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_a_provider_trace_that_will_not_start_costs_only_itself(self) -> None:
        from dynamic_analysis.etw_session import EtwSessionError

        with TemporaryDirectory() as tmp:
            manifest, made, _converted = self.capture(
                tmp, provider_error=EtwSessionError("no provider could be enabled"))

        self.assertTrue(manifest["completed"], manifest["reason"])
        self.assertFalse(manifest["etw_provider_start"]["started"])
        self.assertIn("no provider could be enabled", manifest["etw_provider_start"]["error"])
        self.assertNotIn("etw_provider_stop", manifest)
        self.assertEqual(made[0].stops, 1)

    def test_a_killed_capture_stops_both_traces(self) -> None:
        def killed(_seconds):
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmp:
            with self.assertRaises(KeyboardInterrupt):
                self.capture(tmp, sleep=killed)
            written = json.loads((Path(tmp) / "logon_capture.json").read_text(encoding="utf-8"))

        self.assertTrue(written["etw_provider_stop"]["stopped"])
        self.assertTrue(written["etw_stop"]["stopped"])
        self.assertEqual(self.providers[0].stops, 1)

    def test_a_trace_with_no_file_starts_no_provider_trace(self) -> None:
        with TemporaryDirectory() as tmp:
            manifest, _made, _converted = self.capture(tmp, writes=False)

        self.assertFalse(manifest["completed"])
        self.assertEqual(self.providers, [])

    def test_it_records_with_the_kernel_trace_and_writes_the_same_csv(self) -> None:
        # The analysis reads `logon_capture.csv` whoever recorded it, so the
        # trace is converted through the same .pmc filter Procmon would use.
        slept = []
        with TemporaryDirectory() as tmp:
            manifest, made, converted = self.capture(tmp, sleep=slept.append)
            etl = Path(tmp) / "logon_capture.etl"
            csv_path = Path(tmp) / "logon_capture.csv"

            self.assertTrue(manifest["completed"], manifest["reason"])
            self.assertEqual(manifest["backend"], "etw")
            self.assertEqual(manifest["backing_file"], str(etl))
            self.assertEqual(manifest["backing_file_bytes"], 8192)
            self.assertGreater(manifest["csv_bytes"], 0)
            converted.assert_called_once_with(etl, csv_path, REGISTRY_READS_PMC)
            self.assertEqual(manifest["etw_conversion"], {"rows_kept": 0})

        self.assertEqual(slept, [7])
        self.assertEqual(made[0].name, LOGON_TRACE_NAME)
        self.assertEqual(made[0].stops, 1)
        self.assertTrue(manifest["etw_stop"]["stopped"])

    def test_a_trace_that_writes_no_file_fails_fast_and_is_stopped(self) -> None:
        # Its own version of Procmon's no-backing-file check: a session that
        # reports started but has no file would record nothing for the window.
        slept = []
        with TemporaryDirectory() as tmp:
            manifest, made, converted = self.capture(tmp, sleep=slept.append, writes=False)

        self.assertFalse(manifest["completed"])
        self.assertIn("wrote no file", manifest["reason"])
        self.assertEqual(slept, [])
        converted.assert_not_called()
        # Left running it would write until the machine shut down.
        self.assertEqual(made[0].stops, 1)
        self.assertFalse(made[0].running)

    def test_a_previous_boots_trace_cannot_pass_for_this_one(self) -> None:
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "logon_capture.etl").write_bytes(b"old" * 100)
            manifest, _made, _converted = self.capture(tmp, writes=False)

        self.assertTrue(manifest["removed_previous_trace"])
        self.assertFalse(manifest["completed"])
        self.assertIn("wrote no file", manifest["reason"])

    def test_a_start_that_fails_says_why(self) -> None:
        from dynamic_analysis.etw_session import EtwSessionError

        with TemporaryDirectory() as tmp:
            manifest, made, _converted = self.capture(
                tmp, start_error=EtwSessionError("the kernel trace did not start: access denied"))
            written = json.loads((Path(tmp) / "logon_capture.json").read_text(encoding="utf-8"))

        self.assertFalse(manifest["completed"])
        self.assertIn("while starting the kernel trace", manifest["reason"])
        self.assertIn("access denied", manifest["reason"])
        self.assertEqual(written["reason"], manifest["reason"])
        self.assertEqual(made[0].stops, 0)

    def test_a_killed_capture_still_stops_the_trace_and_says_where(self) -> None:
        def killed(_seconds):
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmp:
            with self.assertRaises(KeyboardInterrupt):
                self.capture(tmp, sleep=killed)
            written = json.loads((Path(tmp) / "logon_capture.json").read_text(encoding="utf-8"))

        self.assertFalse(written["completed"])
        self.assertEqual(written["reason"], "interrupted while capturing")
        self.assertTrue(written["etw_stop"]["stopped"])

    def test_a_failed_conversion_is_the_reason_not_a_crash(self) -> None:
        with TemporaryDirectory() as tmp:
            manifest, made, _converted = self.capture(
                tmp, convert=RuntimeError("TDH could not decode the trace"))

        self.assertFalse(manifest["completed"])
        self.assertIn("while converting the trace into the CSV", manifest["reason"])
        self.assertEqual(made[0].stops, 1)

    def test_the_task_command_names_the_backend_and_needs_no_procmon(self) -> None:
        argv = build_capture_argv("python.exe", "s.py", r"C:\out", None,
                                  config_path=r"C:\reads.pmc", backend="etw")

        self.assertEqual(argv[argv.index("--backend") + 1], "etw")
        self.assertNotIn("--procmon", argv)
        self.assertEqual(argv[argv.index("--config") + 1], r"C:\reads.pmc")

    def test_the_procmon_command_is_unchanged(self) -> None:
        argv = build_capture_argv("python.exe", "s.py", r"C:\out", r"C:\p.exe")

        self.assertNotIn("--backend", argv)
        self.assertEqual(argv[argv.index("--procmon") + 1], r"C:\p.exe")

    def test_arming_with_etw_writes_a_shim_without_procmon(self) -> None:
        with TemporaryDirectory() as tmp:
            script = Path(tmp) / "logon_capture.py"
            script.write_text("", encoding="utf-8")
            with mock.patch("dynamic_analysis.logon_capture._run",
                            return_value={"ok": True, "stdout": "", "stderr": ""}):
                result = arm(tmp, None, config_path=REGISTRY_READS_PMC,
                             script_path=script, backend="etw")
            shim = (Path(tmp) / "run_capture.cmd").read_text(encoding="utf-8")

        self.assertTrue(result["ok"])
        self.assertIn("--backend etw", shim)
        self.assertNotIn("--procmon", shim)

    def test_an_unknown_backend_is_refused(self) -> None:
        self.assertEqual(CAPTURE_BACKENDS, ("procmon", "etw"))
        with TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                run_capture(tmp, None, backend="sysmon")
            with self.assertRaises(ValueError):
                arm(tmp, None, backend="sysmon")


class ScriptBackendTests(unittest.TestCase):
    """The guest entry point: `--backend etw` drops the `--procmon` requirement."""

    def load(self):
        import importlib.util

        path = Path(__file__).resolve().parents[2] / "scripts" / "logon_capture.py"
        spec = importlib.util.spec_from_file_location("logon_capture_script", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_etw_capture_runs_without_procmon(self) -> None:
        script = self.load()
        with TemporaryDirectory() as tmp, \
                mock.patch.object(script, "run_capture",
                                  return_value={"completed": True}) as run, \
                mock.patch("builtins.print"):
            code = script.main(["--capture", "--backend", "etw", "--out", tmp,
                                "--config", str(REGISTRY_READS_PMC), "--window", "30"])

        self.assertEqual(code, 0)
        run.assert_called_once_with(tmp, None, 30, REGISTRY_READS_PMC, backend="etw")

    def test_procmon_capture_still_needs_procmon(self) -> None:
        script = self.load()
        with TemporaryDirectory() as tmp, mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                script.main(["--capture", "--out", tmp])


if __name__ == "__main__":
    unittest.main()
