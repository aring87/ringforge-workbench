"""What the Dynamic Analysis window says about a finished run.

Found on 1 Dec by handing the window's real `_on_done` the summary of every
real run the sweeps left -- 799 of them -- which is what the orchestrator
returns to it. Every run ended the same way: ten steps "done", 100%, a Score
tile and no verdict. The record disagreed in four places:

* 19 runs whose Procmon never started (`capture_quality.checks`);
* 39 whose Autoruns baseline timed out, so the diff read ~1,580 entries as new;
* 26 samples Windows could not load (exit 0xC0000135, a DLL not found);
* 328 samples still running when observation ended, told "Sample exited
  with code -1".

The summaries below keep the shapes of those real runs, trimmed to the fields
the window reads.
"""

import json
import os
import re
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from dynamic_analysis import run_progress as rp


def _checks(*, launched=True, exit_captured=True, procmon_started=True, parsed=True):
    return [
        {"name": "sample_launch_attempted", "passed": launched},
        {"name": "sample_exit_captured", "passed": exit_captured},
        {"name": "procmon_started", "passed": procmon_started},
        {"name": "procmon_events_parsed", "passed": parsed},
    ]


def _ok_snapshot():
    return {"success": True, "error": ""}


def _summary(**over):
    """A clean real run: launched, exited 0, Procmon parsed, snapshots taken."""
    summary = {
        "schema_version": "dynamic-1.0",
        "exit_code": 0,
        "cancelled": False,
        "procmon_enabled": True,
        "capture_quality": {"status": "good", "checks": _checks()},
        "observation": {"sample_exited": True, "ended_because": "post_exit_observation_complete",
                        "elapsed_seconds": 152},
        "sysmon_enabled": True, "sysmon_preflight": {"available": True},
        "sysmon_collection": {"success": True},
        "pcap_enabled": True, "pcap_capture": {"pcap_exists": True},
        "memory_dump_enabled": True, "memory_dump_start": {"started": True},
        "autoruns_enabled": True,
        "autoruns_before_status": {"enabled": True, "success": True},
        "autoruns_after_status": {"enabled": True, "success": True},
        "tasks_snapshot_status": _ok_snapshot(), "tasks_after_snapshot_status": _ok_snapshot(),
        "services_snapshot_status": _ok_snapshot(), "services_after_snapshot_status": _ok_snapshot(),
        "findings": {"counts": {"process_creates": 8, "network_events": 8, "file_write_events": 120,
                                "suspicious_path_hits": 1016, "persistence_hits": 122}},
        "score": 175, "severity": "High", "verdict": "Likely Malicious",
        "sample": {"sample_name": "02db00ca3d50.exe"},
    }
    summary.update(over)
    return summary


class StepsComeFromTheRecord(unittest.TestCase):

    def test_a_clean_run_is_done_and_waits_for_its_report(self) -> None:
        states = rp.final_step_states(_summary())

        for step in rp.STEPS[:-1]:
            with self.subTest(step=step):
                self.assertEqual(states[step], rp.DONE)
        self.assertEqual(states["Report generation"], rp.RUNNING)

    def test_procmon_that_never_started_is_not_done(self) -> None:
        # The 19 real runs: Procmon enabled, `procmon_started` false.
        states = rp.final_step_states(_summary(
            capture_quality={"status": "poor",
                             "checks": _checks(procmon_started=False, parsed=False)},
            findings={"counts": {}}))

        self.assertEqual(states["Procmon start"], rp.FAILED)
        self.assertEqual(states["Procmon stop"], rp.NOT_RUN)
        self.assertEqual(states["Event parsing"], rp.NOT_RUN)
        self.assertEqual(states["Findings summary"], rp.NOT_RUN)

    def test_procmon_that_started_and_recorded_nothing_says_so(self) -> None:
        states = rp.final_step_states(_summary(
            capture_quality={"checks": _checks(parsed=False)}))

        self.assertEqual(states["Procmon start"], rp.DONE)
        self.assertEqual(states["Event parsing"], rp.NO_EVENTS)

    def test_procmon_switched_off_is_skipped_not_done(self) -> None:
        states = rp.final_step_states(_summary(
            procmon_enabled=False,
            capture_quality={"status": "limited", "checks": _checks()[:2]}))

        self.assertEqual(states["Procmon start"], rp.SKIPPED)
        self.assertEqual(states["Procmon stop"], rp.SKIPPED)
        self.assertEqual(states["Event parsing"], rp.NOT_APPLICABLE)

    def test_a_sample_windows_could_not_load_did_not_run(self) -> None:
        # 26 real runs exited 0xC0000135 and 12 exited 0x80131700 (the .NET
        # runtime they target would not load); all read as an ordinary run.
        for code in (3221225781, 2148734720):
            with self.subTest(code=hex(code)):
                states = rp.final_step_states(_summary(exit_code=code))
                self.assertEqual(states["Sample execution"], rp.DID_NOT_LOAD)

    def test_a_failed_autoruns_baseline_makes_the_diff_incomplete(self) -> None:
        # 39 real runs: autorunsc timed out after 180 s on the baseline.
        states = rp.final_step_states(_summary(
            autoruns_before_status={"enabled": True, "success": False,
                                    "error": "autorunsc timed out after 180 seconds"}))

        self.assertEqual(states["Persistence diff"], rp.INCOMPLETE)

    def test_a_snapshot_switched_off_does_not_count_against_the_diff(self) -> None:
        states = rp.final_step_states(_summary(
            autoruns_before_status={"enabled": False, "success": False},
            autoruns_after_status={"enabled": False, "success": False}))

        self.assertEqual(states["Persistence diff"], rp.DONE)

    def test_a_record_that_cannot_say_never_reads_done(self) -> None:
        # Nothing to go on but the run having returned.
        states = rp.final_step_states({})

        done = [s for s, word in states.items() if word == rp.DONE]
        self.assertEqual(done, ["Pre-checks"])

    def test_a_finished_run_is_a_full_bar_whatever_its_steps_say(self) -> None:
        for summary in (_summary(), _summary(exit_code=3221225781),
                        _summary(capture_quality={"checks": _checks(procmon_started=False)})):
            states = rp.final_step_states(summary)
            states["Report generation"] = rp.report_state(None)
            self.assertEqual(rp.overall_percent(states.values()), 100)

    def test_every_word_has_a_colour(self) -> None:
        # Not coloured in this window today; kept so a pill row can use them.
        from gui.theme import STATUS_COLORS

        for word in (rp.DONE, rp.SKIPPED, rp.FAILED, rp.NOT_RUN, rp.CANCELLED, rp.UNKNOWN):
            self.assertIn(word, STATUS_COLORS)


class AfterAnError(unittest.TestCase):

    def test_a_refusal_blocks_the_sample_and_runs_nothing_else(self) -> None:
        current = {s: rp.IDLE for s in rp.STEPS}
        current.update({"Pre-checks": rp.DONE, "Telemetry start": rp.RUNNING,
                        "Procmon start": rp.RUNNING})

        states = rp.error_step_states(current, blocked=True)

        self.assertEqual(states["Sample execution"], rp.BLOCKED)
        self.assertEqual(states["Procmon start"], rp.NOT_RUN)
        self.assertNotIn(rp.FAILED, states.values())

    def test_a_crash_fails_what_was_in_flight(self) -> None:
        current = {s: rp.IDLE for s in rp.STEPS}
        current.update({"Pre-checks": rp.DONE, "Telemetry start": rp.RUNNING})

        states = rp.error_step_states(current)

        self.assertEqual(states["Telemetry start"], rp.FAILED)
        self.assertEqual(states["Procmon start"], rp.NOT_RUN)
        self.assertEqual(states["Pre-checks"], rp.DONE)


class TheClosingDialog(unittest.TestCase):

    def test_a_sample_still_running_is_not_said_to_have_exited(self) -> None:
        # 328 real runs: exit_code -1, observation ended by the window.
        kind, title, message = rp.closing_message(_summary(
            exit_code=-1,
            observation={"sample_exited": False, "ended_because": "window_elapsed",
                         "elapsed_seconds": 630}))

        self.assertNotIn("exited with", message)
        self.assertIn("still running", message)
        self.assertIn("630 s", message)

    def test_a_clean_exit_says_what_was_found(self) -> None:
        kind, _title, message = rp.closing_message(_summary())

        self.assertEqual(kind, "showinfo")
        self.assertIn("exited normally", message)
        self.assertIn("Likely Malicious", message)

    def test_a_crash_is_named_in_hex(self) -> None:
        _kind, _title, message = rp.closing_message(_summary(exit_code=3221225477))

        self.assertIn("0xC0000005 (access violation)", message)
        self.assertNotIn("3221225477", message)

    def test_a_sample_that_did_not_load_is_told_apart(self) -> None:
        kind, title, message = rp.closing_message(_summary(exit_code=3221225781))

        self.assertEqual(kind, "showwarning")
        self.assertIn("did not run", title)
        self.assertIn("0xC0000135", message)

    def test_a_cancelled_run_says_cancelled(self) -> None:
        kind, title, message = rp.closing_message(
            _summary(cancelled=True, cancellation_reason="Analyst pressed Cancel."))

        self.assertEqual((kind, title, message),
                         ("showwarning", "Cancelled", "Analyst pressed Cancel."))

    def test_exit_codes_seen_in_the_real_runs(self) -> None:
        cases = {
            0: "0", 1: "1", -1: "-1",
            1063: "1063 (a Windows service, which cannot run as a program)",
            3762504530: "0xE0434352 (unhandled .NET exception)",
            4294967295: "0xFFFFFFFF (-1)",
            None: "not captured",
        }
        for code, text in cases.items():
            with self.subTest(code=code):
                self.assertEqual(rp.exit_code_text(code), text)


class TheTiles(unittest.TestCase):

    def test_the_first_tile_is_the_runs_verdict(self) -> None:
        tiles = rp.findings_tiles(_summary())

        self.assertEqual(tiles["Verdict"], "Likely Malicious")
        self.assertEqual(tiles["band"], "High")
        self.assertNotIn("Score", tiles)

    def test_a_count_not_collected_is_a_dash_not_a_zero(self) -> None:
        tiles = rp.findings_tiles(_summary(findings={"highlights": []}))

        for label, _key in rp.COUNT_TILES:
            self.assertEqual(tiles[label], "-")

    def test_a_real_zero_stays_zero(self) -> None:
        tiles = rp.findings_tiles(_summary(findings={"counts": {"network_events": 0}}))

        self.assertEqual(tiles["Network Events"], "0")


class FindingTheRun(unittest.TestCase):

    def _case(self) -> Path:
        home = Path(tempfile.mkdtemp()) / "case"
        run = home / "dynamic_analysis" / "dynamic_runs" / "s_20261201_000000_abcd1234"
        (run / "metadata").mkdir(parents=True)
        (run / "reports").mkdir(parents=True)
        return home

    def test_findings_are_found_where_the_orchestrator_writes_them(self) -> None:
        home = self._case()
        findings = next(home.glob("dynamic_analysis/dynamic_runs/*/reports"))
        (findings / "dynamic_findings.json").write_text("{}", encoding="utf-8")

        found = rp.latest_existing(rp.findings_candidates(home))

        self.assertEqual(found, findings / "dynamic_findings.json")

    def test_the_newest_summary_wins(self) -> None:
        home = self._case()
        older = home / "dynamic_analysis" / "dynamic_runs" / "a" / "metadata"
        older.mkdir(parents=True)
        (older / "dynamic_run_summary.json").write_text("{}", encoding="utf-8")
        newer = next(home.glob("dynamic_analysis/dynamic_runs/s_*/metadata"))
        (newer / "dynamic_run_summary.json").write_text("{}", encoding="utf-8")
        past = time.time() - 3600
        os.utime(older / "dynamic_run_summary.json", (past, past))

        found = rp.latest_existing(rp.summary_candidates(home))

        self.assertEqual(found, newer / "dynamic_run_summary.json")

    def test_the_report_is_named_after_the_runs_own_sample(self) -> None:
        self.assertEqual(rp.report_stem(_summary(), r"C:\next\other sample.exe"),
                         "02db00ca3d50")
        self.assertEqual(rp.report_stem(None, r"C:\next\other sample.exe"), "other_sample")


# ---------------------------------------------------------------------------
# The window itself, with no Tk root
# ---------------------------------------------------------------------------

class _Var:
    def __init__(self, value=None):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Label:
    def __init__(self, text=""):
        self.text = text

    def configure(self, **kw):
        self.text = kw.get("text", self.text)

    def cget(self, _key):
        return self.text


def _window(case_home: Path):
    """The real `DynamicAnalysisWindow` methods on a stand-in with its attributes."""
    from gui.dynamic_window import DynamicAnalysisWindow as W

    w = types.SimpleNamespace()
    w.app = types.SimpleNamespace(cfg={}, case_dir_detected=None, latest_dynamic_result=None)
    for name in ("status_var", "summary_status_var", "summary_report_var", "metric_verdict_var",
                 "metric_process_var", "metric_network_var", "metric_filewrite_var",
                 "metric_suspicious_var", "metric_persistence_var", "progress_var"):
        setattr(w, name, _Var("-"))
    w.sample_var = _Var("")
    w.case_dir_var = _Var(str(case_home))
    w.dynamic_output_dir_var = _Var(str(case_home / "dynamic_analysis"))
    w.overall_text = _Label("0%")
    w.step_vars = {s: {"var": _Var(0), "status": _Label("idle")} for s in rp.STEPS}
    w.run_btn = w.cancel_btn = _Label()
    w.verdict_tile = None
    w.output = types.SimpleNamespace(insert=lambda *a: None, see=lambda *a: None)
    w.output_q = types.SimpleNamespace(put=lambda *_a: None)
    w.after = lambda _ms, fn=None: fn() if fn else None
    for name in ("_on_done", "_on_error", "_set_step", "_recalc_progress", "_apply_step_states",
                 "_apply_telemetry_steps", "_log_telemetry_outcome", "_get_case_home_dir",
                 "_get_dynamic_output_dir", "_short_display_path", "_export_dynamic_report",
                 "_find_latest_dynamic_summary", "_find_latest_dynamic_findings",
                 "_write_fallback_dynamic_html"):
        setattr(w, name, types.MethodType(getattr(W, name), w))
    return w


class TheWindowEndsARunFromTheRecord(unittest.TestCase):
    """`_on_done` with the summary the orchestrator hands it, as on 1 Dec."""

    def _run(self, summary):
        home = Path(tempfile.mkdtemp()) / "02db00ca3d50"
        meta = home / "dynamic_analysis" / "dynamic_runs" / "r" / "metadata"
        meta.mkdir(parents=True)
        (meta / "dynamic_run_summary.json").write_text(json.dumps(summary), encoding="utf-8")
        w = _window(home)
        dialogs = []

        def record(kind):
            return lambda title, message, **_k: dialogs.append((kind, title, message))

        box = types.SimpleNamespace(**{k: record(k) for k in (
            "showinfo", "showwarning", "showerror", "askyesno")})
        with mock.patch("gui.dynamic_window.messagebox", box), \
                mock.patch("gui.dynamic_window.combine_case", lambda *_a, **_k: {}), \
                mock.patch("gui.dynamic_window.webbrowser"):
            w._on_done(summary)
        return w, dialogs

    def test_procmon_that_never_started_is_on_screen(self) -> None:
        w, _ = self._run(_summary(
            capture_quality={"status": "poor",
                             "checks": _checks(procmon_started=False, parsed=False)},
            findings={}))

        steps = {s: item["status"].cget("text") for s, item in w.step_vars.items()}
        self.assertEqual(steps["Procmon start"], rp.FAILED)
        self.assertEqual(w.metric_process_var.get(), "-")
        self.assertEqual(steps["Report generation"], rp.DONE)
        self.assertEqual(w.overall_text.cget("text"), "100%")

    def test_the_verdict_tile_and_the_dialog(self) -> None:
        w, dialogs = self._run(_summary(
            exit_code=-1, observation={"sample_exited": False, "elapsed_seconds": 630}))

        self.assertEqual(w.metric_verdict_var.get(), "Likely Malicious")
        self.assertEqual(len(dialogs), 1)
        self.assertNotIn("exited with code", dialogs[0][2])

    def test_a_containment_refusal_is_not_reported_as_a_failure(self) -> None:
        w = _window(Path(tempfile.mkdtemp()))
        w.step_vars["Pre-checks"]["status"].configure(text=rp.DONE)
        w.step_vars["Procmon start"]["status"].configure(text=rp.RUNNING)
        dialogs = []
        box = types.SimpleNamespace(showerror=lambda *a, **k: dialogs.append(a))
        with mock.patch("gui.dynamic_window.messagebox", box):
            w._on_error("blocked: not contained", blocked=True)

        self.assertEqual(dialogs, [])
        self.assertEqual(w.summary_status_var.get(), "Not contained")
        self.assertEqual(w.step_vars["Sample execution"]["status"].cget("text"), rp.BLOCKED)
        self.assertEqual(w.step_vars["Procmon start"]["status"].cget("text"), rp.NOT_RUN)


class TheWindowUsesTheSharedConfig(unittest.TestCase):
    """The window builds its run config with `run_config.build_config`, like the agent."""

    def test_no_second_config_dict_in_the_window(self) -> None:
        import gui.dynamic_window as dw

        source = Path(dw.__file__).read_text(encoding="utf-8")
        start = source.index("def _start_dynamic_analysis")
        body = source[start:source.index("\n    def ", start + 10)]
        self.assertIn("build_config(", body)
        self.assertIsNone(re.search(r'"procmon_config_path"\s*:', body))

    def test_the_windows_settings_are_the_keys_build_config_reads(self) -> None:
        import gui.dynamic_window as dw
        from dynamic_analysis import run_config

        source = Path(run_config.__file__).read_text(encoding="utf-8")
        read = set(re.findall(r'cfg\.get\(\s*"(dynamic_[a-z_]+)"', source))
        window = Path(dw.__file__).read_text(encoding="utf-8")
        start = window.index("def _current_settings")
        body = window[start:window.index("\n    def ", start + 10)]
        written = set(re.findall(r'"(dynamic_[a-z_]+)"\s*:', body))

        self.assertEqual(written, read)


if __name__ == "__main__":
    unittest.main()
