"""The main window's Pipeline card and run inputs, now that they can be imported.

Step 4's first module. Everything here lived in
`gui/controllers/static_analysis_controller.py` and `gui/main_app.py`, behind a
display, with no test. The defects it covers were found by driving the real
controller headless over real samples on 1 Dec, not by reading it:

* every row the engine skipped, or the window never heard about, ended a
  successful run reading "done";
* `.NET metadata`, `API analysis` and `YARA` had no row, so their failures
  were invisible;
* the window refused to start without a capa rules folder, which the release
  zip does not ship.

The seam tests at the top are the fourth check from the 3 Sep pass: a name
written on both sides -- the engine's step names, the window's rows -- is
asserted equal, because a rename on one side fails silently on the other.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from gui import theme as T
from static_triage_engine import run_progress as rp
from static_triage_engine.run_progress import (
    CANCELLED,
    DONE,
    FAILED,
    IDLE,
    NONE_FOUND,
    NOT_APPLICABLE,
    NOT_RUN,
    RUNLOG_STEPS,
    RUNNING,
    SKIPPED,
    STEP_DISPLAY_ORDER,
    UNKNOWN,
    capa_rules,
    case_dir_from_console,
    case_home_of,
    case_layout,
    case_metadata,
    console_progress,
    final_pct,
    final_step_states,
    log_step_update,
    overall_percent,
    safe_case_name,
    static_dir_of,
    static_run_summary,
    virustotal_key_source,
)

ENGINE = Path(rp.__file__).with_name("engine.py").read_text(encoding="utf-8")
DEFAULT_COLOUR = T.status_colors("")


def _idle() -> dict[str, str]:
    return {key: IDLE for key in STEP_DISPLAY_ORDER}


class TheRowsAreTheEngineSteps(unittest.TestCase):
    """Producer and consumer agree on the names, asserted from the source."""

    def test_every_step_the_engine_logs_has_a_row(self) -> None:
        logged = set(re.findall(r'_run_step\(\s*"(\w+)"', ENGINE))
        logged |= set(re.findall(r'_run_hash_step\("(\w+)"\)', ENGINE))
        logged |= set(re.findall(r'"STEP_(?:START|DONE|FAIL) (\w+)', ENGINE))
        self.assertTrue({"capa", "yara", "api_analysis", "dotnet_meta", "md5"} <= logged,
                        "the scan of engine.py found too little to be trusted")
        missing = {rp.step_key(name) for name in logged} - set(STEP_DISPLAY_ORDER)
        self.assertFalse(missing, f"steps the engine logs with no row: {sorted(missing)}")

    def test_every_runlog_entry_is_one_the_end_of_run_reads(self) -> None:
        written = set(re.findall(r'runlog\["(\w+)"\]\s*=', ENGINE)) - {"virustotal", "floss"}
        self.assertEqual(written, set(RUNLOG_STEPS))

    def test_the_three_steps_that_had_no_row_have_one(self) -> None:
        for step in ("dotnet_meta", "api_analysis", "yara"):
            self.assertIn(step, STEP_DISPLAY_ORDER)

    def test_every_word_a_row_can_show_has_a_colour(self) -> None:
        for word in (IDLE, RUNNING, DONE, SKIPPED, FAILED, NOT_APPLICABLE, CANCELLED,
                     NOT_RUN, NONE_FOUND, UNKNOWN):
            with self.subTest(word=word):
                self.assertNotEqual(T.status_colors(word), DEFAULT_COLOUR)

    def test_strings_no_longer_claims_to_be_a_linux_tool(self) -> None:
        self.assertNotIn("Linux", rp.STEP_LABELS["strings"])


class TheLogLine(unittest.TestCase):
    def test_start_is_running(self) -> None:
        update = log_step_update("2026-12-01T05:14:27Z STEP_START capa")
        self.assertEqual((update.step, update.pct, update.status), ("capa", 15, RUNNING))

    def test_done_is_done(self) -> None:
        self.assertEqual(log_step_update("STEP_DONE capa rc=0 dur=13.9").status, DONE)

    def test_a_skipped_step_says_so(self) -> None:
        self.assertEqual(log_step_update("STEP_DONE capa rc=0 dur=0.0 skipped").status, SKIPPED)

    def test_the_engine_writes_the_token_it_reads(self) -> None:
        self.assertIn('" skipped" if skipped else ""', ENGINE)
        for step in ("extract", "lief_meta", "strings"):
            self.assertIn(f'"STEP_DONE {step} rc=0 dur=0 skipped"', ENGINE)

    def test_a_missing_linux_tool_on_windows_is_not_applicable(self) -> None:
        line = "STEP_FAIL file rc=-1 dur=0.005 err=[WinError 2] The system cannot find the file specified"
        self.assertEqual(log_step_update(line, windows=True).status, NOT_APPLICABLE)
        self.assertEqual(log_step_update(line, windows=False).status, FAILED)

    def test_capa_not_found_is_a_failure_not_a_shrug(self) -> None:
        line = ("STEP_FAIL capa rc=2 dur=0.1 err=capa did not run: capa was not found "
                "beside the executable, under tools/, or on PATH")
        self.assertEqual(log_step_update(line, windows=True).status, FAILED)

    def test_a_cancelled_step(self) -> None:
        self.assertEqual(log_step_update("STEP_FAIL capa rc=1 err=cancelled").status, CANCELLED)

    def test_an_alias_lands_on_its_row(self) -> None:
        self.assertEqual(log_step_update("STEP_START file1").step, "file")

    def test_anything_else_is_nothing(self) -> None:
        self.assertIsNone(log_step_update("CASE_DONE total_sec=18.6 verdict=x score=1"))


class TheConsole(unittest.TestCase):
    def test_a_report_line_finishes_the_report_row(self) -> None:
        progress = console_progress("[+] report.html: C:\\cases\\x\\report.html")
        self.assertEqual(progress.steps[0].status, DONE)

    def test_no_pdf_is_not_a_report(self) -> None:
        self.assertIsNone(console_progress("[+] report.pdf: None"))

    def test_nothing_to_triage_is_none_not_running(self) -> None:
        progress = console_progress("[subfile:triage] selected=0 limit=5")
        self.assertEqual((progress.steps[0].step, progress.steps[0].status), ("subfiles", NONE_FOUND))

    def test_triage_starting(self) -> None:
        progress = console_progress("[subfile:triage] selected=3 limit=25")
        self.assertEqual(progress.steps[0].status, RUNNING)
        self.assertEqual(progress.running, "Subfile triage: 0/3")

    def test_a_subfile_starting_shows_its_count(self) -> None:
        progress = console_progress("[subfile:start] 2/5 Program Files helper.exe")
        self.assertEqual((progress.steps[0].pct, progress.steps[0].status), (40, "2/5"))
        self.assertIn("Program Files helper.exe", progress.status)

    def test_the_last_subfile_finishes_the_row(self) -> None:
        self.assertEqual(console_progress("[subfile:done] 5/5 x.dll score=1 verdict=y").steps[0].status,
                         DONE)
        self.assertEqual(console_progress("[subfile:done] 2/5 x.dll score=1 verdict=y").steps[0].status,
                         "2/5")

    def test_the_case_folder_is_found_only_when_it_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(case_dir_from_console(f"[+] Case: {tmp}"), Path(tmp))
            self.assertIsNone(case_dir_from_console(f"[+] Case: {tmp}\\nope"))


class TheEndOfARun(unittest.TestCase):
    """`final_step_states`: the engine's record decides, never a sweep to "done"."""

    HASH_ONLY_RUNLOG = {
        # Extraction disabled: the engine writes no entry at all.
        "pe_meta": {"returncode": 0, "skipped": False},
        "dotnet_meta": {"returncode": 0, "skipped": False},
        "lief_meta": {"returncode": 0, "skipped": False},
        "file": {"returncode": -1},
        "strings": {"returncode": 0, "skipped": True},
        "api_analysis": {"returncode": 0},
        "yara": {"returncode": 0},
        "capa": {"returncode": 0, "skipped": True, "reason": "Skipped capa: file size 138 MB"},
        "iocs": {"returncode": 0},
    }

    def _final(self, shown=None, **kw):
        kw.setdefault("rc", 0)
        return final_step_states(shown or _idle(), **kw)

    def test_the_hash_only_shape(self) -> None:
        shown = _idle()
        shown.update(md5=DONE, sha1=DONE, sha256=DONE, capa=DONE, file=NOT_APPLICABLE)
        final = self._final(shown, runlog=self.HASH_ONLY_RUNLOG,
                            summary={"subfiles_rollup": {"enabled": False}}, report_written=True)
        self.assertEqual(final["extract"], SKIPPED)
        self.assertEqual(final["strings"], SKIPPED)
        self.assertEqual(final["capa"], SKIPPED, "capa skipped for size read as a finished scan")
        self.assertEqual(final["subfiles"], SKIPPED)
        self.assertEqual(final["file"], NOT_APPLICABLE)
        self.assertEqual(final["lief_meta"], DONE)

    def test_a_row_whose_line_never_arrived_is_read_from_the_record(self) -> None:
        final = self._final(runlog={"yara": {"returncode": 0}})
        self.assertEqual(final["yara"], DONE)

    def test_a_failure_in_the_record_is_a_failure(self) -> None:
        final = self._final(runlog={"yara": {"returncode": 2, "stderr": "YARA rules directory not found"}})
        self.assertEqual(final["yara"], FAILED)

    def test_without_the_record_nothing_is_claimed(self) -> None:
        final = self._final(runlog=None)
        for key in RUNLOG_STEPS:
            with self.subTest(step=key):
                self.assertEqual(final[key], UNKNOWN)

    def test_nothing_reads_done_unless_the_record_says_so(self) -> None:
        everything_skipped = {key: {"returncode": 0, "skipped": True} for key in RUNLOG_STEPS}
        final = self._final(runlog=everything_skipped)
        self.assertFalse([k for k in RUNLOG_STEPS if final[k] == DONE])

    def test_a_cancelled_run(self) -> None:
        shown = _idle()
        shown.update(md5=DONE, capa=RUNNING)
        final = self._final(shown, rc=-1, cancelled=True)
        self.assertEqual((final["md5"], final["capa"], final["iocs"]), (DONE, CANCELLED, NOT_RUN))

    def test_a_failed_run(self) -> None:
        shown = _idle()
        shown.update(md5=DONE, subfiles="2/5")
        final = self._final(shown, rc=1)
        self.assertEqual((final["subfiles"], final["report"]), (FAILED, NOT_RUN))

    def test_subfile_triage_is_read_from_the_rollup(self) -> None:
        for rollup, expected in (({"enabled": True, "count": 3}, DONE),
                                 ({"enabled": True, "count": 0}, NONE_FOUND),
                                 ({"enabled": False, "count": 0}, SKIPPED)):
            with self.subTest(rollup=rollup):
                self.assertEqual(self._final(summary={"subfiles_rollup": rollup})["subfiles"], expected)
        self.assertEqual(self._final(summary=None)["subfiles"], UNKNOWN)

    def test_the_report_needs_a_file(self) -> None:
        self.assertEqual(self._final(report_written=True)["report"], DONE)
        self.assertEqual(self._final(report_written=False)["report"], UNKNOWN)

    def test_every_ending_fills_the_overall_bar(self) -> None:
        for kw in ({"rc": 0, "runlog": self.HASH_ONLY_RUNLOG}, {"rc": 1}, {"rc": -1, "cancelled": True},
                   {"rc": 0, "runlog": None}):
            with self.subTest(**{k: str(v)[:20] for k, v in kw.items()}):
                self.assertEqual(overall_percent(self._final(**kw).values()), 100)

    def test_a_step_that_never_ran_has_an_empty_bar(self) -> None:
        self.assertEqual(final_pct(NOT_RUN), 0)
        self.assertEqual(final_pct(SKIPPED), 100)


def _rules(root: Path, *, yml: bool = True, sig: bool = True) -> tuple[Path, Path]:
    rules, sigs = root / "capa-rules" / "rules", root / "sigs"
    rules.mkdir(parents=True)
    sigs.mkdir()
    if yml:
        (rules / "a.yml").write_text("rule: {}", encoding="utf-8")
    if sig:
        (sigs / "a.sig").write_bytes(b"\0")
    return rules, sigs


class TheCapaRules(unittest.TestCase):
    def test_a_usable_pair_is_handed_over(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules, sigs = _rules(Path(tmp))
            capa = capa_rules(str(rules.parent), str(sigs))
            self.assertTrue(capa.external)
            self.assertEqual(capa.rules, rules, "the parent folder normalises to rules/")
            self.assertEqual(capa.source, "folder")

    def test_no_rules_folder_is_not_a_reason_to_refuse(self) -> None:
        capa = capa_rules("G:\\no-such-capa-rules", "G:\\no-such-sigs")
        self.assertFalse(capa.external)
        self.assertEqual(capa.source, "embedded")
        self.assertIn("embedded", capa.note)

    def test_rules_without_sigs_hand_over_neither(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules, sigs = _rules(Path(tmp), sig=False)
            capa = capa_rules(str(rules), str(sigs))
            self.assertEqual((capa.rules, capa.sigs), (None, None))

    def test_the_default_folder_is_named_when_it_is_what_the_engine_will_use(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules, _ = _rules(Path(tmp))
            capa = capa_rules("", "", default_rules=rules)
            self.assertEqual(capa.source, "default")
            self.assertIn(str(rules), capa.note)


class TheVirusTotalKey(unittest.TestCase):
    def test_the_field_wins(self) -> None:
        self.assertEqual(virustotal_key_source("abc", {"VT_API_KEY": "env"}), "window")

    def test_the_environment_is_named(self) -> None:
        self.assertEqual(virustotal_key_source("  ", {"VT_API_KEY": "env"}), "environment")

    def test_neither(self) -> None:
        self.assertEqual(virustotal_key_source("", {"VT_API_KEY": " "}), "")


class TheCaseFolder(unittest.TestCase):
    def test_the_case_name_is_made_safe(self) -> None:
        self.assertEqual(safe_case_name("my case: v2/x"), "my_case_v2_x")
        self.assertEqual(safe_case_name("..."), "static_case")
        self.assertEqual(safe_case_name(""), "static_case")

    def test_the_layout(self) -> None:
        home, static = case_layout(Path("C:/cases"), "a b")
        self.assertEqual((home, static), (Path("C:/cases/a_b"), Path("C:/cases/a_b/static_analysis")))
        self.assertEqual(case_home_of(static), home)
        self.assertEqual(case_home_of(home / "dynamic_analysis"), home)
        self.assertEqual(case_home_of(home), home)
        self.assertEqual(static_dir_of(home), static)
        self.assertEqual(static_dir_of(static), static)

    def test_the_metadata(self) -> None:
        meta = case_metadata(Path("C:/c/x"), Path("C:/c/x/static_analysis"), Path("D:/s/a.exe"), "t")
        self.assertEqual(meta["sample_name"], "a.exe")
        self.assertEqual(meta["dynamic_analysis_dir"], str(Path("C:/c/x/dynamic_analysis")))


class TheRunSummary(unittest.TestCase):
    def _summary(self, result):
        return static_run_summary(test_name="t", sample_path="s", case_home=Path("h"),
                                  static_dir=Path("h/static_analysis"), completed_at="now",
                                  result=result)

    def test_it_carries_the_band(self) -> None:
        saved = self._summary({"verdict": "Needs Review", "severity": "Medium", "risk_score": 7,
                               "confidence": "Moderate confidence"})
        self.assertEqual((saved["verdict"], saved["severity"], saved["score"]),
                         ("Needs Review", "Medium", "7"))

    def test_an_empty_result_says_so(self) -> None:
        saved = self._summary({})
        self.assertEqual((saved["verdict"], saved["score"], saved["severity"]), ("-", "-", ""))


# ---------------------------------------------------------------------------
# The real controller, without a display
# ---------------------------------------------------------------------------

class _Label:
    def __init__(self, text: str = IDLE) -> None:
        self.text = text

    def configure(self, **kw) -> None:
        self.text = kw.get("text", self.text)

    def cget(self, _key: str) -> str:
        return self.text


class _App:
    def __init__(self) -> None:
        self.step_widgets = {key: {"status": _Label(), "pct": 0} for key in STEP_DISPLAY_ORDER}
        self.overall = None

    def _set_step(self, key, pct, status) -> None:
        self.step_widgets[key]["status"].configure(text=status)
        self.step_widgets[key]["pct"] = pct

    def _recalc_overall(self) -> None:
        self.overall = overall_percent(w["status"].text for w in self.step_widgets.values())


class TheControllerEndToEnd(unittest.TestCase):
    """Folder on disk -> the real `_settle_steps` -> the rows."""

    def test_a_hash_only_run_ends_with_its_skips_showing(self) -> None:
        from gui.controllers.static_analysis_controller import StaticAnalysisController

        with tempfile.TemporaryDirectory() as tmp:
            static = Path(tmp) / "static_analysis"
            static.mkdir()
            (static / "runlog.json").write_text(json.dumps(TheEndOfARun.HASH_ONLY_RUNLOG), encoding="utf-8")
            (static / "summary.json").write_text(
                json.dumps({"subfiles_rollup": {"enabled": False, "count": 0}}), encoding="utf-8")
            (static / "report.html").write_text("<html/>", encoding="utf-8")

            app = _App()
            for key in ("md5", "sha1", "sha256", "capa", "report", "finalize"):
                app._set_step(key, 100, DONE)
            StaticAnalysisController(app)._settle_steps(0, False, static)

        rows = {key: w["status"].text for key, w in app.step_widgets.items()}
        self.assertEqual((rows["extract"], rows["strings"], rows["capa"], rows["subfiles"]),
                         (SKIPPED, SKIPPED, SKIPPED, SKIPPED))
        self.assertEqual(rows["file"], FAILED, "rc=-1 with no n/a line seen is a failure")
        self.assertEqual(app.overall, 100)

    def test_the_window_starts_without_a_capa_rules_folder(self) -> None:
        from gui.main_app import App

        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "a.exe"
            sample.write_bytes(b"MZ")
            fake = SimpleNamespace(
                sample_var=SimpleNamespace(get=lambda: str(sample)),
                case_var=SimpleNamespace(get=lambda: ""),
                case_root_var=SimpleNamespace(get=lambda: str(Path(tmp) / "cases")),
                rules_var=SimpleNamespace(get=lambda: "G:\\no-such-capa-rules"),
                sigs_var=SimpleNamespace(get=lambda: "G:\\no-such-sigs"),
            )
            fake._capa_rules = lambda: App._capa_rules(fake)
            got_sample, case, _root, capa = App._validate_inputs(fake)

        self.assertEqual((got_sample, case), (sample, "a"))
        self.assertFalse(capa.external)


if __name__ == "__main__":
    unittest.main()
