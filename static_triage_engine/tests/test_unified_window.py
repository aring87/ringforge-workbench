"""The Unified Report, from its own methods, over case folders built here.

Found on 1 Dec by driving the real window over 1,625 real cases (the 799 sweep
cases, and the spec, extension and API cases the last three passes left;
`G:\\ringforge-artifacts\\unified-polish-20261201`):

* **The case page never said how the sample ran.** A DLL is hosted by
  `rundll32` and called at an export the bench chose, or DllMain only; a run
  can end with the sample still running, or never loaded. The run summary
  records it (`observation.launch`, `exit_code`); the page showed none of it.
* **A case with only per-request API records read "Manual API Tester: NOT
  FOUND".** Every completed request writes one since 1 Dec, exported or not.
* **Open Report Folder made the folder** before any report existed.
* **The report showed a saved verdict, not the case** (agreed by the user, 1
  Dec): it combines the case on Scan and on Generate now, and saves it.
"""

import json
import shutil
import tempfile
import types
import unittest
from pathlib import Path

from dynamic_analysis.run_progress import run_facts
from static_triage_engine.verdict_report import render_verdict_report
from verdict.case_artifacts import detect_artifacts

DLL_RUN = {
    "exit_code": 0, "verdict": "Needs Review",
    "observation": {"sample_exited": True, "elapsed_seconds": 602, "window_seconds": 900,
                    "ended_because": "post_exit_observation_complete",
                    "launch": {"hosted": True, "host_image": "rundll32.exe", "export": "#16",
                               "export_reason": "no entry-point export; DllMain only"}},
}


class HowTheSampleRan(unittest.TestCase):
    def test_a_dllmain_only_launch_says_no_export_was_called(self) -> None:
        rows = dict(run_facts(DLL_RUN))
        self.assertIn("hosted by rundll32.exe", rows["Launched"])
        self.assertIn("DllMain only: no export called", rows["Launched"])
        self.assertIn("#16", rows["Launched"])
        self.assertEqual(rows["Ended"], "exited with 0")
        self.assertIn("602 s of a 900 s window", rows["Watched"])

    def test_a_named_export_is_named(self) -> None:
        run = json.loads(json.dumps(DLL_RUN))
        run["observation"]["launch"].update(export="xlAutoOpen", export_reason="entry-point export")
        self.assertEqual(dict(run_facts(run))["Launched"],
                         "as a DLL, hosted by rundll32.exe; export xlAutoOpen (entry-point export)")

    def test_a_program_a_loader_failure_and_a_run_still_going(self) -> None:
        program = {"exit_code": 3221225781,
                   "observation": {"launch": {"hosted": False}, "sample_exited": True}}
        rows = dict(run_facts(program))
        self.assertEqual(rows["Launched"], "directly, as a program")
        self.assertIn("did not run: Windows could not load it, 0xC0000135", rows["Ended"])
        still = {"exit_code": -1, "observation": {"sample_exited": False}}
        self.assertEqual(dict(run_facts(still))["Ended"],
                         "still running when the observation window closed")

    def test_no_dynamic_run_says_nothing(self) -> None:
        self.assertEqual(run_facts(None), [])
        self.assertEqual(run_facts({}), [])

    def test_the_page_draws_it(self) -> None:
        verdict = {"band": "Single Observation", "verdict": "Needs Review", "severity": "Medium",
                   "domain": "malware", "evidence": [], "coverage": {}, "modules_run": ["dynamic"]}
        page = render_verdict_report(verdict, case_name="c", run=run_facts(DLL_RUN))
        self.assertIn("<h2>How the sample ran</h2>", page)
        self.assertIn("DllMain only: no export called", page)
        self.assertNotIn("How the sample ran", render_verdict_report(verdict, case_name="c"))


class _Var:
    def __init__(self, value="-"):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Text:
    def __init__(self):
        self.content = ""

    def configure(self, **_k):
        pass

    def delete(self, *_a):
        self.content = ""

    def insert(self, _where, text):
        self.content += text


class _StandIn(unittest.TestCase):
    """The real window's own methods on a stand-in, its dialogs recorded."""

    def setUp(self) -> None:
        import gui.unified_report_window as uw

        self.uw = uw
        self.root = Path(tempfile.mkdtemp())
        self.dialogs = []
        self._saved = uw.messagebox
        uw.messagebox = types.SimpleNamespace(
            showinfo=lambda t, m="", **k: self.dialogs.append(("info", m)),
            showwarning=lambda t, m="", **k: self.dialogs.append(("warning", m)),
            showerror=lambda t, m="", **k: self.dialogs.append(("error", m)))

    def tearDown(self) -> None:
        self.uw.messagebox = self._saved
        shutil.rmtree(self.root, ignore_errors=True)

    def _window(self, case_dir):
        W = self.uw.UnifiedReportWindow
        w = types.SimpleNamespace(parent=None, case_dir=None, output_report_path=None,
                                  detected_artifacts={}, verdict_tile=None,
                                  case_verdict=None, combine_note="",
                                  opened_with=(None, None))
        for name in ("case_path_var", "status_var", "case_name_var", "modules_var",
                     "report_path_var", "overall_verdict_var"):
            setattr(w, name, _Var())
        w.artifacts_text, w.summary_text, w.preview_text = _Text(), _Text(), _Text()
        w.lift = w.focus_force = w.after = lambda *a, **k: None
        for name, attr in vars(W).items():
            if callable(attr) and not name.startswith("__") and not name.startswith("_build_ui") \
                    and name != "_build_top_banner":
                setattr(w, name, types.MethodType(attr, w))
        w.case_path_var.set(str(case_dir))
        return w

    def _dll_case(self):
        case = self.root / "dll-case"
        run = case / "dynamic_analysis" / "dynamic_runs" / "r1" / "metadata"
        run.mkdir(parents=True)
        (run / "dynamic_run_summary.json").write_text(json.dumps(DLL_RUN), encoding="utf-8")
        (case / "combined_verdict.json").write_text(json.dumps({
            "band": "Single Observation", "verdict": "Needs Review", "severity": "Medium",
            "domain": "malware", "evidence": [], "coverage": {}, "modules_run": ["dynamic"]}),
            encoding="utf-8")
        return case


class TheWindowsOwnMethods(_StandIn):
    def test_the_report_and_the_summary_say_how_it_ran(self) -> None:
        case = self._dll_case()
        w = self._window(case)
        w._scan_case_dir()
        self.assertIn("How the sample ran:", w.summary_text.content)
        self.assertIn("DllMain only", w.summary_text.content)
        w._generate_report()
        page = (case / "unified_report" / "unified_report.html").read_text(encoding="utf-8")
        self.assertIn("<h2>How the sample ran</h2>", page)

    def test_open_report_folder_creates_nothing(self) -> None:
        case = self._dll_case()
        w = self._window(case)
        w._scan_case_dir()
        w._open_report_folder()
        self.assertFalse((case / "unified_report").exists())
        self.assertEqual(self.dialogs[-1][0], "info")

    def test_a_case_with_only_request_records_has_the_api_tester(self) -> None:
        case = self.root / "api-case"
        (case / "api_analysis" / "requests").mkdir(parents=True)
        (case / "api_analysis" / "requests" / "20261201_000000_000000_GET_v1.json").write_text(
            json.dumps({"module": "manual_api_tester", "verdict": {"verdict": "Needs Review"}}),
            encoding="utf-8")
        self.assertTrue(detect_artifacts(case)["Manual API Tester"]["found"])


EXTENSION_MANIFEST = {
    "manifest_version": 3, "name": "Page Helper", "version": "1.2.0",
    "permissions": ["tabs", "storage", "cookies", "scripting", "downloads", "history",
                    "webRequest"],
    "host_permissions": ["<all_urls>"],
    "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}],
}


class TheReportShowsTheCase(_StandIn):
    """**Agreed by the user, 1 Dec: the report combines the case.**

    It showed the saved `combined_verdict.json`, which the Spec, Extension and
    API windows never write: all 822 such cases measured read "Insufficient
    Coverage" on the page, with the old points score on the tile.
    """

    def _extension_case(self, name="ext-case"):
        case = self.root / name
        saved = case / "browser_extension_analysis"
        saved.mkdir(parents=True)
        (saved / "browser_extension_analysis.json").write_text(
            json.dumps({"manifest": EXTENSION_MANIFEST}), encoding="utf-8")
        return case

    def _saved_verdicts(self, case):
        return {where: json.loads((case / where).read_text(encoding="utf-8"))["verdict"]
                for where in ("combined_verdict.json", "metadata/combined_verdict.json")}

    def test_an_extension_case_reads_what_it_holds_on_tile_page_and_file(self) -> None:
        from static_triage_engine.combine_case import combine_case

        case = self._extension_case()
        expected = combine_case(case, write_output=False)["verdict"]
        self.assertNotEqual(expected, "Insufficient Coverage")
        w = self._window(case)
        w._scan_case_dir()
        self.assertEqual(w.overall_verdict_var.get(), expected)
        self.assertEqual(set(self._saved_verdicts(case).values()), {expected})
        self.assertIn("combined and saved", w.status_var.get())
        w._generate_report()
        page = (case / "unified_report" / "unified_report.html").read_text(encoding="utf-8")
        self.assertIn(expected, page)
        self.assertNotIn("Insufficient Coverage", page)
        data = json.loads((case / "unified_report" / "unified_report.json").read_text(encoding="utf-8"))
        self.assertEqual(data["overall_verdict"], expected)
        self.assertEqual(data["verdict_json"]["verdict"], expected)

    def test_a_stale_saved_verdict_is_replaced_and_the_change_said(self) -> None:
        case = self._extension_case()
        (case / "combined_verdict.json").write_text(json.dumps(
            {"verdict": "Low Suspicion", "band": "No Evidence", "modules_run": ["extension"]}),
            encoding="utf-8")
        w = self._window(case)
        w._scan_case_dir()
        now = w.overall_verdict_var.get()
        self.assertNotEqual(now, "Low Suspicion")
        self.assertIn(f"was Low Suspicion, now {now}", w.status_var.get())
        self.assertEqual(set(self._saved_verdicts(case).values()), {now})
        # Found driving all 1,625: Generate combines again after Scan saved,
        # and the change went unsaid on every one of the 12 that moved.
        w._generate_report()
        self.assertIn("Unified report created", w.status_var.get())
        self.assertIn(f"was Low Suspicion, now {now}", w.status_var.get())

    def test_a_folder_where_no_module_ran_is_not_written_to(self) -> None:
        folder = self.root / "picked-by-mistake"
        folder.mkdir()
        w = self._window(folder)
        w._scan_case_dir()
        self.assertEqual(w.overall_verdict_var.get(), "Insufficient Coverage")
        self.assertEqual(list(folder.iterdir()), [])
        self.assertIn("no module has run", w.status_var.get())

    def test_where_nothing_combines_the_saved_verdict_stays_and_is_not_rewritten(self) -> None:
        case = self._dll_case()  # a run summary without categories
        before = (case / "combined_verdict.json").read_bytes()
        w = self._window(case)
        w._scan_case_dir()
        self.assertEqual(w.overall_verdict_var.get(), "Needs Review")
        self.assertEqual((case / "combined_verdict.json").read_bytes(), before)
        self.assertFalse((case / "metadata").exists())
        self.assertIn("showing the saved verdict", w.status_var.get())

    def test_generate_combines_what_finished_after_scan(self) -> None:
        case = self.root / "later"
        case.mkdir()
        w = self._window(case)
        w._scan_case_dir()
        self.assertEqual(w.overall_verdict_var.get(), "Insufficient Coverage")
        self._extension_case("later-src")
        (self.root / "later-src" / "browser_extension_analysis").rename(
            case / "browser_extension_analysis")
        w._generate_report()
        now = w.overall_verdict_var.get()
        self.assertNotEqual(now, "Insufficient Coverage")
        page = (case / "unified_report" / "unified_report.html").read_text(encoding="utf-8")
        self.assertIn(now, page)
        self.assertEqual(set(self._saved_verdicts(case).values()), {now})

    def test_a_combine_failure_shows_the_saved_verdict_and_says_so(self) -> None:
        case = self._extension_case()
        (case / "combined_verdict.json").write_text(json.dumps(
            {"verdict": "Needs Review", "band": "Single Observation",
             "modules_run": ["extension"]}), encoding="utf-8")
        saved_combine = self.uw.combine_case

        def broken(*_a, **_k):
            raise ValueError("unreadable record")

        self.uw.combine_case = broken
        try:
            w = self._window(case)
            w._scan_case_dir()
        finally:
            self.uw.combine_case = saved_combine
        self.assertEqual(w.overall_verdict_var.get(), "Needs Review")
        self.assertEqual(self.dialogs[-1][0], "warning")
        self.assertIn("unreadable record", self.dialogs[-1][1])

    def test_a_module_folder_opens_its_case(self) -> None:
        case = self._extension_case()
        w = self._window(case / "browser_extension_analysis")
        w._scan_case_dir()
        self.assertEqual(w.case_dir, case)
        self.assertTrue((case / "combined_verdict.json").exists())
        self.assertFalse((case / "browser_extension_analysis" / "combined_verdict.json").exists())


if __name__ == "__main__":
    unittest.main()
