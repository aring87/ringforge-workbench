"""What the Spec Analysis window shows and writes, from the window's own methods.

Found on 1 Dec by driving the real window over the 300 APIs.guru specs in
`G:\\spec-corpus` and a set of awkward inputs (scripts and results in
`G:\\ringforge-artifacts\\spec-polish-20261201`):

* **The window never showed a verdict.** Its fifth tile, "Confidence", was the
  parser's confidence in its own reading -- the thing the report's banner
  stopped carrying on 3 Sep. It read "high" on 25 of the 27 specs whose case is
  "Multiple Weaknesses".
* **A failed parse after a good one left the good one on screen.** The tiles,
  table and notes stayed, the status said "Parse failed", the latest page was
  still the good spec's -- and the case's verdict was already "Insufficient
  Coverage", because the engine writes the failure where `combine_case` reads.
* **Looking created folders.** A refused file type, a missing path, a URL that
  404'd, and Open Latest Report / Open Case Files before any analysis each left
  an empty case folder, which `combine_case` read as a malware case with
  nothing collected.
* **A downloaded spec lost its address.** The field was overwritten with the
  local copy and the URL was recorded nowhere.

The window's methods run here bound to a stand-in with the same attributes;
dialogs and opens are recorded, not shown.
"""

import functools
import http.server
import json
import shutil
import tempfile
import threading
import types
import unittest
from pathlib import Path

from static_triage_engine.api_spec_analysis import analyze_api_spec
from static_triage_engine.combine_case import combine_case
from static_triage_engine.run_progress import case_name_for
from static_triage_engine.spec_report import (
    WINDOW_TILES,
    spec_case_name,
    spec_verdict,
    window_view,
    write_spec_outputs,
)

PETSTORE = Path(__file__).resolve().parents[2] / "test_specs" / "petstore3_openapi.json"

#: Global bearer auth, and a destructive admin route that opts out of it: the
#: one shape `destructive_admin_surface` fires on, so this bands Needs Review.
ADMIN_OPT_OUT = {
    "openapi": "3.0.3", "info": {"title": "Opt-out admin", "version": "1"},
    "servers": [{"url": "https://api.example.test"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/admin/users/{id}": {"delete": {
            "summary": "Delete a user", "security": [],
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "responses": {"204": {"description": "gone"}}}},
        "/things": {"get": {"summary": "List things", "responses": {"200": {"description": "ok"}}}},
    },
}


def _analysed(document_or_path, root: Path):
    path = Path(document_or_path) if isinstance(document_or_path, (str, Path)) else None
    if path is None:
        path = root / "spec.json"
        path.write_text(json.dumps(document_or_path), encoding="utf-8")
    out = root / "out"
    out.mkdir(exist_ok=True)
    return analyze_api_spec(path, out)


class TheWindowShowsTheBand(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_the_tiles_lead_with_the_verdict_and_carry_no_confidence(self) -> None:
        self.assertEqual(WINDOW_TILES[0], "Verdict")
        self.assertNotIn("Confidence", WINDOW_TILES)

    def test_a_weak_spec_shows_its_band_not_the_parser_confidence(self) -> None:
        result = _analysed(ADMIN_OPT_OUT, self.root)
        self.assertEqual(result["confidence"], "high")
        view = window_view(result)
        self.assertEqual(view["tiles"]["Verdict"], "Needs Review")
        self.assertNotIn("high", view["tiles"].values())
        self.assertEqual(view["status"], "Parsed 2 endpoints: Needs Review")

    def test_confidence_is_in_the_summary_saying_what_it_measures(self) -> None:
        view = window_view(_analysed(PETSTORE, self.root))
        self.assertIn("Parser confidence: high", view["summary"])
        self.assertIn("not how risky the API is", view["summary"])

    def test_the_tile_the_page_and_the_case_agree(self) -> None:
        for document in (PETSTORE, ADMIN_OPT_OUT):
            with self.subTest(document=str(document)[:30]):
                root = Path(tempfile.mkdtemp(dir=self.root))
                result = _analysed(document, root)
                spec_dir = root / "case" / "spec_analysis"
                _, page = write_spec_outputs(spec_dir, result, None, "20261201_000000")
                verdict = window_view(result)["tiles"]["Verdict"]
                self.assertEqual(verdict, spec_verdict(result)[0])
                self.assertEqual(verdict, combine_case(root / "case", write_output=False)["verdict"])
                self.assertIn(verdict, page.read_text(encoding="utf-8"))

    def test_the_table_and_counts_are_the_results(self) -> None:
        result = _analysed(PETSTORE, self.root)
        view = window_view(result)
        self.assertEqual(len(view["rows"]), result["summary"]["endpoint_count"])
        self.assertEqual(view["tiles"]["Endpoints"], str(result["summary"]["endpoint_count"]))
        self.assertEqual(len(view["rows"][0]), 8)

    def test_a_failed_parse_shows_no_counts_and_bands_as_the_case_does(self) -> None:
        bad = self.root / "bad.json"
        bad.write_text("<html>404</html>", encoding="utf-8")
        result = analyze_api_spec(bad, self.root)
        view = window_view(result)
        self.assertEqual(view["tiles"]["Verdict"], "Insufficient Coverage")
        self.assertEqual({v for k, v in view["tiles"].items() if k != "Verdict"}, {"-"})
        self.assertEqual(view["rows"], [])
        self.assertIn("JSONDecodeError", view["notes"])
        self.assertTrue(view["status"].startswith("Parse failed"))

    def test_nothing_ran_shows_nothing(self) -> None:
        view = window_view(None, "Spec file not found")
        self.assertEqual(set(view["tiles"].values()), {"-"})
        self.assertEqual(view["rows"], [])


SAMPLE = "C:/samples/default-browser-agent_f17f02d7.exe"


class ASpecGetsACaseOfItsOwn(unittest.TestCase):
    """Agreed 1 Dec. The main window's case field follows its sample and is
    saved in `config.json`, so a spec used to join the last sample's malware
    case -- and turned the measured one from "Low Suspicion" to "Needs
    Review" with a posture finding about an unrelated API."""

    def test_it_is_named_after_the_spec(self) -> None:
        self.assertEqual(spec_case_name("", "", "G:/specs/petstore3_openapi.json"),
                         case_name_for("petstore3_openapi"))

    def test_a_case_the_main_window_derived_from_its_sample_is_not_used(self) -> None:
        stem = "default-browser-agent_f17f02d7"
        for derived in (case_name_for(stem), stem[:64]):
            with self.subTest(derived=derived):
                self.assertEqual(spec_case_name(derived, SAMPLE, "G:/specs/billing-api.yaml"),
                                 "billing-api")

    def test_a_typed_case_is_used_as_typed(self) -> None:
        self.assertEqual(spec_case_name("Incident 42", SAMPLE, "G:/specs/billing-api.yaml"),
                         "Incident 42")
        self.assertEqual(spec_case_name("Incident 42", "", "G:/specs/billing-api.yaml"),
                         "Incident 42")

    def test_a_url_is_named_after_its_file(self) -> None:
        self.assertEqual(spec_case_name("", "", "https://api.example.test/v3/openapi.json?x=1"),
                         "openapi")

    def test_two_specs_from_an_empty_main_window_get_two_cases(self) -> None:
        self.assertNotEqual(spec_case_name("", "", "G:/a/petstore.json"),
                            spec_case_name("", "", "G:/a/billing.json"))


class _Var:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Text:
    def __init__(self):
        self.content = ""

    def insert(self, _where, text):
        self.content += text

    def delete(self, *_a):
        self.content = ""


class _Tree:
    def __init__(self):
        self.rows = []

    def get_children(self):
        return list(range(len(self.rows)))

    def delete(self, _item):
        self.rows.pop()

    def insert(self, _parent, _where, values=()):
        self.rows.append(values)


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_a):
        pass


class TheWindowsOwnMethods(unittest.TestCase):
    """`_parse_spec` and the Open buttons, as the window runs them."""

    def setUp(self) -> None:
        import gui.spec_window as sw

        self.sw = sw
        self.root = Path(tempfile.mkdtemp())
        self.cases = self.root / "cases"
        self.dialogs, self.opened = [], []
        recorder = types.SimpleNamespace(
            showwarning=lambda t, m="", **k: self.dialogs.append(("warning", m)),
            showerror=lambda t, m="", **k: self.dialogs.append(("error", m)),
            showinfo=lambda t, m="", **k: self.dialogs.append(("info", m)))
        self._saved = (sw.messagebox, sw.webbrowser)
        sw.messagebox = recorder
        sw.webbrowser = types.SimpleNamespace(open=lambda url, *a, **k: self.opened.append(url))

    def tearDown(self) -> None:
        self.sw.messagebox, self.sw.webbrowser = self._saved
        shutil.rmtree(self.root, ignore_errors=True)

    def _window(self, case="spec-case", sample=""):
        W = self.sw.SpecAnalysisWindow
        app = types.SimpleNamespace(case_var=_Var(case), sample_var=_Var(sample),
                                    case_root_var=_Var(str(self.cases)))
        app._open_path = lambda path: self.opened.append(str(path))
        w = types.SimpleNamespace(
            app=app, spec_path_var=_Var(""), status_var=_Var(""), summary_var=_Var(""),
            tile_vars={name: _Var("-") for name in WINDOW_TILES}, verdict_value_label=None,
            last_spec_dir=None, last_html_report=None, last_json_report=None, last_result=None,
            notes_text=_Text(), top_risky_text=_Text(), recommended_tests_text=_Text(),
            tree=_Tree(), getting_started_card=types.SimpleNamespace(grid_remove=lambda: None),
            update_idletasks=lambda: None)
        for name in ("_current_case_name", "_case_dir", "_ensure_spec_dir", "_show",
                     "_populate_result", "_render_html", "_is_url", "_download_spec_url",
                     "_save_report_files", "_parse_spec", "_open_html_report", "_open_case_files"):
            setattr(w, name, types.MethodType(getattr(W, name), w))
        return w

    def _analyse(self, w, spec):
        w.spec_path_var.set(str(spec))
        w._parse_spec()

    def test_a_failed_parse_after_a_good_one_replaces_the_screen_and_the_page(self) -> None:
        w = self._window()
        self._analyse(w, PETSTORE)
        self.assertEqual(w.tile_vars["Endpoints"].get(), "19")
        bad = self.root / "saved_page.json"
        bad.write_text("<!doctype html><h1>404</h1>", encoding="utf-8")
        self._analyse(w, bad)

        self.assertEqual(w.tile_vars["Verdict"].get(), "Insufficient Coverage")
        self.assertEqual(w.tile_vars["Endpoints"].get(), "-")
        self.assertEqual(w.tree.rows, [])
        self.assertIn("JSONDecodeError", w.notes_text.content)
        case = combine_case(self.cases / "spec-case", write_output=False)
        self.assertEqual(case["verdict"], "Insufficient Coverage")
        page = Path(w.last_html_report).read_text(encoding="utf-8")
        self.assertIn("The spec was not parsed", page)

    def test_a_spec_does_not_join_the_loaded_samples_case(self) -> None:
        # The main window's state after picking a sample: the case field
        # holds what it derived. The sample's case exists, as it would.
        sample_case = case_name_for("default-browser-agent_f17f02d7")
        (self.cases / sample_case).mkdir(parents=True)
        spec = self.root / "admin-api.json"
        spec.write_text(json.dumps(ADMIN_OPT_OUT), encoding="utf-8")
        w = self._window(case=sample_case, sample=SAMPLE)
        self._analyse(w, spec)

        self.assertEqual(sorted(p.name for p in (self.cases / sample_case).iterdir()), [])
        self.assertEqual(Path(w.last_spec_dir).parent.name, "admin-api")
        self.assertIn("-- case admin-api;", w.status_var.get())

    def test_a_refused_or_missing_file_creates_no_folder(self) -> None:
        notes = self.root / "notes.txt"
        notes.write_text("x", encoding="utf-8")
        for spec in (notes, self.root / "missing.json"):
            with self.subTest(spec=spec.name):
                w = self._window()
                self._analyse(w, spec)
                self.assertEqual(self.dialogs[-1][0], "error")
                self.assertFalse(self.cases.exists())

    def test_the_open_buttons_create_nothing(self) -> None:
        w = self._window()
        w._open_html_report()
        w._open_case_files()
        self.assertFalse(self.cases.exists())
        self.assertEqual(self.opened, [])
        self.assertEqual([kind for kind, _ in self.dialogs], ["info", "info"])

    def test_a_download_keeps_its_address_and_a_404_leaves_nothing(self) -> None:
        served = self.root / "served"
        served.mkdir()
        shutil.copy2(PETSTORE, served / "petstore.json")
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(_Quiet, directory=str(served)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            w = self._window("missing-case")
            self._analyse(w, f"{base}/nothing-here.json")
            self.assertFalse((self.cases / "missing-case").exists())

            w = self._window("url-case")
            self._analyse(w, f"{base}/petstore.json")
        finally:
            server.shutdown()
        self.assertEqual(w.last_result["source_url"], f"{base}/petstore.json")
        local = Path(w.spec_path_var.get())
        self.assertTrue(local.is_file())
        self.assertTrue(local.is_relative_to(self.cases / "url-case"))
        self.assertIn("Downloaded from:", w.summary_var.get())
        stored = json.loads((self.cases / "url-case" / "spec_analysis" / "api_spec_analysis.json")
                            .read_text(encoding="utf-8"))
        self.assertEqual(stored["source_url"], f"{base}/petstore.json")
        self.assertIn("Downloaded From", Path(w.last_html_report).read_text(encoding="utf-8"))

    # --- agreed by the user, 2 Dec -------------------------------------------
    #
    # Every spec case was listed in the launcher as "not combined yet": this
    # window never saved a case verdict, and only the Unified Report made one.

    def _saved_verdict(self, case="spec-case"):
        path = self.cases / case / "combined_verdict.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def test_a_parse_saves_the_case_verdict_the_launcher_lists(self) -> None:
        from verdict.saved_cases import saved_case

        w = self._window()
        self._analyse(w, PETSTORE)
        saved = self._saved_verdict()
        self.assertIsNotNone(saved)
        fresh = combine_case(self.cases / "spec-case", write_output=False)
        self.assertEqual(saved["verdict"], fresh["verdict"])
        self.assertEqual(saved["verdict"], w.tile_vars["Verdict"].get())
        self.assertTrue((self.cases / "spec-case" / "metadata" / "combined_verdict.json").is_file())
        self.assertEqual(saved_case(self.cases / "spec-case")["verdict"], saved["verdict"])
        self.assertTrue(w.status_var.get().endswith(f"; case verdict saved: {saved['verdict']}"))

    def test_the_next_parse_saves_over_it(self) -> None:
        w = self._window()
        self._analyse(w, PETSTORE)
        self.assertNotEqual(self._saved_verdict()["verdict"], "Insufficient Coverage")
        bad = self.root / "saved_page.json"
        bad.write_text("<!doctype html><h1>404</h1>", encoding="utf-8")
        self._analyse(w, bad)
        self.assertEqual(self._saved_verdict()["verdict"], "Insufficient Coverage")

    def test_beside_a_sample_the_saved_headline_stays_the_samples(self) -> None:
        case = self.cases / "Incident 42"
        case.mkdir(parents=True)
        (case / "summary.json").write_text(
            json.dumps({"overall_score": 0, "verdict": "No Indicators Found"}), encoding="utf-8")
        before = combine_case(case, write_output=False)["verdict"]
        w = self._window(case="Incident 42")
        self._analyse(w, PETSTORE)

        saved = self._saved_verdict("Incident 42")
        self.assertEqual(saved["verdict"], before)
        self.assertEqual(saved["banded_apart"], ["spec"])
        self.assertEqual(saved["posture"]["verdict"], w.tile_vars["Verdict"].get())


if __name__ == "__main__":
    unittest.main()
