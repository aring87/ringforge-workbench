"""The Manual API Tester, from its own methods, with `requests` replaced.

Found on 1 Dec by driving the real window over the 108 responses
`scripts/api_corpus.py` recorded (`G:\\api-corpus`), replayed inside the window
module so nothing left the machine (`G:\\ringforge-artifacts\\api-polish-20261201`):

* **A request that never completed read like a clean one.** The checks ran over
  the exception text and the Analysis tab said "[Info] No response findings
  generated"; `api_categories` called it collected and clean, and an `http://`
  URL that timed out "Needs Review" for cleartext transport it never had.
* **The case record held the analysis only as text,** so nothing could band
  the test from it.
* **Open Case API Folder made the folder** before anything was in it.
"""

import json
import shutil
import tempfile
import types
import unittest
from pathlib import Path

from static_triage_engine.api_report import window_analysis_text
from static_triage_engine.api_response_analysis import (
    analyze_response,
    api_categories,
    api_verdict,
    response_received,
)
from verdict.combine import categories_from_json, combine


class ARequestThatGotNoResponse(unittest.TestCase):
    ERROR = "HTTPSConnectionPool(host='x.invalid', port=443): Max retries exceeded"

    def test_the_analysis_says_nothing_was_checked(self) -> None:
        result = analyze_response(url="https://x.invalid/", status="Error", body=self.ERROR)
        text = window_analysis_text(result, url="https://x.invalid/", status="Error", error=self.ERROR)
        self.assertIn("No response was received, so nothing was checked.", text)
        self.assertIn("Max retries exceeded", text)
        self.assertNotIn("No response findings generated", text)
        self.assertNotIn("Severity Summary", text)

    def test_it_is_not_collected_and_bands_insufficient_coverage(self) -> None:
        for url in ("https://x.invalid/", "http://worldtimeapi.org/api/ip"):
            with self.subTest(url=url):
                result = analyze_response(url=url, status="Error", body=self.ERROR)
                self.assertFalse(response_received(result))
                cats, _ = api_categories(result)
                self.assertTrue(all(not c.collected for c in cats))
                self.assertEqual(api_verdict(result)["verdict"], "Insufficient Coverage")

    def test_a_response_is_still_banded(self) -> None:
        result = analyze_response(url="http://plain.example.test/", status=200,
                                  response_headers={}, body='{"ok": true}')
        self.assertTrue(response_received(result))
        self.assertEqual(api_verdict(result)["verdict"], "Needs Review")
        text = window_analysis_text(result, status="200")
        self.assertIn("Severity Summary", text)

    def test_the_saved_categories_band_again_to_the_same_verdict(self) -> None:
        result = analyze_response(url="https://api.example.test/", status=200, response_headers={},
                                  body='{"access_token": "eyJabcdefghijklmnopqrstu"}')
        block = api_verdict(result)
        again = combine({"api": (categories_from_json(block["categories"]), block["context_score"])})
        self.assertEqual(again["verdict"], block["verdict"])


class _Var:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Label:
    def __init__(self):
        self.text = "-"

    def configure(self, **kw):
        self.text = kw.get("text", self.text)

    def cget(self, _key):
        return self.text


class _Text:
    def __init__(self):
        self.content = ""

    def configure(self, **_k):
        pass

    def delete(self, *_a):
        self.content = ""

    def insert(self, _where, value):
        self.content += value

    def get(self, *_a):
        return self.content


class _Response:
    status_code, reason = 200, "OK"
    headers = {"Content-Type": "application/json", "Set-Cookie": "sid=1; Path=/"}
    text = '{"user": "ann", "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"}'
    content = text.encode()


class TheWindowsOwnMethods(unittest.TestCase):
    def setUp(self) -> None:
        import gui.api_window as aw

        self.aw = aw
        self.root = Path(tempfile.mkdtemp())
        self.dialogs = []
        self._saved = (aw.requests, aw.threading, aw.messagebox, aw.filedialog, aw.webbrowser)

        def request(method, url, **_k):
            if "invalid" in url:
                raise ConnectionError("Max retries exceeded (NameResolutionError)")
            return _Response()

        class _Thread:
            def __init__(self, target=None, **_k):
                self.target = target

            def start(self):
                self.target()

            def is_alive(self):
                return False

        aw.requests = types.SimpleNamespace(request=request)
        aw.threading = types.SimpleNamespace(Thread=_Thread)
        aw.messagebox = types.SimpleNamespace(
            showinfo=lambda t, m="", **k: self.dialogs.append(("info", m)),
            showwarning=lambda t, m="", **k: self.dialogs.append(("warning", m)),
            showerror=lambda t, m="", **k: self.dialogs.append(("error", m)),
            askyesno=lambda t, m="", **k: True)
        aw.filedialog = types.SimpleNamespace(asksaveasfilename=lambda **k: str(self.root / "export.html"))
        aw.webbrowser = types.SimpleNamespace(open=lambda *a, **k: True)

    def tearDown(self) -> None:
        (self.aw.requests, self.aw.threading, self.aw.messagebox,
         self.aw.filedialog, self.aw.webbrowser) = self._saved
        shutil.rmtree(self.root, ignore_errors=True)

    def _window(self, case="api-case", sample="", detected=None):
        W = self.aw.APIAnalysisWindow
        app = types.SimpleNamespace(case_var=_Var(case), sample_var=_Var(sample),
                                    case_root_var=_Var(str(self.root / "cases")))
        if detected:
            app.case_dir_detected = detected
        w = types.SimpleNamespace(master=app, latest_report_path=None, _request_thread=None)
        for name, value in (("method_var", "GET"), ("url_var", ""), ("upload_file_var", ""),
                            ("file_field_var", "file"), ("verify_ssl_var", True), ("timeout_var", 60),
                            ("preset_var", ""), ("redact_report_var", True), ("active_case_var", "-"),
                            ("case_verdict_var", "")):
            setattr(w, name, _Var(value))
        for name in ("status_value", "time_value", "type_value", "size_value"):
            setattr(w, name, _Label())
        for name in ("headers_text", "body_text", "response_body_text", "response_headers_text",
                     "response_raw_text", "response_analysis_text", "preset_notes"):
            setattr(w, name, _Text())
        w.response_notebook = types.SimpleNamespace(select=lambda *a: None)
        w.body_tab = w.analysis_tab = w.headers_tab = w.raw_tab = object()
        w.verdict_value = _Label()
        w.last_result = w.last_case_record = None
        w.after = lambda _ms, fn: fn()
        for name, attr in vars(W).items():
            if callable(attr) and not name.startswith("__") and not name.startswith("_build") \
                    and name != "_configure_styles":
                setattr(w, name, types.MethodType(attr, w))
        return w

    def test_an_unreachable_host_says_nothing_was_checked(self) -> None:
        w = self._window()
        w.url_var.set("https://does-not-resolve.example.invalid/")
        w.send_request()
        self.assertEqual(w.status_value.text, "Error")
        self.assertIn("No response was received", w.response_analysis_text.content)

    def test_the_case_record_carries_the_engines_verdict_redacted(self) -> None:
        w = self._window()
        w.url_var.set("https://api.example.test/v1/session")
        w.send_request()
        w.save_html_report()
        saved = json.loads((self.root / "cases" / "api-case" / "api_analysis"
                            / "manual_api_latest.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["verdict"]["verdict"], "Multiple Weaknesses")
        self.assertIn("credential_in_body", [f["code"] for f in saved["findings"]])
        self.assertTrue(saved["verdict"]["categories"])
        self.assertNotIn("abcdefghijklmnop", json.dumps(saved))

    def test_a_secret_quoted_in_a_finding_is_redacted_in_the_saved_categories(self) -> None:
        # No finding quotes a secret today; `redact_findings` runs anyway, and
        # the categories carry the same text, so they are redacted the same way.
        class Leaky(_Response):
            headers = {"Content-Type": "application/json",
                       "Server": "nginx/1.10.3 api_key=abcd1234efgh5678"}
            text = "{}"
            content = b"{}"

        self.aw.requests = types.SimpleNamespace(request=lambda *a, **k: Leaky())
        w = self._window()
        w.url_var.set("https://api.example.test/v1/x")
        w.send_request()
        w.save_html_report()
        saved = (self.root / "cases" / "api-case" / "api_analysis" / "manual_api_latest.json").read_text(encoding="utf-8")
        self.assertNotIn("abcd1234efgh5678", saved)
        self.assertIn("api_key=[REDACTED]", saved)

    # --- agreed by the user, 1 Dec -------------------------------------------

    def _send(self, w, url, method="GET"):
        w.method_var.set(method)
        w.url_var.set(url)
        w.send_request()

    def _records(self, case):
        folder = self.root / "cases" / case / "api_analysis" / "requests"
        return sorted(folder.glob("*.json")) if folder.is_dir() else []

    def test_every_completed_request_is_recorded_redacted_without_an_export(self) -> None:
        from static_triage_engine.combine_case import combine_case

        w = self._window()
        self._send(w, "https://api.example.test/v1/session")
        records = self._records("api-case")
        self.assertEqual(len(records), 1)
        text = records[0].read_text(encoding="utf-8")
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertNotIn("sid=1", text)
        case = combine_case(self.root / "cases" / "api-case", write_output=False)
        self.assertEqual(case["modules_run"], ["api"])
        # The window's Verdict tile, the record and the case say the same thing.
        self.assertEqual(w.verdict_value.text, "Multiple Weaknesses")
        self.assertEqual(json.loads(text)["verdict"]["verdict"], "Multiple Weaknesses")
        self.assertEqual(case["verdict"], "Multiple Weaknesses")
        self.assertIn("Verdict: Multiple Weaknesses", w.response_analysis_text.content)

    def test_what_the_analyst_sent_is_redacted_in_the_record_too(self) -> None:
        w = self._window()
        w.headers_text.content = '{"Authorization": "Bearer sent-token-1234567890"}'
        w.body_text.content = '{"user": "ann", "password": "hunter2-sent"}'
        self._send(w, "https://api.example.test/v1/session", method="POST")
        text = self._records("api-case")[0].read_text(encoding="utf-8")
        self.assertNotIn("sent-token-1234567890", text)
        self.assertNotIn("hunter2-sent", text)

    def test_the_case_pools_its_requests_and_counts_a_weakness_once(self) -> None:
        from static_triage_engine.combine_case import combine_case

        class Clean(_Response):
            headers = {"Content-Type": "application/json"}
            text = '{"status": "ok"}'
            content = text.encode()

        responses = {"/v1/session": _Response(), "/v1/session2": _Response(), "/v1/health": Clean()}
        self.aw.requests = types.SimpleNamespace(
            request=lambda method, url, **k: responses[url.split("api.example.test")[1]])
        w = self._window()
        for path in ("/v1/session", "/v1/session2", "/v1/health"):
            self._send(w, "https://api.example.test" + path)
        self.assertEqual(len(self._records("api-case")), 3)
        case = combine_case(self.root / "cases" / "api-case", write_output=False)
        names = [e["name"] for e in case["evidence"]]
        self.assertEqual(names.count("credential_disclosure"), 1)
        # The clean /health last does not undo /session.
        self.assertNotEqual(case["verdict"], "No Weaknesses Found")

    def test_a_request_with_no_response_is_recorded_as_not_collected(self) -> None:
        from static_triage_engine.combine_case import combine_case

        w = self._window()
        self._send(w, "https://does-not-resolve.example.invalid/")
        self.assertEqual(len(self._records("api-case")), 1)
        case = combine_case(self.root / "cases" / "api-case", write_output=False)
        self.assertEqual(case["verdict"], "Insufficient Coverage")

    def test_the_case_is_named_after_the_host_unless_typed(self) -> None:
        from static_triage_engine.run_progress import case_name_for

        sample = "C:/samples/default-browser-agent_f17f02d7.exe"
        derived = case_name_for("default-browser-agent_f17f02d7")
        w = self._window(case=derived, sample=sample)
        self._send(w, "https://api.example.test/v1/session")
        self.assertEqual(len(self._records("api.example.test")), 1)
        self.assertEqual(self._records(derived), [])

    def test_another_windows_case_never_overrides_a_typed_one(self) -> None:
        elsewhere = self.root / "cases" / "some-spec-case"
        (elsewhere / "spec_analysis").mkdir(parents=True)
        w = self._window(case="my-api-case", detected=str(elsewhere / "spec_analysis"))
        self._send(w, "https://api.example.test/v1/session")
        self.assertEqual(len(self._records("my-api-case")), 1)
        self.assertFalse((elsewhere / "api_analysis").exists())

    def test_beside_a_sample_it_is_banded_apart(self) -> None:
        from static_triage_engine.combine_case import combine_case

        w = self._window(case="Incident 42")
        self._send(w, "https://api.example.test/v1/session")
        (self.root / "cases" / "Incident 42" / "summary.json").write_text(
            json.dumps({"overall_score": 0, "verdict": "No Indicators Found"}), encoding="utf-8")
        case = combine_case(self.root / "cases" / "Incident 42", write_output=False)
        self.assertEqual(case["banded_apart"], ["api"])
        self.assertEqual(case["posture"]["verdict"], "Multiple Weaknesses")
        self.assertNotIn("api", {e["module"] for e in case["evidence"]})

    def test_a_cleared_form_says_nothing_was_sent_and_writes_nothing(self) -> None:
        w = self._window()
        w.clear_form = types.MethodType(self.aw.APIAnalysisWindow._update_response_ui, w)
        w._update_response_ui("Waiting", "—", "—", "—", "", "", "", False)
        self.assertEqual(w.response_analysis_text.content, "No request has been sent yet.")
        self.assertFalse((self.root / "cases").exists())

    def test_an_export_from_before_the_verdict_is_not_guessed_at(self) -> None:
        from static_triage_engine.combine_case import combine_case

        old = self.root / "cases" / "old" / "api_analysis"
        old.mkdir(parents=True)
        (old / "manual_api_latest.json").write_text(json.dumps({"analysis": "[High] text only"}),
                                                    encoding="utf-8")
        case = combine_case(self.root / "cases" / "old", write_output=False)
        self.assertEqual(case["modules_run"], [])

    def test_open_case_api_folder_creates_nothing(self) -> None:
        w = self._window()
        w.open_case_api_folder()
        self.assertFalse((self.root / "cases").exists())
        self.assertEqual(self.dialogs[-1][0], "info")

    # --- agreed by the user, 2 Dec -------------------------------------------
    #
    # Every API case was listed in the launcher as "not combined yet": this
    # window never saved a case verdict, and only the Unified Report did.

    def _saved_verdict(self, case="api-case"):
        path = self.root / "cases" / case / "combined_verdict.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def test_each_request_saves_the_case_verdict_the_launcher_lists(self) -> None:
        from verdict.saved_cases import saved_case

        w = self._window()
        self._send(w, "https://api.example.test/v1/session")
        saved = self._saved_verdict()
        self.assertEqual(saved["verdict"], "Multiple Weaknesses")
        self.assertTrue((self.root / "cases" / "api-case" / "metadata" / "combined_verdict.json").is_file())
        self.assertEqual(saved_case(self.root / "cases" / "api-case")["verdict"], "Multiple Weaknesses")
        self.assertEqual(w.case_verdict_var.get(), "case verdict saved: Multiple Weaknesses")

    def test_the_saved_verdict_is_the_pool_after_every_request(self) -> None:
        from static_triage_engine.combine_case import combine_case

        class Clean(_Response):
            headers = {"Content-Type": "application/json"}
            text = '{"status": "ok"}'
            content = text.encode()

        self.aw.requests = types.SimpleNamespace(
            request=lambda method, url, **k: Clean() if url.endswith("/health") else _Response())
        w = self._window()
        self._send(w, "https://api.example.test/v1/health")
        self.assertEqual(self._saved_verdict()["verdict"], "No Weaknesses Found")
        self._send(w, "https://api.example.test/v1/session")
        self._send(w, "https://api.example.test/v1/health")
        fresh = combine_case(self.root / "cases" / "api-case", write_output=False)
        self.assertEqual(self._saved_verdict()["verdict"], fresh["verdict"])
        self.assertNotEqual(fresh["verdict"], "No Weaknesses Found")

    def test_a_request_with_no_response_saves_insufficient_coverage(self) -> None:
        w = self._window()
        self._send(w, "https://does-not-resolve.example.invalid/")
        self.assertEqual(self._saved_verdict()["verdict"], "Insufficient Coverage")

    def test_beside_a_sample_the_saved_headline_stays_the_samples(self) -> None:
        from static_triage_engine.combine_case import combine_case

        case = self.root / "cases" / "Incident 42"
        case.mkdir(parents=True)
        (case / "summary.json").write_text(
            json.dumps({"overall_score": 0, "verdict": "No Indicators Found"}), encoding="utf-8")
        before = combine_case(case, write_output=False)["verdict"]
        w = self._window(case="Incident 42")
        self._send(w, "https://api.example.test/v1/session")

        saved = self._saved_verdict("Incident 42")
        self.assertEqual(saved["verdict"], before)
        self.assertEqual(saved["banded_apart"], ["api"])
        self.assertEqual(saved["posture"]["verdict"], "Multiple Weaknesses")

    def test_a_cleared_form_saves_no_verdict(self) -> None:
        w = self._window()
        w._update_response_ui("Waiting", "—", "—", "—", "", "", "", False)
        w._record_request_in_case()
        self.assertFalse((self.root / "cases").exists())
        self.assertEqual(w.case_verdict_var.get(), "")


if __name__ == "__main__":
    unittest.main()
