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

    def _window(self):
        W = self.aw.APIAnalysisWindow
        app = types.SimpleNamespace(case_var=_Var("api-case"), sample_var=_Var(""),
                                    case_root_var=_Var(str(self.root / "cases")))
        w = types.SimpleNamespace(master=app, latest_report_path=None, _request_thread=None)
        for name, value in (("method_var", "GET"), ("url_var", ""), ("upload_file_var", ""),
                            ("file_field_var", "file"), ("verify_ssl_var", True), ("timeout_var", 60),
                            ("preset_var", ""), ("redact_report_var", True), ("active_case_var", "-")):
            setattr(w, name, _Var(value))
        for name in ("status_value", "time_value", "type_value", "size_value"):
            setattr(w, name, _Label())
        for name in ("headers_text", "body_text", "response_body_text", "response_headers_text",
                     "response_raw_text", "response_analysis_text", "preset_notes"):
            setattr(w, name, _Text())
        w.response_notebook = types.SimpleNamespace(select=lambda *a: None)
        w.body_tab = w.analysis_tab = w.headers_tab = w.raw_tab = object()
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

    def test_open_case_api_folder_creates_nothing(self) -> None:
        w = self._window()
        w.open_case_api_folder()
        self.assertFalse((self.root / "cases").exists())
        self.assertEqual(self.dialogs[-1][0], "info")


if __name__ == "__main__":
    unittest.main()
