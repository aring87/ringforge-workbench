"""The launcher's saved cases, over case folders laid out as the real ones are.

Found on 1 Dec driving the real launcher over 1,709 real cases
(`G:\\ringforge-artifacts\\launcher-polish-20261201`): 822 spec, extension and
API cases and every CLI-made static half had no row; no row showed a verdict;
a row was named after its file, not its folder, so selecting it could open
another case; and a sample still running when the window closed was red as
failed. See `verdict/saved_cases.py`.
"""

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from dynamic_analysis.run_progress import run_ending
from verdict.saved_cases import (
    NOT_COMBINED,
    modules_text,
    saved_case,
    saved_cases,
    when,
    when_text,
)


def _write(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _run(case: Path, run_id: str, **summary) -> Path:
    return _write(case / "dynamic_analysis" / "dynamic_runs" / run_id / "metadata"
                  / "dynamic_run_summary.json", summary)


class Cases(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def cli_case(self, name="c65486c9a6e7", test_name="c65486c9a6e7"):
        """What `ringforge scan` and the guest leave: `summary.json` at the home."""
        case = self.root / name
        _write(case / "summary.json", {
            "verdict": "Elevated Attention",
            "sample": {"timestamp_utc": "2026-11-12T03:17:29+00:00",
                       "path_original": r"\\VBoxSvr\ringforge\current\c65486c9a6e7.exe"}})
        _run(case, "r1", test_name=test_name, verdict="Needs Review", exit_code=-1,
             observation={"sample_exited": False}, ended_at_utc="2026-11-12T03:50:59Z",
             sample={"sample_path": r"\\VBOXSVR\ringforge\current\c65486c9a6e7.exe"})
        _write(case / "combined_verdict.json",
               {"verdict": "Likely Malicious", "generated_utc": "2026-11-12T03:51:17Z"})
        return case


class EveryModuleIsListed(Cases):
    def test_a_cli_static_half_is_listed_beside_its_dynamic_run(self) -> None:
        case = saved_case(self.cli_case())
        self.assertEqual(case["modules"], ["static", "dynamic"])
        static, dynamic = case["records"]
        self.assertEqual(static["verdict"], "Elevated Attention")
        self.assertEqual(dynamic["verdict"], "Needs Review")
        self.assertEqual(case["verdict"], "Likely Malicious")
        self.assertTrue(case["verdict_saved"])

    def test_a_spec_case_has_the_spec_windows_own_verdict(self) -> None:
        from static_triage_engine.spec_report import spec_verdict

        analysis = {"title": "Events API", "endpoints": [], "returncode": 0}
        _write(self.root / "spec-000" / "spec_analysis" / "api_spec_analysis.json", analysis)
        case = saved_case(self.root / "spec-000")
        self.assertEqual(case["modules"], ["spec"])
        self.assertEqual(case["records"][0]["verdict"], spec_verdict(analysis)[0])
        self.assertEqual(case["subject"], "Events API")
        self.assertEqual(case["verdict"], NOT_COMBINED)
        self.assertFalse(case["verdict_saved"])

    def test_an_extension_case(self) -> None:
        _write(self.root / "ext-000" / "browser_extension_analysis" / "browser_extension_analysis.json",
               {"verdict": {"verdict": "No Indicators Found", "band": "No Evidence"},
                "manifest": {"name": "Easy Gmail Notes", "version": "1.2"}})
        case = saved_case(self.root / "ext-000")
        self.assertEqual(case["records"][0]["verdict"], "No Indicators Found")
        self.assertEqual(case["subject"], "Easy Gmail Notes 1.2")

    def test_an_api_case_shows_its_newest_request_and_how_many(self) -> None:
        requests = self.root / "api-000" / "api_analysis" / "requests"
        _write(requests / "20261201_211300_000000_GET_a.json",
               {"verdict": {"verdict": "Needs Review"}, "saved_at": "2026-12-01T21:13:00Z",
                "request": {"method": "GET", "url": "https://api.example.test/a"}})
        newest = _write(requests / "20261201_211400_000000_GET_b.json",
                        {"verdict": {"verdict": "No Weaknesses Found"}, "saved_at": "2026-12-01T21:14:00Z",
                         "request": {"method": "GET", "url": "https://api.example.test/b"}})
        import os
        os.utime(newest, (newest.stat().st_atime, newest.stat().st_mtime + 5))
        record = saved_case(self.root / "api-000")["records"][0]
        self.assertEqual(record["verdict"], "No Weaknesses Found")
        self.assertEqual(record["status"], "newest of 2 requests")
        self.assertEqual(record["subject"], "GET https://api.example.test/b")

    def test_every_dynamic_run_is_a_record_and_counted(self) -> None:
        case = self.cli_case()
        _run(case, "r2", verdict="Needs Review", exit_code=0, ended_at_utc="2026-11-13T03:50:59Z")
        found = saved_case(case)
        self.assertEqual(sum(r["module"] == "dynamic" for r in found["records"]), 2)
        self.assertEqual(modules_text(found), "static, dynamic x2")

    def test_a_static_run_that_wrote_no_summary_is_listed_and_flagged(self) -> None:
        # 24 of the 799 guest runs: static stopped before `summary.json`, and
        # the case counts its other files. The table showed no static at all.
        _write(self.root / "partial" / "yara_results.json", {"matches": []})
        _write(self.root / "partial" / "iocs.json", {})
        record = saved_case(self.root / "partial")["records"][0]
        self.assertEqual((record["module"], record["status"], record["flagged"]),
                         ("static", "no summary written", True))

    def test_a_folder_with_nothing_in_it_is_not_a_case(self) -> None:
        (self.root / "empty").mkdir()
        self.assertIsNone(saved_case(self.root / "empty"))
        self.assertEqual(saved_cases([self.root]), [])


class TheRowIsItsFolder(Cases):
    def test_a_case_is_named_after_its_folder_not_its_summary(self) -> None:
        # The mixed cases are copies of a sample's case: the run summary still
        # says `c65486c9a6e7`, and the table showed that name for all five.
        case = saved_case(self.cli_case(name="sample+api", test_name="c65486c9a6e7"))
        self.assertEqual(case["name"], "sample+api")
        self.assertEqual(Path(case["case_dir"]).name, "sample+api")


class HowARunEnded(unittest.TestCase):
    def test_still_running_is_not_a_failure(self) -> None:
        self.assertEqual(run_ending({"exit_code": -1, "observation": {"sample_exited": False}}),
                         ("still running at the end", False))

    def test_a_sample_that_never_loaded_is_flagged(self) -> None:
        text, did_not_run = run_ending({"exit_code": 3221225781})
        self.assertTrue(did_not_run)
        self.assertIn("did not run: 0xC0000135", text)

    def test_a_samples_own_crash_is_named_and_not_flagged(self) -> None:
        self.assertEqual(run_ending({"exit_code": 3762504530}),
                         ("exited 0xE0434352 (unhandled .NET exception)", False))

    def test_a_cancelled_run_is_flagged(self) -> None:
        self.assertEqual(run_ending({"cancelled": True, "exit_code": 0}), ("cancelled", True))


class Times(Cases):
    def test_utc_and_local_are_one_clock(self) -> None:
        utc = when("2026-11-12T03:50:59Z")
        self.assertEqual(utc, datetime(2026, 11, 12, 3, 50, 59, tzinfo=timezone.utc))
        local = when("2026-12-01T10:48:39")
        self.assertEqual(local.replace(tzinfo=None), datetime(2026, 12, 1, 10, 48, 39))
        self.assertEqual(when_text(utc), utc.astimezone().strftime("%Y-%m-%d %H:%M"))
        self.assertIsNone(when("not a time"))

    def test_cases_sort_by_time_not_by_text(self) -> None:
        self.cli_case()  # newest: 12 Nov, written as UTC
        _write(self.root / "older" / "metadata" / "static_run_summary.json",
               {"verdict": "No Indicators Found", "completed_at": "2026-10-01T10:48:39"})
        names = [c["name"] for c in saved_cases([self.root])]
        self.assertEqual(names, ["c65486c9a6e7", "older"])


class TheSampleHandedOn(Cases):
    def test_a_guests_path_is_not_handed_on(self) -> None:
        self.assertEqual(saved_case(self.cli_case())["sample_on_host"], "")

    def test_the_static_windows_host_path_is(self) -> None:
        sample = self.root / "default-browser-agent.exe"
        sample.write_bytes(b"MZ")
        _write(self.root / "gui-case" / "metadata" / "static_run_summary.json",
               {"verdict": "No Indicators Found", "sample_path": str(sample)})
        self.assertEqual(saved_case(self.root / "gui-case")["sample_on_host"], str(sample))


if __name__ == "__main__":
    unittest.main()
