"""A collector that was skipped did not find nothing.

Found on 1 Dec, by running the Static Analysis window over real samples:
a 138 MB installer read "Every static collector ran" although capa had
skipped it for size and IOC extraction had nothing to read. Over the 926 real
static cases the sweeps produced, 53 had capa skipped and 3 had IOC
extraction fail, and every one counted the check as collected -- 34 of them
"No Indicators Found" with coverage complete.

Two loaders collapsed "did not look" into "looked and found nothing":

* `capa_succeeded` answered `None` for a skip, which the category reads as
  "no run log, assume capa ran";
* `engine.run_case` loaded a missing `iocs.json` with `_load_json`, which
  answers `{}` -- the same thing a clean extraction writes.

Neither can move a band: a check that never ran cannot fire. What moves is
the wording of a no-evidence result and its confidence.
"""

import json
import re
import tempfile
import unittest
from pathlib import Path

from static_triage_engine import engine
from static_triage_engine.combine_case import (
    capa_succeeded,
    combine_case,
    static_verdict_for_case,
)

#: What `step_capa` records for a file over its size limit, from a real case.
CAPA_SKIPPED = {
    "returncode": 0,
    "skipped": True,
    "reason": "Skipped capa: file size 138.06 MB exceeds limit of 100 MB.",
    "max_size_mb": 100,
}
CAPA_RAN = {"returncode": 0, "skipped": False}
CAPA_FAILED = {"returncode": 1, "stderr": "capa crashed"}

#: What `step_iocs` records when strings were skipped, from a real case.
IOCS_FAILED = {"returncode": 2,
               "stderr": "strings.txt missing or empty; cannot extract IOCs"}


def _case(runlog: dict | None = None, **files) -> Path:
    """A case folder holding exactly the files named, plus a run log."""
    home = Path(tempfile.mkdtemp()) / "case"
    static = home / "static_analysis"
    static.mkdir(parents=True)
    for name, payload in files.items():
        (static / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
    if runlog is not None:
        (static / "runlog.json").write_text(json.dumps(runlog), encoding="utf-8")
    return home


def _clean_static(**overrides) -> dict:
    """A signed, clean, fully collected native binary."""
    files = dict(
        summary={"sample": {"filename": "vendor_setup.exe"}},
        pe_metadata={"version_info_collected": True, "sections": [], "version_info": {
            "CompanyName": "Vendor", "ProductName": "Product",
            "FileDescription": "Installer", "OriginalFilename": "vendor_setup.exe"}},
        signing={"verify_ok": True, "timestamp_verified": True,
                 "subject": "CN=Vendor", "signature_present": True},
        yara_results={"matched": False, "match_count": 0},
        iocs={"observables": {"domains": [], "urls": [], "ips": []}},
        api_analysis={"returncode": 0, "chain_findings": []},
        dotnet_metadata={"collected": True, "is_managed": False},
    )
    files.update(overrides)
    return files


class CapaSucceeded(unittest.TestCase):
    """The run log is the only record of whether capa looked."""

    def test_a_skip_is_not_a_run(self) -> None:
        self.assertIs(capa_succeeded(_case({"capa": CAPA_SKIPPED})), False)

    def test_a_run_is_a_run(self) -> None:
        self.assertIs(capa_succeeded(_case({"capa": CAPA_RAN})), True)

    def test_a_failure_is_not_a_run(self) -> None:
        self.assertIs(capa_succeeded(_case({"capa": CAPA_FAILED})), False)

    def test_no_run_log_is_unknown(self) -> None:
        # Older cases and the dynamic-only layout have no run log. That is
        # "cannot tell", which leaves the category to its other inputs.
        self.assertIsNone(capa_succeeded(_case()))

    def test_a_run_log_without_capa_is_unknown(self) -> None:
        self.assertIsNone(capa_succeeded(_case({"pe_meta": CAPA_RAN})))


class ASkippedCapaIsNotACleanCapa(unittest.TestCase):

    def test_the_category_is_uncollected(self) -> None:
        result = combine_case(_case({"capa": CAPA_SKIPPED}, **_clean_static()),
                              write_output=False)

        self.assertIn("dangerous_capability", result["uncollected_categories"])
        self.assertFalse(result["coverage_complete"])

    def test_the_headline_stops_short_of_clean(self) -> None:
        skipped = combine_case(_case({"capa": CAPA_SKIPPED}, **_clean_static()),
                               write_output=False)
        ran = combine_case(_case({"capa": CAPA_RAN}, **_clean_static()),
                           write_output=False)

        self.assertEqual(ran["verdict"], "No Indicators Found")
        self.assertEqual(skipped["verdict"], "No Findings, Coverage Incomplete")

    def test_the_static_summary_says_which_check_was_missed(self) -> None:
        home = _case({"capa": CAPA_SKIPPED}, **_clean_static())
        files = _clean_static()
        result = static_verdict_for_case(
            home, files["summary"], files["iocs"], files["pe_metadata"],
            files["api_analysis"])

        self.assertNotIn("Every static collector ran.", result["benign"])
        self.assertIn(
            "Coverage incomplete: dangerous_capability could not be checked.",
            result["benign"])
        self.assertEqual(result["confidence"], "Low confidence")

    def test_a_skip_never_moves_a_band(self) -> None:
        # The import table only decides `collected`; capa's namespaces are the
        # only thing that can make the category present. So a skipped capa and
        # a capa that matched nothing must band identically, whatever else
        # fired. Checked against a clean file and against one with a YARA
        # family hit and a bad signature.
        noisy = dict(
            yara_results={"matched": True, "match_count": 1, "matches": [
                {"rule": "Win_Trojan_AgentTesla", "meta": {"family": "AgentTesla"}}]},
            signing={"verify_ok": False, "subject": "CN=Nobody",
                     "signature_present": True},
        )
        for name, files, fired in (("clean", _clean_static(), 0),
                                   ("noisy", _clean_static(**noisy), 2)):
            with self.subTest(case=name):
                skipped = combine_case(_case({"capa": CAPA_SKIPPED}, **files),
                                       write_output=False)
                ran = combine_case(_case({"capa": CAPA_RAN}, **files),
                                   write_output=False)

                self.assertEqual(ran["counts"]["categories_present"], fired)
                self.assertEqual(skipped["band"], ran["band"])
                self.assertEqual(skipped["severity"], ran["severity"])
                for key in ("categories_present", "categories_strong"):
                    self.assertEqual(skipped["counts"][key], ran["counts"][key])


class AFailedIocExtractionIsNotACleanOne(unittest.TestCase):

    def test_a_missing_file_loads_as_none(self) -> None:
        missing = Path(tempfile.mkdtemp()) / "iocs.json"

        self.assertIsNone(engine._load_collector_json(missing))

    def test_an_empty_result_loads_as_a_dict(self) -> None:
        # It ran and produced nothing. Not the same observation.
        path = Path(tempfile.mkdtemp()) / "iocs.json"
        path.write_text("{}", encoding="utf-8")

        self.assertEqual(engine._load_collector_json(path), {})

    def test_none_makes_the_category_uncollected(self) -> None:
        home = _case({"iocs": IOCS_FAILED, "capa": CAPA_RAN}, **_clean_static())
        files = _clean_static()

        failed = static_verdict_for_case(
            home, files["summary"], None, files["pe_metadata"], files["api_analysis"])
        # What the engine passed before 1 Dec, for the same failed step.
        collapsed = static_verdict_for_case(
            home, files["summary"], {}, files["pe_metadata"], files["api_analysis"])

        self.assertIn("embedded_network_indicators", failed["uncollected_categories"])
        self.assertNotIn("embedded_network_indicators",
                         collapsed["uncollected_categories"])

    def test_the_engine_never_loads_iocs_with_the_collapsing_loader(self) -> None:
        # The seam: `run_case` and its subfile loop are 30-85 s each on a real
        # binary, so this reads the source rather than running them.
        source = Path(engine.__file__).read_text(encoding="utf-8")

        self.assertIsNone(re.search(r"_load_json\([^)]*iocs\.json", source))
        self.assertIn('_load_collector_json(case_dir / "iocs.json")', source)
        self.assertIn('_load_collector_json(sub_dir / "iocs.json")', source)


if __name__ == "__main__":
    unittest.main()
