"""What the run's own record says was never watched, the scorer must not claim.

Three gaps, each found 1 Dec by driving the Dynamic Analysis window over the
799 real runs the sweeps left, and each the shape of the static coverage fix:
something that did not happen counted as looked-at.

* **The sample never ran.** 38 runs exited with a loader failure -- 26
  0xC0000135 (a DLL not found), 12 0x80131700 (the .NET runtime would not
  load) -- and every one was scored as a full-coverage detonation: 34 "Low
  Suspicion", 3 "Benign / Clean Baseline", 1 "Elevated Attention". A
  detonation in which the sample's code never ran watched nothing of it.
* **Procmon never started.** 19 runs. Dropped files are read only from
  Procmon's file writes, so `payload_dropped` was dark, and read as looked-at.
* **The Autoruns baseline failed.** 39 runs, every one `autorunsc timed out
  after 180 seconds`. The diff was already marked not collected, but the task
  and service diffs ran, and "any source ran" kept `persistence_installed`
  collected. Autoruns is the only collector that sees the Run keys and the
  startup folders.

The scorer reads these from `run_record`, which is the run summary's own keys.
The orchestrator passes them live and `runcontrol.rescore` passes the stored
summary, so a rescore of an old run gets the same answer the live run would.
"""

from __future__ import annotations

import ast
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from dynamic_analysis.orchestrator import (
    CATEGORY_REQUIRES,
    CATEGORY_SOURCES,
    calculate_dynamic_score,
    run_record_gaps,
)

ALL = {
    "packed_payload", "process_injection", "credential_access_or_tampering",
    "persistence_installed", "payload_dropped", "external_contact",
    "scripted_execution",
}


def _checks(**passed):
    return {"checks": [{"name": name, "passed": value} for name, value in passed.items()]}


#: A run that went as planned: the sample ran and exited, Procmon recorded,
#: both Autoruns snapshots succeeded.
GOOD = {
    "exit_code": 0,
    "procmon_enabled": True,
    "capture_quality": _checks(sample_launch_attempted=True, sample_exit_captured=True,
                               procmon_started=True, procmon_events_parsed=True),
    "autoruns_enabled": True,
    "autoruns_before_status": {"success": True},
    "autoruns_after_status": {"success": True},
}


def _record(**changes):
    record = json.loads(json.dumps(GOOD))
    record.update(changes)
    return record


def _score(run_record=None, **kwargs):
    base = dict(
        findings_summary={"counts": {}},
        task_diff_summary={"counts": {}},
        service_diff_summary={"counts": {}},
        dropped_files_summary={},
        autoruns_diff_summary={"counts": {}},
        sysmon_summary={},
        network_summary={},
        fakenet_summary={},
        memory_yara_summary={},
        powershell_summary={},
        crash_summary={},
        pe_carve_summary={},
    )
    base.update(kwargs)
    return calculate_dynamic_score(**base, run_record=run_record)


def _collected(result):
    return {c["name"]: c["collected"] for c in result["categories"]}


class ARunThatWentAsPlannedIsUnchanged(unittest.TestCase):
    def test_a_good_record_claims_a_clean_baseline(self) -> None:
        result = _score(GOOD)

        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["verdict"], "Benign / Clean Baseline")
        self.assertNotIn("uncollected_reasons", result)

    def test_no_record_is_read_as_before(self) -> None:
        # Callers that pass no record -- every older test, and any tool that
        # scores without one -- get exactly the old answer.
        self.assertEqual(_score(None), _score())
        self.assertEqual(_score(None)["verdict"], "Benign / Clean Baseline")

    def test_a_record_with_no_checks_is_not_read_as_a_failure(self) -> None:
        # Older summaries lack some keys. What the record cannot say is not a gap.
        result = _score({"exit_code": 0})

        self.assertTrue(result["coverage_complete"])


class ASampleThatNeverRanWatchedNothing(unittest.TestCase):
    def test_a_dll_not_found_leaves_every_category_uncollected(self) -> None:
        result = _score(_record(exit_code=0xC0000135))

        self.assertEqual(set(result["uncollected_categories"]), ALL)
        self.assertEqual(result["severity"], "Unknown")
        self.assertEqual(result["verdict"], "Insufficient Coverage")
        self.assertIn("0xC0000135", result["uncollected_reasons"]["payload_dropped"])

    def test_every_loader_failure_reads_the_same(self) -> None:
        for code in (0xC0000135, 0xC000007B, 0xC0000139, 0xC0000142, 0x80131700):
            with self.subTest(code=hex(code)):
                self.assertEqual(_score(_record(exit_code=code))["verdict"],
                                 "Insufficient Coverage")

    def test_a_sample_that_ran_and_crashed_did_run(self) -> None:
        # An access violation is the sample's own code failing: it ran.
        for code in (0, 1, -1, 0xC0000005, 0xE0434352, 1063, None):
            with self.subTest(code=code):
                self.assertTrue(_score(_record(exit_code=code))["coverage_complete"])

    def test_what_fired_anyway_is_kept(self) -> None:
        # Not ours to suppress: a category that fired stays present, and
        # therefore collected. The rest go dark.
        result = _score(_record(exit_code=0xC0000135),
                        powershell_summary={"counts": {"blocks_suspicious": 1}})

        collected = _collected(result)
        self.assertTrue(collected["scripted_execution"])
        self.assertEqual(set(result["uncollected_categories"]), ALL - {"scripted_execution"})
        self.assertEqual(result["verdict"], "Needs Review")


class ProcmonThatNeverStartedLeavesDroppedFilesDark(unittest.TestCase):
    def test_procmon_not_started_makes_payload_dropped_unknown(self) -> None:
        record = _record(capture_quality=_checks(procmon_started=False,
                                                 procmon_events_parsed=False))
        result = _score(record)

        self.assertEqual(result["uncollected_categories"], ["payload_dropped"])
        self.assertIn("Procmon did not start", result["uncollected_reasons"]["payload_dropped"])
        self.assertEqual(result["verdict"], "No Findings, Coverage Incomplete")

    def test_procmon_that_recorded_nothing_is_the_same_gap(self) -> None:
        record = _record(capture_quality=_checks(procmon_started=True,
                                                 procmon_events_parsed=False))

        self.assertEqual(_score(record)["uncollected_categories"], ["payload_dropped"])

    def test_procmon_switched_off_is_the_same_gap(self) -> None:
        record = _record(procmon_enabled=False, capture_quality=_checks())
        result = _score(record)

        self.assertEqual(result["uncollected_categories"], ["payload_dropped"])
        self.assertIn("switched off", result["uncollected_reasons"]["payload_dropped"])

    def test_sysmon_and_the_network_do_not_depend_on_procmon(self) -> None:
        # Sysmon resolves the sample's tree itself, and the capture and the
        # diverter see the network whoever started the connection.
        record = _record(capture_quality=_checks(procmon_started=False,
                                                 procmon_events_parsed=False))
        collected = _collected(_score(record))

        for name in ("process_injection", "credential_access_or_tampering",
                     "external_contact"):
            self.assertTrue(collected[name], name)


class AFailedAutorunsBaselineLeavesPersistenceUnknown(unittest.TestCase):
    def test_a_timed_out_baseline_makes_persistence_unknown(self) -> None:
        record = _record(autoruns_before_status={
            "success": False, "error": "autorunsc timed out after 180 seconds"})
        result = _score(record)

        self.assertEqual(result["uncollected_categories"], ["persistence_installed"])
        self.assertIn("timed out", result["uncollected_reasons"]["persistence_installed"])

    def test_a_diff_against_a_failed_baseline_is_not_evidence(self) -> None:
        # A timed-out baseline that left a partial CSV makes entries read as
        # new. The live run already refuses that diff; a rescore of a stored
        # one must too, or the bogus entries come back as persistence.
        record = _record(autoruns_before_status={"success": False, "error": "timed out"})
        result = _score(record, autoruns_diff_summary={"counts": {
            "before_total": 40, "after_total": 1580, "new_entries": 1540,
            "suspicious_new_or_modified": 12}})

        self.assertEqual(result["evidence_categories"], [])
        self.assertEqual(result["uncollected_categories"], ["persistence_installed"])

    def test_the_diff_marked_unavailable_is_the_same_gap(self) -> None:
        # What the orchestrator writes when a snapshot fails. The task and
        # service diffs still ran, which is what kept the category collected.
        result = _score(GOOD, autoruns_diff_summary={
            "available": False, "reason": "the before snapshot failed", "counts": {}})

        self.assertEqual(result["uncollected_categories"], ["persistence_installed"])

    def test_autoruns_switched_off_is_the_same_gap(self) -> None:
        result = _score(_record(autoruns_enabled=False))

        self.assertEqual(result["uncollected_categories"], ["persistence_installed"])

    def test_a_failed_task_snapshot_alone_is_not(self) -> None:
        # `autorunsc -a *` lists scheduled tasks and services too, so with
        # Autoruns working a dark task diff loses detail, not the category.
        result = _score(GOOD, task_diff_summary={"available": False, "counts": {}},
                        service_diff_summary={"available": False, "counts": {}})

        self.assertTrue(result["coverage_complete"])

    def test_persistence_seen_by_the_task_diff_is_still_reported(self) -> None:
        record = _record(autoruns_before_status={"success": False, "error": "timed out"})
        result = _score(record, task_diff_summary={"counts": {"suspicious_new_or_modified": 1}})

        collected = _collected(result)
        self.assertTrue(collected["persistence_installed"])
        self.assertIn("persistence_installed",
                      [c["name"] for c in result["evidence_categories"]])
        self.assertTrue(result["coverage_complete"])


class TheMapsAgree(unittest.TestCase):
    def test_a_required_source_is_one_of_the_category_s_sources(self) -> None:
        for category, required in CATEGORY_REQUIRES.items():
            self.assertIn(category, CATEGORY_SOURCES)
            self.assertTrue(set(required) <= set(CATEGORY_SOURCES[category]), category)

    def test_the_record_reader_names_only_scored_sources(self) -> None:
        sources = {n for names in CATEGORY_SOURCES.values() for n in names}
        worst = _record(exit_code=0xC0000135, procmon_enabled=False, autoruns_enabled=False,
                        capture_quality=_checks())
        did_not_run, dark = run_record_gaps(worst)

        self.assertTrue(did_not_run)
        self.assertTrue(set(dark) <= sources, set(dark) - sources)


class BothPathsReadTheRecord(unittest.TestCase):
    """The live run and a rescore must hand the scorer the same facts."""

    def test_the_orchestrator_passes_the_run_s_record(self) -> None:
        source = Path(__file__).resolve().parents[1] / "orchestrator.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        run = next(node for node in ast.walk(tree)
                   if isinstance(node, ast.FunctionDef) and node.name == "run_dynamic_analysis")
        calls = [node for node in ast.walk(run) if isinstance(node, ast.Call)
                 and getattr(node.func, "id", "") == "calculate_dynamic_score"]
        self.assertEqual(len(calls), 1)
        record = next((k.value for k in calls[0].keywords if k.arg == "run_record"), None)
        self.assertIsInstance(record, ast.Dict, "run_dynamic_analysis scores without its record")
        keys = {k.value for k in record.keys}
        self.assertEqual(keys, {"exit_code", "procmon_enabled", "capture_quality",
                                "autoruns_enabled", "autoruns_before_status",
                                "autoruns_after_status"})

    def test_a_rescore_reads_the_stored_summary(self) -> None:
        from runcontrol.rescore import rescore_one

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        metadata = (root / "cases" / "c" / "c" / "dynamic_analysis" / "dynamic_runs"
                    / "c_run" / "metadata")
        metadata.mkdir(parents=True)
        summary = _record(exit_code=3221225781)  # 0xC0000135, as the guest stores it
        summary.update(score=10, severity="Low", verdict="Low Suspicion",
                       findings={"counts": {}}, task_diff_summary={},
                       service_diff_summary={}, autoruns_diff_summary={},
                       dropped_files_summary={})
        path = metadata / "dynamic_run_summary.json"
        path.write_text(json.dumps(summary), encoding="utf-8")

        result = rescore_one(path, root, dry_run=True)

        self.assertFalse(result.error, result.error)
        self.assertEqual(result.verdict_after, "Insufficient Coverage")


if __name__ == "__main__":
    unittest.main()
