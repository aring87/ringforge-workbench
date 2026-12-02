"""What the Dynamic Analysis window says about a run, from the run's own record.

**Why this is not in the window.** `gui/dynamic_window.py` decided all of it
behind a display, with no tests, and it decided it without reading the record
it had just been handed. Driven over the 799 real runs the sweeps left (1 Dec),
the window ended every one of them the same way:

* every step "done" and 100%, including the 19 runs whose Procmon never
  started, the 39 whose Autoruns baseline timed out, and the 38 samples whose
  code never ran (26 exited 0xC0000135, a DLL not found; 12 exited
  0x80131700, the .NET runtime they target would not load);
* "Sample exited with code -1" for the 328 samples that had not exited -- the
  observation window closed while they were still running;
* a Score tile and no verdict, so the run's own band was never on screen;
* five count tiles reading 0 for the 19 runs that collected no counts.

Every function here takes the run summary -- the dict `run_dynamic_analysis`
returns and writes as `dynamic_run_summary.json` -- and answers in words the
record supports. Where the record cannot say, the answer is "unknown", never
"done".
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

#: The window's step rows, in order.
STEPS: tuple[str, ...] = (
    "Pre-checks",
    "Telemetry start",
    "Procmon start",
    "Sample execution",
    "Procmon stop",
    "Telemetry collect",
    "Event parsing",
    "Persistence diff",
    "Findings summary",
    "Report generation",
)

IDLE = "idle"
CHECKING = "checking"
RUNNING = "running"
DONE = "done"
#: Switched off for this run.
SKIPPED = "skipped"
#: Nothing for this step to do, given the run's settings.
NOT_APPLICABLE = "n/a"
FAILED = "failed"
MISSING_TOOL = "missing tool"
#: Procmon started and recorded nothing.
NO_EVENTS = "no events"
#: Windows refused to load the sample, so none of its code ran.
DID_NOT_LOAD = "did not load"
#: Some of the step's snapshots failed; what it produced is partial.
INCOMPLETE = "incomplete"
#: Never reached, because something before it did not happen.
NOT_RUN = "not run"
CANCELLED = "cancelled"
#: The containment check refused the run.
BLOCKED = "blocked"
#: The record does not say. Older summaries lack some checks.
UNKNOWN = "unknown"

#: Words that mean the step has finished, one way or another. The overall bar
#: counts these, so a finished run reads 100% whatever its steps say.
RESOLVED = frozenset({
    DONE, SKIPPED, NOT_APPLICABLE, FAILED, MISSING_TOOL, NO_EVENTS,
    DID_NOT_LOAD, INCOMPLETE, NOT_RUN, CANCELLED, BLOCKED, UNKNOWN,
    "completed",
})


# ---------------------------------------------------------------------------
# Reading the record
# ---------------------------------------------------------------------------

def _flag(value: Any) -> bool | None:
    """A boolean from the record, which has stored them as strings too."""
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no", ""):
        return False
    return None


def _check(summary: Mapping[str, Any], name: str) -> bool | None:
    """One of `capture_quality.checks`, or None when the record has no such check."""
    quality = summary.get("capture_quality")
    checks = quality.get("checks") if isinstance(quality, Mapping) else None
    for check in checks if isinstance(checks, list) else []:
        if isinstance(check, Mapping) and check.get("name") == name:
            return _flag(check.get("passed"))
    return None


def exit_code_of(summary: Mapping[str, Any]) -> int | None:
    """The sample's exit code as Windows reports it: unsigned 32-bit, or None."""
    value = summary.get("exit_code")
    try:
        code = int(value)
    except (TypeError, ValueError):
        return None
    return code if code < 0 else code & 0xFFFFFFFF


def sample_exited(summary: Mapping[str, Any]) -> bool | None:
    """Whether the sample had exited when observation ended.

    `-1` is the orchestrator's code for "still running when the window
    closed", and older records carry only that.
    """
    observation = summary.get("observation")
    if isinstance(observation, Mapping) and "sample_exited" in observation:
        return _flag(observation.get("sample_exited"))
    code = exit_code_of(summary)
    if code is None:
        return None
    return code != -1


#: Exit codes that mean the sample's own code never ran: Windows could not
#: load the image, or the .NET shim could not load the runtime it targets.
#: Seen in the real runs: 0xC0000135 on 26 (3 of them "Benign / Clean
#: Baseline") and 0x80131700 on 12, every one read as an ordinary run before.
LOADER_FAILURES: dict[int, str] = {
    0xC0000135: "a DLL it needs was not found",
    0xC000007B: "the image is not valid for this machine",
    0xC0000139: "an entry point it imports was not found",
    0xC0000142: "a DLL failed to initialise",
    0x80131700: "the .NET runtime it targets could not be loaded",
}

#: Exit codes worth naming. Each appears in the real runs except where noted.
EXIT_CODE_NAMES: dict[int, str] = {
    **LOADER_FAILURES,
    0xC0000005: "access violation",
    0xC0000096: "privileged instruction",
    0xC0000409: "stack buffer overrun / fail-fast",
    0xC00000FD: "stack overflow",
    0xC0000374: "heap corruption",
    0xC000001D: "illegal instruction",
    0xE0434352: "unhandled .NET exception",
    0xFFFFFFFF: "-1",
    1063: "a Windows service, which cannot run as a program",
}


def exit_code_text(code: int | None) -> str:
    """`0`, `1`, or `0xC0000005 (access violation)`.

    Decimal for small codes, which are a program's own; hex for the NTSTATUS
    range, where `3221225781` says nothing and `0xC0000135` is searchable.
    """
    if code is None:
        return "not captured"
    name = EXIT_CODE_NAMES.get(code)
    text = f"0x{code:08X}" if code >= 0x10000 else str(code)
    return f"{text} ({name})" if name else text


def did_not_load(summary: Mapping[str, Any]) -> bool:
    return exit_code_of(summary) in LOADER_FAILURES


# ---------------------------------------------------------------------------
# Step states
# ---------------------------------------------------------------------------

def telemetry_states(summary: Mapping[str, Any]) -> tuple[str, str]:
    """`(Telemetry start, Telemetry collect)`, as the window has always judged them.

    Moved unchanged from `DynamicAnalysisWindow._apply_telemetry_steps`, which
    already read the record.
    """
    def sub(key: str) -> Mapping[str, Any]:
        value = summary.get(key)
        return value if isinstance(value, Mapping) else {}

    requested = any(_flag(summary.get(k)) for k in (
        "sysmon_enabled", "pcap_enabled", "fakenet_enabled", "memory_dump_enabled"))
    if not requested:
        return NOT_APPLICABLE, NOT_APPLICABLE

    started = any((
        _flag(summary.get("sysmon_enabled")) and sub("sysmon_preflight").get("available"),
        _flag(summary.get("pcap_enabled")) and sub("pcap_capture").get("pcap_exists"),
        _flag(summary.get("fakenet_enabled")) and sub("fakenet_summary").get("parsed"),
        _flag(summary.get("memory_dump_enabled")) and sub("memory_dump_start").get("started"),
    ))
    collected = any((
        sub("sysmon_collection").get("success"),
        sub("network_summary").get("parsed"),
        sub("fakenet_summary").get("parsed"),
        sub("memory_summary").get("collected"),
        sub("memory_yara_summary").get("scanned"),
    ))
    return (DONE if started else MISSING_TOOL), (DONE if collected else NOT_APPLICABLE)


def _persistence_state(summary: Mapping[str, Any]) -> str:
    """Every before/after snapshot the run took, judged together.

    A diff against a baseline that failed is not a diff: on the 39 runs whose
    Autoruns baseline timed out, the after-snapshot's ~1,580 entries all read
    as new.
    """
    statuses = []
    for key in ("autoruns_before_status", "autoruns_after_status",
                "tasks_snapshot_status", "tasks_after_snapshot_status",
                "services_snapshot_status", "services_after_snapshot_status"):
        status = summary.get(key)
        if not isinstance(status, Mapping):
            continue
        if "enabled" in status and _flag(status.get("enabled")) is False:
            continue
        statuses.append(_flag(status.get("success")))
    if not statuses:
        return UNKNOWN
    if all(s is True for s in statuses):
        return DONE
    return INCOMPLETE


def final_step_states(summary: Mapping[str, Any]) -> dict[str, str]:
    """Every step's word once the run has returned, from the record alone.

    "Report generation" is left running: the window writes the report after
    this, and says how that went with `report_state`.
    """
    summary = summary if isinstance(summary, Mapping) else {}
    cancelled = bool(_flag(summary.get("cancelled")))
    states = {step: UNKNOWN for step in STEPS}
    states["Pre-checks"] = DONE
    states["Telemetry start"], states["Telemetry collect"] = telemetry_states(summary)

    procmon_on = _flag(summary.get("procmon_enabled"))
    started = _check(summary, "procmon_started")
    parsed = _check(summary, "procmon_events_parsed")
    if procmon_on is False:
        states["Procmon start"] = SKIPPED
        states["Procmon stop"] = SKIPPED
        states["Event parsing"] = NOT_APPLICABLE
    else:
        states["Procmon start"] = {True: DONE, False: FAILED}.get(started, UNKNOWN)
        states["Procmon stop"] = {True: DONE, False: NOT_RUN}.get(started, UNKNOWN)
        if started is False:
            states["Event parsing"] = NOT_RUN
        else:
            states["Event parsing"] = {True: DONE, False: NO_EVENTS}.get(parsed, UNKNOWN)

    launched = _check(summary, "sample_launch_attempted")
    if did_not_load(summary):
        states["Sample execution"] = DID_NOT_LOAD
    elif launched is False:
        states["Sample execution"] = CANCELLED if cancelled else FAILED
    elif launched is True or exit_code_of(summary) is not None:
        states["Sample execution"] = DONE

    states["Persistence diff"] = CANCELLED if cancelled and _persistence_state(summary) != DONE \
        else _persistence_state(summary)

    findings = summary.get("findings")
    counts = findings.get("counts") if isinstance(findings, Mapping) else None
    if isinstance(counts, Mapping) and counts:
        states["Findings summary"] = DONE
    elif states["Event parsing"] in (NO_EVENTS, NOT_RUN):
        states["Findings summary"] = NOT_RUN

    states["Report generation"] = RUNNING
    return states


def report_state(written: Path | None) -> str:
    return DONE if written is not None and Path(written).exists() else FAILED


def error_step_states(current: Mapping[str, str], *, blocked: bool = False) -> dict[str, str]:
    """After the run raised instead of returning.

    The window used to mark "Procmon start" failed whatever had happened, so a
    containment refusal -- raised before anything started -- read as a Procmon
    fault. A step that was in flight failed; one never reached did not run.
    """
    states = dict(current)
    for step in STEPS:
        word = states.get(step, IDLE)
        if word in (RUNNING, CHECKING):
            states[step] = NOT_RUN if blocked else FAILED
        elif word == IDLE:
            states[step] = NOT_RUN
    if blocked:
        states["Sample execution"] = BLOCKED
    return states


def overall_percent(states: Iterable[str]) -> int:
    words = [str(s).strip().lower() for s in states]
    if not words:
        return 0
    return int(round(100 * sum(1 for w in words if w in RESOLVED) / len(words)))


# ---------------------------------------------------------------------------
# What the window says when the run ends
# ---------------------------------------------------------------------------

def _ending(summary: Mapping[str, Any]) -> tuple[str | None, int | None]:
    """How a run ended, one way for the case page and the launcher's table."""
    code = exit_code_of(summary)
    if _flag(summary.get("cancelled")):
        return "cancelled", code
    if did_not_load(summary):
        return "did_not_load", code
    if sample_exited(summary) is False:
        return "still_running", code
    if code is not None:
        return "exited", code
    return None, code


def run_ending(summary: Mapping[str, Any] | None) -> tuple[str, bool]:
    """A run's ending in a few words, and whether the sample never ran.

    **For the launcher's table, which printed the raw exit code in red.**
    `exit -1` -- 333 of the 842 rows on 1 Dec -- is a sample still running
    when the window closed, which is not a failure; `exit 3762504530` is a
    .NET sample's own crash (0xE0434352), the run's record of what it did.
    Only a run whose sample never ran, or that the analyst cancelled, is
    flagged.
    """
    if not isinstance(summary, Mapping) or not summary:
        return "", False
    kind, code = _ending(summary)
    if kind == "cancelled":
        return "cancelled", True
    if kind == "did_not_load":
        return f"did not run: {exit_code_text(code)}", True
    if kind == "still_running":
        return "still running at the end", False
    if kind == "exited":
        return f"exited {exit_code_text(code)}", False
    return "", False


def run_facts(summary: Mapping[str, Any] | None) -> list[tuple[str, str]]:
    """How the sample ran, as `(label, text)` rows for a case page.

    **The Unified Report never said.** A DLL is hosted by `rundll32` and
    called at an export the bench chose -- or not called at all, "DllMain
    only" -- and that choice decides what a run can show: on 28 Nov the
    lowest-ordinal guess crashed the host in 11 of 19 DLL misses. An EXE that
    never loaded (0xC0000135) and one still running when the window closed are
    different runs from one that exited cleanly. The run summary records all
    of it (`observation.launch`, `exit_code`, `observation`); the case page
    showed none of it.
    """
    if not isinstance(summary, Mapping) or not summary:
        return []
    observation = summary.get("observation") if isinstance(summary.get("observation"), Mapping) else {}
    launch = observation.get("launch") if isinstance(observation.get("launch"), Mapping) else {}
    rows: list[tuple[str, str]] = []

    if _flag(launch.get("hosted")):
        export = str(launch.get("export") or "").strip()
        reason = str(launch.get("export_reason") or "").strip()
        host = str(launch.get("host_image") or "rundll32.exe")
        if "dllmain only" in reason.lower():
            # The host is given an ordinal the DLL does not export, so nothing
            # is called and only DllMain runs (4297322).
            called = (f"DllMain only: no export called ({host} was given {export}, "
                      f"which the DLL does not export)")
        elif export.startswith("#"):
            called = f"export by ordinal {export}" + (f" ({reason})" if reason else "")
        elif export:
            called = f"export {export}" + (f" ({reason})" if reason else "")
        else:
            called = "no export recorded"
        rows.append(("Launched", f"as a DLL, hosted by {host}; {called}"))
    elif launch:
        rows.append(("Launched", "directly, as a program"))

    kind, code = _ending(summary)
    if kind == "cancelled":
        rows.append(("Ended", "cancelled by the analyst"))
    elif kind == "did_not_load":
        rows.append(("Ended", f"did not run: Windows could not load it, {exit_code_text(code)}"))
    elif kind == "still_running":
        rows.append(("Ended", "still running when the observation window closed"))
    elif kind == "exited":
        rows.append(("Ended", f"exited with {exit_code_text(code)}"))

    elapsed = observation.get("elapsed_seconds")
    window = observation.get("window_seconds")
    if elapsed not in (None, ""):
        try:
            watched = f"{int(float(elapsed))} s"
            if window not in (None, ""):
                watched += f" of a {int(float(window))} s window"
        except (TypeError, ValueError):
            watched = str(elapsed)
        why = str(observation.get("ended_because") or "").replace("_", " ").strip()
        rows.append(("Watched", watched + (f"; ended: {why}" if why else "")))
    return rows


def closing_message(summary: Mapping[str, Any]) -> tuple[str, str, str]:
    """`(kind, title, message)` for the dialog at the end of a run.

    `kind` is the messagebox function: `showinfo` or `showwarning`.
    """
    summary = summary if isinstance(summary, Mapping) else {}
    if _flag(summary.get("cancelled")):
        return ("showwarning", "Cancelled",
                str(summary.get("cancellation_reason") or "Dynamic analysis cancelled by analyst."))

    code = exit_code_of(summary)
    verdict = str(summary.get("verdict") or "").strip()
    tail = f"\n\nVerdict for this run: {verdict}." if verdict else ""

    if did_not_load(summary):
        return ("showwarning", "Completed - the sample did not run",
                f"Windows could not load the sample: {exit_code_text(code)}. "
                "None of its own code ran, so this run observed nothing it "
                "would do. Its verdict describes a launch that failed, not a "
                "sample that behaved." + tail)

    exited = sample_exited(summary)
    if exited is False:
        observation = summary.get("observation") if isinstance(summary.get("observation"), Mapping) else {}
        seconds = observation.get("elapsed_seconds") or observation.get("window_seconds")
        after = f" after {int(float(seconds))} s" if seconds not in (None, "") else ""
        return ("showinfo", "Completed",
                "Dynamic analysis completed. The sample was still running when "
                f"the observation window closed{after}." + tail)

    if code is None:
        return ("showwarning", "Completed",
                "Dynamic analysis completed. The sample's exit was not captured." + tail)
    if code == 0:
        return ("showinfo", "Completed",
                "Dynamic analysis completed. The sample exited normally (code 0)." + tail)
    return ("showwarning", "Completed",
            f"Dynamic analysis completed. The sample exited with {exit_code_text(code)}." + tail)


# ---------------------------------------------------------------------------
# The Findings Summary tiles
# ---------------------------------------------------------------------------

#: Tile label -> key in `findings.counts`.
COUNT_TILES: tuple[tuple[str, str], ...] = (
    ("Processes", "process_creates"),
    ("Network Events", "network_events"),
    ("File Writes", "file_write_events"),
    ("Suspicious Paths", "suspicious_path_hits"),
    ("Persistence Hits", "persistence_hits"),
)


def findings_tiles(summary: Mapping[str, Any]) -> dict[str, str]:
    """The tiles' text: the run's verdict, then its counts.

    **The verdict replaces the Score tile.** The score is the band's own
    number under `corroboration-v1` and means nothing without the band, which
    the window never showed. A count the run did not collect is "-", not 0:
    0 is a finding, and 19 runs whose Procmon never started read as five of
    them.
    """
    from static_triage_engine.case_result import band_for, result_headline

    summary = summary if isinstance(summary, Mapping) else {}
    headline = result_headline(summary)
    tiles = {"Verdict": headline["verdict"], "band": band_for(headline)}
    findings = summary.get("findings")
    counts = findings.get("counts") if isinstance(findings, Mapping) else None
    counts = counts if isinstance(counts, Mapping) else {}
    for label, key in COUNT_TILES:
        value = counts.get(key)
        tiles[label] = "-" if value is None else str(value)
    return tiles


# ---------------------------------------------------------------------------
# Finding a case's run on disk
# ---------------------------------------------------------------------------

def _run_roots(case_home: Path, dynamic_output: Path) -> list[Path]:
    roots = []
    for root in (dynamic_output / "dynamic_runs",
                 case_home / "dynamic_analysis" / "dynamic_runs",
                 case_home / "dynamic_runs"):
        if root not in roots:
            roots.append(root)
    return roots


def summary_candidates(case_home: Path, dynamic_output: Path | None = None) -> list[Path]:
    """Every place a run summary has been written, newest layout first."""
    case_home = Path(case_home)
    dynamic_output = Path(dynamic_output) if dynamic_output else case_home / "dynamic_analysis"
    found: list[Path] = []
    for root in _run_roots(case_home, dynamic_output):
        if root.exists():
            found += root.glob("*/metadata/dynamic_run_summary.json")
            found += root.glob("*/dynamic_run_summary.json")
    found += [
        dynamic_output / "metadata" / "dynamic_run_summary.json",
        dynamic_output / "reports" / "dynamic_run_summary.json",
        dynamic_output / "dynamic_run_summary.json",
        case_home / "metadata" / "dynamic_run_summary.json",
        case_home / "reports" / "dynamic_run_summary.json",
        case_home / "dynamic_run_summary.json",
    ]
    return found


def findings_candidates(case_home: Path, dynamic_output: Path | None = None) -> list[Path]:
    """Every place a findings file has been written.

    **`<run>/reports/` is where the orchestrator writes it**, and it was the one
    place not on this list -- so the fallback report, which exists for a case
    whose summary is missing, could never find the findings it falls back to.
    """
    case_home = Path(case_home)
    dynamic_output = Path(dynamic_output) if dynamic_output else case_home / "dynamic_analysis"
    found: list[Path] = []
    for root in _run_roots(case_home, dynamic_output):
        if root.exists():
            found += root.glob("*/reports/dynamic_findings.json")
            found += root.glob("*/dynamic_findings.json")
            found += root.glob("*/metadata/dynamic_findings.json")
    found += [
        dynamic_output / "dynamic_findings.json",
        dynamic_output / "metadata" / "dynamic_findings.json",
        dynamic_output / "reports" / "dynamic_findings.json",
        case_home / "dynamic_findings.json",
        case_home / "metadata" / "dynamic_findings.json",
        case_home / "reports" / "dynamic_findings.json",
    ]
    return found


def latest_existing(paths: Sequence[Path]) -> Path | None:
    existing = [Path(p) for p in paths if Path(p).exists()]
    if not existing:
        return None
    return max(existing, key=lambda p: p.stat().st_mtime)


def _same_path(a: Any, b: Any) -> bool:
    import os

    if not str(a or "").strip() or not str(b or "").strip():
        return False
    return (os.path.normcase(os.path.normpath(str(a).strip()))
            == os.path.normcase(os.path.normpath(str(b).strip())))


def dynamic_case_home(
    sample: str | Path,
    *,
    case_root: str | Path,
    main_sample: str = "",
    main_case: str = "",
    detected: str | Path | None = None,
) -> Path:
    """The case folder a dynamic run of `sample` goes in: its static half's.

    **The Dynamic window used its own rule and its own root.** It followed the
    sample to `<app root>\\cases\\<first 24 characters>`, overriding the case
    the main window had just run static analysis into -- so for the 637 of
    1,618 real sample names longer than 24, the two halves of one sample's
    analysis landed in two folders and no combined verdict saw both. Opening
    it from a saved test in the launcher lost the test's folder the same way.

    In order:

    1. The case the main window (or the launcher's saved test) last used, when
       it belongs to this sample.
    2. The main window's case name, when its sample is this sample.
    3. `case_name_for` the sample, under the main window's case root.

    "Belongs" is `preflight.case_matches_sample` on both names put through
    `case_name_for`, so a folder named by the old 64-character rule still
    matches.
    """
    from dynamic_analysis.preflight import case_matches_sample
    from static_triage_engine.run_progress import (
        MODULE_DIRS, case_home_for, case_name_for, safe_case_name)

    sample = Path(sample)
    named = (main_case or "").strip() if _same_path(sample, main_sample) else ""
    if detected:
        home = Path(detected)
        if home.name.lower() in MODULE_DIRS:
            home = home.parent
        if home.name and (
                (named and safe_case_name(named) == home.name)
                or case_matches_sample(case_name_for(sample.stem), case_name_for(home.name))):
            return home
    return case_home_for(sample, named, Path(case_root))


def report_stem(summary: Mapping[str, Any] | None, sample_text: str = "") -> str:
    """The report's file name stem: the run's own sample, else the field.

    Named from the window's sample field, a report exported after the field
    was changed carried the next sample's name.
    """
    name = ""
    block = (summary or {}).get("sample") if isinstance(summary, Mapping) else None
    if isinstance(block, Mapping):
        name = str(block.get("sample_name") or "")
    name = name or Path(sample_text or "").name
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).stem).strip("._-")
    return stem or "sample"
