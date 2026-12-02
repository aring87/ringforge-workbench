"""What the main window shows about a static run, read from what the engine wrote.

**Why this is a module and not a method on the controller.** Step 4 of the
roadmap, the second polish pass, starts with Static Analysis. The first pass
(3 Sep) moved the Results panel's reading into `case_result`; what was left in
`gui/controllers/static_analysis_controller.py` and `gui/main_app.py` was the
rest of the window's decision-making: which status word each row of the
Pipeline card shows, what a finished run means for the rows nothing was heard
about, which capa rules a run is given, and what the run summary records.
None of it touched a widget and none of it had a test.

This pass was done by using the window rather than reading it: the real
controller, driven headless over real samples from the corpora (1 Dec,
`G:\\ringforge-artifacts\\static-polish-20261201`). What that turned up:

* **A step the engine skipped read "done".** At the end of a successful run
  every row still idle or running was marked done. A disabled extraction, a
  skipped strings pass and subfile triage with nothing to triage all came out
  "done", and capa skipped for size logs `STEP_DONE` like a finished scan.
  The engine's own record, `runlog.json`, says which steps ran, were skipped
  or failed; `final_step_states` reads it, and a row it cannot account for
  reads "unknown" rather than "done".
* **Three steps had no row.** `.NET metadata`, `API analysis` and `YARA` run
  on every sample and feed the verdict. Their log lines arrived and were
  dropped, because no row matched -- so a YARA scan that failed for want of
  rules was never shown.
* **A missing capa rules folder refused the run.** The window would not start
  unless `tools\\capa-rules` looked valid. The release zip leaves that folder
  out on purpose (`ringforge.spec`: capa's standalone build embeds its own
  rules), and the engine has run without it since August -- so in the
  shipped build the window refused every static analysis. `capa_rules` now
  hands the engine a folder only when one is usable and says which rules
  capa will use.

The names are the engine's own: a row's key is the step name in its
`STEP_*` log lines and in `runlog.json`, so one name serves both sides of the
seam, and `test_run_progress` asserts the engine's steps all have a row.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

# ---------------------------------------------------------------------------
# The rows
# ---------------------------------------------------------------------------

#: The Pipeline card's rows, in the order the engine runs them, and the label
#: each shows. Keys are the engine's step names.
STEPS: tuple[tuple[str, str], ...] = (
    ("md5", "MD5"),
    ("sha1", "SHA1"),
    ("sha256", "SHA256"),
    ("extract", "Payload Extraction"),
    ("pe_meta", "PE Metadata"),
    ("dotnet_meta", ".NET Metadata"),
    ("lief_meta", "LIEF Analysis"),
    ("file", "File Type (Linux tool / optional on Windows)"),
    # Not "(Linux tool / optional on Windows)" any more: `extract_strings`
    # replaced the external `strings` in `steps.py`, so it runs everywhere.
    ("strings", "Strings"),
    ("api_analysis", "API Analysis"),
    ("yara", "YARA"),
    ("capa", "CAPA"),
    ("iocs", "IOC Extraction"),
    ("subfiles", "Subfile Triage"),
    ("report", "Report Generation (PDF optional on Windows)"),
    ("finalize", "Finalize"),
)

STEP_DISPLAY_ORDER: list[str] = [key for key, _ in STEPS]
STEP_LABELS: dict[str, str] = dict(STEPS)

#: Other names a step has gone by, to the row that shows it.
STEP_ALIASES: dict[str, str] = {
    "file1": "file",
    "subfile": "subfiles",
    "subfile_triage": "subfiles",
}

#: Kept for `gui.gui_utils`, which exported it: every row's own name, plus the
#: aliases.
STEP_NAME_MAP: dict[str, str] = {**{key: key for key in STEP_DISPLAY_ORDER}, **STEP_ALIASES}

#: The steps the engine records in `runlog.json`. The hashes are not there --
#: a hash that fails raises and fails the run -- and neither are subfile
#: triage, the report or finalize, which are read from elsewhere.
RUNLOG_STEPS = frozenset({"extract", "pe_meta", "dotnet_meta", "lief_meta", "file",
                          "strings", "api_analysis", "yara", "capa", "iocs"})


def step_key(raw: str) -> str:
    """The row a step name belongs to."""
    raw = str(raw or "").strip()
    return STEP_ALIASES.get(raw, raw)


# ---------------------------------------------------------------------------
# Status words
# ---------------------------------------------------------------------------

IDLE = "idle"
RUNNING = "running"
DONE = "done"
SKIPPED = "skipped"
FAILED = "failed"
NOT_APPLICABLE = "n/a"
CANCELLED = "cancelled"
NOT_RUN = "not run"
#: Subfile triage ran and there was nothing to triage.
NONE_FOUND = "none"
#: The run finished and nothing says what happened to this step.
UNKNOWN = "unknown"

#: A row in one of these is finished, for the overall bar.
RESOLVED = frozenset({DONE, SKIPPED, FAILED, "error", NOT_APPLICABLE, CANCELLED,
                      NOT_RUN, NONE_FOUND, UNKNOWN})

_COUNTER = re.compile(r"^\d+/\d+$")


def _word(status: Any) -> str:
    return str(status or IDLE).strip().lower()


def _in_progress(status: str) -> bool:
    """Running, or a subfile counter such as `3/5`."""
    return status == RUNNING or bool(_COUNTER.match(status))


def overall_percent(statuses: Iterable[str]) -> int:
    """The overall bar: the share of rows that are finished, one way or another."""
    words = [_word(s) for s in statuses]
    if not words:
        return 0
    return int(round(sum(w in RESOLVED for w in words) / len(words) * 100))


# ---------------------------------------------------------------------------
# The engine's log: analysis.log
# ---------------------------------------------------------------------------

STEP_START_RE = re.compile(r"\bSTEP_START\b\s+(?P<step>\S+)")
STEP_DONE_RE = re.compile(r"\bSTEP_DONE\b\s+(?P<step>\S+)")
STEP_FAIL_RE = re.compile(r"\bSTEP_FAIL\b\s+(?P<step>\S+)")
#: The engine appends this to a `STEP_DONE` line for a step it skipped.
_SKIPPED_TOKEN = re.compile(r"\bskipped\b")

#: Steps whose failure can mean "the optional tool is not on this machine".
#: Moved unchanged from the controller.
_OPTIONAL_ON_WINDOWS = frozenset({"extract", "file", "filetype", "strings", "capa"})
_TOOL_MISSING = ("winerror 2", "cannot find the file specified", "rc=127", "tool not found")


@dataclass(frozen=True)
class StepUpdate:
    step: str
    pct: int
    status: str


def _failure_word(step: str, line: str, windows: bool) -> str:
    lower = line.lower()
    if "cancelled" in lower or "canceled" in lower:
        return CANCELLED
    if windows and step in _OPTIONAL_ON_WINDOWS and any(t in lower for t in _TOOL_MISSING):
        return NOT_APPLICABLE
    return FAILED


def log_step_update(line: str, *, windows: bool | None = None) -> StepUpdate | None:
    """What one `analysis.log` line does to the Pipeline card, if anything."""
    windows = (os.name == "nt") if windows is None else windows
    m = STEP_START_RE.search(line)
    if m:
        return StepUpdate(step_key(m.group("step")), 15, RUNNING)
    m = STEP_DONE_RE.search(line)
    if m:
        skipped = bool(_SKIPPED_TOKEN.search(line, m.end()))
        return StepUpdate(step_key(m.group("step")), 100, SKIPPED if skipped else DONE)
    m = STEP_FAIL_RE.search(line)
    if m:
        step = step_key(m.group("step"))
        return StepUpdate(step, 100, _failure_word(step, line, windows))
    return None


# ---------------------------------------------------------------------------
# The engine's console: stdout and stderr, merged
# ---------------------------------------------------------------------------

CASE_DIR_RE = re.compile(r'(?:\bcase_dir\b\s*[=:]\s*)(?P<p>[^"\'\r\n]+)', re.IGNORECASE)
CASE_LINE_RE = re.compile(r"^\s*\[\+\]\s*Case:\s*(?P<p>.+?)\s*$", re.IGNORECASE)
REPORT_STDOUT_MDHTML_RE = re.compile(r"\breport\.(md|html)\s*:\s*(?P<p>.+)$", re.IGNORECASE)
REPORT_STDOUT_PDF_RE = re.compile(r"\breport\.pdf\s*:\s*(?P<p>.+)$", re.IGNORECASE)

SUBFILE_TRIAGE_RE = re.compile(
    r"^\[subfile:triage\]\s+selected=(?P<selected>\d+)\s+limit=(?P<limit>\d+)", re.I)
SUBFILE_START_RE = re.compile(
    r"^\[subfile:start\]\s+(?P<idx>\d+)/(?P<total>\d+)\s+(?P<name>.+)$", re.I)
SUBFILE_DONE_RE = re.compile(
    r"^\[subfile:done\]\s+(?P<idx>\d+)/(?P<total>\d+)\s+(?P<rest>.+)$", re.I)


@dataclass(frozen=True)
class Progress:
    """What one console line changes: rows, and the two status lines."""

    steps: tuple[StepUpdate, ...] = ()
    running: str | None = None
    status: str | None = None


def _subfile_pct(idx: int, total: int) -> int:
    return min(95, max(15, int(round(idx / max(total, 1) * 100))))


def console_progress(line: str) -> Progress | None:
    """What one line of the engine's console output does, if anything."""
    for pattern in (REPORT_STDOUT_MDHTML_RE, REPORT_STDOUT_PDF_RE):
        m = pattern.search(line)
        if m:
            # `report.pdf: None` is the engine saying it wrote no PDF.
            if (m.group("p") or "").strip().lower() == "none":
                return None
            return Progress(steps=(StepUpdate("report", 100, DONE),))

    m = SUBFILE_TRIAGE_RE.search(line)
    if m:
        selected, limit = int(m.group("selected")), int(m.group("limit"))
        if selected == 0:
            # Triage ran and found no extracted PE to look at. This used to
            # sit at "running" and be swept to "done" at the end.
            return Progress(steps=(StepUpdate("subfiles", 100, NONE_FOUND),),
                            status="Subfile triage: no extracted PE files to triage.")
        return Progress(steps=(StepUpdate("subfiles", 15, RUNNING),),
                        running=f"Subfile triage: 0/{selected}",
                        status=f"Subfile triage started: {selected} selected, limit {limit}")

    m = SUBFILE_START_RE.search(line)
    if m:
        idx, total = int(m.group("idx")), int(m.group("total"))
        return Progress(steps=(StepUpdate("subfiles", _subfile_pct(idx, total), f"{idx}/{total}"),),
                        running=f"Subfile triage: {idx}/{total}",
                        status=f"Subfile triage {idx}/{total}: {m.group('name').strip()}")

    m = SUBFILE_DONE_RE.search(line)
    if m:
        idx, total = int(m.group("idx")), int(m.group("total"))
        if idx >= total:
            return Progress(steps=(StepUpdate("subfiles", 100, DONE),),
                            running="Running...", status="Subfile triage completed.")
        return Progress(steps=(StepUpdate("subfiles", _subfile_pct(idx, total), f"{idx}/{total}"),),
                        running=f"Subfile triage: {idx}/{total}")
    return None


def case_dir_from_console(line: str) -> Path | None:
    """The case folder the engine announces, when the line names one that exists."""
    for pattern in (CASE_LINE_RE, CASE_DIR_RE):
        m = pattern.search(line) if pattern is CASE_DIR_RE else pattern.match(line)
        if m:
            candidate = Path(m.group("p").strip().strip("'").strip('"'))
            if candidate.is_dir():
                return candidate
    return None


# ---------------------------------------------------------------------------
# The end of a run
# ---------------------------------------------------------------------------

def _returncode(record: Mapping[str, Any]) -> int:
    try:
        return int(record.get("returncode", 0) or 0)
    except (TypeError, ValueError):
        return 1


def _subfiles_final(now: str, summary: Mapping[str, Any] | None) -> str:
    if now in (DONE, NONE_FOUND):
        return now
    rollup = (summary or {}).get("subfiles_rollup") if isinstance(summary, Mapping) else None
    if not isinstance(rollup, Mapping):
        return UNKNOWN
    if not rollup.get("enabled"):
        return SKIPPED
    try:
        count = int(rollup.get("count", 0) or 0)
    except (TypeError, ValueError):
        return UNKNOWN
    # Enabled with no count is extraction finding nothing to hand over, or
    # extraction not running; either way nothing was triaged.
    return DONE if count > 0 else NONE_FOUND


def _final_state(key: str, now: str, *, rc: int, cancelled: bool,
                 runlog: Mapping[str, Any] | None, summary: Mapping[str, Any] | None,
                 report_written: bool) -> str:
    if cancelled or rc != 0:
        if _in_progress(now):
            return CANCELLED if cancelled else FAILED
        if now == IDLE:
            return NOT_RUN
        return now

    # A run that finished. The engine's own record decides; a row it does not
    # account for is "unknown", never "done".
    if key in ("md5", "sha1", "sha256", "finalize"):
        return DONE
    if key == "report":
        return DONE if (report_written or now == DONE) else UNKNOWN
    if key == "subfiles":
        return _subfiles_final(now, summary)
    if key not in RUNLOG_STEPS:
        return now if now in RESOLVED else UNKNOWN
    if not isinstance(runlog, Mapping):
        return now if now in RESOLVED else UNKNOWN
    record = runlog.get(key)
    if not isinstance(record, Mapping):
        # The engine never ran it: extraction switched off, for one.
        return SKIPPED
    if record.get("skipped") is True:
        return SKIPPED
    if _returncode(record) == 0:
        return DONE
    return now if now in (FAILED, NOT_APPLICABLE, "error", CANCELLED) else FAILED


def final_step_states(
    shown: Mapping[str, str],
    *,
    rc: int,
    cancelled: bool = False,
    runlog: Mapping[str, Any] | None = None,
    summary: Mapping[str, Any] | None = None,
    report_written: bool = False,
) -> dict[str, str]:
    """Every row's word once the run is over.

    `shown` is what the rows say now. `runlog` and `summary` are the engine's
    `runlog.json` and `summary.json` for this run, or None where unreadable.

    **This replaces "mark every idle or running row done".** That turned
    every step the engine skipped, and every step whose log line the window
    missed, into a finished scan.
    """
    return {
        key: _final_state(key, _word(shown.get(key)), rc=rc, cancelled=cancelled,
                          runlog=runlog, summary=summary, report_written=report_written)
        for key in STEP_DISPLAY_ORDER
    }


def final_pct(status: str) -> int:
    """Where a row's bar sits for its final word."""
    return 0 if _word(status) in (NOT_RUN, IDLE) else 100


# ---------------------------------------------------------------------------
# What a run is given
# ---------------------------------------------------------------------------

def normalize_rules_dir(path: Path) -> Path:
    """`capa-rules` or its `rules` subfolder, either way."""
    path = Path(path)
    return path / "rules" if (path / "rules").is_dir() else path


def looks_like_rules_dir(path: Path) -> bool:
    candidate = normalize_rules_dir(Path(path))
    return candidate.is_dir() and (any(candidate.rglob("*.yml")) or any(candidate.rglob("*.yaml")))


def looks_like_sigs_dir(path: Path) -> bool:
    path = Path(path)
    return path.is_dir() and any(path.glob("*.sig"))


@dataclass(frozen=True)
class CapaRules:
    """The capa rules and signatures a run is handed, and what that means."""

    rules: Path | None
    sigs: Path | None
    #: For the console.
    note: str
    #: "folder" (the one given), "default" (`tools/capa-rules`) or "embedded".
    source: str = "folder"

    @property
    def external(self) -> bool:
        return self.rules is not None and self.sigs is not None


def capa_rules(rules_text: str, sigs_text: str, *, default_rules: Path | None = None) -> CapaRules:
    """Which capa rules a run uses. Never a reason not to run.

    **The window refused to start without a valid rules folder**, and the
    release zip has none (`ringforge.spec`: capa's standalone build embeds its
    own rules, and the rule paths break extraction on Windows). The engine has
    run without them since August -- `step_capa` falls back to the embedded
    set -- so the gate was the window's alone, and it stopped every static
    analysis in the shipped build.

    A folder is handed over only when both it and the signatures look usable,
    because the engine passes them to capa as a pair. Otherwise neither is,
    and the engine uses its default: `tools/capa-rules` where that exists,
    else capa's embedded rules. `default_rules` is that folder, so the note
    can say which.
    """
    rules = Path(rules_text.strip()) if str(rules_text or "").strip() else None
    sigs = Path(sigs_text.strip()) if str(sigs_text or "").strip() else None
    if rules is not None and sigs is not None and looks_like_rules_dir(rules) and looks_like_sigs_dir(sigs):
        rules = normalize_rules_dir(rules)
        return CapaRules(rules, sigs, f"capa rules: {rules}", "folder")
    why = "no capa rules folder is set" if rules is None else "the capa rules or sigs folder is not usable"
    if default_rules is not None and looks_like_rules_dir(default_rules):
        return CapaRules(None, None, f"capa rules: the default {normalize_rules_dir(default_rules)} ({why})",
                         "default")
    return CapaRules(None, None, f"capa rules: capa's embedded rule set ({why})", "embedded")


def virustotal_key_source(field: str, environ: Mapping[str, str] | None = None) -> str:
    """Where the run's VirusTotal key comes from: "window", "environment" or "".

    **The window said "disabled" while the engine looked hashes up.** The
    controller passes the key field to the engine only when it is filled in,
    and the engine otherwise inherits `VT_API_KEY` from the environment. On a
    machine with that variable set -- this bench has it -- an empty field
    read "VirusTotal: disabled" and every run sent the sample's hash to
    VirusTotal. Nothing changes about what is looked up; the window now says
    where the key came from.
    """
    if str(field or "").strip():
        return "window"
    environ = os.environ if environ is None else environ
    return "environment" if str(environ.get("VT_API_KEY", "") or "").strip() else ""


# ---------------------------------------------------------------------------
# The case folder
# ---------------------------------------------------------------------------

#: A case home's module folders. A path ending in one of these is inside a
#: case, and its parent is the home.
MODULE_DIRS = frozenset({"static_analysis", "dynamic_analysis", "spec_analysis",
                         "api_analysis", "extension_analysis"})


def safe_case_name(value: str) -> str:
    value = (value or "static_case").strip()
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value)
    value = value.strip("._-")
    return value or "static_case"


#: Longest case name derived from a sample. The same 24 as the orchestrator's
#: `_MAX_NAME_COMPONENT`, for the same reason: dynamic artifact paths are long.
#: The longest real one is 156 characters below the case folder (a carved
#: memory image, measured over 961 case folders on 1 Dec). With the 64 the
#: Static window used, 80 of those cases pass Windows' 260 from a root like
#: `C:\Users\<you>\dev\ringforge-workbench\cases`, and 327 from a release
#: unzipped in Downloads; with 24, none do.
CASE_NAME_MAX = 24

#: Over the cap, a derived name keeps this much of its start and this much of
#: its end. The end is where a name's distinguishing part usually is: a
#: version, a build hash, the `_<8 hex>` the benign corpus appends.
_HEAD, _TAIL = 15, 8


def case_name_for(sample_stem: str) -> str:
    """The case folder name a sample gets when nobody names one.

    **One rule for every window.** The Static window took the stem's first 64
    characters and the Dynamic window its first 24, so a sample with a longer
    name -- 637 of the 1,618 real sample names on 1 Dec -- had its static
    and dynamic halves in two case folders, and no combined verdict saw both.

    Over 24 characters the name keeps its first 15 and its last 8 rather than
    its first 24. Cutting the end merged `Corsair.Service.CpuIdRemote64_...`
    and `Corsair.Service.CpuIdRemote_...` into one folder; keeping it merges
    none of the 1,618.
    """
    value = safe_case_name(sample_stem)
    if len(value) <= CASE_NAME_MAX:
        return value
    head = value[:_HEAD].rstrip("._-")
    tail = value[-_TAIL:].lstrip("._-")
    return f"{head}_{tail}" if head and tail else value[:CASE_NAME_MAX]


def case_home_for(sample: str | Path, case_name: str, case_root: Path) -> Path:
    """The case home a sample's analysis goes in: a name given, else the rule.

    A name somebody typed is used as typed (made safe); only a name derived
    from the sample is cut to `CASE_NAME_MAX`.
    """
    name = (case_name or "").strip() or case_name_for(Path(sample).stem)
    return Path(case_root) / safe_case_name(name)


def followed_case_name(case_name: str, previous_sample: str, sample: str) -> str | None:
    """The case name once the sample changes, or None to leave it alone.

    **The case follows the sample unless somebody typed it.** The Static
    window derived a name only into an empty field, so the previous sample's
    name -- saved in `config.json`, so even across restarts -- stayed, and the
    next sample's static results went into the previous sample's case while
    the Dynamic window put its dynamic results in a folder of its own. A name
    equal to what the previous sample derived, by either the old rule or this
    one, was not typed and is replaced; anything else is kept.
    """
    if not (sample or "").strip():
        return None
    current = (case_name or "").strip()
    derived = {""}
    previous = (previous_sample or "").strip()
    if previous:
        stem = Path(previous).stem
        derived |= {case_name_for(stem), stem[:64], safe_case_name(stem[:64])}
    if current not in derived:
        return None
    new = case_name_for(Path(sample).stem)
    return None if new == current else new


def case_name_was_typed(case_field: str, sample: str) -> bool:
    """Is the main window's case name one somebody typed?

    Not when it is what the main window derives from its loaded sample, by
    `case_name_for` or the old 64-character rule: since `1f288aa` the field
    follows the sample and is saved in `config.json`, so a window that used it
    put its results in the last sample's case. `followed_case_name` makes the
    same test from the other side.
    """
    current = (case_field or "").strip()
    if not current:
        return False
    sample = (sample or "").strip()
    if not sample:
        return True
    stem = Path(sample).stem
    return current not in {case_name_for(stem), stem[:64], safe_case_name(stem[:64])}


def subject_case_name(case_field: str, sample: str, subject_stem: str, fallback: str) -> str:
    """The case for something that is not the main window's sample: a spec, an
    extension. Named after it, unless a case name was typed (agreed 1 Dec)."""
    if case_name_was_typed(case_field, sample):
        return case_field.strip()
    return case_name_for(subject_stem) if (subject_stem or "").strip() else fallback


def case_layout(case_root: Path, case: str) -> tuple[Path, Path]:
    """`(case home, static output folder)` for a case name under a root."""
    home = Path(case_root) / safe_case_name(case)
    return home, home / "static_analysis"


def case_home_of(path: Path) -> Path:
    """The case home a folder belongs to: its parent, if it is a module folder."""
    path = Path(path)
    return path.parent if path.name in MODULE_DIRS else path


def static_dir_of(path: Path) -> Path:
    """The static output folder for a case home, or the folder itself."""
    path = Path(path)
    return path if path.name == "static_analysis" else path / "static_analysis"


def case_metadata(home: Path, static_dir: Path, sample: Path, updated_at: str) -> dict[str, Any]:
    """`case_metadata.json`, as the window writes it when a run starts."""
    home, static_dir, sample = Path(home), Path(static_dir), Path(sample)
    return {
        "case_name": home.name,
        "case_home": str(home),
        "static_analysis_dir": str(static_dir),
        "dynamic_analysis_dir": str(home / "dynamic_analysis"),
        "sample_path": str(sample),
        "sample_name": sample.name,
        "layout_version": "ringforge-case-layout-1.0",
        "updated_at": updated_at,
    }


def static_run_summary(*, test_name: str, sample_path: str, case_home: Path, static_dir: Path,
                       completed_at: str, result: Mapping[str, Any]) -> dict[str, Any]:
    """`static_run_summary.json`, from the case result rather than the screen.

    **It was copied off the Results tiles** -- `score_var`, `verdict_var`,
    `confidence_var` -- so it recorded whatever the screen held, wording and
    all, and no band: a reader that wanted to colour a saved run had only the
    sentence. It reads the same `summary.json` the tiles do now, through the
    same `result_headline`, and carries `severity` beside `verdict`.
    """
    from static_triage_engine.case_result import result_headline

    head = result_headline(result)
    return {
        "test_name": test_name,
        "analysis_type": "static",
        "sample_path": sample_path,
        "case_home": str(case_home),
        "static_analysis_dir": str(static_dir),
        "completed_at": completed_at,
        "score": head["score"],
        "status": "completed",
        "verdict": head["verdict"],
        "severity": head["severity"],
        "confidence": head["confidence"],
    }
