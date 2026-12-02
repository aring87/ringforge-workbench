r"""The launcher's saved cases: each case folder, its saved verdict, and what each module left.

**Found 1 Dec by driving the real launcher over 1,709 real cases**
(`G:\ringforge-artifacts\launcher-polish-20261201`):

* **822 spec, extension and API cases had no row at all, and no CLI-made
  static half had one either.** The table looked for `static_run_summary.json`
  alone, which only the Static window writes; `ringforge scan` and the guest
  write `summary.json`.
* **No row showed a verdict.** "Score" was the static summary's descriptive
  volume, a dynamic run's context score, and for the case the retired
  `combined_score.json`, which nothing has written since the corroboration
  model -- so only 2 old cases had a case row.
* **A row was named after the file it came from, not the folder.** One case
  showed under two names, and selecting a row found its case by that name: 7
  of 842 rows opened another case, 6 none.
* **570 dynamic runs were red as failed.** 333 were samples still running
  when the window closed and 65 a .NET sample's own crash; the runs whose
  sample never ran were 39 of them, and they are the only ones red now.

Where each module leaves its work comes from `verdict.case_artifacts`, the
lists the Unified Report and its tests use, so the launcher cannot drift from
them. Nothing here combines a case: the case verdict is the one saved in it,
and a case nobody has combined says so.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from verdict.case_artifacts import (
    api_summary_candidates,
    case_verdict_candidates,
    detection_candidates,
    dynamic_summary_candidates,
    existing_paths,
    extension_summary_candidates,
    first_existing,
    load_json,
    spec_summary_candidates,
    static_summary_candidates,
)

#: What the table says for a case no module has combined. Saved by a Static or
#: Dynamic run, `ringforge combine`, and the Unified Report.
NOT_COMBINED = "not combined yet"

LABELS = {
    "static": "Static",
    "dynamic": "Dynamic run",
    "spec": "Spec",
    "extension": "Extension",
    "api": "API tester",
}


# ---------------------------------------------------------------------------
# Small readers
# ---------------------------------------------------------------------------

def when(value: Any) -> datetime | None:
    """A recorded time as local time. `Z` and offsets are honoured; a time
    written without a zone is the local time it was written in (the Static
    window's `completed_at`). The table mixed the two as text before."""
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment.astimezone()


def when_text(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d %H:%M") if moment else ""


def _mtime(path: Path) -> datetime | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).astimezone()
    except OSError:
        return None


def _verdict_text(value: Any) -> str:
    """A verdict saved as a sentence, or inside the model's own block."""
    if isinstance(value, Mapping):
        value = value.get("verdict")
    return str(value).strip() if value else ""


def _sample_block(data: Mapping[str, Any]) -> Mapping[str, Any]:
    sample = data.get("sample")
    return sample if isinstance(sample, Mapping) else {}


def _sample_path(data: Mapping[str, Any]) -> str:
    sample = _sample_block(data)
    for value in (data.get("sample_path"), sample.get("sample_path"), sample.get("path_original"),
                  sample.get("path"), sample.get("target_path")):
        if value:
            return str(value).strip()
    raw = data.get("sample")
    return raw.strip() if isinstance(raw, str) else ""


def _record(module: str, path: Path, verdict: str, moment: datetime | None,
            subject: str, status: str = "", flagged: bool = False) -> dict[str, Any]:
    return {"module": module, "label": LABELS[module], "verdict": verdict, "status": status,
            "flagged": flagged, "when": moment or _mtime(path), "subject": subject,
            "path": str(path)}


# ---------------------------------------------------------------------------
# Each module's own record
# ---------------------------------------------------------------------------

def _static(case_dir: Path) -> list[dict[str, Any]]:
    path = first_existing(static_summary_candidates(case_dir))
    data = load_json(path)
    if not data:
        # Static ran and stopped before its summary -- 24 of the 799 guest
        # runs, from before the embedded-files crash was fixed. The case
        # counts its other files; the table says it ran and wrote no summary.
        found = existing_paths(detection_candidates(case_dir)["Static Analysis"])
        if not found:
            return []
        return [_record("static", Path(found[0]), "", None, "",
                        status="no summary written", flagged=True)]
    moment = when(data.get("completed_at")) or when(_sample_block(data).get("timestamp_utc"))
    return [_record("static", path, _verdict_text(data.get("verdict")), moment, _sample_path(data),
                    status=str(data.get("status") or "completed"))]


def _dynamic(case_dir: Path) -> list[dict[str, Any]]:
    """Every run, newest first; a legacy single summary only where there are none."""
    from dynamic_analysis.run_progress import run_ending

    existing = [p for p in dynamic_summary_candidates(case_dir) if p.is_file()]
    runs = [p for p in existing if "dynamic_runs" in p.parts] or existing[:1]
    records = []
    for path in runs:
        data = load_json(path)
        if not data:
            continue
        status, did_not_run = run_ending(data)
        moment = when(data.get("ended_at_utc")) or when(data.get("started_at_utc"))
        records.append(_record("dynamic", path, _verdict_text(data.get("verdict")), moment,
                               _sample_path(data), status=status, flagged=did_not_run))
    return records


def _spec(case_dir: Path) -> list[dict[str, Any]]:
    """The analysis `combine_case` reads, never the inventory beside it."""
    from static_triage_engine.spec_report import spec_verdict

    path = first_existing(p for p in spec_summary_candidates(case_dir)
                          if p.name == "api_spec_analysis.json")
    data = load_json(path)
    if not data:
        return []
    source = data.get("input_file")
    subject = str(data.get("title") or (Path(str(source)).name if source else "") or "")
    # The Spec window's own band (`spec_report.spec_verdict`); the file holds none.
    return [_record("spec", path, spec_verdict(data)[0], None, subject)]


def _extension(case_dir: Path) -> list[dict[str, Any]]:
    path = first_existing(extension_summary_candidates(case_dir))
    data = load_json(path)
    if not data:
        return []
    manifest = data.get("manifest") if isinstance(data.get("manifest"), Mapping) else {}
    name = " ".join(str(manifest.get(k) or "").strip() for k in ("name", "version")).strip()
    source = data.get("source_path")
    subject = name or (Path(str(source)).name if source else "")
    return [_record("extension", path, _verdict_text(data.get("verdict")), None, subject)]


def _api(case_dir: Path) -> list[dict[str, Any]]:
    """The newest request, and how many the case holds; the case verdict pools them."""
    existing = [p for p in api_summary_candidates(case_dir) if p.is_file()]
    requests = [p for p in existing if p.parent.name == "requests"]
    path = requests[0] if requests else (existing[0] if existing else None)
    data = load_json(path)
    if not data:
        return []
    request = data.get("request") if isinstance(data.get("request"), Mapping) else {}
    subject = " ".join(str(request.get(k) or "").strip() for k in ("method", "url")).strip()
    status = (f"newest of {len(requests)} requests" if len(requests) > 1
              else "1 request" if requests else "exported")
    return [_record("api", path, _verdict_text(data.get("verdict")), when(data.get("saved_at")),
                    subject, status=status)]


# ---------------------------------------------------------------------------
# A case, and a root of cases
# ---------------------------------------------------------------------------

def saved_case(case_dir: str | Path) -> dict[str, Any] | None:
    """One case: its saved verdict and each module's record, or None if it holds neither."""
    case_dir = Path(case_dir)
    records = [*_static(case_dir), *_dynamic(case_dir), *_spec(case_dir),
               *_extension(case_dir), *_api(case_dir)]
    verdict_path = first_existing(case_verdict_candidates(case_dir))
    saved = load_json(verdict_path) or {}
    if not records and not saved:
        return None

    moments = [r["when"] for r in records if r["when"]]
    saved_when = when(saved.get("generated_utc")) if saved else None
    if saved_when:
        moments.append(saved_when)
    modules = list(dict.fromkeys(r["module"] for r in records))
    dynamic = [r for r in records if r["module"] == "dynamic"]
    return {
        "name": case_dir.name,
        "case_dir": str(case_dir),
        "verdict": _verdict_text(saved.get("verdict")) or NOT_COMBINED,
        "verdict_saved": bool(_verdict_text(saved.get("verdict"))),
        "modules": modules,
        "records": records,
        "when": max(moments) if moments else _mtime(case_dir),
        "status": dynamic[0]["status"] if dynamic else "",
        "subject": next((r["subject"] for r in records if r["subject"]), ""),
        "sample_on_host": sample_on_host(case_dir, records),
    }


def sample_on_host(case_dir: Path, records: Iterable[Mapping[str, Any]]) -> str:
    r"""The case's sample where this machine can open it, or "".

    A run in the guest records the guest's path (`\\VBOXSVR\...`): 832 of the
    842 rows on 1 Dec would have handed the Dynamic window a sample that is not
    on this machine. The Static window's record is the host's own path.
    """
    candidates = [r.get("subject") for r in records if r.get("module") in ("static", "dynamic")]
    metadata = load_json(case_dir / "case_metadata.json") or {}
    candidates.append(_sample_path(metadata))
    for value in candidates:
        if value:
            try:
                if Path(str(value)).is_file():
                    return str(value)
            except OSError:
                continue
    return ""


def modules_text(case: Mapping[str, Any]) -> str:
    """`static, dynamic x3`: what ran, and how many dynamic runs."""
    runs = sum(1 for r in case.get("records", []) if r.get("module") == "dynamic")
    words = []
    for module in case.get("modules", []):
        words.append(f"dynamic x{runs}" if module == "dynamic" and runs > 1 else module)
    return ", ".join(words)


def saved_cases(roots: Iterable[str | Path]) -> list[dict[str, Any]]:
    """Every case under the given roots, newest activity first."""
    seen: set[str] = set()
    cases = []
    for root in roots:
        root = Path(root)
        key = str(root).lower()
        if key in seen or not root.is_dir():
            continue
        seen.add(key)
        try:
            folders = [p for p in root.iterdir() if p.is_dir()]
        except OSError:
            continue
        for folder in folders:
            case = saved_case(folder)
            if case is not None:
                cases.append(case)
    # Not `fromtimestamp(0)`: Windows refuses it in a zone behind UTC.
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    cases.sort(key=lambda c: c["when"] or oldest, reverse=True)
    return cases
