"""A Manual API Tester case: one redacted record per request, and the posture they add up to.

**Agreed by the user, 1 Dec**, after the window was driven over the 108
responses `scripts/api_corpus.py` recorded (`G:\\ringforge-artifacts\\
api-polish-20261201`). Four things were wrong with how a test reached a case:

* **It reached it only by export.** The case was written by Save HTML Report,
  behind a file dialog; a request sent and read, never exported, left nothing.
  Every completed request writes a record now (`write_request_record`).
* **The record was redacted only if the box was ticked at export.** These are
  written redacted always -- headers, bodies, finding text and category text
  -- because they are written without asking. Save HTML Report stays the one
  way to keep full evidence, behind its warning.
* **It went into whatever case was nearest.** The main window's case field
  follows the loaded sample, and another window's `case_dir_detected` even
  overrode a typed name. `api_case_name` names it after the API's host unless
  a case name was typed: the rule the spec and the extension use.
* **Nothing read it.** `combine_case` loads every request's record through
  `api_contribution` and pools them (`pool_api_categories`): one weakness
  counted once, however many requests show it.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from static_triage_engine.api_redaction import redact, redact_fields, redact_findings
from static_triage_engine.api_response_analysis import api_verdict, pool_api_categories

#: Where a case keeps one record per request.
REQUESTS_DIR = ("api_analysis", "requests")

#: A response body is kept to this many characters in the record. The record
#: is for the verdict and the reader's orientation; Save HTML Report is the way
#: to keep a whole response.
BODY_LIMIT = 65536


def api_case_name(case_field: str, sample: str, url: str) -> str:
    """After the API's host, unless a case name was typed."""
    from static_triage_engine.run_progress import subject_case_name

    host = urlparse((url or "").strip()).hostname or ""
    return subject_case_name(case_field, sample, host, "api_case")


def request_record(*, method: str, url: str, status: str, elapsed: str = "",
                   content_type: str = "", size: str = "", request_headers: str = "",
                   request_body: str = "", response_headers: str = "", response_body: str = "",
                   result: Mapping[str, Any]) -> dict[str, Any]:
    """One request, redacted throughout, with the model's verdict.

    `result` is `analyze_response` on the response as it came back: the
    verdict is decided before anything is redacted, which is the 3 Sep lesson
    (redacting first changed the findings). Only the text written down is
    redacted.
    """
    verdict = api_verdict(result)
    fields, replaced = redact_fields({
        "request_headers": request_headers, "request_body": request_body,
        "response_headers": response_headers, "response_body": response_body[:BODY_LIMIT],
    })
    verdict["categories"] = [dict(c, detail=redact(c.get("detail", "")),
                                  reason=redact(c.get("reason", "")))
                             for c in verdict["categories"]]
    return {
        "module": "manual_api_tester",
        "tool": "RingForge Manual API Tester",
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        "redaction": "Enabled",
        "redactions": replaced,
        "request": {"method": method, "url": url, "headers": fields["request_headers"],
                    "body": fields["request_body"]},
        "response": {"status": status, "elapsed": elapsed, "content_type": content_type,
                     "size": size, "headers": fields["response_headers"],
                     "body": fields["response_body"],
                     "body_truncated": len(response_body) > BODY_LIMIT},
        "findings": redact_findings(result.get("findings")),
        "counts": dict(result.get("counts") or {}),
        "verdict": verdict,
    }


def write_request_record(case_dir: str | Path, record: Mapping[str, Any]) -> Path:
    """`<case>/api_analysis/requests/<time>_<METHOD>_<path>.json`."""
    folder = Path(case_dir).joinpath(*REQUESTS_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    request = record.get("request") or {}
    path_part = urlparse(str(request.get("url", ""))).path.strip("/") or "root"
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", path_part)[:48].strip("._") or "root"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    target = folder / f"{stamp}_{str(request.get('method', 'GET')).upper()}_{slug}.json"
    target.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    return target


def _records(home: Path) -> list[dict[str, Any]]:
    folder = home.joinpath(*REQUESTS_DIR)
    found = sorted(folder.glob("*.json")) if folder.is_dir() else []
    if not found:
        # A case written before 1 Dec has only its export's latest record.
        found = [p for p in (home / "api_analysis" / "manual_api_latest.json",
                             home / "api" / "manual_api_latest.json") if p.is_file()][:1]
    records = []
    for path in found:
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return records


def api_contribution(home: str | Path) -> tuple[list, int] | None:
    """The case's API posture: every request's categories, pooled.

    A record without categories -- an export saved before 1 Dec held the
    analysis only as text -- cannot be banded again without re-reading a
    response that was redacted before it was saved, so it is left out rather
    than guessed at. `None` when nothing usable is there: the module did not
    run, which is not the same as running and finding nothing.
    """
    from verdict.combine import categories_from_json

    per_request = []
    for record in _records(Path(home)):
        verdict = record.get("verdict") if isinstance(record.get("verdict"), Mapping) else {}
        cats = categories_from_json(verdict.get("categories"))
        if cats:
            per_request.append((cats, int(verdict.get("context_score", 0) or 0)))
    if not per_request:
        return None
    return pool_api_categories(per_request)
