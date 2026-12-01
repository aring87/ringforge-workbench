"""The API Spec module's report, and the vocabulary its window shares with it.

**Why this is a module and not a method on the window.** `_render_html` sat in
`gui/spec_window.py` referencing no widget, importable only with a display, and
therefore never tested -- the third module through this pass and the third to be
hiding something there.

**What it was showing in the verdict slot.** Not a verdict. `analyze_api_spec`
sets `confidence` to describe *how well the parser understood the document*
-- it starts at `"high"` and is downgraded to `"medium"` at three parser
warnings and `"low"` at five. The report put that word, uppercased, in the same
banner slot where the dynamic report writes "Likely Malicious" and the API
tester writes "High &middot; 4 finding(s)". A reader holding the page saw
**HIGH** on a document about API risk.

It was also coloured backwards -- confident parses took `sev-none`, the chip
that elsewhere means nothing was found -- and `confidence` defaults to `"high"`
*before parsing begins*, so a spec that failed to load entirely rendered a
banner reading HIGH. Where confidence was blank it fell back to the spec type,
putting **OPENAPI** in the verdict slot.

The band comes from `spec_categories` now -- the corroboration model, which
`combine_case` was already running over this same result to feed the Combined
Score while the module's own page ignored it. Confidence is still shown, as
coverage, saying what it measures.

**The shared vocabulary is here for the same reason.** `_populate_result`
canonicalised auth scheme names for the screen and `_render_html` did not, so
the window said `bearer` where the exported page said `bearerAuth`; and the
window's endpoint table was built with three flags where the report had four,
so `upload` appeared on the page and never on screen. Both now call one
implementation.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from dynamic_analysis.report_theme import report_page, severity_class_for_label
from verdict.case_summary import spec_score_and_verdict

#: Scheme names as authors write them -> the name this workbench prints. The
#: spec's own identifiers are free-form (`bearerAuth`, `BearerAuth`, `jwt`),
#: and a report that echoes them cannot be compared across two specs.
_AUTH_ALIASES = {
    ("apikey", "api-key", "x-api-key", "api key"): "api-key",
    ("bearer", "jwt", "bearerauth"): "bearer",
    ("basic", "basicauth"): "basic",
    ("oauth2", "oauth"): "oauth2",
    ("none", ""): "none",
}

#: Coverage reads inverted from risk: a *low*-confidence parse is the one
#: needing attention, so it takes the warmer chip.
_COVERAGE_CLASS = {"high": "low", "medium": "medium", "low": "high"}

#: Endpoint properties worth a word in a table cell, in a fixed order so two
#: rows are comparable. `upload` was in the report and missing from the window.
_FLAGS = (
    ("admin_like_route", "admin-like"),
    ("destructive_method", "destructive"),
    ("sensitive_parameters", "sensitive-params"),
    ("file_upload", "upload"),
)


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def normalize_auth_name(name: Any) -> str:
    """One spelling per scheme, so two specs can be compared."""
    text = str(name or "").strip().lower().replace("_", "-")
    for aliases, canonical in _AUTH_ALIASES.items():
        if text in aliases:
            return canonical
    return text


def auth_names(values: Any) -> list[str]:
    """Canonical scheme names, deduplicated, order preserved, `none` dropped."""
    if isinstance(values, str):
        values = [values]
    names: list[str] = []
    for item in values or []:
        canonical = normalize_auth_name(item)
        if canonical and canonical != "none" and canonical not in names:
            names.append(canonical)
    return names


def auth_line(values: Any) -> str:
    """The spec's schemes as one cell. `none` is stated, never left blank."""
    return ", ".join(auth_names(values)) or "none"


def endpoint_auth(ep: Mapping[str, Any]) -> str:
    """What one operation requires.

    `required` and a named scheme are different facts: the first says the spec
    demands authentication without saying which, and that gap is the thing
    `auth_gap_count` counts.
    """
    names = auth_names(ep.get("auth_schemes_applied"))
    if names:
        return ", ".join(names)
    return "required" if ep.get("auth_required") else "none"


def endpoint_auth_source(ep: Mapping[str, Any]) -> str:
    """`explicit_none` is the spec saying *public*, and should read that way."""
    source = str(ep.get("auth_source", "") or "")
    return "public" if source == "explicit_none" else source


def endpoint_flags(ep: Mapping[str, Any]) -> list[str]:
    return [label for key, label in _FLAGS if ep.get(key)]


def spec_verdict(result: Mapping[str, Any]) -> tuple[str, str]:
    """The banner's band, and never the parser's opinion of itself.

    **Two bands were available and the report used neither.**
    `combine_case` already runs `spec_categories` over this exact result to
    feed the Combined Score, and `verdict/case_summary` computes an additive
    display score for spec-only cases in the Unified Report. They disagreed --
    the reference `petstore3` spec was "No Weaknesses Found" under one and
    "Medium API Spec Risk &middot; 47/100" under the other. Since 1 Dec the
    band counts destructive operations left silent under a declared scheme
    (`destructive_endpoint_without_declared_auth`), and Petstore is "Needs
    Review"; the two still measure different things.

    The banner takes the **corroboration band**: it is the model, it is
    computed from this result already, and every other report in this
    workbench banners it. The additive score is shown in the body beside it so
    the disagreement is on the page rather than only between two pages.

    A spec that did not parse bands as `Insufficient Coverage` rather than as
    clean -- `spec_categories` refuses to read missing data as a finding, and
    that is the whole reason it exists.

    The class comes from the model's `severity`, not from the sentence. The
    wording follows the domain; the band does not.
    """
    decided = _decided(result)
    return decided.verdict, severity_class_for_label(decided.severity)


def _decided(result: Mapping[str, Any] | None):
    """The band `combine_case` gives this result in a spec-only case."""
    from static_triage_engine.categories import spec_categories
    from verdict import band

    categories, context = spec_categories(dict(result) if result else None)
    return band(categories, context_score=context)


# ---------------------------------------------------------------------------
# What the window shows, and what it writes
# ---------------------------------------------------------------------------

#: The window's tiles, in order. **`Verdict` replaced `Confidence` on 1 Dec.**
#: The report's banner stopped carrying the parser's confidence on 3 Sep, and
#: the window kept it in its tile row with no verdict beside it: over the 300
#: APIs.guru specs it read "high" on 25 of the 27 whose case is "Multiple
#: Weaknesses". Confidence moved into the Summary, saying what it measures.
WINDOW_TILES = ("Verdict", "Format", "Version", "Endpoints", "Auth")


def _endpoint_lines(items: Sequence[Mapping[str, Any]], detail_key: str,
                    detail_limit: int, limit: int = 10) -> str:
    lines: list[str] = []
    for item in list(items or [])[:limit]:
        details = item.get(detail_key) or []
        if isinstance(details, str):
            details = [details]
        lines.append(f"{item.get('method', '')} {item.get('path', '')} "
                     f"[{item.get('risk_level', '')} | score={item.get('risk_score', 0)}]")
        lines.extend(f"  - {detail}" for detail in details[:detail_limit])
        lines.append("")
    return "\n".join(lines).strip()


def _top_risky(result: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The analyser's list, else the endpoints it rated, riskiest first."""
    top = list(result.get("top_risky_endpoints") or [])
    if top:
        return top
    endpoints = [ep for ep in result.get("endpoints") or [] if isinstance(ep, Mapping)]
    return sorted(
        [ep for ep in endpoints if ep.get("risk_level") == "high" or _int(ep.get("risk_score")) > 0],
        key=lambda ep: (-_int(ep.get("risk_score")), str(ep.get("path", "")), str(ep.get("method", ""))),
    )[:10]


def window_view(result: Mapping[str, Any] | None, error: str = "") -> dict[str, Any]:
    """Everything the Spec window shows for one attempt, as text.

    **One attempt, all of it.** The window filled its tiles, Summary, Findings
    and table only on success and left them alone otherwise, so a spec that
    failed to parse after one that worked kept the first spec's tiles, table
    and notes on screen under a status of "Parse failed" -- while the case's
    verdict had already gone to "Insufficient Coverage". Every attempt now
    replaces the whole screen.

    `result` is None when nothing ran (a file type it refuses, a path that does
    not exist, a download that failed); a result with a non-zero `returncode`
    is a parse that failed, which bands "Insufficient Coverage" exactly as the
    case does.
    """
    blank = {name: "-" for name in WINDOW_TILES}
    if result is None:
        message = error or "Nothing was analysed."
        return {"tiles": blank, "severity": "", "summary": message,
                "notes": message, "top_risky": "", "recommended": "", "rows": [],
                "status": message.splitlines()[0]}

    decided = _decided(result)
    if _int(result.get("returncode")) != 0:
        why = str(result.get("error") or error or "The parser did not complete.")
        text = (f"The spec was not parsed: {why}\n\nNothing was read, so every "
                f"count is missing rather than zero, and the verdict is "
                f"{decided.verdict}.")
        tiles = dict(blank, Verdict=decided.verdict)
        return {"tiles": tiles, "severity": decided.severity, "summary": text,
                "notes": text, "top_risky": "", "recommended": "", "rows": [],
                "status": f"Parse failed: {why}"}

    summary = result.get("summary") or {}
    title = result.get("title") or Path(str(result.get("input_file", "spec"))).name
    warnings = list(result.get("parser_warnings") or [])
    lines = [
        f"Title: {title}",
        f"Format: {result.get('format', '-')}",
        f"Type: {result.get('spec_type', '-')}",
        f"Servers: {', '.join(str(s) for s in result.get('servers') or []) or 'none'}",
        (f"Methods: GET {_int(summary.get('get_count'))} | POST {_int(summary.get('post_count'))} | "
         f"PUT {_int(summary.get('put_count'))} | PATCH {_int(summary.get('patch_count'))} | "
         f"DELETE {_int(summary.get('delete_count'))}"),
        (f"Parser confidence: {result.get('confidence') or '-'} ({len(warnings)} warning(s)) "
         f"-- how much of the document was read, not how risky the API is"),
    ]
    if result.get("source_url"):
        lines.append(f"Downloaded from: {result['source_url']}")

    notes = list(result.get("risk_notes") or [])
    sections = []
    if _int(summary.get("endpoint_count")) == 0:
        empty = (f"No endpoints were found, so nothing in this document was "
                 f"reviewed and the verdict is {decided.verdict}.")
        lines.insert(0, empty)
        sections.append(empty)
    sections.append("Risk Notes\n" + ("\n".join(f"- {x}" for x in notes) if notes
                                      else "- No risk notes generated."))
    if warnings:
        sections.append("Parser Warnings\n" + "\n".join(f"- {x}" for x in warnings))
    unresolved = list(result.get("unresolved_refs") or [])
    if unresolved:
        more = f"\n- ... and {len(unresolved) - 10} more" if len(unresolved) > 10 else ""
        sections.append("Unresolved Refs\n" + "\n".join(f"- {x}" for x in unresolved[:10]) + more)

    endpoints = [ep for ep in result.get("endpoints") or [] if isinstance(ep, Mapping)]
    rows = [(ep.get("method", ""), ep.get("path", ""), ep.get("summary", ""),
             endpoint_auth(ep), endpoint_auth_source(ep), ep.get("risk_level", ""),
             len(ep.get("parameters") or []), ", ".join(endpoint_flags(ep)))
            for ep in endpoints]
    count = _int(summary.get("endpoint_count"))
    tiles = {
        "Verdict": decided.verdict,
        "Format": result.get("format") or "-",
        "Version": result.get("version") or "-",
        "Endpoints": str(count),
        "Auth": auth_line(result.get("auth_summary")),
    }
    return {
        "tiles": tiles,
        "severity": decided.severity,
        "summary": "\n".join(lines),
        "notes": "\n\n".join(sections),
        "top_risky": _endpoint_lines(_top_risky(result), "risk_reasons", 4)
        or "No high-risk endpoints identified.",
        "recommended": _endpoint_lines(result.get("recommended_tests") or [], "tests", 5)
        or "No recommended tests generated.",
        "rows": rows,
        "status": f"Parsed {count} endpoints: {decided.verdict}",
    }


def spec_case_name(case_field: str, sample: str, spec: str) -> str:
    """The case a spec goes into: named after the spec, unless a case was typed.

    **Agreed by the user, 1 Dec.** The window used the main window's case
    field, and since `1f288aa` that field follows the loaded sample and is
    saved in `config.json`. So by default a spec joined the last sample's
    malware case, and its posture findings moved that case's malware verdict:
    the measured case went from "Low Suspicion" to "Needs Review" over an
    unrelated API. With the field empty, a loaded sample named the case by the
    old 64-character rule, a folder beside the sample's own; with neither,
    every spec shared one case, `spec_case`.

    A case name counts as typed when it is not what the main window derives
    from its sample, by `case_name_for` or the old rule (`followed_case_name`
    makes the same test). A typed name is used as it was before, so putting a
    spec into a chosen case is still one deliberate step.
    """
    import urllib.parse

    from static_triage_engine.run_progress import case_name_for, safe_case_name

    current = (case_field or "").strip()
    sample = (sample or "").strip()
    if current:
        derived: set[str] = set()
        if sample:
            stem = Path(sample).stem
            derived = {case_name_for(stem), stem[:64], safe_case_name(stem[:64])}
        if current not in derived:
            return current

    spec = (spec or "").strip()
    if not spec:
        return "spec_case"
    if spec.lower().startswith(("http://", "https://")):
        stem = Path(urllib.parse.urlparse(spec).path).stem or "downloaded_spec"
    else:
        stem = Path(spec).stem
    return case_name_for(stem)


def safe_spec_name(source: Path | None) -> str:
    stem = source.stem if source is not None else "spec"
    name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in stem).strip("_")
    return name or "spec"


def write_spec_outputs(spec_dir: Path, result: Mapping[str, Any], source: Path | None,
                       stamp: str) -> tuple[Path, Path]:
    """Every file the window writes for one attempt; returns (latest JSON, latest page).

    Lifted out of the window unchanged in what it writes, which is the same
    result under five names `combine_case` may read (it takes the newest) plus
    the latest-by-name copies, a run folder and the original spec. A failed
    parse is written too: the engine has already written it to
    `api_spec_analysis.json`, so the case's verdict is the failure's, and the
    window's latest page has to say the same thing.
    """
    import json
    import shutil

    def dump(path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    spec_dir = Path(spec_dir)
    name = safe_spec_name(source)
    page = build_spec_report(result)
    data = dict(result)

    latest_json = spec_dir / "spec_inventory_latest.json"
    latest_html = spec_dir / "spec_inventory_latest.html"
    dump(spec_dir / "api_spec_analysis.json", data)
    dump(latest_json, data)
    latest_html.write_text(page, encoding="utf-8")
    dump(spec_dir / f"spec_inventory_latest_{name}.json", data)
    (spec_dir / f"spec_inventory_latest_{name}.html").write_text(page, encoding="utf-8")
    dump(spec_dir / "metadata" / "api_spec_analysis.json", data)

    run_dir = spec_dir / "runs" / f"{stamp}_{name}"
    dump(run_dir / "api_spec_analysis.json", data)
    dump(run_dir / "spec_inventory.json", data)
    (run_dir / "spec_inventory.html").write_text(page, encoding="utf-8")

    if source is not None and source.exists():
        try:
            original = f"original_{name}{source.suffix.lower()}"
            (spec_dir / "originals").mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, spec_dir / "originals" / original)
            shutil.copy2(source, run_dir / original)
        except OSError:
            pass

    # Legacy copies, latest only, for readers written before `spec_analysis/`.
    case_dir = spec_dir.parent
    dump(case_dir / "spec" / "api_spec_analysis.json", data)
    dump(case_dir / "spec" / "spec_inventory_latest.json", data)
    (case_dir / "spec" / "spec_inventory_latest.html").write_text(page, encoding="utf-8")
    dump(case_dir / "api_spec_analysis.json", data)
    return latest_json, latest_html


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _bullets(items: Iterable[Any], empty: str = "None", limit: int | None = None) -> str:
    values = list(items or [])
    if limit is not None:
        values = values[:limit]
    if not values:
        return f"<li>{_esc(empty)}</li>"
    return "".join(f"<li>{_esc(x)}</li>" for x in values)


def _endpoint_cards(items: Sequence[Mapping[str, Any]], detail_key: str,
                    detail_limit: int, empty: str, empty_detail: str) -> str:
    cards = []
    for item in items or []:
        details = item.get(detail_key) or []
        if isinstance(details, str):
            details = [details]
        cards.append(f"""
            <div class="card" style="margin-bottom:10px;">
                <div style="font-weight:bold;margin-bottom:4px;">{_esc(item.get("method", ""))} {_esc(item.get("path", ""))}</div>
                <div class="muted" style="margin-bottom:6px;">Risk: {_esc(item.get("risk_level", ""))} | Score: {_esc(item.get("risk_score", 0))}</div>
                <ul>{_bullets(details, empty_detail, detail_limit)}</ul>
            </div>""")
    return "".join(cards) or f"<p class='muted'>{_esc(empty)}</p>"


def _parse_failure_section(result: Mapping[str, Any]) -> str:
    """A spec that did not parse says so first, and loudly.

    Every count below it is a zero produced by nothing having been read, and a
    page of zeros reads as a clean spec.
    """
    if _int(result.get("returncode")) == 0:
        return ""
    return f"""
        <div class="card card-alert">
            <div class="section-head">
                <h2>The spec was not parsed</h2>
                <span class="badge sev-high">No result</span>
            </div>
            <p class="muted">
                <b>{_esc(result.get("error") or "The parser did not complete.")}</b>
                Every count on this page is zero because nothing was read, not
                because nothing was found, and there is no verdict for the same
                reason.
            </p>
        </div>"""


def _no_endpoints_section(result: Mapping[str, Any]) -> str:
    """A parsed document that describes no operation says so first.

    Its spec categories are not collected (agreed 1 Dec), so it bands
    "Insufficient Coverage"; until then it read "No Weaknesses Found".
    """
    if _int(result.get("returncode")) != 0:
        return ""
    if _int((result.get("summary") or {}).get("endpoint_count")) != 0:
        return ""
    return """
        <div class="card card-alert">
            <div class="section-head">
                <h2>No endpoints were found</h2>
                <span class="badge sev-med">Nothing reviewed</span>
            </div>
            <p class="muted">
                <b>This document describes no operation, so nothing in it was
                reviewed.</b> That is not the same as reviewing an API and finding
                nothing: check that it is the specification you meant, and that
                its paths are not kept in another file.
            </p>
        </div>"""


def _coverage_section(result: Mapping[str, Any]) -> str:
    """Parser confidence, named as what it is.

    It used to be the banner verdict. It says how much of the document the
    parser understood -- three warnings drop it to medium, five to low -- and
    it is a statement about this tool, not about the API.
    """
    confidence = str(result.get("confidence", "") or "-")
    warnings = list(result.get("parser_warnings") or [])
    unresolved = _int(result.get("unresolved_refs_count"))
    return f"""
        <div class="card">
            <div class="section-head">
                <h2>Parser Coverage</h2>
                <span class="badge {severity_class_for_label(_COVERAGE_CLASS.get(confidence.lower(), ""))}">Confidence: {_esc(confidence)}</span>
            </div>
            <p class="muted">
                <b>This describes how much of the document was read, not how
                risky the API is.</b> {len(warnings)} parser warning(s) and
                {unresolved} unresolved ref(s); confidence drops to medium at
                three warnings and low at five. A low-confidence parse means
                the counts below understate what the spec contains.
            </p>
            <ul>{_bullets(warnings, "No parser warnings.")}</ul>
        </div>"""


def _display_score_section(result: Mapping[str, Any]) -> str:
    """The other number this case has, named and placed beside the band.

    The Unified Report bands a spec-only case with `spec_score_and_verdict`,
    an additive score kept from before `corroboration-v1`. It does not always
    agree with the banner above: the reference `petstore3` spec is "No
    Weaknesses Found" to the model and 47/100 "Medium API Spec Risk" here.
    Two numbers that disagree are worth showing together; the confusing
    version is finding one on each of two pages.
    """
    score, verdict = spec_score_and_verdict(result)
    if verdict is None:
        return ""
    return f"""
        <div class="card">
            <div class="section-head">
                <h2>Unified Report Display Score</h2>
                <span class="badge {severity_class_for_label(verdict)}">{_esc(verdict)}: {_int(score)}/100</span>
            </div>
            <p class="muted">
                <b>Not the band in the banner.</b> This is the additive
                per-endpoint score the case page shows for a spec-only case,
                kept from before the corroboration model and counted from the
                same summary. Where the two disagree, the banner is the model
                and this is a volume measure.
            </p>
        </div>"""


def _endpoint_rows(endpoints: Sequence[Mapping[str, Any]]) -> str:
    return "".join(
        "<tr>"
        f"<td>{_esc(ep.get('method', ''))}</td>"
        f"<td>{_esc(ep.get('path', ''))}</td>"
        f"<td>{_esc(ep.get('summary', ''))}</td>"
        f"<td>{_esc(endpoint_auth(ep))}</td>"
        f"<td>{_esc(endpoint_auth_source(ep))}</td>"
        f"<td>{_esc(ep.get('risk_level', ''))}</td>"
        f"<td>{len(ep.get('parameters') or [])}</td>"
        f"<td>{_esc(', '.join(endpoint_flags(ep)))}</td>"
        "</tr>"
        for ep in endpoints or []
    )


def build_spec_report(result: Mapping[str, Any]) -> str:
    """One exported page for one analysed spec."""
    summary = result.get("summary") or {}
    title = result.get("title") or Path(str(result.get("input_file", "spec"))).name
    verdict, verdict_class = spec_verdict(result)

    body_html = f"""
        {_parse_failure_section(result)}
        {_no_endpoints_section(result)}
        <div class="tile-grid">
            <div class="tile"><div class="tile-label">Format</div><div class="tile-value" style="font-size:18px;">{_esc(result.get("format") or "-")}</div></div>
            <div class="tile"><div class="tile-label">Spec Type</div><div class="tile-value" style="font-size:18px;">{_esc(result.get("spec_type") or "-")}</div></div>
            <div class="tile"><div class="tile-label">Version</div><div class="tile-value" style="font-size:18px;">{_esc(result.get("version") or "-")}</div></div>
            <div class="tile"><div class="tile-label">Endpoints</div><div class="tile-value">{_int(summary.get("endpoint_count"))}</div></div>
            <div class="tile"><div class="tile-label">Auth</div><div class="tile-value" style="font-size:18px;">{_esc(auth_line(result.get("auth_summary")))}</div></div>
            <div class="tile"><div class="tile-label">Notable</div><div class="tile-value">{_int(summary.get("top_risky_endpoint_count"))}</div></div>
            <div class="tile"><div class="tile-label">High Risk</div><div class="tile-value">{_int(summary.get("high_risk_endpoint_count"))}</div></div>
            <div class="tile"><div class="tile-label">Unresolved Refs</div><div class="tile-value">{_int(result.get("unresolved_refs_count"))}</div></div>
        </div>

        <div class="card">
            <div class="section-head"><h2>Summary</h2></div>
            <table class="kv">
                {f'<tr><th>Downloaded From</th><td>{_esc(result.get("source_url"))}</td></tr>' if result.get("source_url") else ""}
                <tr><th>Servers</th><td>{_esc(", ".join(str(x) for x in result.get("servers") or []) or "none")}</td></tr>
                <tr><th>Methods</th><td>GET {_int(summary.get("get_count"))} | POST {_int(summary.get("post_count"))} | PUT {_int(summary.get("put_count"))} | PATCH {_int(summary.get("patch_count"))} | DELETE {_int(summary.get("delete_count"))}</td></tr>
                <tr><th>Admin-like Routes</th><td>{_int(summary.get("admin_like_route_count"))}</td></tr>
                <tr><th>Sensitive Parameters</th><td>{_int(summary.get("sensitive_param_count"))}</td></tr>
                <tr><th>Endpoints With No Declared Auth</th><td>{_int(summary.get("auth_gap_count"))}</td></tr>
                <tr><th>Sensitive And Unauthenticated</th><td>{_int(summary.get("sensitive_unauthenticated_endpoint_count"))}</td></tr>
            </table>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:18px;">
            <div class="card">
                <div class="section-head"><h2>Risk Notes</h2></div>
                <ul>{_bullets(result.get("risk_notes"), "No risk notes generated.")}</ul>
            </div>
            {_coverage_section(result)}
        </div>

        {_display_score_section(result)}

        <div class="card">
            <div class="section-head"><h2>Unresolved Refs</h2></div>
            <ul>{_bullets(result.get("unresolved_refs"), "None", 20)}</ul>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:18px;">
            <div class="card">
                <div class="section-head"><h2>Notable Endpoints</h2></div>
                {_endpoint_cards(result.get("top_risky_endpoints") or [], "risk_reasons", 6,
                                 "No high-risk endpoints identified.", "No reasons captured.")}
            </div>
            <div class="card">
                <div class="section-head"><h2>Recommended Tests</h2></div>
                {_endpoint_cards(result.get("recommended_tests") or [], "tests", 8,
                                 "No recommended tests generated.", "No tests generated.")}
            </div>
        </div>

        <div class="card">
            <div class="section-head"><h2>Endpoint Inventory</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr>
                        <th>Method</th><th>Path</th><th>Summary</th>
                        <th>Auth</th><th>Auth Source</th><th>Risk</th>
                        <th>Params</th><th>Flags</th>
                    </tr></thead>
                    <tbody>{_endpoint_rows(result.get("endpoints") or [])}</tbody>
                </table>
            </div>
        </div>
        """

    return report_page(
        title="API Spec Analysis Report",
        subtitle=_esc(title),
        verdict=verdict,
        verdict_class=verdict_class,
        body_html=body_html,
        footer_note="RingForge Workbench &bull; API Spec Analysis",
    )
