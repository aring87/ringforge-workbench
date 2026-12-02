"""One verdict from every module that ran -- `corroboration-v1`.

Phase 4a of `docs/SCORING.md`. This replaces `scoring.calculate_combined_score`,
which summed a 0-40 static score, a 0-30 dynamic score and a spec score, clamped
the total to 100, and then banded it with thresholds derived for the 0-40 scale.
`MALICIOUS` fired at 30 of 100 while the VirusTotal branches in the same function
tested 50 and 75.

**Categories pool; scores do not.** Corroboration is counted over the union of
every module's categories, because that is the only way the model can see a
static packer signature and a dynamic injection as two independent kinds of
evidence agreeing. Per-module scores are carried through as description and are
never added together -- adding them is the model being replaced.

**This module stays pure.** It takes categories that somebody else built and
knows nothing about case directories, file layouts or VirusTotal thresholds.
`static_triage_engine.combine_case` is the part that reads a case off disk, and
it is separate precisely so that the thing deciding the verdict can be tested
without one.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from verdict.model import (
    CONTEXT_ONLY,
    CONTEXT_ONLY_CATEGORIES,
    SCORE_MODEL,
    Category,
    MALWARE_MODULES,
    POSTURE_MODULES,
    band,
    coverage,
)


class Contribution:
    """One module's categories and its descriptive score.

    A thin holder rather than a dataclass so callers can pass a plain tuple; the
    combiner accepts either.
    """

    __slots__ = ("categories", "context_score")

    def __init__(self, categories: Sequence[Category], context_score: int = 0):
        self.categories = list(categories)
        self.context_score = int(context_score or 0)


def _as_contribution(value: Any) -> Contribution:
    if isinstance(value, Contribution):
        return value
    if isinstance(value, tuple) and len(value) == 2:
        return Contribution(value[0], value[1])
    return Contribution(value or [], 0)


def category_from_dict(raw: Mapping[str, Any]) -> Category:
    """Rebuild a `Category` from serialised JSON.

    Modules that ran in another process -- a detonation, most of the time --
    reach the combiner through their summary file rather than in memory. The
    invariants still apply on the way back in: a summary claiming a category is
    present with no reason is rejected here rather than producing a verdict
    nobody can explain.
    """
    return Category(
        name=str(raw.get("name", "")),
        module=str(raw.get("module", "")),
        collected=bool(raw.get("collected", True)),
        present=bool(raw.get("present", False)),
        strong=bool(raw.get("strong", False)),
        detail=str(raw.get("detail", "") or ""),
        reason=str(raw.get("reason", "") or ""),
    )


def categories_from_json(entries: Iterable[Mapping[str, Any]] | None) -> list[Category]:
    """Rebuild a module's whole category set, skipping anything unreadable.

    A malformed entry is dropped rather than raising: one bad row in a summary
    written months ago should not make a case unreadable. Everything dropped is
    simply absent from the pool, which the coverage report then shows.
    """
    out: list[Category] = []
    for raw in entries or []:
        if not isinstance(raw, Mapping):
            continue
        try:
            out.append(category_from_dict(raw))
        except Exception:
            continue
    return out


def combine(
    contributions: Mapping[str, Any],
    third_party_dissent: bool = False,
    dissent_detail: str = "",
    context_only: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """One verdict for a case, with posture banded apart from malware.

    **Agreed by the user, 1 Dec.** This pooled every module into one band, and
    a case touching both questions was framed as malware "because the file is
    the subject and the API it talks to is evidence about the file". Measured,
    that is not what a shared case holds. Over the 799 real static+dynamic cases
    paired with the 300 APIs.guru specs, a spec pooled into a benign sample's
    case raised Corroborated or stronger from 14.4% to 38.8% (malware 83.7% to
    89.9%), and a spec that failed to parse made almost every case
    coverage-incomplete. An API's design says nothing about whether a program
    is hostile.

    So when a malware module ran, the headline is banded on the malware
    modules alone, and the posture modules (`spec`, `api`) are banded on their
    own into `result["posture"]`: a full verdict of the same shape, worded for
    the posture question. Their categories, coverage and VirusTotal dissent do
    not touch the headline. They still appear in `modules_run` and
    `subscores`, which say what ran and how much it looked at, and
    `banded_apart` names them. A case with only posture modules, or only
    malware modules, is exactly as before.

    **A browser extension beside a sample is banded apart too** (agreed by the
    user, 1 Dec). Both ask the malware question, but they are two artifacts,
    and corroboration means independent evidence about one. Pooled, an
    unrelated store extension raised benign samples at Corroborated or
    stronger from 14.4% to 27.4% over the 799 real cases paired with 394
    extensions. With `static` or `dynamic` in the case, the extension goes to
    `result["extension"]`; on its own it is the headline, as before.
    """
    contributions = dict(contributions or {})
    headline = dict(contributions)
    parts: dict[str, dict[str, Any]] = {}
    if MALWARE_MODULES.intersection(contributions):
        posture = {m: headline.pop(m) for m in list(headline) if m in POSTURE_MODULES}
        if posture:
            parts["posture"] = posture
    if SAMPLE_MODULES.intersection(contributions) and "extension" in headline:
        parts["extension"] = {"extension": headline.pop("extension")}
    if not parts:
        return _pool(contributions, third_party_dissent, dissent_detail, context_only)

    # VirusTotal dissent is about the sample's hash, so it stays with it.
    result = _pool(headline, third_party_dissent, dissent_detail, context_only)
    ran_apart: list[str] = []
    for key, part in parts.items():
        block = _pool(part, False, "", context_only)
        result[key] = block
        ran_apart += [m for m in block["modules_run"] if m in part]
        result["subscores"] = {**result["subscores"], **block["subscores"]}
    result["banded_apart"] = sorted(ran_apart)
    result["modules_run"] = sorted(set(result["modules_run"]) | set(ran_apart))
    result["modules_absent"] = [m for m in result["modules_absent"] if m not in ran_apart]
    return result


#: The modules that look at the sample itself. With one of them in a case, a
#: browser extension is a second artifact and is banded apart.
SAMPLE_MODULES = frozenset({"static", "dynamic"})


def _pool(
    contributions: Mapping[str, Any],
    third_party_dissent: bool = False,
    dissent_detail: str = "",
    context_only: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Pool every module's categories and band once.

    `contributions` maps a module name to either a `Contribution` or a
    `(categories, context_score)` tuple. A module that did not run is simply
    absent from the mapping -- **not** present with an empty list, which would
    claim it ran and found nothing.

    `third_party_dissent` is decided by the caller. This module does not know
    what VirusTotal is, and keeping it that way is what stops a third-party
    threshold from being quietly tuned until it moves verdicts.

    `context_only` overrides the default registry the same way `band` allows,
    and for the same reason: the hold is a deployment decision rather than a
    property of the categoriser. `CONTEXT_ONLY` is empty as of 26 Aug, so
    without this the reported-but-not-counted path through the combiner could
    only be exercised by editing the registry -- which is testing the registry
    rather than the mechanism.
    """
    pooled: list[Category] = []
    subscores: dict[str, int] = {}

    for module, value in (contributions or {}).items():
        contribution = _as_contribution(value)
        pooled.extend(contribution.categories)
        subscores[module] = contribution.context_score

    result = band(pooled, context_score=sum(subscores.values()),
                  third_party_dissent=third_party_dissent,
                  context_only=context_only)
    held = dict(CONTEXT_ONLY if context_only is None else context_only)

    present = [c for c in pooled if c.present]
    strong = [c for c in present if c.strong]

    return {
        "score_model": SCORE_MODEL,
        "severity": result.severity,
        # **The band is what the model computed; the verdict is the sentence.**
        # Compare cases on `band` -- it is stable across domains and releases.
        # `verdict` is written for a reader and its wording follows the domain,
        # so the same band reads "Likely Malicious" for a sample and "Serious
        # Exposure" for an API.
        "band": result.band,
        "domain": result.domain,
        "verdict": result.verdict,
        # Descriptive. Nothing bands on it, and it is not the sum of the
        # per-module scores in any meaningful sense -- it is capped volume plus
        # what the categories contributed.
        "score": result.score,
        "context_score": result.context_score,
        "subscores": subscores,
        "modules_run": list(result.modules_run),
        "modules_absent": list(result.modules_absent),
        # Reported but not counted -- see `CONTEXT_ONLY`. Non-empty means the
        # page must show these findings and say they did not move the band.
        "modules_context_only": list(result.modules_context_only),
        "context_only": {
            "present": result.context_only_present,
            "names": list(result.context_only_names),
            "reasons": {m: held[m] for m in result.modules_context_only
                        if m in held},
            # Category-level holds, same contract one level down: the finding
            # is on the page and it did not move the band.
            "category_reasons": {n: CONTEXT_ONLY_CATEGORIES[n]
                                 for n in result.context_only_names
                                 if n in CONTEXT_ONLY_CATEGORIES},
        },
        "counts": {
            "categories_present": result.categories_present,
            "categories_strong": result.categories_strong,
            "categories_unknown": result.categories_unknown,
        },
        "coverage_complete": result.coverage_complete,
        "coverage": coverage(pooled),
        "uncollected_categories": list(result.unknown_names),
        # The evidence, in the order the reader should meet it: emphatic first,
        # then the rest, each carrying the prose that explains it.
        "evidence": [
            {
                "name": c.name,
                "module": c.module,
                "strong": c.strong,
                "detail": c.detail,
                "reason": c.reason,
            }
            for c in sorted(present, key=lambda c: (not c.strong, c.module, c.name))
        ],
        "severity_floor_applied": result.severity_floor_applied,
        "severity_floor_reason": result.severity_floor_reason,
        "dissent_floor_applied": result.dissent_floor_applied,
        "dissent_floor_reason": (dissent_detail or result.dissent_floor_reason)
        if result.dissent_floor_applied else "",
    }
