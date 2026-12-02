"""`docs/SCORING.md`, *The model as v1 ships it*, against the code.

**Written 2 Dec, for ROADMAP's *The end, defined*, item 5: the docs describe
what is actually there.** SCORING's category table had drifted for three
months: it listed six static categories after two more were added, and said
`embedded_network_indicators` could be strong after it stopped counting at all.
Nothing failed, because nothing read the document.

So the table is read here, and so are the numbers the section states. A
category added, renamed, made context-only or released without the document
changing fails this file.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

DOC = Path(__file__).resolve().parents[2] / "docs" / "SCORING.md"
SECTION = "## The model as v1 ships it"
NOT_COUNTED = "reported, not counted"


def _section() -> str:
    text = DOC.read_text(encoding="utf-8")
    start = text.index(SECTION)
    end = text.index("\n---", start)
    return text[start:end]


def _table() -> dict[tuple[str, str], str]:
    rows = {}
    for line in _section().splitlines():
        m = re.match(r"\|\s*(\w+)\s*\|\s*`([a-z_]+)`\s*\|\s*(.*?)\s*\|\s*$", line)
        if m:
            rows[(m.group(1), m.group(2))] = m.group(3)
    return rows


def _emitted() -> set[tuple[str, str]]:
    """Every category each module can emit: each emits its whole set, empty."""
    from dynamic_analysis.orchestrator import CATEGORY_SOURCES
    from static_triage_engine.api_response_analysis import api_categories
    from static_triage_engine.categories import spec_categories, static_categories
    from static_triage_engine.extension_analysis import extension_categories

    found = {("dynamic", name) for name in CATEGORY_SOURCES}
    for cats in (static_categories()[0], spec_categories({})[0],
                 extension_categories()[0], api_categories()[0]):
        found |= {(c.module, c.name) for c in cats}
    return found


class TheTableIsTheCode(unittest.TestCase):
    def test_every_category_the_modules_emit_is_in_it_and_nothing_else(self) -> None:
        documented, emitted = set(_table()), _emitted()
        self.assertEqual(sorted(emitted - documented), [], "emitted, not in SCORING.md")
        self.assertEqual(sorted(documented - emitted), [], "in SCORING.md, not emitted")

    def test_the_rows_marked_not_counted_are_the_context_only_ones(self) -> None:
        from verdict.model import CONTEXT_ONLY, CONTEXT_ONLY_CATEGORIES

        marked = {name for (_m, name), text in _table().items() if NOT_COUNTED in text}
        self.assertEqual(marked, set(CONTEXT_ONLY_CATEGORIES))
        # A whole module held context-only would need its own line.
        self.assertEqual(CONTEXT_ONLY, {})

    def test_a_row_saying_never_strong_is_never_strong(self) -> None:
        # Read off the source: a category built with `strong=False`.
        sources = {
            "static": "static_triage_engine/categories.py",
            "spec": "static_triage_engine/categories.py",
            "extension": "static_triage_engine/extension_analysis.py",
            "api": "static_triage_engine/api_response_analysis.py",
        }
        root = DOC.parents[1]
        for (module, name), text in _table().items():
            if module not in sources:
                continue
            code = (root / sources[module]).read_text(encoding="utf-8")
            # The first `strong=` after the name is that category's.
            block = re.search(rf'name="{name}",.*?strong=([^,\n]+)', code, re.S)
            self.assertIsNotNone(block, name)
            never = block.group(1).strip() == "False"
            with self.subTest(category=name):
                self.assertEqual(text.startswith("never") or NOT_COUNTED in text, never)


class TheNumbersAreTheCode(unittest.TestCase):
    def test_the_score_and_the_floor(self) -> None:
        from static_triage_engine.combine_case import DISSENT_MALICIOUS_THRESHOLD
        from verdict.model import CATEGORY_POINTS, MAX_CONTEXT_SCORE, STRONG_CATEGORY_BONUS

        text = _section()
        self.assertIn(f"capped at {MAX_CONTEXT_SCORE}", text)
        self.assertIn(f"adds {CATEGORY_POINTS}, a strong one {STRONG_CATEGORY_BONUS} more", text)
        self.assertEqual(DISSENT_MALICIOUS_THRESHOLD, 5)
        self.assertIn("Five or more\nengines", text)
        self.assertIn("context score is over 10", text)

    def test_the_static_thresholds(self) -> None:
        import static_triage_engine.categories as c
        from static_triage_engine.scoring import CAPABILITY_PRESENT_AT, CAPABILITY_STRONG_AT

        rows = _table()
        self.assertIn(f"entropy {c._PACKED_ENTROPY}", rows[("static", "high_entropy_sections")])
        self.assertIn(f"{c._RENAMED_IDENTIFIERS:.0%}", rows[("static", "obfuscated_managed_code")])
        words = {3: "three", 4: "four", 6: "six"}
        self.assertEqual(rows[("static", "dangerous_capability")],
                         f"{words[CAPABILITY_STRONG_AT]} high-signal capa behaviours; "
                         f"present at {words[CAPABILITY_PRESENT_AT]}")

    def test_the_dynamic_thresholds(self) -> None:
        from dynamic_analysis.orchestrator import STRONG_MEMORY_ONLY_RULES

        self.assertEqual(STRONG_MEMORY_ONLY_RULES, 3)
        self.assertEqual(_table()[("dynamic", "packed_payload")], "three memory-only YARA rules")


if __name__ == "__main__":
    unittest.main()
