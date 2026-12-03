r"""Autorunsc and the native enumerator, back to back on one machine, compared.

Step 5 of `docs/ROADMAP.md`. Run it **in the guest, elevated**, with
`tools\autorunsc64.exe` in place: the native enumerator becomes the default
only once this says it sees what Autorunsc sees where it matters.

For each Autoruns category: how many entries each backend read, and how many
entries of one have no match in the other. Entries are matched on category
and entry name (case-insensitive), the two fields both backends take straight
from the registry or the task store; image paths and descriptions are each
backend's own reading and are compared separately, for the matched entries.

Reads only. Writes the two CSVs and a JSON report into OUT_DIR.

Usage: python scripts/compare_autoruns_backends.py OUT_DIR
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from dynamic_analysis import asep  # noqa: E402
from dynamic_analysis.orchestrator import (  # noqa: E402
    _default_autorunsc_path,
    _read_autoruns_csv,
    _run_autorunsc_snapshot,
)


def _key(row: dict[str, str]) -> tuple[str, str]:
    return (row.get("Category", "").strip().lower(), row.get("Entry", "").strip().lower())


def compare(native: list[dict[str, str]], autorunsc: list[dict[str, str]]) -> dict:
    # Autorunsc writes a blank row (a category and a location, no entry) for
    # each location it reports; those are section headings, not entries.
    native = [r for r in native if r.get("Entry", "").strip()]
    autorunsc = [r for r in autorunsc if r.get("Entry", "").strip()]
    by_cat: dict[str, dict] = {}
    n_keys = collections.defaultdict(set)
    a_keys = collections.defaultdict(set)
    for row in native:
        n_keys[_key(row)[0]].add(_key(row)[1])
    for row in autorunsc:
        a_keys[_key(row)[0]].add(_key(row)[1])
    a_index = {_key(r): r for r in autorunsc}
    for category in sorted(set(n_keys) | set(a_keys)):
        only_native = sorted(n_keys[category] - a_keys[category])
        only_autorunsc = sorted(a_keys[category] - n_keys[category])
        both = n_keys[category] & a_keys[category]
        image_differs = sorted(
            entry for entry in both
            if (next((r for r in native if _key(r) == (category, entry)), {}).get("Image Path", "").lower()
                != a_index[(category, entry)].get("Image Path", "").lower()))
        by_cat[category or "(none)"] = {
            "native": len(n_keys[category]), "autorunsc": len(a_keys[category]), "both": len(both),
            "only_native": only_native[:25], "only_autorunsc": only_autorunsc[:25],
            "only_native_count": len(only_native), "only_autorunsc_count": len(only_autorunsc),
            "image_path_differs": image_differs[:25], "image_path_differs_count": len(image_differs),
        }
    return by_cat


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    native_status = asep.snapshot(out / "native.csv")
    autorunsc_status = _run_autorunsc_snapshot(autorunsc_path=_default_autorunsc_path(),
                                               output_csv=out / "autorunsc.csv")
    report = {
        "native_status": native_status,
        "autorunsc_status": {k: v for k, v in autorunsc_status.items() if k != "stderr"},
        "by_category": compare(_read_autoruns_csv(out / "native.csv"),
                               _read_autoruns_csv(out / "autorunsc.csv")),
    }
    (out / "comparison.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"native: {native_status.get('entries')} entries in {native_status.get('seconds')} s; "
          f"autorunsc: {'ok' if autorunsc_status.get('success') else autorunsc_status.get('error')}")
    print(f"{'category':22} {'native':>7} {'autorunsc':>9} {'both':>6} {'only n':>7} {'only a':>7} {'img':>5}")
    for category, c in report["by_category"].items():
        print(f"{category[:22]:22} {c['native']:7} {c['autorunsc']:9} {c['both']:6} "
              f"{c['only_native_count']:7} {c['only_autorunsc_count']:7} {c['image_path_differs_count']:5}")
    print(f"-> {out / 'comparison.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
