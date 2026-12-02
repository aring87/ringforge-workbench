"""What the Browser Extension window is handed, and what it saves.

Lifted out of `gui/extension_window.py` on 1 Dec, when the window was driven
over the 394 store extensions in `G:\\ext-corpus` and a set of awkward inputs
(`G:\\ringforge-artifacts\\ext-polish-20261201`). The screen, the saved file and
the page agreed with the engine on every one; what was wrong was around them:

* **The saved result was a copy of the screen.** `browser_extension_analysis.json`
  held the screen's strings -- the permission list cut at eight with "..." on
  the 6 manifests that ask for more -- and none of the engine's categories, so
  nothing downstream could rebuild the verdict from it. It is built from the
  manifest and the engine's result now, categories included.
* **A manifest Chrome accepts was refused.** A UTF-8 BOM failed with "Unexpected
  UTF-8 BOM", and a comment with "Expecting value". `load_manifest` reads both,
  as Chrome does.
* **A folder holding two extensions analysed the first one alphabetically**, and
  said nothing. `find_manifest` refuses and names them.
* **A CRX's file list included the window's own temporary `extension.zip`**,
  because the payload was written into the folder it was extracted to. It is
  read from memory now.
"""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Any, Mapping, Sequence


class ExtensionSourceError(ValueError):
    """The input is not one extension the window can read, and why."""


# ---------------------------------------------------------------------------
# Reading the manifest
# ---------------------------------------------------------------------------

def strip_json_comments(text: str) -> str:
    """`//` and `/* */` comments removed, leaving string contents alone.

    Chrome parses `manifest.json` allowing comments, so an extension can ship
    one, and a reader that refuses it cannot look at that extension at all.
    A URL such as `"https://example.com"` is inside a string and is kept.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = escaped = False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
            i += 1
        elif c == '"':
            in_string = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def load_manifest(path: str | Path) -> dict[str, Any]:
    """`manifest.json` as Chrome reads it: a UTF-8 BOM and comments allowed."""
    text = Path(path).read_bytes().decode("utf-8-sig")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = json.loads(strip_json_comments(text))
        except json.JSONDecodeError as error:
            raise ExtensionSourceError(f"manifest.json is not valid JSON: {error}") from error
    if not isinstance(data, dict):
        raise ExtensionSourceError("manifest.json is not a JSON object.")
    return data


def find_manifest(root: str | Path) -> Path:
    """The one extension's manifest under `root`.

    The shallowest wins, so a helper's manifest deep in `node_modules` does not.
    Two at the same depth are two extensions, and the window used to analyse
    whichever sorted first without a word; that is refused, naming them.
    """
    root = Path(root)
    direct = root / "manifest.json"
    if direct.is_file():
        return direct
    matches = sorted(p for p in root.rglob("manifest.json") if p.is_file())
    if not matches:
        raise ExtensionSourceError("manifest.json was not found in the selected extension source.")
    depth = min(len(p.relative_to(root).parts) for p in matches)
    shallowest = [p for p in matches if len(p.relative_to(root).parts) == depth]
    if len(shallowest) > 1:
        names = ", ".join(p.parent.relative_to(root).as_posix() for p in shallowest[:6])
        more = f" and {len(shallowest) - 6} more" if len(shallowest) > 6 else ""
        raise ExtensionSourceError(
            f"This folder holds {len(shallowest)} extensions ({names}{more}). "
            f"Choose the one to analyse.")
    return shallowest[0]


# ---------------------------------------------------------------------------
# Unpacking a ZIP or a CRX
# ---------------------------------------------------------------------------

def crx_payload(data: bytes) -> bytes:
    """The ZIP inside a CRX, version 2 or 3."""
    if len(data) < 12 or data[:4] != b"Cr24":
        raise ExtensionSourceError("Invalid CRX file header.")
    version = int.from_bytes(data[4:8], "little")
    if version == 2:
        if len(data) < 16:
            raise ExtensionSourceError("Invalid CRX file header.")
        start = 16 + int.from_bytes(data[8:12], "little") + int.from_bytes(data[12:16], "little")
    elif version == 3:
        start = 12 + int.from_bytes(data[8:12], "little")
    else:
        raise ExtensionSourceError(f"Unsupported CRX version: {version}")
    if start >= len(data):
        raise ExtensionSourceError("The CRX header runs past the end of the file.")
    return data[start:]


def unpack(source: str | Path, dest: str | Path) -> Path:
    """Extract a `.zip` or `.crx` into `dest` and return it.

    The CRX payload is read from memory: writing it into `dest` first put the
    window's own `extension.zip` in the extension's file list.
    """
    source, dest = Path(source), Path(dest)
    suffix = source.suffix.lower()
    if suffix == ".zip":
        payload: Any = source
    elif suffix == ".crx":
        payload = io.BytesIO(crx_payload(source.read_bytes()))
    else:
        raise ExtensionSourceError("Unsupported file type. Use a folder, .zip, or .crx")
    try:
        with zipfile.ZipFile(payload, "r") as zf:
            _extract_inside(zf, dest)
    except zipfile.BadZipFile as error:
        raise ExtensionSourceError(f"{source.name} does not contain a readable ZIP: {error}") from error
    return dest


def _extract_inside(archive: zipfile.ZipFile, dest: Path) -> None:
    """Every member that lands inside `dest`; anything resolving outside it is
    skipped. An extension is untrusted input, and `scripts/extension_corpus.py`
    guards its unpacking the same way rather than trusting `extractall`."""
    root = dest.resolve()
    root.mkdir(parents=True, exist_ok=True)
    for member in archive.infolist():
        if member.is_dir():
            continue
        target = (root / member.filename).resolve()
        if target != root and root not in target.parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as source, open(target, "wb") as sink:
            sink.write(source.read())


# ---------------------------------------------------------------------------
# What the window shows, and what it saves
# ---------------------------------------------------------------------------

def _list(value: Any, limit: int | None) -> str:
    if not value:
        return "-"
    if isinstance(value, list):
        shown = value if limit is None else value[:limit]
        more = " ..." if limit is not None and len(value) > limit else ""
        return ", ".join(str(x) for x in shown) + more
    return str(value)


def _background(background: Any) -> str:
    if not background:
        return "-"
    if isinstance(background, dict):
        if background.get("service_worker"):
            return f"service_worker: {background['service_worker']}"
        if background.get("page"):
            return f"page: {background['page']}"
        if background.get("scripts"):
            return f"scripts: {', '.join(str(s) for s in background['scripts'])}"
    return str(background)


def _count(value: Any) -> str:
    if not value:
        return "-"
    return f"{len(value)} entry(s)" if isinstance(value, list) else str(value)


def summary_fields(manifest: Mapping[str, Any], list_limit: int | None = None) -> dict[str, str]:
    """The manifest's summary as text. The screen cuts lists at `list_limit`;
    the saved file does not."""
    commands = manifest.get("commands", {})
    csp = manifest.get("content_security_policy", "-")
    return {
        "name": str(manifest.get("name", "-")),
        "version": str(manifest.get("version", "-")),
        "description": str(manifest.get("description", "-")),
        "manifest_version": str(manifest.get("manifest_version", "-")),
        "permissions": _list(manifest.get("permissions", []), list_limit),
        "host_permissions": _list(manifest.get("host_permissions", []), list_limit),
        "background": _background(manifest.get("background", {})),
        "content_scripts": _count(manifest.get("content_scripts", [])),
        "web_resources": _count(manifest.get("web_accessible_resources", [])),
        "externally_connectable": "Present" if manifest.get("externally_connectable") else "Not set",
        "update_url": str(manifest.get("update_url", "-")),
        "commands": ", ".join(commands.keys()) if isinstance(commands, dict) and commands else "-",
        "csp": (json.dumps(csp, ensure_ascii=False) if isinstance(csp, dict) else str(csp)) if csp else "-",
    }


#: The verdict fields carried from `analyze_extension` into the saved file.
VERDICT_KEYS = ("score_model", "band", "severity", "verdict", "domain", "score",
                "context_score", "coverage_complete", "uncollected_categories",
                "counts", "evidence")


def serialise_categories(categories: Sequence[Any]) -> list[dict[str, Any]]:
    return [asdict(c) for c in categories]


def export_record(*, source: Any, working_dir: Any, manifest_path: Any,
                  manifest: Mapping[str, Any], result: Mapping[str, Any],
                  file_inventory: Sequence[str], preview_text: str = "") -> dict[str, Any]:
    """`browser_extension_analysis.json`, from the manifest and the engine.

    The keys it always had are kept, so older readers still work; `summary` is
    the manifest's, untruncated, and the risk fields are the engine's. `verdict`
    and `categories` are new: the engine's whole answer, which is what a case
    verdict would need to rebuild it.
    """
    summary = summary_fields(manifest) | {
        "risk_score": str(result.get("score", "")),
        "risk_verdict": str(result.get("verdict", "")),
        "risk_severity": str(result.get("severity", "")),
        "files_found": str(len(file_inventory)),
    }
    notes = [f"- {note}" for note in result.get("notes") or []]
    return {
        "source_path": str(source or ""),
        "working_directory": str(working_dir or ""),
        "manifest_path": str(manifest_path or ""),
        "summary": summary,
        "risk_notes": notes,
        "file_inventory": list(file_inventory),
        "manifest": dict(manifest),
        "preview_text": preview_text,
        "manifest_text": json.dumps(manifest, indent=2, ensure_ascii=False),
        "verdict": {key: result.get(key) for key in VERDICT_KEYS},
        "categories": list(result.get("categories") or []),
    }
