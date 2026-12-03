"""Autostart locations, enumerated natively, in Autorunsc's CSV shape.

**Step 5 of `docs/ROADMAP.md`: drop the tools that cannot be redistributed.**
Autorunsc is under the Sysinternals EULA, so a release cannot ship it, and a
detonation without it has no persistence baseline at all: `persistence_installed`
reads *not collected*. This module reads the autostart extensibility points
(ASEPs) itself -- the registry, the startup folders and the task store -- and
writes the same CSV columns Autorunsc does, so `diff_autoruns_snapshots`, the
suspicious-entry rules and the scorer use it unchanged.

**What it covers**, by Autoruns' own category names, which the scorer keys on
(`AUTORUNS_HIGH_SIGNAL_CATEGORIES`):

* **Logon** -- Run, RunOnce and Policies\\Explorer\\Run, both hives and the
  32-bit view; the common and per-user Startup folders; Active Setup.
* **Winlogon** -- Userinit, Shell, Taskman, AppSetup.
* **AppInit** -- AppInit_DLLs, both views.
* **Image Hijacks** -- Image File Execution Options with a Debugger.
* **Known DLLs**, **Boot Execute**.
* **Services** and **Drivers** -- every service key, split by its Type, with a
  svchost service's ServiceDll as its image.
* **Scheduled Tasks** -- the XML task store under System32\\Tasks.

**Not yet:** WMI event consumers, Explorer and Internet Explorer add-ons,
codecs, print monitors, LSA providers and the rest of Autoruns' long tail.
Those are the next piece, and what this misses is said, not hidden: a snapshot
records which categories it read.

**Not Autorunsc's output, and not meant to be.** Image paths, descriptions
and timestamps are this module's own reading. Both snapshots of a run come
from the same reader, which is what the diff needs. Whether it sees what
Autorunsc sees is measured in the guest before it is used by default.
"""

from __future__ import annotations

import csv
import ctypes
import os
import re
import struct
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Protocol

#: Autorunsc's fast-mode columns (`-a * -c`), in its order.
CSV_COLUMNS = ("Time", "Entry Location", "Entry", "Enabled", "Category", "Profile",
               "Description", "Signer", "Company", "Image Path", "Version",
               "Launch String")

SYSTEM_WIDE = "System-wide"

_RUN_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
)
_WOW_RUN_KEYS = (
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
)
_WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
_WINLOGON_VALUES = ("Userinit", "Shell", "Taskman", "AppSetup")
_APPINIT_KEYS = (r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
                 r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows")
_IFEO_KEYS = (r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
              r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
_ACTIVE_SETUP = r"Software\Microsoft\Active Setup\Installed Components"
_SESSION_MANAGER = r"System\CurrentControlSet\Control\Session Manager"
_SERVICES = r"System\CurrentControlSet\Services"

#: Service Type bits that mean a kernel or file-system driver.
_DRIVER_TYPES = 0x1 | 0x2 | 0x8


class Registry(Protocol):
    """The registry, as this module reads it: injected so tests need no hive."""

    def values(self, hive: str, path: str) -> list[tuple[str, Any]]: ...

    def subkeys(self, hive: str, path: str) -> list[str]: ...

    def modified(self, hive: str, path: str) -> str: ...


class WinRegistry:
    """The real registry, through `winreg`, read in the 64-bit view.

    The 64-bit view is explicit so a 32-bit Python sees the same keys a
    64-bit one does; Wow6432Node paths name the 32-bit view themselves.
    """

    def __init__(self) -> None:
        import winreg

        self._w = winreg
        self._hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
        self._flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)

    def _open(self, hive: str, path: str):
        return self._w.OpenKey(self._hives[hive], path, 0, self._flags)

    def values(self, hive: str, path: str) -> list[tuple[str, Any]]:
        try:
            with self._open(hive, path) as key:
                count = self._w.QueryInfoKey(key)[1]
                return [self._w.EnumValue(key, i)[:2] for i in range(count)]
        except OSError:
            return []

    def subkeys(self, hive: str, path: str) -> list[str]:
        try:
            with self._open(hive, path) as key:
                count = self._w.QueryInfoKey(key)[0]
                return [self._w.EnumKey(key, i) for i in range(count)]
        except OSError:
            return []

    def modified(self, hive: str, path: str) -> str:
        try:
            with self._open(hive, path) as key:
                ticks = self._w.QueryInfoKey(key)[2]
        except OSError:
            return ""
        return _filetime_text(ticks)


def _filetime_text(ticks: int) -> str:
    """A FILETIME (100 ns since 1601) as Autoruns writes its Time column."""
    if not ticks:
        return ""
    seconds = ticks / 10_000_000 - 11_644_473_600
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y%m%d-%H%M%S")
    except (OverflowError, OSError, ValueError):
        return ""


def _mtime_text(path: Path) -> str:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).strftime("%Y%m%d-%H%M%S")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# From a launch string to the file it runs
# ---------------------------------------------------------------------------

_EXEC_SUFFIXES = (".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1",
                  ".vbs", ".js", ".jse", ".wsf", ".hta", ".cpl", ".ocx", ".msc", ".lnk")


def _windir() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"


def image_path(launch: str, *, exists: Callable[[str], bool] = os.path.isfile) -> str:
    """The file a launch string runs, as a full path where it can be told.

    Handles quoting, environment variables, the kernel's `\\SystemRoot\\` and
    `\\??\\` prefixes, driver paths relative to the Windows directory, bare
    names that Windows finds in System32, and `rundll32 x.dll,Entry`, whose
    file of interest is the DLL rather than rundll32.
    """
    text = os.path.expandvars((launch or "").strip())
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        first, rest = (text[1:end], text[end + 1:]) if end > 0 else (text[1:], "")
    else:
        first, rest = _unquoted_head(text, exists)
    first = _canonical(first, exists)
    if Path(first).name.lower() == "rundll32.exe" and rest.strip():
        target = rest.strip().strip('"').split(",")[0].strip().strip('"')
        if target:
            return _canonical(target, exists)
    return first


def _unquoted_head(text: str, exists: Callable[[str], bool]) -> tuple[str, str]:
    """An unquoted command line's program: the shortest prefix that is a file,
    else the text up to the first executable suffix, else the first word."""
    words = text.split(" ")
    for i in range(1, len(words) + 1):
        candidate = " ".join(words[:i])
        if exists(_canonical(candidate, lambda _p: False)):
            return candidate, " ".join(words[i:])
    lower = text.lower()
    for suffix in _EXEC_SUFFIXES:
        at = lower.find(suffix)
        if at > 0 and (at + len(suffix) == len(text) or text[at + len(suffix)] in " ,"):
            return text[:at + len(suffix)], text[at + len(suffix):]
    return words[0], " ".join(words[1:])


def _canonical(path: str, exists: Callable[[str], bool]) -> str:
    windir = _windir()
    p = path.strip().strip('"')
    lower = p.lower()
    if lower.startswith("\\??\\"):
        p = p[4:]
    elif lower.startswith("\\systemroot\\"):
        p = windir + p[len("\\systemroot"):]
    elif lower.startswith("system32\\") or lower.startswith("syswow64\\"):
        p = os.path.join(windir, p)
    if p and not os.path.isabs(p) and "\\" not in p:
        for folder in (os.path.join(windir, "System32"), windir):
            for name in (p, p + ".exe"):
                candidate = os.path.join(folder, name)
                if exists(candidate):
                    return candidate
    return p


# ---------------------------------------------------------------------------
# Version information, for the Description, Company and Version columns
# ---------------------------------------------------------------------------

def version_info(path: str) -> dict[str, str]:
    """FileDescription, CompanyName and FileVersion, or empty strings.

    Through `GetFileVersionInfoW`, which reads only the resource and does not
    load the file. The scorer's signer rule falls back to Company, as it does
    for Autorunsc's fast mode, which does not verify signatures either.
    """
    empty = {"Description": "", "Company": "", "Version": ""}
    if not path or sys.platform != "win32" or not os.path.isfile(path):
        return empty
    try:
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return empty
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return empty
        ptr, length = ctypes.c_void_p(), ctypes.c_uint()
        if not ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)) \
                or length.value < 4:
            langs = [(0x0409, 0x04B0)]
        else:
            raw = ctypes.string_at(ptr.value, length.value)
            langs = [struct.unpack_from("<HH", raw, i) for i in range(0, len(raw) - 3, 4)]
        out = dict(empty)
        for column, field in (("Description", "FileDescription"), ("Company", "CompanyName"),
                              ("Version", "FileVersion")):
            for lang, cp in langs:
                key = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}"
                if ver.VerQueryValueW(buf, key, ctypes.byref(ptr), ctypes.byref(length)) and length.value:
                    # Cut at the first NUL: the reported length can run past
                    # it into padding ("27.1000.58.310\x00\x00B" on the bench).
                    out[column] = ctypes.wstring_at(ptr.value, length.value).split("\x00", 1)[0].strip()
                    break
        return out
    except (OSError, AttributeError, ValueError):
        return empty


# ---------------------------------------------------------------------------
# Shortcuts in the Startup folders
# ---------------------------------------------------------------------------

def lnk_target(data: bytes) -> tuple[str, str]:
    """A .lnk file's target path and arguments ([MS-SHLLINK]), or empty strings.

    Only what a Startup entry needs: the LinkInfo local base path, and the
    command-line arguments from the string data. A shortcut whose target is
    an ID list alone (a shell namespace item) has no file path to give.
    """
    try:
        if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
            return "", ""
        flags = struct.unpack_from("<I", data, 0x14)[0]
        unicode_strings = bool(flags & 0x80)
        at = 0x4C
        if flags & 0x01:  # HasLinkTargetIDList
            at += 2 + struct.unpack_from("<H", data, at)[0]
        target = ""
        if flags & 0x02:  # HasLinkInfo
            info_size, header_size, info_flags, _vol, base_off = struct.unpack_from("<IIIII", data, at)
            if info_flags & 0x01:
                if header_size >= 0x24:
                    uoff = struct.unpack_from("<I", data, at + 0x1C)[0]
                    end = data.index(b"\x00\x00", at + uoff)
                    while (end - (at + uoff)) % 2:
                        end = data.index(b"\x00\x00", end + 1)
                    target = data[at + uoff:end].decode("utf-16-le", errors="replace")
                else:
                    end = data.index(b"\x00", at + base_off)
                    target = data[at + base_off:end].decode("mbcs" if sys.platform == "win32" else "latin-1",
                                                            errors="replace")
            at += info_size
        arguments = ""
        for bit in (0x04, 0x08, 0x10, 0x20):  # name, relative path, working dir, arguments
            if not flags & bit:
                continue
            count = struct.unpack_from("<H", data, at)[0]
            width = 2 if unicode_strings else 1
            raw = data[at + 2:at + 2 + count * width]
            text = raw.decode("utf-16-le" if unicode_strings else "latin-1", errors="replace")
            at += 2 + count * width
            if bit == 0x20:
                arguments = text
        return target, arguments
    except (struct.error, ValueError, IndexError):
        return "", ""


# ---------------------------------------------------------------------------
# The enumeration
# ---------------------------------------------------------------------------

def _row(**fields: str) -> dict[str, str]:
    row = {column: "" for column in CSV_COLUMNS}
    row.update({k: (v or "") for k, v in fields.items()})
    return row


def _user_profile() -> str:
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    return f"{domain}\\{user}" if domain else user


def _as_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value if v)
    return "" if value is None else str(value)


class Enumerator:
    """One pass over the autostart locations. `rows` holds what it read."""

    def __init__(self, registry: Registry | None = None, *,
                 exists: Callable[[str], bool] = os.path.isfile,
                 describe: Callable[[str], dict[str, str]] = version_info,
                 startup_folders: Iterable[tuple[str, Path]] | None = None,
                 task_root: Path | None = None) -> None:
        self.reg = registry if registry is not None else WinRegistry()
        self.exists = exists
        self.describe = describe
        self.startup_folders = list(startup_folders) if startup_folders is not None else _startup_folders()
        self.task_root = task_root if task_root is not None else Path(_windir()) / "System32" / "Tasks"
        self.rows: list[dict[str, str]] = []
        self.categories_read: list[str] = []
        self.categories_unread: dict[str, str] = {}
        self.unreadable_tasks = 0
        self._described: dict[str, dict[str, str]] = {}

    # -- helpers ----------------------------------------------------------

    def _add(self, *, location: str, entry: str, category: str, launch: str,
             profile: str = SYSTEM_WIDE, enabled: str = "enabled", when: str = "",
             image: str | None = None) -> None:
        path = image if image is not None else image_path(launch, exists=self.exists)
        if path not in self._described:
            self._described[path] = self.describe(path)
        self.rows.append(_row(**{
            "Time": when, "Entry Location": location, "Entry": entry, "Enabled": enabled,
            "Category": category, "Profile": profile, "Image Path": path,
            "Launch String": launch, **self._described[path]}))

    def _values(self, hive: str, path: str, category: str, *, only: Iterable[str] | None = None,
                profile: str = SYSTEM_WIDE) -> None:
        wanted = {v.lower() for v in only} if only is not None else None
        when = self.reg.modified(hive, path)
        for name, value in self.reg.values(hive, path):
            if wanted is not None and name.lower() not in wanted:
                continue
            launch = _as_text(value).strip()
            if not launch:
                continue
            self._add(location=f"{hive}\\{path}", entry=name or "(Default)", category=category,
                      launch=launch, profile=profile, when=when)

    # -- the locations ----------------------------------------------------

    def logon(self) -> None:
        user = _user_profile()
        for path in _RUN_KEYS + _WOW_RUN_KEYS:
            self._values("HKLM", path, "Logon")
        for path in _RUN_KEYS:
            self._values("HKCU", path, "Logon", profile=user)
        for profile, folder in self.startup_folders:
            self._startup_folder(folder, profile)
        for clsid in self.reg.subkeys("HKLM", _ACTIVE_SETUP):
            key = f"{_ACTIVE_SETUP}\\{clsid}"
            values = dict(self.reg.values("HKLM", key))
            stub = _as_text(values.get("StubPath")).strip()
            if stub:
                self._add(location=f"HKLM\\{_ACTIVE_SETUP}", entry=_as_text(values.get("")) or clsid,
                          category="Logon", launch=stub, when=self.reg.modified("HKLM", key))
        self.categories_read.append("Logon")

    def _startup_folder(self, folder: Path, profile: str) -> None:
        try:
            items = sorted(p for p in folder.iterdir() if p.is_file())
        except OSError:
            return
        for item in items:
            if item.name.lower() == "desktop.ini":
                continue
            launch, image = str(item), None
            if item.suffix.lower() == ".lnk":
                try:
                    target, arguments = lnk_target(item.read_bytes())
                except OSError:
                    target, arguments = "", ""
                if target:
                    launch = f'"{target}" {arguments}'.strip()
                    image = target
            self._add(location=str(folder), entry=item.name, category="Logon", launch=launch,
                      profile=profile, when=_mtime_text(item), image=image)

    def winlogon(self) -> None:
        self._values("HKLM", _WINLOGON, "Winlogon", only=_WINLOGON_VALUES)
        self._values("HKCU", _WINLOGON, "Winlogon", only=("Shell",), profile=_user_profile())
        self.categories_read.append("Winlogon")

    def appinit(self) -> None:
        for path in _APPINIT_KEYS:
            when = self.reg.modified("HKLM", path)
            for name, value in self.reg.values("HKLM", path):
                if name.lower() != "appinit_dlls":
                    continue
                for dll in re.split(r"[ ,]+", _as_text(value).strip()):
                    if dll:
                        self._add(location=f"HKLM\\{path}\\AppInit_DLLs", entry=dll,
                                  category="AppInit", launch=dll, when=when)
        self.categories_read.append("AppInit")

    def image_hijacks(self) -> None:
        for base in _IFEO_KEYS:
            for exe in self.reg.subkeys("HKLM", base):
                key = f"{base}\\{exe}"
                for name, value in self.reg.values("HKLM", key):
                    if name.lower() == "debugger" and _as_text(value).strip():
                        self._add(location=f"HKLM\\{base}", entry=exe, category="Image Hijacks",
                                  launch=_as_text(value).strip(), when=self.reg.modified("HKLM", key))
        self.categories_read.append("Image Hijacks")

    def known_dlls(self) -> None:
        path = f"{_SESSION_MANAGER}\\KnownDLLs"
        system32 = os.path.join(_windir(), "System32")
        when = self.reg.modified("HKLM", path)
        for name, value in self.reg.values("HKLM", path):
            dll = _as_text(value).strip()
            if not dll or not dll.lower().endswith(".dll"):
                continue
            self._add(location=f"HKLM\\{path}", entry=name, category="Known DLLs", launch=dll,
                      when=when, image=os.path.join(system32, dll))
        self.categories_read.append("Known DLLs")

    def boot_execute(self) -> None:
        when = self.reg.modified("HKLM", _SESSION_MANAGER)
        for name, value in self.reg.values("HKLM", _SESSION_MANAGER):
            if name.lower() not in ("bootexecute", "setupexecute", "execute", "s0initialcommand"):
                continue
            commands = value if isinstance(value, (list, tuple)) else [value]
            for command in commands:
                command = _as_text(command).strip()
                if not command:
                    continue
                # "autocheck autochk *" runs autochk.exe; anything else names
                # its native program first, without the .exe.
                words = command.split()
                program = "autochk" if words[0].lower() == "autocheck" else words[0]
                if not program.lower().endswith(".exe"):
                    program += ".exe"
                self._add(location=f"HKLM\\{_SESSION_MANAGER}\\{name}", entry=command,
                          category="Boot Execute", launch=command, when=when,
                          image=os.path.join(_windir(), "System32", program))
        self.categories_read.append("Boot Execute")

    def services(self) -> None:
        for name in self.reg.subkeys("HKLM", _SERVICES):
            key = f"{_SERVICES}\\{name}"
            values = dict(self.reg.values("HKLM", key))
            launch = _as_text(values.get("ImagePath")).strip()
            if not launch:
                continue
            try:
                service_type = int(values.get("Type") or 0)
                start = int(values.get("Start") if values.get("Start") is not None else 3)
            except (TypeError, ValueError):
                service_type, start = 0, 3
            category = "Drivers" if service_type & _DRIVER_TYPES else "Services"
            image = None
            dll = _as_text(dict(self.reg.values("HKLM", f"{key}\\Parameters")).get("ServiceDll")).strip()
            if dll and "svchost" in launch.lower():
                image = _canonical(os.path.expandvars(dll), self.exists)
            self._add(location=f"HKLM\\{_SERVICES}", entry=name, category=category, launch=launch,
                      enabled="disabled" if start == 4 else "enabled",
                      when=self.reg.modified("HKLM", key), image=image)
        self.categories_read.extend(["Services", "Drivers"])

    def scheduled_tasks(self) -> None:
        """The task store. **Unelevated it cannot be listed at all**, and
        `Path.rglob` reads that as an empty store -- no error, no tasks. So it
        is walked with an error hook, and a store that could not be read is
        named in `categories_unread` rather than counted as empty."""
        if not self.task_root.is_dir():
            self.categories_unread["Scheduled Tasks"] = f"no task store at {self.task_root}"
            return
        denied: list[str] = []
        files: list[Path] = []
        for folder, _dirs, names in os.walk(self.task_root, onerror=lambda e: denied.append(str(e.filename))):
            files.extend(Path(folder) / name for name in names)
        if denied and Path(denied[0]) == self.task_root:
            self.categories_unread["Scheduled Tasks"] = (
                "the task store could not be listed; it needs Administrator")
            return
        self.unreadable_tasks += len(denied)
        for path in sorted(files):
            try:
                raw = path.read_bytes()
            except OSError:
                self.unreadable_tasks += 1
                continue
            task_name = "\\" + str(path.relative_to(self.task_root))
            for launch, enabled in _task_actions(raw):
                self._add(location="Task Scheduler", entry=task_name, category="Scheduled Tasks",
                          launch=launch, enabled=enabled, when=_mtime_text(path))
        self.categories_read.append("Scheduled Tasks")

    def run(self) -> list[dict[str, str]]:
        for step in (self.logon, self.winlogon, self.appinit, self.image_hijacks,
                     self.known_dlls, self.boot_execute, self.services, self.scheduled_tasks):
            step()
        return self.rows


def _task_actions(raw: bytes) -> list[tuple[str, str]]:
    """A task file's Exec actions, as (launch string, enabled)."""
    text = ""
    for encoding in ("utf-16", "utf-8-sig"):
        try:
            text = raw.decode(encoding)
            if "<Task" in text:
                break
        except UnicodeDecodeError:
            continue
    if "<Task" not in text:
        return []
    try:
        root = ET.fromstring(re.sub(r'^<\?xml[^>]*\?>', "", text.strip()))
    except ET.ParseError:
        return []
    ns = {"t": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}

    def find(node, tag):
        return node.find(f"t:{tag}", ns) if ns else node.find(tag)

    settings = find(root, "Settings")
    flag = find(settings, "Enabled") if settings is not None else None
    enabled = "disabled" if flag is not None and (flag.text or "").strip().lower() == "false" else "enabled"
    actions = find(root, "Actions")
    out = []
    if actions is None:
        return out
    for action in list(actions):
        if action.tag.endswith("Exec"):
            command = find(action, "Command")
            arguments = find(action, "Arguments")
            launch = " ".join(part for part in (
                (f'"{command.text.strip()}"' if command is not None and command.text and " " in command.text.strip()
                 else (command.text or "").strip() if command is not None else ""),
                (arguments.text or "").strip() if arguments is not None else "") if part)
            if launch:
                out.append((launch, enabled))
    return out


def _startup_folders() -> list[tuple[str, Path]]:
    folders = []
    program_data = os.environ.get("ProgramData")
    if program_data:
        folders.append((SYSTEM_WIDE, Path(program_data) / "Microsoft" / "Windows" / "Start Menu"
                        / "Programs" / "Startup"))
    appdata = os.environ.get("APPDATA")
    if appdata:
        folders.append((_user_profile(), Path(appdata) / "Microsoft" / "Windows" / "Start Menu"
                        / "Programs" / "Startup"))
    return folders


# ---------------------------------------------------------------------------
# A snapshot, as the orchestrator takes one
# ---------------------------------------------------------------------------

def write_csv(rows: Iterable[dict[str, str]], output_csv: Path) -> None:
    """Rows in Autorunsc's CSV shape, which `_read_autoruns_csv` reads.

    **One clean line per row.** That reader splits the text into lines before
    the CSV parser sees it, as Autorunsc never writes a value with a line
    break or a control character. A registry value or a version resource can
    hold either: 899 rows read back as 911 on the bench, from a version string
    carrying NULs, before values were cleaned here.
    """
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
        writer.writeheader()
        for row in rows:
            writer.writerow({column: _clean(row.get(column, "")) for column in CSV_COLUMNS})


def _clean(value: Any) -> str:
    """A value on one line, with no control characters."""
    text = "" if value is None else str(value)
    if any(ord(ch) < 32 for ch in text):
        text = " ".join("".join(ch if ord(ch) >= 32 else " " for ch in text).split())
    return text


def snapshot(output_csv: Path, *, enumerator: Enumerator | None = None) -> dict[str, Any]:
    """One snapshot, with the status dictionary `_run_autorunsc_snapshot` returns."""
    started = time.monotonic()
    result: dict[str, Any] = {"enabled": True, "backend": "native", "tool_path": "",
                              "output_csv": str(output_csv), "deep_scan": False,
                              "success": False, "returncode": None, "error": ""}
    try:
        reader = enumerator if enumerator is not None else Enumerator()
        rows = reader.run()
        write_csv(rows, output_csv)
        result.update({
            "success": bool(rows),
            "entries": len(rows),
            "categories_read": reader.categories_read,
            "categories_unread": reader.categories_unread,
            "unreadable_tasks": reader.unreadable_tasks,
        })
        if not rows:
            result["error"] = "the native enumeration read no autostart entries"
    except Exception as exc:  # noqa: BLE001 -- recorded; a failed snapshot is not scored
        result["error"] = f"native enumeration failed: {type(exc).__name__}: {exc}"
    result["seconds"] = round(time.monotonic() - started, 2)
    return result
