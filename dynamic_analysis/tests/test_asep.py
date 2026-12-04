"""`dynamic_analysis.asep`: autostart locations read natively, in Autorunsc's shape.

Step 5 of `docs/ROADMAP.md` (3 Dec). The registry is injected, so these run on
any machine and write nothing to the real one; the last class reads the real
machine, read-only, where there is one.
"""

from __future__ import annotations

import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from dynamic_analysis import asep
from dynamic_analysis.orchestrator import _read_autoruns_csv, diff_autoruns_snapshots

WINDIR = r"C:\Windows"


class FakeRegistry:
    """Paths match case-insensitively, as the registry's do; names keep their case."""

    def __init__(self, keys: dict[tuple[str, str], dict[str, object]]):
        self.keys = {(h, p.lower()): (p, v) for (h, p), v in keys.items()}

    def values(self, hive, path):
        return list(self.keys.get((hive, path.lower()), ("", {}))[1].items())

    def subkeys(self, hive, path):
        prefix = path.lower() + "\\"
        return sorted({original[len(prefix):].split("\\")[0] for (h, p), (original, _v) in self.keys.items()
                       if h == hive and p.startswith(prefix)})

    def modified(self, hive, path):
        return "20261203-120000"


def _enumerator(keys, *, files=(), startup=(), task_root=None, wmi=None):
    present = {f.lower() for f in files}
    return asep.Enumerator(
        FakeRegistry(keys),
        exists=lambda p: p.lower() in present,
        describe=lambda p: {"Description": "", "Company": "Microsoft Corporation" if "\\windows\\" in p.lower()
                            else "Contoso" if "contoso" in p.lower() else "", "Version": ""},
        startup_folders=list(startup),
        task_root=task_root or Path(tempfile.gettempdir()) / "no-such-task-store",
        wmi=wmi or (lambda: []))


class TheLaunchStringToItsFile(unittest.TestCase):
    def setUp(self) -> None:
        self._env = os.environ.get("SystemRoot")
        os.environ["SystemRoot"] = WINDIR

    def tearDown(self) -> None:
        if self._env is None:
            os.environ.pop("SystemRoot", None)
        else:
            os.environ["SystemRoot"] = self._env

    def test_each_shape_windows_writes(self) -> None:
        files = {r"C:\Program Files\Contoso App\app.exe", r"C:\Windows\System32\ctfmon.exe",
                 r"C:\Windows\System32\svchost.exe"}
        exists = lambda p: p in files  # noqa: E731
        cases = {
            r'"C:\Program Files\Contoso App\app.exe" --tray': r"C:\Program Files\Contoso App\app.exe",
            r"C:\Program Files\Contoso App\app.exe --tray": r"C:\Program Files\Contoso App\app.exe",
            r"%SystemRoot%\System32\svchost.exe -k netsvcs": r"C:\Windows\System32\svchost.exe",
            r"\SystemRoot\System32\drivers\acpi.sys": r"C:\Windows\System32\drivers\acpi.sys",
            r"\??\C:\Windows\system32\drivers\x.sys": r"C:\Windows\system32\drivers\x.sys",
            r"system32\drivers\disk.sys": r"C:\Windows\system32\drivers\disk.sys",
            "ctfmon": r"C:\Windows\System32\ctfmon.exe",
            r"rundll32.exe C:\Users\a\AppData\Roaming\x.dll,Start": r"C:\Users\a\AppData\Roaming\x.dll",
            r'C:\Users\a\AppData\Local\Temp\run.exe /s': r"C:\Users\a\AppData\Local\Temp\run.exe",
        }
        for launch, expected in cases.items():
            with self.subTest(launch=launch):
                self.assertEqual(asep.image_path(launch, exists=exists), expected)


class TheLocations(unittest.TestCase):
    def setUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ("SystemRoot", "USERDOMAIN", "USERNAME")}
        os.environ.update({"SystemRoot": WINDIR, "USERDOMAIN": "LAB", "USERNAME": "analyst"})

    def tearDown(self) -> None:
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _by(self, rows, category):
        return [r for r in rows if r["Category"] == category]

    def test_services_drivers_and_a_svchost_dll(self) -> None:
        svc = asep._SERVICES
        rows = _enumerator({
            ("HKLM", svc + r"\acpi"): {"ImagePath": r"System32\drivers\ACPI.sys", "Type": 1, "Start": 0},
            ("HKLM", svc + r"\Contoso"): {"ImagePath": r'"C:\Program Files\Contoso\svc.exe"', "Type": 0x10,
                                          "Start": 2},
            ("HKLM", svc + r"\Off"): {"ImagePath": r"C:\x\off.exe", "Type": 0x10, "Start": 4},
            ("HKLM", svc + r"\Schedule"): {"ImagePath": r"%SystemRoot%\system32\svchost.exe -k netsvcs",
                                           "Type": 0x20, "Start": 2},
            ("HKLM", svc + r"\Schedule\Parameters"): {"ServiceDll": r"%SystemRoot%\system32\schedsvc.dll"},
            ("HKLM", svc + r"\NoImage"): {"Type": 0x10},
        }).run()
        drivers, services = self._by(rows, "Drivers"), self._by(rows, "Services")
        self.assertEqual([r["Entry"] for r in drivers], ["acpi"])
        self.assertEqual(sorted(r["Entry"] for r in services), ["Contoso", "Off", "Schedule"])
        by_name = {r["Entry"]: r for r in services}
        self.assertEqual(by_name["Off"]["Enabled"], "disabled")
        self.assertEqual(by_name["Schedule"]["Image Path"], r"C:\Windows\system32\schedsvc.dll")
        self.assertEqual(by_name["Contoso"]["Company"], "Contoso")

    def test_logon_winlogon_appinit_hijacks_knowndlls_bootexecute(self) -> None:
        rows = _enumerator({
            ("HKLM", asep._RUN_KEYS[0]): {"SecurityHealth": r"%windir%\system32\SecurityHealthSystray.exe"},
            ("HKCU", asep._RUN_KEYS[0]): {"Updater": r"C:\Users\a\AppData\Roaming\u\u.exe"},
            ("HKLM", asep._WINLOGON): {"Userinit": r"C:\Windows\system32\userinit.exe,", "Shell": "explorer.exe",
                                       "DefaultUserName": "someone"},
            ("HKLM", asep._APPINIT_KEYS[0]): {"AppInit_DLLs": r"C:\a.dll C:\b.dll", "LoadAppInit_DLLs": 1},
            ("HKLM", asep._IFEO_KEYS[0] + r"\sethc.exe"): {"Debugger": r"C:\Windows\System32\cmd.exe"},
            ("HKLM", asep._IFEO_KEYS[0] + r"\calc.exe"): {"MitigationOptions": 1},
            ("HKLM", asep._SESSION_MANAGER + r"\KnownDLLs"): {"kernel32": "kernel32.dll", "DllDirectory": "%x%"},
            ("HKLM", asep._SESSION_MANAGER): {"BootExecute": ["autocheck autochk *"]},
        }).run()
        logon = {r["Entry"]: r for r in self._by(rows, "Logon")}
        self.assertEqual(logon["SecurityHealth"]["Profile"], asep.SYSTEM_WIDE)
        self.assertEqual(logon["Updater"]["Profile"], r"LAB\analyst")
        # Winlogon's programs are Logon entries, one per item, as Autoruns
        # files them; a value that is not a program is not read.
        self.assertIn(r"C:\Windows\system32\userinit.exe", logon)
        self.assertEqual(logon["explorer.exe"]["Entry Location"], "HKLM\\" + asep._WINLOGON + "\\Shell")
        self.assertNotIn("someone", logon)
        self.assertEqual(self._by(rows, "Winlogon"), [])
        self.assertEqual([r["Entry"] for r in self._by(rows, "AppInit")], [r"C:\a.dll", r"C:\b.dll"])
        self.assertEqual([r["Entry"] for r in self._by(rows, "Image Hijacks")], ["sethc.exe"])
        self.assertEqual([r["Image Path"] for r in self._by(rows, "Known DLLs")],
                         [r"C:\Windows\System32\kernel32.dll"])
        self.assertEqual([r["Image Path"] for r in self._by(rows, "Boot Execute")],
                         [r"C:\Windows\System32\autochk.exe"])


class WhatTheGuestComparisonAdded(unittest.TestCase):
    """Each location Autorunsc read in the guest (3 Dec) and the first piece did not."""

    def setUp(self) -> None:
        self._env = os.environ.get("SystemRoot")
        os.environ["SystemRoot"] = WINDIR

    def tearDown(self) -> None:
        if self._env is None:
            os.environ.pop("SystemRoot", None)
        else:
            os.environ["SystemRoot"] = self._env

    def _rows(self, keys, **kw):
        rows = _enumerator(keys, **kw).run()
        return {(r["Category"], r["Entry"]): r for r in rows}

    def test_a_flag_only_active_setup_stub_is_its_class(self) -> None:
        clsid = "{89820200-ECBD-11cf-8B85-00AA005B4340}"
        rows = self._rows({
            ("HKLM", asep._ACTIVE_SETUP + "\\" + clsid): {"": "Windows Desktop Update", "StubPath": "U"},
            ("HKLM", asep._CLSID + "\\" + clsid + r"\InprocServer32"): {"": r"%SystemRoot%\system32\shell32.dll"},
        })
        row = rows[("Logon", "Windows Desktop Update")]
        self.assertEqual(row["Image Path"], r"C:\Windows\system32\shell32.dll")
        self.assertEqual(row["Launch String"], "shell32.dll")

    def test_drivers_without_an_image_path_and_services_in_lsass(self) -> None:
        svc = asep._SERVICES
        rows = self._rows({
            ("HKLM", svc + r"\Beep"): {"Type": 1, "Start": 1},
            ("HKLM", svc + r"\NoTypeNoPath"): {"Start": 3},
            ("HKLM", svc + r"\KeyIso"): {"ImagePath": r"%SystemRoot%\system32\lsass.exe", "Type": 0x20},
            ("HKLM", svc + r"\KeyIso\Parameters"): {"ServiceDll": r"%SystemRoot%\system32\keyiso.dll"},
            ("HKLM", asep._FONT_DRIVERS): {"Adobe Type Manager": "atmfd.dll"},
        })
        self.assertEqual(rows[("Drivers", "Beep")]["Image Path"], r"C:\Windows\System32\Drivers\Beep.sys")
        self.assertNotIn(("Services", "NoTypeNoPath"), rows)
        self.assertEqual(rows[("Services", "KeyIso")]["Image Path"], r"C:\Windows\system32\keyiso.dll")
        self.assertEqual(rows[("Drivers", "Adobe Type Manager")]["Image Path"], r"C:\Windows\System32\atmfd.dll")

    def test_winlogon_is_extensions_and_providers(self) -> None:
        cp = "{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}"
        rows = self._rows({
            ("HKLM", asep._GP_EXTENSIONS + r"\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"):
                {"": "Security", "DllName": "scecli.dll"},
            ("HKLM", asep._AUTHENTICATION + "\\Credential Providers\\" + cp): {"": "PasswordProvider"},
            ("HKLM", asep._CLSID + "\\" + cp + r"\InprocServer32"): {"": r"C:\Windows\System32\credprovs.dll"},
        })
        self.assertEqual(rows[("Winlogon", "Security")]["Launch String"], "scecli.dll")
        self.assertEqual(rows[("Winlogon", "PasswordProvider")]["Image Path"], r"C:\Windows\System32\credprovs.dll")

    def test_logon_shells_and_startup_programs(self) -> None:
        rows = self._rows({
            ("HKLM", asep._SAFEBOOT): {"AlternateShell": "cmd.exe"},
            ("HKLM", asep._TS_STARTUP): {"StartupPrograms": "rdpclip"},
        })
        self.assertIn(("Logon", "cmd.exe"), rows)
        self.assertIn(("Logon", "rdpclip"), rows)

    def test_a_hijacked_open_command_and_not_a_default_one(self) -> None:
        rows = self._rows({
            ("HKLM", r"Software\Classes\exefile\Shell\Open\Command"): {"": '"%1" %*'},
            ("HKLM", r"Software\Classes\htmlfile\Shell\Open\Command"): {"": r'"C:\x\evil.exe" %1'},
        })
        hijacks = [k for k in rows if k[0] == "Image Hijacks"]
        self.assertEqual(hijacks, [("Image Hijacks", r'"C:\x\evil.exe" %1')])

    def test_an_hta_opened_by_mshta_is_its_default(self) -> None:
        rows = self._rows({("HKLM", r"Software\Classes\htafile\Shell\Open\Command"):
                           {"": r'C:\Windows\SysWOW64\mshta.exe "%1" %*'}})
        self.assertEqual([k for k in rows if k[0] == "Image Hijacks"], [])

    def test_the_icon_service_and_the_older_ssp_list(self) -> None:
        rows = self._rows({
            ("HKLM", asep._APPINIT_KEYS[0]): {"IconServiceLib": "IconCodecService.dll"},
            ("HKLM", asep._SECURITY_PROVIDERS): {"SecurityProviders": "credssp.dll"},
        })
        self.assertIn(("Logon", "IconCodecService.dll"), rows)
        self.assertEqual(rows[("LSA Providers", "credssp.dll")]["Image Path"], r"C:\Windows\System32\credssp.dll")

    def test_lsa_and_network_providers(self) -> None:
        rows = self._rows({
            ("HKLM", asep._LSA): {"Notification Packages": ["scecli", "rassfm"],
                                  "Security Packages": ['""'], "Authentication Packages": ["msv1_0"]},
            ("HKLM", asep._NETWORK_PROVIDER_ORDER): {"ProviderOrder": "RDPNP,LanmanWorkstation"},
            ("HKLM", asep._SERVICES + r"\RDPNP\NetworkProvider"): {"ProviderPath": r"%SystemRoot%\System32\drprov.dll"},
        })
        self.assertEqual(rows[("LSA Providers", "rassfm")]["Image Path"], r"C:\Windows\System32\rassfm.dll")
        self.assertNotIn(("LSA Providers", ""), rows)
        self.assertEqual(rows[("Network Providers", "RDPNP")]["Image Path"], r"C:\Windows\System32\drprov.dll")
        self.assertIn(("Network Providers", "LanmanWorkstation"), rows)

    def test_a_com_handler_task_is_its_class_dll(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        clsid = "{84F0FAE1-C27B-4F6F-807B-28CF6F96287D}"
        (root / "NGEN").write_bytes(TASK_COM.format(clsid=clsid).encode("utf-16"))
        rows = self._rows({("HKLM", asep._CLSID + "\\" + clsid + r"\InprocServer32"):
                           {"": r"C:\Windows\System32\mscoree.dll"}}, task_root=root)
        row = rows[("Scheduled Tasks", "\\NGEN")]
        self.assertEqual(row["Image Path"], r"C:\Windows\System32\mscoree.dll")
        self.assertEqual(row["Launch String"], r"C:\Windows\System32\mscoree.dll /RuntimeWide")


SCM = {"class": "NTEventLogEventConsumer", "name": "SCM Event Log Consumer",
       "filter": "SCM Event Log Filter", "query": "select * from MSFT_SCMEvent"}
COMMAND = {"class": "CommandLineEventConsumer", "name": "Updater", "filter": "Every boot",
           "query": "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA "
                    "'Win32_PerfFormattedData_PerfOS_System'",
           "command": r"C:\Users\a\AppData\Roaming\u\u.exe -silent"}
INLINE = {"class": "ActiveScriptEventConsumer", "name": "Beacon", "filter": "f", "query": "q",
          "engine": "VBScript", "script_length": 412}


class WmiSubscriptions(unittest.TestCase):
    """Permanent WMI consumers that run something (3 Dec)."""

    def test_the_consumers_that_run_something_and_not_windows_own(self) -> None:
        rows = [r for r in _enumerator({}, wmi=lambda: [SCM, COMMAND, INLINE]).run() if r["Category"] == "WMI"]
        by_entry = {r["Entry"]: r for r in rows}
        self.assertEqual(sorted(by_entry), ["Beacon", "Updater"])
        self.assertEqual(by_entry["Updater"]["Image Path"], r"C:\Users\a\AppData\Roaming\u\u.exe")
        self.assertIn("Win32_PerfFormattedData_PerfOS_System", by_entry["Updater"]["Description"])
        self.assertEqual(by_entry["Beacon"]["Launch String"], "VBScript script, 412 characters inline")
        self.assertEqual(by_entry["Beacon"]["Image Path"], "")

    def test_a_store_it_cannot_read_is_named(self) -> None:
        def denied():
            raise OSError("the WMI query failed: Access denied")

        e = _enumerator({}, wmi=denied)
        e.run()
        self.assertNotIn("WMI", e.categories_read)
        self.assertIn("Access denied", e.categories_unread["WMI"])

    def test_a_new_subscription_is_new_and_suspicious_through_the_diff(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        asep.snapshot(tmp / "before.csv", enumerator=_enumerator(
            {("HKLM", asep._RUN_KEYS[0]): {"x": r"C:\Program Files\Contoso\x.exe"}}, wmi=lambda: [SCM]))
        asep.snapshot(tmp / "after.csv", enumerator=_enumerator(
            {("HKLM", asep._RUN_KEYS[0]): {"x": r"C:\Program Files\Contoso\x.exe"}}, wmi=lambda: [SCM, INLINE]))
        diff = diff_autoruns_snapshots(tmp / "before.csv", tmp / "after.csv")
        self.assertEqual(diff["counts"]["new_entries"], 1)
        self.assertEqual(diff["counts"]["suspicious_new_entries"], 1)
        self.assertEqual(diff["new_entries"][0]["category"], "WMI")

    def test_a_subscription_running_a_windows_binary_still_reads_suspicious(self) -> None:
        # The guest control (3 Dec): a consumer running cmd.exe carried
        # Microsoft's company, which clears a high-signal entry, so a new
        # subscription read as not suspicious; Autorunsc gives it no company.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        lolbin = dict(COMMAND, name="Control", command=r"C:\Windows\System32\cmd.exe /c echo control")
        asep.snapshot(tmp / "before.csv", enumerator=_enumerator(
            {("HKLM", asep._RUN_KEYS[0]): {"x": r"C:\Program Files\Contoso\x.exe"}}, wmi=lambda: [SCM]))
        asep.snapshot(tmp / "after.csv", enumerator=_enumerator(
            {("HKLM", asep._RUN_KEYS[0]): {"x": r"C:\Program Files\Contoso\x.exe"}}, wmi=lambda: [SCM, lolbin]))
        diff = diff_autoruns_snapshots(tmp / "before.csv", tmp / "after.csv")
        self.assertEqual(diff["counts"]["suspicious_new_entries"], 1)
        self.assertEqual(diff["new_entries"][0]["image_path"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(diff["new_entries"][0]["company"], "")

    @unittest.skipUnless(sys.platform == "win32", "queries a real WMI repository")
    def test_this_machines_store_reads(self) -> None:
        bindings = asep.wmi_bindings()
        self.assertIsInstance(bindings, list)
        for b in bindings:
            self.assertIn("class", b)


TASK_COM = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author"><ComHandler><ClassId>{clsid}</ClassId><Data>/RuntimeWide</Data></ComHandler></Actions>
</Task>"""


def _lnk(target: str, arguments: str = "") -> bytes:
    """A minimal shell link: LinkInfo with a local base path, Unicode arguments."""
    flags = 0x02 | 0x80 | (0x20 if arguments else 0)
    header = struct.pack("<I16sI", 0x4C, b"\x01\x14\x02\x00" + b"\x00" * 4 + b"\xc0" + b"\x00" * 6 + b"\x46",
                         flags) + b"\x00" * (0x4C - 24)
    base = target.encode("latin-1") + b"\x00"
    header_size = 0x1C
    info = struct.pack("<IIIIIII", 0, header_size, 0x01, 0, header_size, 0, 0) + base
    info = struct.pack("<I", len(info)) + info[4:]
    strings = b""
    if arguments:
        strings = struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")
    return header + info + strings


class StartupShortcuts(unittest.TestCase):
    def test_a_shortcut_reads_as_its_target(self) -> None:
        self.assertEqual(asep.lnk_target(_lnk(r"C:\Tools\agent.exe", "--hidden")),
                         (r"C:\Tools\agent.exe", "--hidden"))
        self.assertEqual(asep.lnk_target(b"not a link"), ("", ""))

    def test_a_startup_folder_entry_is_its_target_not_the_folder(self) -> None:
        # The per-user Startup folder is under AppData; read as the .lnk's own
        # path, every entry in it would trip the AppData marker.
        folder = Path(tempfile.mkdtemp()) / "AppData" / "Roaming" / "Startup"
        folder.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, folder.parents[2], True)
        (folder / "Agent.lnk").write_bytes(_lnk(r"C:\Program Files\Contoso\agent.exe", "/tray"))
        (folder / "desktop.ini").write_text("x", encoding="utf-8")
        rows = _enumerator({}, startup=[("LAB\\analyst", folder)]).run()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Image Path"], r"C:\Program Files\Contoso\agent.exe")
        self.assertEqual(rows[0]["Launch String"], r'"C:\Program Files\Contoso\agent.exe" /tray')


TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>{enabled}</Enabled></Settings>
  <Actions Context="Author">
    <Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec>
    <ComHandler><ClassId>{{0000}}</ClassId></ComHandler>
  </Actions>
</Task>"""


class ScheduledTasks(unittest.TestCase):
    def test_exec_actions_with_their_state(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "Contoso").mkdir()
        (root / "Contoso" / "Updater").write_bytes(TASK.format(
            enabled="true", command=r"C:\Program Files\Contoso\up.exe", arguments="/q").encode("utf-16"))
        (root / "Off").write_bytes(TASK.format(
            enabled="false", command="cmd.exe", arguments="/c x").encode("utf-16"))
        (root / "Broken").write_bytes(b"\x00\x01")
        e = _enumerator({}, task_root=root)
        tasks = [r for r in e.run() if r["Category"] == "Scheduled Tasks"]
        # Each action is its own row; the template's COM handler names an
        # unregistered class, so it keeps the class ID as its launch string.
        updater = [r["Launch String"] for r in tasks if r["Entry"] == "\\Contoso\\Updater"]
        self.assertEqual(updater, [r'"C:\Program Files\Contoso\up.exe" /q', "{0000}"])
        self.assertEqual({r["Enabled"] for r in tasks if r["Entry"] == "\\Off"}, {"disabled"})
        self.assertNotIn("\\Broken", {r["Entry"] for r in tasks})
        self.assertIn("Scheduled Tasks", e.categories_read)

    def test_a_store_it_cannot_read_is_named_not_counted_empty(self) -> None:
        e = _enumerator({}, task_root=Path(tempfile.gettempdir()) / "no-such-task-store")
        e.run()
        self.assertNotIn("Scheduled Tasks", e.categories_read)
        self.assertIn("Scheduled Tasks", e.categories_unread)

    def test_a_store_it_may_not_list_is_named_too(self) -> None:
        # Unelevated, System32\Tasks exists and cannot be listed; `rglob`
        # read that as an empty store, with no error and no tasks (3 Dec).
        from unittest import mock

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)

        def denied(top, onerror=None, **_k):
            onerror(PermissionError(5, "Access is denied", str(top)))
            return iter(())

        e = _enumerator({}, task_root=root)
        with mock.patch.object(asep.os, "walk", denied):
            e.scheduled_tasks()
        self.assertNotIn("Scheduled Tasks", e.categories_read)
        self.assertIn("Administrator", e.categories_unread["Scheduled Tasks"])


class ThroughTheExistingDiff(unittest.TestCase):
    """The point of the shape: the orchestrator's diff and suspicion rules, unchanged."""

    def test_a_run_key_added_in_appdata_is_new_and_suspicious(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        base = {("HKLM", asep._RUN_KEYS[0]): {"Contoso": r'"C:\Program Files\Contoso\tray.exe"'}}
        after = dict(base)
        after[("HKCU", asep._RUN_KEYS[0])] = {"WinUpdate": r"C:\Users\a\AppData\Roaming\wu\wu.exe"}
        asep.snapshot(tmp / "before.csv", enumerator=_enumerator(base))
        asep.snapshot(tmp / "after.csv", enumerator=_enumerator(after))
        diff = diff_autoruns_snapshots(tmp / "before.csv", tmp / "after.csv")
        self.assertEqual(diff["counts"]["new_entries"], 1)
        self.assertEqual(diff["counts"]["suspicious_new_entries"], 1)
        self.assertEqual(diff["new_entries"][0]["entry"], "WinUpdate")

    def test_every_row_reads_back_whatever_a_value_holds(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        rows = [asep._row(**{"Entry Location": "HKLM\\x", "Entry": f"e{i}", "Category": "Logon",
                             "Version": "27.1\x00\x00B", "Description": "two\r\nlines",
                             "Launch String": f'"C:\\a, b\\{i}.exe" -x'}) for i in range(3)]
        asep.write_csv(rows, tmp / "s.csv")
        back = _read_autoruns_csv(tmp / "s.csv")
        self.assertEqual(len(back), 3)
        self.assertEqual(back[0]["Description"], "two lines")
        self.assertEqual(back[2]["Launch String"], '"C:\\a, b\\2.exe" -x')

    def test_an_empty_read_is_a_failed_snapshot(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        result = asep.snapshot(tmp / "s.csv", enumerator=_enumerator({}))
        self.assertFalse(result["success"])
        self.assertIn("no autostart entries", result["error"])


class TheBackendSwitch(unittest.TestCase):
    """Autorunsc stays the default until the two are compared in the guest."""

    def test_the_default_is_native_and_autorunsc_is_one_setting_away(self) -> None:
        from dynamic_analysis.run_config import build_config

        default = build_config(Path("s.exe"), Path("cases/x"), settings={})
        self.assertEqual(default["autoruns_backend"], "native")
        self.assertEqual(default["autoruns_shadow_backend"], "")
        chosen = build_config(Path("s.exe"), Path("cases/x"), settings={
            "dynamic_autoruns_backend": "autorunsc", "dynamic_autoruns_shadow_backend": "native"})
        self.assertEqual((chosen["autoruns_backend"], chosen["autoruns_shadow_backend"]), ("autorunsc", "native"))

    def test_each_backend_is_the_one_that_runs(self) -> None:
        from unittest import mock

        import dynamic_analysis.orchestrator as o

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(asep, "snapshot", return_value={"success": True, "backend": "native"}) as native:
            self.assertEqual(o._take_autoruns_snapshot(backend="native", autorunsc_path=tmp / "none.exe",
                                                       output_csv=tmp / "a.csv")["backend"], "native")
        native.assert_called_once()
        result = o._take_autoruns_snapshot(backend="autorunsc", autorunsc_path=tmp / "none.exe",
                                           output_csv=tmp / "b.csv")
        self.assertEqual(result["backend"], "autorunsc")
        self.assertIn("autorunsc executable not found", result["error"])


class TheShadow(unittest.TestCase):
    """The other backend's snapshots beside the primary's, for measuring the
    switch per run (3 Dec). The scorer never reads them."""

    def setUp(self) -> None:
        import dynamic_analysis.orchestrator as o

        self.o = o
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_which_shadow_a_run_takes(self) -> None:
        self.assertEqual(self.o._autoruns_shadow_for({}, "native"), {})
        self.assertEqual(self.o._autoruns_shadow_for({"autoruns_shadow_backend": "native"}, "native"), {})
        self.assertEqual(self.o._autoruns_shadow_for({"autoruns_shadow_backend": "AutorunSC"}, "native"),
                         {"backend": "autorunsc"})
        with self.assertRaises(ValueError):
            self.o._autoruns_shadow_for({"autoruns_shadow_backend": "regedit"}, "native")

    def _fake(self, rows_by_side, fail=()):
        from unittest import mock

        def take(*, backend, autorunsc_path, output_csv, deep_scan=False, timeout_seconds=0):
            side = "before" if "before" in output_csv.name else "after"
            if side in fail:
                return {"success": False, "error": f"{backend} timed out", "backend": backend}
            asep.write_csv(rows_by_side[side], output_csv)
            return {"success": True, "backend": backend}

        return mock.patch.object(self.o, "_take_autoruns_snapshot", side_effect=take)

    def _row(self, entry):
        return asep._row(**{"Entry Location": r"HKCU\Run", "Entry": entry, "Category": "Logon",
                            "Image Path": rf"C:\Users\a\AppData\Roaming\{entry}.exe",
                            "Launch String": rf"C:\Users\a\AppData\Roaming\{entry}.exe"})

    def _both_sides(self, shadow):
        for side in ("before", "after"):
            self.o._shadow_snapshot(shadow, side, autoruns_dir=self.dir, autorunsc_path="x",
                                    deep_scan=False, timeout_seconds=1)

    def test_a_shadow_diff_of_its_own_files(self) -> None:
        shadow = {"backend": "autorunsc"}
        with self._fake({"before": [self._row("a")], "after": [self._row("a"), self._row("evil")]}):
            self._both_sides(shadow)
        self.assertTrue((self.dir / "autoruns_before.autorunsc.csv").is_file())
        self.assertEqual(shadow["diff"]["counts"]["new_entries"], 1)
        self.assertEqual(shadow["diff"]["counts"]["suspicious_new_entries"], 1)

    def test_a_failed_shadow_snapshot_is_not_diffed(self) -> None:
        shadow = {"backend": "autorunsc"}
        with self._fake({"before": [self._row("a")], "after": [self._row("a")]}, fail=("before",)):
            self._both_sides(shadow)
        self.assertFalse(shadow["diff"]["available"])
        self.assertIn("before snapshot failed: autorunsc timed out", shadow["diff"]["reason"])


@unittest.skipUnless(sys.platform == "win32", "reads a real Windows registry")
class OnThisMachine(unittest.TestCase):
    """Read-only. What a real registry gives, and how fast."""

    def test_a_real_snapshot(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        result = asep.snapshot(tmp / "s.csv")
        self.assertTrue(result["success"], result)
        self.assertGreater(result["entries"], 100)
        self.assertLess(result["seconds"], 60)
        for category in ("Logon", "Services", "Drivers", "Known DLLs"):
            self.assertIn(category, result["categories_read"])
        self.assertEqual(len(_read_autoruns_csv(tmp / "s.csv")), result["entries"])


if __name__ == "__main__":
    unittest.main()
