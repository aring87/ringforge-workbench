"""`guest_disable_update_restarts.ps1`, the guest's guard against restarts.

**Nothing here runs the script.** It disables Windows Update, and its only
protection on a machine that is not the analysis guest is its own model check.
So the tests parse the shipped file with PowerShell's parser and lift one
function out of it, `Add-DenyAce`, which only rewrites a string; everything
else is checked as text.

What they pin is the 21 Dec fix (HANDOFF, *Pick up here -- 21 Dec evening*):
`Upfc.exe` switched the disabled update services back on at boot, and
the Secure Boot servicing task asked for the reboot that the orchestrator then
carried out. The services are now locked with a deny entry, and that task is
disabled.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "guest_disable_update_restarts.ps1"
POWERSHELL = shutil.which("powershell.exe") if os.name == "nt" else None
CHILD_ENV = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}

# Only `Add-DenyAce`: the script's body is never run, and neither is any other
# function it may grow.
PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$null, [ref]$errs)
if ($errs) {{ throw "script does not parse: $($errs[0].Message)" }}
$defs = @($ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Add-DenyAce' }}, $true))
if ($defs.Count -ne 1) {{ throw "Add-DenyAce defined $($defs.Count) times" }}
. ([scriptblock]::Create($defs[0].Extent.Text))
"""

ACE = "(D;;DCRP;;;WD)"


def code_only(text: str) -> str:
    """The script without its comment-based help and `#` comments."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


@unittest.skipUnless(POWERSHELL, "needs Windows PowerShell")
class AddDenyAceTests(unittest.TestCase):

    def deny(self, sddl: str, ace: str = ACE) -> str:
        tmp = Path(tempfile.mkdtemp(prefix="rf-upd-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        body = PRELUDE.format(script=str(SCRIPT).replace("'", "''"))
        body += f"\nWrite-Output (Add-DenyAce -Sddl '{sddl}' -Ace '{ace}')\n"
        path = tmp / "t.ps1"
        path.write_text(body, encoding="utf-8-sig")
        done = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
            capture_output=True, text=True, timeout=60, env=CHILD_ENV)
        if done.returncode != 0:
            raise RuntimeError(done.stderr.strip() or done.stdout.strip())
        return done.stdout.strip()

    def test_goes_first_in_the_dacl_and_keeps_the_rest(self) -> None:
        sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOSDRCWDWO;;;WD)"
        self.assertEqual(
            self.deny(sddl),
            "D:" + ACE + "(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOSDRCWDWO;;;WD)")

    def test_after_the_dacl_flags(self) -> None:
        self.assertEqual(self.deny("D:AI(A;;CC;;;SY)"), "D:AI" + ACE + "(A;;CC;;;SY)")

    def test_with_an_owner_and_group_in_front(self) -> None:
        self.assertEqual(self.deny("O:SYG:SYD:(A;;CC;;;SY)"), "O:SYG:SYD:" + ACE + "(A;;CC;;;SY)")

    def test_a_second_run_adds_nothing(self) -> None:
        once = self.deny("D:(A;;CC;;;SY)")
        self.assertEqual(self.deny(once), once)
        self.assertEqual(once.count(ACE), 1)

    def test_trims_what_sc_prints_around_it(self) -> None:
        self.assertEqual(self.deny("  D:(A;;CC;;;SY)  "), "D:" + ACE + "(A;;CC;;;SY)")

    def test_refuses_a_descriptor_with_no_dacl(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "no DACL"):
            self.deny("O:SYG:SY")


class ScriptTextTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8")
        cls.code = code_only(cls.text)

    def test_the_model_check_comes_before_anything_that_changes_the_machine(self) -> None:
        guard = self.code.index('-notmatch "VirtualBox"')
        for change in ("Register-ScheduledTask", "Disable-ScheduledTask", "Set-ItemProperty",
                       "Stop-Service", "& sc.exe sdset", "& sc.exe config"):
            self.assertGreater(self.code.index(change), guard, change)

    def test_the_secure_boot_task_is_disabled(self) -> None:
        self.assertRegex(self.code, r'\$singleTasks = @\("\\Microsoft\\Windows\\PI\\Secure-Boot-Update"\)')

    def test_the_restart_path_services_are_locked(self) -> None:
        match = re.search(r"\$lockServices = @\(([^)]*)\)", self.code)
        self.assertIsNotNone(match)
        for svc in ("UsoSvc", "wuauserv", "WaaSMedicSvc"):
            self.assertIn(f'"{svc}"', match.group(1))

    def test_the_entry_denies_change_and_start_to_everyone_and_nothing_else(self) -> None:
        match = re.search(r'\$denyAce = "([^"]*)"', self.code)
        self.assertIsNotNone(match)
        kind, flags, rights, _, _, trustee = match.group(1).strip("()").split(";")
        self.assertEqual((kind, flags, trustee), ("D", "", "WD"))
        self.assertEqual(set(re.findall("..", rights)), {"DC", "RP"})

    def test_ok_needs_the_lock_proven_not_only_set(self) -> None:
        ok = self.code[self.code.index("$out.ok ="):]
        ok = ok[:ok.index("} catch")]
        for svc in ("UsoSvc", "wuauserv"):
            self.assertIn(f'$out.service_locks["{svc}"].state -eq "locked"', ok)
        self.assertIn('$lock.refused_change = ($code -eq 5)', self.code)


if __name__ == "__main__":
    unittest.main()
