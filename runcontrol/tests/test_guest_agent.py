"""The guest agent's progress reporting, run as shipped.

`guest_run_agent.ps1` had no tests, and every bug found in it cost a
45-minute run. These exercise the functions added on 23 Sep, after two malware
runs sat in the detonation for two hours and brought home nothing but
`ringforge-ready`: `Send-Progress`, `Write-Heartbeat` and `Invoke-Watched`.

The agent cannot be dot-sourced -- it would run -- so each test parses the
real file with PowerShell's own parser, defines every function it contains,
and then calls them. What is tested is the shipped definition, not a copy.

Windows PowerShell 5.1 specifically, because that is what the guest runs and
both traps pinned here are 5.1 behaviour. Skipped where it is absent.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "scripts" / "guest_run_agent.ps1"
POWERSHELL = shutil.which("powershell.exe") if os.name == "nt" else None

# Lifts every function out of the agent by AST. A parse error fails loudly
# rather than leaving the test to call a function that was never defined.
PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{agent}', [ref]$null, [ref]$errs)
if ($errs) {{ throw "agent does not parse: $($errs[0].Message)" }}
$defs = $ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }}, $true)
foreach ($f in $defs) {{ . ([scriptblock]::Create($f.Extent.Text)) }}
$T = '{tmp}'
"""

# **Without PSModulePath, so 5.1 builds its own, as on the guest.** A
# PowerShell 7 parent puts its own `Microsoft.PowerShell.Utility` first on the
# path, a child inherits it through python, and 5.1 then loads that one, which
# it cannot use. `Get-FileHash` is a function of 5.1's own copy, so it is never
# defined: CommandNotFound on GitHub's runner, whose steps run under `pwsh`, and
# in the agent's `try` an empty sha256 for every pruned file.
CHILD_ENV = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}


def max_path_enforced() -> bool:
    """Whether this host still holds unprefixed paths to 260 characters.

    `LongPathsEnabled=1` lifts it, and GitHub's runner sets it: there a plain
    `Copy-Item -Recurse` copies the deep tree, so a control that expects it to
    fail shows nothing. The bench reads 0. Absent or unreadable is the default.
    """
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
            value, _ = winreg.QueryValueEx(key, "LongPathsEnabled")
    except OSError:
        return True
    return not value


@unittest.skipUnless(POWERSHELL, "needs Windows PowerShell")
class GuestAgentTests(unittest.TestCase):

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rf-agent-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def ps(self, body: str, timeout: int = 60) -> str:
        script = PRELUDE.format(agent=str(AGENT).replace("'", "''"),
                                tmp=str(self.tmp).replace("'", "''")) + body
        path = self.tmp / "t.ps1"
        path.write_text(script, encoding="utf-8-sig")
        done = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
             "Bypass", "-File", str(path)],
            capture_output=True, text=True, timeout=timeout, env=CHILD_ENV)
        self.assertEqual(done.returncode, 0,
                         f"stdout:\n{done.stdout}\nstderr:\n{done.stderr}")
        return done.stdout

    # --- Invoke-Watched --------------------------------------------------

    def test_exit_code_survives_the_passthru_trap(self) -> None:
        """The reason `.Handle` is read. Without it 5.1 returns an empty
        ExitCode, and an empty code is not 4, so a containment refusal would
        be carried on past."""
        out = self.ps(r"""
$code = Invoke-Watched -FilePath cmd.exe -ArgumentList @('/c', 'exit', '4') `
  -StdOut "$T\o.txt" -StdErr "$T\e.txt" -HeartbeatSeconds 1
"code=[$code]"
""")
        self.assertIn("code=[4]", out)

    def test_ticks_while_running_and_once_after(self) -> None:
        out = self.ps(r"""
$script:ticks = @()
$code = Invoke-Watched -FilePath powershell.exe `
  -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep', '-Seconds', '3;', 'exit', '3') `
  -StdOut "$T\o.txt" -StdErr "$T\e.txt" -HeartbeatSeconds 1 `
  -OnTick { param($p) $script:ticks += $p.HasExited }
"code=[$code]"
"running_ticks=$(@($script:ticks | Where-Object { -not $_ }).Count)"
"last=$($script:ticks[-1])"
""")
        self.assertIn("code=[3]", out)
        running = int(out.split("running_ticks=")[1].split()[0])
        self.assertGreaterEqual(running, 2)
        # The closing tick sees the exit, so the last heartbeat says so.
        self.assertIn("last=True", out)

    def test_a_failing_or_chatty_tick_changes_nothing(self) -> None:
        """A heartbeat that throws, or writes output, must not fail the run
        or leak into the returned exit code."""
        out = self.ps(r"""
$code = Invoke-Watched -FilePath powershell.exe `
  -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep', '-Seconds', '2;', 'exit', '0') `
  -StdOut "$T\o.txt" -StdErr "$T\e.txt" -HeartbeatSeconds 1 `
  -OnTick { 'noise'; throw 'tick failed' }
"code=[$code] type=$($code.GetType().Name)"
""")
        self.assertIn("code=[0] type=Int32", out)

    def test_returns_when_its_process_exits_not_when_its_children_do(self) -> None:
        """The likely cause of mal-112's two-hour timeouts. `Start-Process
        -Wait` waits for descendants too, so resident malware -- a descendant
        of the orchestrator -- held the old agent until the host gave up.

        The parent here exits at once and leaves a child that lives ~15s.
        The control proves the child really outlives it, so a pass cannot
        come from a child that happened to die early.

        **The control can lose a race on a fast machine** (CI, 1-2 Dec): 5.1's
        `Start-Process -Wait` throws "Cannot process request because the
        process has exited" when the parent is gone before it opens it. That
        is the control failing to measure, not the agent failing, so it is
        tried five times and reported as a skip if every try loses."""
        out = self.ps(r"""
$childArgs = @('/c', 'start', '""', '/b', 'ping', '-n', '16', '127.0.0.1', '>nul')
$t = [Diagnostics.Stopwatch]::StartNew()
$code = Invoke-Watched -FilePath cmd.exe -ArgumentList $childArgs `
  -StdOut "$T\o.txt" -StdErr "$T\e.txt" -HeartbeatSeconds 1
"watched=$([int]$t.Elapsed.TotalSeconds) code=[$code]"
$control = 'raced'
for ($i = 0; $i -lt 5 -and $control -eq 'raced'; $i++) {
  $t = [Diagnostics.Stopwatch]::StartNew()
  try {
    $null = Start-Process -FilePath cmd.exe -ArgumentList $childArgs -NoNewWindow -Wait `
      -RedirectStandardOutput "$T\o2.txt" -RedirectStandardError "$T\e2.txt" -ErrorAction Stop
    $control = [int]$t.Elapsed.TotalSeconds
  } catch {
    if ($_.Exception.Message -notlike '*has exited*') { throw }
  }
}
"control=$control"
""", timeout=180)
        watched = int(out.split("watched=")[1].split()[0])
        self.assertIn("code=[0]", out)
        self.assertLessEqual(watched, 3, out)
        control = out.split("control=")[1].split()[0]
        if control == "raced":
            self.skipTest("Start-Process -Wait lost the race to a parent that exits at "
                          "once, five times; the control could not be measured")
        self.assertGreaterEqual(int(control), 12, out)

    def test_ontick_sees_the_callers_variables(self) -> None:
        """The agent's tick reads `$work`, `$localRoot` and friends from the
        script scope. Proves that resolves through `Invoke-Watched`."""
        out = self.ps(r"""
$work = 'from-the-caller'
$script:seen = ''
$null = Invoke-Watched -FilePath cmd.exe -ArgumentList @('/c', 'exit', '0') `
  -StdOut "$T\o.txt" -StdErr "$T\e.txt" -HeartbeatSeconds 1 `
  -OnTick { $script:seen = $work }
"seen=[$script:seen]"
""")
        self.assertIn("seen=[from-the-caller]", out)

    # --- Send-Progress ---------------------------------------------------

    def test_copies_the_log_and_a_stderr_still_being_written(self) -> None:
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
$local = New-Item -ItemType Directory "$T\local"
Set-Content "$T\agent.log" 'stage one'
# Held open for writing, as the redirect holds it while the child runs.
$w = [IO.File]::Open("$local\detonate.stderr.txt", 'Create', 'Write', 'Read')
$b = [Text.Encoding]::UTF8.GetBytes("Exporting Procmon CSV`n"); $w.Write($b, 0, $b.Length); $w.Flush()
$r = Send-Progress -Work $work -LocalRoot $local -LogFile "$T\agent.log"
$w.Dispose()
"output=[$r]"
"log=[$((Get-Content "$work\agent.log" -Raw).Trim())]"
"stderr=[$((Get-Content "$work\detonate.stderr.txt" -Raw).Trim())]"
""")
        self.assertIn("output=[]", out)
        self.assertIn("log=[stage one]", out)
        self.assertIn("stderr=[Exporting Procmon CSV]", out)

    def test_brings_the_triage_stderr_home_too(self) -> None:
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
$local = New-Item -ItemType Directory "$T\local"
Set-Content "$T\agent.log" 'log'
Set-Content "$local\scan.stderr.txt" 'capa: something'
Send-Progress -Work $work -LocalRoot $local -LogFile "$T\agent.log"
"scan=$(Test-Path "$work\scan.stderr.txt")"
"detonate=$(Test-Path "$work\detonate.stderr.txt")"
""")
        self.assertIn("scan=True", out)
        self.assertIn("detonate=False", out)

    def test_never_throws(self) -> None:
        """No work directory yet, a missing log, an unreachable exchange."""
        out = self.ps(r"""
Send-Progress -Work '' -LocalRoot '' -LogFile ''
Send-Progress -Work "$T\missing\dir" -LocalRoot "$T\nope" -LogFile "$T\no.log"
Send-Progress -Work 'Z:\no\such\share' -LocalRoot '' -LogFile "$T\no.log"
'survived'
""")
        self.assertIn("survived", out)

    # --- Write-Heartbeat -------------------------------------------------

    def test_heartbeat_names_new_processes_and_liveness(self) -> None:
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
$baseline = @(Get-Process | ForEach-Object { $_.Id })
$p = Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep 5') -PassThru -WindowStyle Hidden
$null = $p.Handle
Write-Heartbeat -Work $work -Since (Get-Date).AddSeconds(-90) -Process $p -BaselinePids $baseline
$running = [IO.File]::ReadAllBytes("$work\ringforge-heartbeat")
$p.Kill(); $p.WaitForExit()
Write-Heartbeat -Work $work -Since (Get-Date).AddSeconds(-90) -Process $p -BaselinePids $baseline
$after = Get-Content "$work\ringforge-heartbeat" -Raw
"bom=$($running[0] -eq 0xEF)"
"---running"
[Text.Encoding]::UTF8.GetString($running)
"---after"
$after
"pid=$($p.Id)"
""")
        running = out.split("---running")[1].split("---after")[0]
        after = out.split("---after")[1]
        pid = out.split("pid=")[1].split()[0]
        self.assertIn("bom=False", out)
        self.assertIn(f"detonate  pid {pid} alive True", running)
        self.assertRegex(running, rf"\n\s+{pid} powershell")
        self.assertRegex(running, r"elapsed   9\ds")
        self.assertIn(f"detonate  pid {pid} alive False", after)

    def test_heartbeat_names_its_stage_from_ready_onwards(self) -> None:
        """10 Nov: `bec14eeafcf1` stopped somewhere after `ready` and sent no
        heartbeat, because the first one came with the detonation. The
        `ready` beat has no process yet; the triage beat names its own."""
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
Write-Heartbeat -Work $work -Since (Get-Date) -Process $null -BaselinePids @() -Stage "ready"
"---ready"
Get-Content "$work\ringforge-heartbeat" -Raw
$p = Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep 5') -PassThru -WindowStyle Hidden
$null = $p.Handle
Write-Heartbeat -Work $work -Since (Get-Date) -Process $p -BaselinePids @() -Stage "triage"
"---triage"
Get-Content "$work\ringforge-heartbeat" -Raw
"pid=$($p.Id)"
$p.Kill(); $p.WaitForExit()
""")
        ready = out.split("---ready")[1].split("---triage")[0]
        triage = out.split("---triage")[1]
        pid = out.split("pid=")[1].split()[0]
        self.assertIn("ready     pid - alive -", ready)
        self.assertIn("since the ready stage began", ready)
        self.assertIn(f"triage    pid {pid} alive True", triage)

    def test_heartbeat_never_throws(self) -> None:
        out = self.ps(r"""
Write-Heartbeat -Work '' -Since (Get-Date) -Process $null -BaselinePids @()
Write-Heartbeat -Work "$T\no\such" -Since (Get-Date) -Process $null -BaselinePids @()
Write-Heartbeat -Work 'Z:\no\such\share' -Since (Get-Date) -Process $null -BaselinePids @()
'survived'
""")
        self.assertIn("survived", out)

    def test_heartbeat_is_never_taken_for_a_sample(self) -> None:
        """`Get-DeliveredSample` picks the newest file that is not ours, so a
        heartbeat newer than the sample must still be excluded by name.

        `agent.log` and `detonate.stderr.txt` are NOT excluded, and need not
        be: the agent looks for the sample only before `ready`, which is
        before `Send-Progress` first writes either, and the host clears the
        directory before every run."""
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
Set-Content "$work\abc123.exe" 'MZ'
(Get-Item "$work\abc123.exe").LastWriteTime = (Get-Date).AddMinutes(-5)
Write-Heartbeat -Work $work -Since (Get-Date) -Process $null -BaselinePids @()
"heartbeat=$(Test-Path "$work\ringforge-heartbeat")"
"picked=$((Get-DeliveredSample -Work $work).Name)"
""")
        self.assertIn("heartbeat=True", out)
        self.assertIn("picked=abc123.exe", out)

    def test_the_agents_own_files_are_never_taken_for_a_sample(self) -> None:
        """19 Nov: after a guest restart, a second agent life took
        `scan.stderr.txt` or `detonate.stderr.txt` -- newer than the sample,
        and written by its first life -- as the sample, ten times."""
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
Set-Content "$work\abc123.exe" 'MZ'
(Get-Item "$work\abc123.exe").LastWriteTime = (Get-Date).AddMinutes(-30)
foreach ($n in 'agent.log', 'scan.stderr.txt', 'detonate.stderr.txt', 'ringforge-agent-starts') {
  Set-Content "$work\$n" 'ours'
}
"picked=$((Get-DeliveredSample -Work $work).Name)"
Remove-Item "$work\abc123.exe"
"alone=[$((Get-DeliveredSample -Work $work).Name)]"
""")
        self.assertIn("picked=abc123.exe", out)
        self.assertIn("alone=[]", out)

    # --- Add-AgentStart --------------------------------------------------

    def test_each_agent_life_adds_a_line_and_learns_how_many_came_before(self) -> None:
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
$a = Add-AgentStart -Work $work
$b = Add-AgentStart -Work $work
$bytes = [IO.File]::ReadAllBytes("$work\ringforge-agent-starts")
"first=$a second=$b lines=$(@(Get-Content "$work\ringforge-agent-starts").Count)"
"bom=$($bytes[0] -eq 0xEF)"
"never_throws=$(Add-AgentStart -Work 'Z:\no\such\share')"
""")
        self.assertIn("first=0 second=1 lines=2", out)
        self.assertIn("bom=False", out)
        self.assertIn("never_throws=0", out)

    # --- Copy-CaseTree ---------------------------------------------------

    # --- Save-RestartEvidence --------------------------------------------

    def test_a_restarted_agent_keeps_the_guest_s_record_of_the_restart(self) -> None:
        """11 Dec: three samples voided by early-morning guest restarts on a
        baseline whose receipt says the update restarts were off. The closing
        restore discards the guest's logs, so the restarted agent keeps them.
        Run here against this host's own logs, which is the same API."""
        import json
        out = self.ps(r"""
$work = New-Item -ItemType Directory "$T\work"
$boot = (Get-Date).ToUniversalTime().AddHours(-72).ToString("o")
"2026-12-11T09:42:40Z pid 5416 boot $boot" | Set-Content "$work\ringforge-agent-starts"
"2026-12-11T10:07:16Z pid 5380 boot x" | Add-Content "$work\ringforge-agent-starts"
$path = Save-RestartEvidence -Work $work
"path=$path"
$expect = (Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = ([datetime]::Parse($boot)).ToLocalTime().AddMinutes(-5); Id = 1074 } -ErrorAction SilentlyContinue | Measure-Object).Count
"restarts_in_log=$expect"
"never_throws=[$(Save-RestartEvidence -Work 'Z:\no\such\share')]"
""", timeout=180)
        self.assertIn(f"path={self.tmp / 'work' / 'ringforge-restart-evidence.json'}", out)
        self.assertIn("never_throws=[]", out)
        raw = (self.tmp / "work" / "ringforge-restart-evidence.json").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "a BOM: json.load would refuse it")
        evidence = json.loads(raw)
        self.assertEqual(set(evidence) >= {"since", "events", "tasks_run", "services", "reboot_pending"}, True,
                         sorted(evidence))
        # From the first life's boot, five minutes early, not the last 6 hours.
        since = evidence["since"]
        self.assertRegex(since, r"^\d{4}-\d\d-\d\dT")
        events = evidence["events"]
        events = [events] if isinstance(events, dict) else events
        restarts = int(out.split("restarts_in_log=")[1].split()[0])
        self.assertEqual(len([e for e in events if e["id"] == 1074]), min(restarts, 200))
        for event in events:
            self.assertEqual(set(event), {"time", "id", "provider", "message"})
        self.assertIn(evidence["services"]["wuauserv"].split()[0], ("Auto", "Manual", "Disabled", "?"))
        self.assertEqual(set(evidence["reboot_pending"]), {"component_servicing", "windows_update", "file_renames"})
        tasks = evidence["tasks_run"]
        tasks = [tasks] if isinstance(tasks, dict) else tasks
        self.assertTrue(all(task["last_result"].startswith("0x") for task in tasks))

    def test_the_restarted_agent_writes_the_evidence_before_it_refuses(self) -> None:
        # Order matters: the host stops waiting at the error file.
        source = AGENT.read_text(encoding="utf-8-sig")
        evidence_at = source.index("$kept = Save-RestartEvidence -Work $work")
        refusal_at = source.index('throw ("the agent restarted mid-run')
        self.assertLess(evidence_at, refusal_at)

    def test_the_case_copy_gets_past_max_path(self) -> None:
        """`720kb.ndm` (17 Nov) and HeyboxChat (20 Nov) lost their case copy
        to nested `node_modules` past 260 characters. The control shows
        `Copy-Item -Recurse` still fails on this tree, so a pass is the fix
        and not a short path. It is skipped where long paths are enabled,
        which no plain copy can show; the copy itself is checked anyway."""
        out = self.ps(r"""
$src = "$T\case"
$deep = $src + ('\node_modules\@scope\package-with-a-long-name' * 8)
[void][IO.Directory]::CreateDirectory("\\?\$deep")
[IO.File]::WriteAllText("\\?\$deep\identifier.js", 'deep')
Set-Content "$src\combined_verdict.json" '{}'
"srclen=$(("$deep\identifier.js").Length)"
$control = try { Copy-Item -LiteralPath $src -Destination "$T\ctl" -Recurse -Force -ErrorAction Stop; 'ok' } catch { 'threw' }
"control=$control"
$code = Copy-CaseTree -Source $src -Destination "$T\out\case" -Log "$T\copy.log"
$copied = $deep.Replace("$T\case", "$T\out\case") + '\identifier.js'
"code=$code deep=$([IO.File]::Exists("\\?\$copied")) top=$(Test-Path "$T\out\case\combined_verdict.json")"
""", timeout=120)
        srclen = int(out.split("srclen=")[1].split()[0])
        self.assertGreater(srclen, 300)
        with self.subTest("control: Copy-Item -Recurse fails on this tree"):
            if not max_path_enforced():
                self.skipTest("LongPathsEnabled=1: a plain copy passes here too")
            self.assertIn("control=threw", out)
        self.assertIn("deep=True top=True", out)
        code = int(out.split("code=")[1].split()[0])
        self.assertLess(code, 8)

    def test_a_failed_case_copy_throws_rather_than_passing_as_done(self) -> None:
        out = self.ps(r"""
New-Item -ItemType Directory "$T\case" | Out-Null
Set-Content "$T\case\a.json" '{}'
$r = try { Copy-CaseTree -Source "$T\case" -Destination 'Q:\no\such\drive\case' -Log "$T\copy.log"; 'returned' } catch { "threw: $($_.Exception.Message)" }
"r=$r"
""", timeout=120)
        self.assertIn("r=threw: robocopy exited", out)

    # --- Remove-RawArtifacts ---------------------------------------------

    # The agent's own specs, restated: a test that read them out of the
    # script body would be testing the regex that found them.
    SPECS = r"""
$specs = @(
  @{ filter = '*.dmp';              parent = $null    },
  @{ filter = 'raw.pml';            parent = 'procmon' },
  @{ filter = 'export.csv';         parent = 'procmon' },
  @{ filter = 'parsed_events.json'; parent = 'procmon' }
)
$case = New-Item -ItemType Directory "$T\case"
New-Item -ItemType Directory "$case\memory", "$case\procmon", "$case\other" | Out-Null
Set-Content "$case\memory\a.dmp" ('x' * 1000) -NoNewline
Set-Content "$case\memory\b.dmp" ('y' * 2000) -NoNewline
Set-Content "$case\procmon\raw.pml" ('z' * 500) -NoNewline
Set-Content "$case\other\export.csv" 'kept, wrong parent' -NoNewline
Set-Content "$case\procmon\interesting_events.json" '{}' -NoNewline
"""

    def test_prunes_what_the_specs_name_and_nothing_else(self) -> None:
        out = self.ps(self.SPECS + r"""
$want = (Get-FileHash "$case\memory\a.dmp" -Algorithm SHA256).Hash
$r = Remove-RawArtifacts -CaseHome $case -Specs $specs
"count=$(@($r.pruned).Count) pruned=$($r.prunedBytes) kept=$($r.keptBytes)"
"paths=$((@($r.pruned) | ForEach-Object path | Sort-Object) -join ',')"
"hash_ok=$((@($r.pruned) | Where-Object path -eq 'memory\a.dmp').sha256 -eq $want)"
"left=$((Get-ChildItem $case -Recurse -File | ForEach-Object Name | Sort-Object) -join ',')"
""")
        self.assertIn("count=3 pruned=3500 kept=0", out)
        self.assertIn(r"paths=memory\a.dmp,memory\b.dmp,procmon\raw.pml", out)
        self.assertIn("hash_ok=True", out)
        # The CSV outside `procmon` and the scorer's input both survive.
        self.assertIn("left=export.csv,interesting_events.json", out)

    def test_a_file_still_held_open_is_kept_and_says_so(self) -> None:
        """Procmon's raw.pml when its /Terminate timed out: five benign-wide
        cases once brought home a 2.8 GB file recorded as pruned."""
        out = self.ps(self.SPECS + r"""
$h = [IO.File]::Open("$case\procmon\raw.pml", 'Open', 'Read', 'Read')
$r = Remove-RawArtifacts -CaseHome $case -Specs $specs
$h.Dispose()
$pml = @($r.pruned) | Where-Object path -eq 'procmon\raw.pml'
"pml_removed=$($pml.removed) pruned=$($r.prunedBytes) kept=$($r.keptBytes)"
"pml_there=$(Test-Path "$case\procmon\raw.pml")"
""")
        self.assertIn("pml_removed=False pruned=3000 kept=500", out)
        self.assertIn("pml_there=True", out)

    def test_reports_progress_while_it_works(self) -> None:
        """11 Nov: `f306` pruned 13,416 MB in 25 silent minutes, and the run
        before it overran with no way to tell pruning from the copy."""
        out = self.ps(self.SPECS + r"""
$script:ticks = @()
$r = Remove-RawArtifacts -CaseHome $case -Specs $specs -ProgressSeconds 0 `
  -OnProgress { param($done, $total, $bytes) $script:ticks += "$done/$total/$bytes" }
"ticks=$($script:ticks -join ' ')"
""")
        self.assertIn("ticks=1/3/1000 2/3/3000 3/3/3500", out)

    def test_a_failing_or_chatty_progress_changes_nothing(self) -> None:
        out = self.ps(self.SPECS + r"""
$r = Remove-RawArtifacts -CaseHome $case -Specs $specs -ProgressSeconds 0 `
  -OnProgress { 'noise'; throw 'progress failed' }
"type=$($r.GetType().Name) count=$(@($r.pruned).Count) pruned=$($r.prunedBytes)"
""")
        self.assertIn("type=PSCustomObject count=3 pruned=3500", out)

    def test_the_etw_traces_are_pruned_and_what_they_came_to_is_kept(self) -> None:
        """Step 5, 4 Dec: the kernel and provider traces and the activity
        shadow's CSV are inputs, read in the guest; the shadows' `.etw.json`
        results are what the host compares."""
        out = self.ps(r"""
$specs = @(
  @{ filter = '*.etl';              parent = $null    },
  @{ filter = 'export.etw.csv';     parent = 'procmon' }
)
$case = New-Item -ItemType Directory "$T\case"
New-Item -ItemType Directory "$case\procmon", "$case\sysmon" | Out-Null
Set-Content "$case\procmon\kernel.etl" ('k' * 700) -NoNewline
Set-Content "$case\sysmon\providers.etl" ('p' * 200) -NoNewline
Set-Content "$case\procmon\export.etw.csv" ('c' * 100) -NoNewline
Set-Content "$case\procmon\interesting_events.etw.json" '[]' -NoNewline
Set-Content "$case\sysmon\sysmon_events.etw.json" '[]' -NoNewline
Set-Content "$case\sysmon\sysmon_summary.etw.json" '{}' -NoNewline
$r = Remove-RawArtifacts -CaseHome $case -Specs $specs
"count=$(@($r.pruned).Count) pruned=$($r.prunedBytes)"
"left=$((Get-ChildItem $case -Recurse -File | ForEach-Object Name | Sort-Object) -join ',')"
""")
        self.assertIn("count=3 pruned=1000", out)
        self.assertIn("left=interesting_events.etw.json,sysmon_events.etw.json,sysmon_summary.etw.json", out)

    def test_the_agent_prunes_the_etw_traces(self) -> None:
        """The specs above are the agent's: checked against its text, since a
        prune list the agent does not carry would bring the traces home."""
        from pathlib import Path
        agent = (Path(__file__).resolve().parents[2] / "scripts" / "guest_run_agent.ps1").read_text(encoding="utf-8")
        self.assertIn("@{ filter = '*.etl';              parent = $null    }", agent)
        self.assertIn("@{ filter = 'export.etw.csv';     parent = 'procmon' }", agent)

    def test_nothing_to_prune(self) -> None:
        out = self.ps(r"""
$case = New-Item -ItemType Directory "$T\empty"
$r = Remove-RawArtifacts -CaseHome $case -Specs @(@{ filter = '*.dmp'; parent = $null })
"count=$(@($r.pruned).Count) pruned=$($r.prunedBytes) kept=$($r.keptBytes)"
""")
        self.assertIn("count=0 pruned=0 kept=0", out)


if __name__ == "__main__":
    unittest.main()
