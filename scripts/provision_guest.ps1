<#
.SYNOPSIS
  Brings the guest's clone up to a commit and installs the package into its
  venv, with no network. Runs in the GUEST.

.DESCRIPTION
  Two things the guest needs before it can contribute to a corpus, neither of
  which the host can do for it.

  **The host has no way in, and that is the design.** `guestcontrol` was
  rejected when the transport was chosen -- it needs Guest Additions and puts
  guest credentials on the host -- and the run agent scans what is delivered
  rather than executing it. So there is no remote-execution primitive here by
  construction, and provisioning is a thing somebody types at the console.
  This script exists so that it is one command rather than a session.

  **Why the clone is behind.** The guest is contained: NIC1's cable is off
  from the host, so `git pull` has nowhere to go. The host therefore ships a
  bundle over the exchange, which is an offline `git fetch` in a file.

  **Why the install needs flags.** `pip install -e .` uses build isolation,
  which fetches `setuptools>=68` from PyPI -- measured to fail offline. And
  `--no-build-isolation` is not the fix on its own: since Python 3.12 a venv
  is seeded with pip and *not* setuptools, so the build then fails for the
  opposite reason. Pointing pip at a local wheel directory with `--no-index`
  satisfies build isolation from disk and works whether or not the venv
  happens to have setuptools. `--no-deps` because the runtime dependencies are
  already installed here and resolving them offline would fail.

  **What it fixes.** `analyzer_version()` reads the installed package version
  through `importlib.metadata`. With nothing installed it returns `None`, and
  every verdict this guest produces is half-identified: a commit and no
  version. A corpus entry has to name its analyzer.

  A receipt is written back to the drop directory, so the host can read the
  outcome from the share instead of the operator relaying it. Same direction
  of trust as the run agent: the guest writes, the host reads.

.PARAMETER Drop
  The provisioning directory on the exchange, holding `workbench.bundle` and
  `wheels\`. Defaults to discovery under the share.

.PARAMETER Repo
  The workbench clone in this guest.

.PARAMETER WorkRoot
  The directory the analysis writes cases into, and therefore the one Defender
  is told to leave alone. Must match `$localRoot` in guest_run_agent.ps1.

.PARAMETER SkipDefenderExclusion
  Do not exclude WorkRoot from Defender. The exclusion exists because carved
  PE images did not survive a run -- see the block that applies it -- and
  leaving it off means `process_injection` findings cannot be adjudicated
  afterwards. Recorded in the receipt either way.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\provision_guest.ps1
#>

[CmdletBinding()]
param(
  [string]$Drop = "",
  [string]$Repo = "C:\projects\RingForge_Analyzer\ringforge-workbench",
  [string]$WorkRoot = "C:\ProgramData\RingForge\work",
  [switch]$SkipPull,
  [switch]$SkipInstall,
  [switch]$SkipDefenderExclusion
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Say($m)  { Write-Host "[*] $m" -ForegroundColor Cyan }
function Good($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }

$receipt = [ordered]@{
  when          = (Get-Date).ToUniversalTime().ToString("o")
  identity      = "unknown"
  repo          = $Repo
  commit_before = $null
  commit_after  = $null
  version       = $null
  pulled        = $false
  installed     = $false
  rules_synced  = 0
  #: Empty when it was skipped; the path when it was attempted. A baseline
  #: built without the exclusion has to be identifiable rather than assumed.
  defender_exclusion  = ""
  defender_via_cmdlet = $false
  defender_via_policy = $false
  #: The quiet-guest settings below, each recorded as applied or not.
  display_never_off   = $false
  sleep_never         = $false
  maintenance_off     = $false
  defrag_task_off     = $false
  #: Windows Update policy: no automatic updates, and no automatic restart
  #: while a user is logged on (the autologon user always is).
  wu_no_auto_update   = $false
  wu_no_auto_reboot   = $false
  #: Read before the policy is written: whether this guest already carries
  #: an update waiting for a restart. Diagnostic, not a setting.
  reboot_pending      = $null
  #: The agent's scheduled task, read back after the limit is cleared:
  #: "PT0S" means none. Empty if the task could not be read.
  agent_task_time_limit = ""
  #: From `guest_disable_update_restarts.ps1`, run as SYSTEM: true when
  #: UsoSvc and wuauserv are disabled and locked, and the orchestrator's
  #: tasks are off.
  update_restarts_off   = $false
  update_tasks_disabled = 0
  update_tasks_failed   = @()
  update_services       = $null
  #: Per service: "locked" when a change of its start type, tried as SYSTEM,
  #: was refused; and the descriptor from before, which undoes it.
  update_service_locks  = $null
  #: Whether Secure Boot servicing has a restart waiting. Recorded only.
  secureboot_servicing  = $null
  ok            = $false
  error         = ""
}
try { $receipt.identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }

try {
  # -- find the drop --------------------------------------------------------
  if (-not $Drop) {
    foreach ($root in @("\\VBOXSVR\ringforge")) {
      if (Test-Path -LiteralPath $root) {
        $found = Get-ChildItem -LiteralPath $root -Directory -Filter "provision-*" |
          Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($found) { $Drop = $found.FullName; break }
      }
    }
  }
  if (-not $Drop -or -not (Test-Path -LiteralPath $Drop)) {
    throw ("no provisioning drop found. Pass -Drop, or check that the share " +
           "is mounted -- if \\VBOXSVR is not reachable, Guest Additions are " +
           "not running.")
  }
  Say "drop: $Drop"

  if (-not (Test-Path -LiteralPath $Repo)) { throw "no clone at '$Repo'" }
  Push-Location $Repo
  try {
    $receipt.commit_before = (& git rev-parse HEAD).Trim()
    Say "clone at $($receipt.commit_before.Substring(0,7))"

    # -- carry the clone forward, offline -----------------------------------
    if (-not $SkipPull) {
      $bundle = Join-Path $Drop "workbench.bundle"
      if (-not (Test-Path -LiteralPath $bundle)) { throw "no bundle at '$bundle'" }

      # `verify` names the commit the bundle is built against. A thin bundle
      # applied to a clone that does not have it fails halfway with a less
      # obvious message, so it is checked first.
      & git bundle verify $bundle | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "the bundle does not apply to this clone" }

      & git fetch $bundle "main:refs/remotes/bundle/main"
      if ($LASTEXITCODE -ne 0) { throw "git fetch from the bundle failed" }

      # **`--ff-only`, deliberately.** This clone has carried hand-copied,
      # gitignored files before now, and a merge commit created here would be
      # a commit that exists only inside a VM that gets reverted. If it will
      # not fast-forward, that is a thing to look at rather than to resolve.
      & git merge --ff-only "refs/remotes/bundle/main"
      if ($LASTEXITCODE -ne 0) {
        throw ("the clone will not fast-forward. It has local commits or a " +
               "dirty tree; look before forcing anything.")
      }
      $receipt.pulled = $true
      Good "clone now at $((& git rev-parse HEAD).Trim().Substring(0,7))"
    }
    $receipt.commit_after = (& git rev-parse HEAD).Trim()

    # -- install the package into this guest's venv -------------------------
    $py = Join-Path $Repo ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $py)) {
      Warn "no .venv here; falling back to whatever 'python' resolves to"
      $py = "python"
    }

    if (-not $SkipInstall) {
      $wheels = Join-Path $Drop "wheels"
      if (-not (Test-Path -LiteralPath $wheels)) { throw "no wheels at '$wheels'" }
      Say "installing (offline, from $wheels)"
      & $py -m pip install --no-index --find-links $wheels -e . --no-deps
      if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
      $receipt.installed = $true
    }

    # -- the authored YARA rules, which a pull does not deliver -------------
    #
    # **`tools\yara\rules\` is gitignored, and it is what the guest scans.**
    # The authored rules live in `ringforge\_data\yara\local\` and are
    # tracked; the scanner reads the copies under `tools\yara\rules\local\`.
    # So a fix to a rule arrives by bundle and then never reaches a scan --
    # which this project has already paid for twice. Once when that directory
    # did not exist on the guest at all, and every run scanned 1,542
    # downloaded rules and none of its own; and again on 17 Sep, when a
    # proximity fix to the split-API loader rule would have sat unread.
    #
    # `bootstrap_yara_rules.ps1` does this copy as step 4, but it also
    # downloads the public ruleset, and this guest has no network by design.
    # So just the offline half is done here.
    $ruleSource = Join-Path $Repo "ringforge\_data\yara\local"
    $ruleTarget = Join-Path $Repo "tools\yara\rules\local"
    if (Test-Path -LiteralPath $ruleSource) {
        if (-not (Test-Path -LiteralPath $ruleTarget)) {
            New-Item -ItemType Directory -Force -Path $ruleTarget | Out-Null
        }
        $rules = @(Get-ChildItem -LiteralPath $ruleSource -File -Filter *.yar)
        foreach ($r in $rules) {
            Copy-Item -LiteralPath $r.FullName -Destination $ruleTarget -Force
        }
        Good "synced $($rules.Count) authored YARA rule file(s) into tools\yara\rules\local"
        $receipt.rules_synced = $rules.Count
    } else {
        Warn "no authored rules at $ruleSource"
        $receipt.rules_synced = 0
    }

    # -- keep Defender off the evidence -------------------------------------
    #
    # **Carved images do not survive a run, and pruning was not what took
    # them.** Measured on `Docker-Desktop-Installer` in `benign-102-v2`:
    # `pe_carve` reported `carved: 4, carve_failures: 0` with paths and
    # SHA-256s, the prune specs (`*.dmp`, `raw.pml`, `export.csv`,
    # `parsed_events.json`) match none of them, `pe_carve.py` deletes nothing
    # it writes, and the case came home with `memory\carved\` present and
    # empty -- while every JSON beside it survived. Only the PE-shaped files
    # went. Defender was live through the run: `MsMpEng.exe`,
    # `MpDefenderCoreService.exe` and `MpCmdRun.exe` all appear in that run's
    # own network record.
    #
    # `bootstrap_tools.ps1` already excludes the *tools* directory for the
    # same reason -- "Defender scans the file as it is written" -- and nothing
    # excluded the directory the analysis writes into.
    #
    # **This matters far more on the malicious corpus than the benign one.**
    # There the carved images are real malware code, which is exactly what
    # Defender is best at removing, so the evidence for every
    # `process_injection` finding would be destroyed in the corpus where those
    # findings carry the most weight.
    #
    # Both mechanisms, as `Add-DefenderExclusions` does: the cmdlet applies
    # immediately but talks to a WMI provider a debloated image may not have,
    # and the policy key works where the cmdlet cannot. Never fatal -- a
    # provisioning run that got the clone and the install right should not be
    # failed by an exclusion -- and the outcome goes in the receipt either
    # way, so a baseline built without it is identifiable rather than assumed.
    if (-not $SkipDefenderExclusion) {
      $viaCmdlet = $false
      $viaPolicy = $false
      if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
        try {
          Add-MpPreference -ExclusionPath $WorkRoot -ErrorAction Stop
          $viaCmdlet = $true
        } catch {
          Warn "Add-MpPreference failed: $($_.Exception.Message)"
        }
      }
      try {
        # The value name is the path; Defender ignores the data.
        $key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths"
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -Path $key -Name $WorkRoot -Value 0 `
                         -PropertyType DWord -Force | Out-Null
        $viaPolicy = $true
      } catch {
        Warn "could not write the exclusion policy: $($_.Exception.Message)"
      }

      $receipt.defender_exclusion = $WorkRoot
      $receipt.defender_via_cmdlet = $viaCmdlet
      $receipt.defender_via_policy = $viaPolicy
      if ($viaCmdlet -or $viaPolicy) {
        Good "Defender exclusion for $WorkRoot (cmdlet=$viaCmdlet policy=$viaPolicy)"
        if (-not $viaCmdlet) {
          Warn "policy-only exclusions can need a reboot before Defender honours them"
        }
      } else {
        Warn "no Defender exclusion could be applied; carved images may not survive"
      }
      Warn "an exclusion reduces protection, and is appropriate only inside this disposable guest"
    } else {
      $receipt.defender_exclusion = ""
      Say "skipped the Defender exclusion, as asked"
    }

    # -- keep the screen on and Windows housekeeping out of the run ---------
    #
    # **The display.** The host screenshots the guest when a run times out
    # or never signals ready (`runcontrol.loop._screenshot`). Its first use,
    # on `f306` (11 Nov), showed a frame two hours stale: the guest's taskbar
    # clock read 18:56 local at a 01:50Z screenshot. Windows had powered the
    # display off about ten minutes after boot, and VirtualBox kept the last
    # frame. AC and DC both, because what a VM reports is not worth guessing.
    #
    # **Automatic Maintenance and the scheduled defrag.** `f306`'s r2 ran
    # with TiWorker, TrustedInstaller, Defrag and VSSVC in its last
    # heartbeat. Every disk-heavy stage was several times slower than on r3,
    # which had none of them: memory YARA took 2,492 s against 312 s.
    # Maintenance runs when the machine is idle, and a detonating guest has no
    # user input. Every boot restores a snapshot whose last maintenance is
    # long past its deadline, so every run is a candidate. The disk is on USB.
    #
    # Each setting is best effort and recorded, like the Defender exclusion:
    # a provisioning run that got the clone right is not failed for these.
    # A field reads true only if both its AC and DC halves took.
    $receipt.display_never_off = $true
    $receipt.sleep_never = $true
    foreach ($pc in @(
        @{ key = "display_never_off"; setting = "monitor-timeout-ac" },
        @{ key = "display_never_off"; setting = "monitor-timeout-dc" },
        @{ key = "sleep_never";       setting = "standby-timeout-ac" },
        @{ key = "sleep_never";       setting = "standby-timeout-dc" })) {
      try {
        & powercfg.exe /change $pc.setting 0 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "exit $LASTEXITCODE" }
      } catch {
        $receipt[$pc.key] = $false
        Warn "powercfg /change $($pc.setting) 0 failed: $($_.Exception.Message)"
      }
    }

    try {
      $mkey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance"
      if (-not (Test-Path -LiteralPath $mkey)) { New-Item -Path $mkey -Force | Out-Null }
      New-ItemProperty -Path $mkey -Name "MaintenanceDisabled" -Value 1 `
                       -PropertyType DWord -Force | Out-Null
      $receipt.maintenance_off =
        ((Get-ItemProperty -LiteralPath $mkey -Name "MaintenanceDisabled").MaintenanceDisabled -eq 1)
    } catch {
      Warn "could not turn Automatic Maintenance off: $($_.Exception.Message)"
    }

    try {
      $t = Disable-ScheduledTask -TaskPath "\Microsoft\Windows\Defrag\" `
                                 -TaskName "ScheduledDefrag" -ErrorAction Stop
      $receipt.defrag_task_off = ("$($t.State)" -eq "Disabled")
    } catch {
      Warn "could not disable the scheduled defrag: $($_.Exception.Message)"
    }
    # **Windows Update restarts.** Between 13 and 19 Nov the guest restarted
    # itself mid-run on ten held-out samples, every time between about 04:20
    # and 05:50 local and about 25 minutes after boot (`GIM: HyperV: Reset
    # initiated through MSR` in VBox.log, no bugcheck): the guest OS asked
    # for it, at a time of day, which is what a scheduled update restart
    # looks like. Automatic Maintenance was already off, so it is not that.
    # Each restart cost a run -- and, before the agent refused restarted
    # runs, produced a bogus one (HANDOFF, *Pick up here -- 19 Nov*; the
    # file stays ASCII, because Windows PowerShell 5.1 reads a BOM-less
    # script as ANSI).
    #
    # The two documented policy values, under the policy key so a settings
    # page cannot quietly undo them. The guest has no network during a run,
    # so nothing new arrives; what this stops is an update already staged
    # in the baseline restarting the machine on its own schedule.
    # `reboot_pending` is read first, so the receipt says whether there was
    # one to stop.
    try {
      $pending = (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") -or
                 (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
      $receipt.reboot_pending = [bool]$pending
    } catch { }
    try {
      $wkey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
      if (-not (Test-Path -LiteralPath $wkey)) { New-Item -Path $wkey -Force | Out-Null }
      New-ItemProperty -Path $wkey -Name "NoAutoUpdate" -Value 1 -PropertyType DWord -Force | Out-Null
      New-ItemProperty -Path $wkey -Name "NoAutoRebootWithLoggedOnUsers" -Value 1 -PropertyType DWord -Force | Out-Null
      $read = Get-ItemProperty -LiteralPath $wkey
      $receipt.wu_no_auto_update = ($read.NoAutoUpdate -eq 1)
      $receipt.wu_no_auto_reboot = ($read.NoAutoRebootWithLoggedOnUsers -eq 1)
    } catch {
      Warn "could not set the Windows Update policy: $($_.Exception.Message)"
    }

    # **The policy alone did not hold.** Booted with its clock at 04:05, a
    # baseline carrying it ran the orchestrator's `Start Oobe Expedite Work`
    # and `Schedule Work` and was restarted by MoUsoCoreWorker at 04:42 --
    # the expedited-update path does not read those values. So the tasks
    # and services themselves are disabled, as SYSTEM, by a script that
    # refuses to run outside a VirtualBox guest.
    try {
      $updScript = Join-Path $Repo "scripts\guest_disable_update_restarts.ps1"
      $updJson = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $updScript
      if ($LASTEXITCODE -ne 0) { throw "exit $LASTEXITCODE" }
      $upd = ($updJson -join "`n") | ConvertFrom-Json
      $receipt.update_tasks_disabled = @($upd.tasks_disabled).Count
      $receipt.update_tasks_failed = @($upd.tasks_failed)
      $receipt.update_services = $upd.services
      $receipt.update_service_locks = $upd.service_locks
      $receipt.secureboot_servicing = $upd.secureboot
      $receipt.update_restarts_off = [bool]$upd.ok
    } catch {
      Warn "could not disable the update tasks and services: $($_.Exception.Message)"
    }

    # **The agent task's own time limit, cleared.** `install_guest_agent.ps1`
    # registered it with a 4 h ExecutionTimeLimit until 21 Nov, and Task
    # Scheduler kills the agent when it expires -- three held-out runs died
    # at 3 h 59 min of agent life and read as a shared-folder stall (HANDOFF,
    # *Pick up here -- 21 Nov evening*). Fixed there for new registrations;
    # done here too so a drop fixes a guest without a console step. Only
    # the settings change: the action, and with it -NoSelfUpdate, is kept.
    try {
      $agentTask = Get-ScheduledTask -TaskName "RingForgeRunAgent" -ErrorAction Stop
      $agentTask.Settings.ExecutionTimeLimit = "PT0S"
      Set-ScheduledTask -InputObject $agentTask -ErrorAction Stop | Out-Null
      $receipt.agent_task_time_limit =
        "$((Get-ScheduledTask -TaskName 'RingForgeRunAgent').Settings.ExecutionTimeLimit)"
    } catch {
      Warn "could not clear the agent task's time limit: $($_.Exception.Message)"
    }

    Good ("quiet guest: display_never_off={0} sleep_never={1} maintenance_off={2} defrag_task_off={3} wu_no_auto_update={4} wu_no_auto_reboot={5} reboot_pending={6}" -f `
      $receipt.display_never_off, $receipt.sleep_never, $receipt.maintenance_off, $receipt.defrag_task_off,
      $receipt.wu_no_auto_update, $receipt.wu_no_auto_reboot, $receipt.reboot_pending)

    # -- prove it took ------------------------------------------------------
    # Read back through the same function the verdict envelope uses, rather
    # than through pip: what matters is what `analyzer_version()` answers, and
    # a successful install that the code cannot see is the failure worth
    # catching here.
    $probe = @'
import json
from verdict.provenance import analyzer_version, git_commit
print(json.dumps({"version": analyzer_version(), "commit": git_commit()}))
'@
    $out = $probe | & $py -
    if ($LASTEXITCODE -ne 0) { throw "could not import verdict.provenance" }
    $parsed = $out | ConvertFrom-Json
    $receipt.version = $parsed.version
    $receipt.commit_after = $parsed.commit

    if (-not $parsed.version) {
      throw ("analyzer_version() is still null. The install did not reach " +
             "the interpreter the analysis runs under.")
    }

    Good "version: $($parsed.version)"
    Good "commit : $($parsed.commit)"
    $receipt.ok = $true
  }
  finally { Pop-Location }
}
catch {
  $receipt.error = $_.Exception.Message
  Write-Host "[x] $($receipt.error)" -ForegroundColor Red
}

# The receipt goes back whatever happened -- a failure the host cannot see is
# the thing the agent's guest-local log was added to stop happening again.
try {
  if ($Drop -and (Test-Path -LiteralPath $Drop)) {
    $path = Join-Path $Drop "provision-receipt.json"
    # UTF-8 with no BOM. `-Encoding utf8` on Windows PowerShell 5.1 emits one,
    # and Python's json.load refuses a file that starts with it -- which is a
    # poor property for a receipt whose whole job is to be read back on the
    # host. Same fix as Write-Utf8NoBom in guest_run_agent.ps1; inlined here
    # because this script has one such write rather than three.
    [System.IO.File]::WriteAllText(
      $path, ($receipt | ConvertTo-Json -Depth 4),
      (New-Object System.Text.UTF8Encoding($false)))
    Say "receipt: $path"
  }
} catch { Warn "could not write the receipt: $($_.Exception.Message)" }

if ($receipt.ok) { exit 0 } else { exit 1 }
