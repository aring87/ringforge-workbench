<#
.SYNOPSIS
  Watches the exchange for a delivered sample, runs the analysis, and signals
  the host. Runs in the GUEST.

.DESCRIPTION
  The guest half of the run controller. `runcontrol/loop.py` on the host
  restores a snapshot, cuts the cable, drops a sample into
  `<exchange>\current`, and boots this machine. This agent is what makes the
  rest happen, and what tells the host it happened.

  **Two files are the entire protocol**, written here and only ever read by the
  host:

      ringforge-ready   collection is up and a run is starting
      ringforge-done    the run finished and results are written

  Nothing listens on a socket, the host holds no credentials for this machine,
  and it works identically whether the exchange is a shared folder or a mounted
  disk. The host never writes these two; this agent never reads them.

  **Why `ready` is a separate signal from `done`.** Measured 31 Aug: an
  `ONSTART` capture task started 3m51s *after* the sample's own `ONLOGON`
  payload, because Task Scheduler delays and throttles boot-triggered tasks.
  Booted is not started. So the host waits for proof that something is
  watching rather than assuming it because the machine came up, and a run whose
  `ready` never arrives is recorded as a **void run** rather than as a quiet
  sample -- the same distinction the scoring model draws between "we looked and
  found nothing" and "we could not look".

  **`ready` means a run is beginning, not that every collector is present.** A
  bench missing Sysmon still produces a real run with a recorded coverage gap,
  and refusing to start would turn a degraded bench into no bench. What must
  never happen is `ready` without a run, so it is written immediately before
  the analysis is invoked and not a moment earlier.

.PARAMETER Exchange
  The exchange directory as this guest sees it. Defaults to discovery:
  `\\VBOXSVR\ringforge`, then any drive root holding a `current` directory.

.PARAMETER WorkDir
  The subdirectory the controller owns. Must match `runcontrol.loop.RUN_DIR`.

.PARAMETER WaitSeconds
  How long to wait for a sample to appear before giving up. Generous: the host
  delivers before boot, so a sample should already be there, and waiting costs
  nothing when it is.

.PARAMETER Repo
  The workbench clone in this guest. Defaults to the path this bench uses.

.NOTES
  Runs unelevated or elevated. Elevated is wanted: Procmon, Sysmon, packet
  capture and memory dumps all need Administrator, and each reports its own
  absence rather than failing the run.
#>

[CmdletBinding()]
param(
  [string]$Exchange = "",
  [string]$WorkDir = "current",
  [int]$WaitSeconds = 300,
  [string]$Repo = "C:\projects\RingForge_Analyzer\ringforge-workbench",
  [int]$Timeout = 240,
  [switch]$WhatIfOnly,
  # Refuse to apply a provisioning drop from the exchange. Use it for a
  # malicious corpus: the exchange is guest-writable and survives a
  # snapshot restore, so self-update is a persistence-across-revert path
  # until delivery is mounted read-only.
  [switch]$NoSelfUpdate,
  # Keep the raw inputs -- memory dumps, and Procmon's raw.pml, export.csv
  # and parsed_events.json -- in the collected case. Off by default: they
  # are about 2,380 MB of a 2,450 MB case, and a 102-sample corpus would
  # want roughly 250 GB. Use it whenever the run might be worth
  # re-interrogating later: anything malicious, or a sample being worked
  # rather than measured. Asking a NEW question of an old run is what
  # pruning costs.
  [switch]$KeepRawArtifacts,
  # How often, during the detonation, the agent writes `ringforge-heartbeat`
  # and copies its log and the orchestrator's stderr to the exchange. See
  # `Invoke-Watched`.
  [int]$HeartbeatSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# **Declared before anything can fail.** Under StrictMode, referencing an
# unassigned variable throws -- so the error handler's `if ($work)` threw when
# the failure happened before `$work` was set, and the agent died reporting
# nothing at all. A first run produced no signal, no error file and no way to
# tell "the task never fired" from "the task fired and failed immediately".
$work = ""
# **Read the parameter before the line after this one.** PowerShell names are
# case-insensitive, so `$exchange = ""` IS `$Exchange`, and until 21 Nov it
# erased `-Exchange` before discovery ran: the parameter never worked. The
# guest never passed it, which is why nothing noticed.
$configuredExchange = $Exchange
$exchange = ""
# Same reason as the two above, and the error handler now reads it: under
# StrictMode an unassigned variable throws, so a failure before the local
# work directory is chosen would kill the handler instead of being reported.
$localRoot = ""

# **A guest-local log, written before the share is touched.** The exchange is
# the only channel back to the host, so a failure to reach the exchange is
# invisible on the host by construction. This log is on the guest's own disk,
# so it survives that and is readable afterwards even when the share never
# worked.
$LogDir = "C:\ProgramData\RingForge"
$LogFile = Join-Path $LogDir "agent.log"
try { if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null } } catch { }

function Write-Log($msg) {
  $stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  $line = "[$stamp] $msg"
  Write-Host $line
  try { Add-Content -LiteralPath $LogFile -Value $line -Encoding utf8 } catch { }
}

function Write-Utf8NoBom {
  <#
    .SYNOPSIS
      Write text as UTF-8 with no byte-order mark.

    .DESCRIPTION
      Windows PowerShell 5.1's `-Encoding utf8` always emits a BOM, and three
      of this agent's JSON outputs went home carrying one: scan.json,
      combined.json and pruned_artifacts.json. Python's `json.load` refuses a
      BOM outright -- "Unexpected UTF-8 BOM (decode using utf-8-sig)" -- so
      the agent's own analysis outputs were unreadable by the obvious call in
      the language the rest of the analyzer is written in. Measured, not
      supposed: all three failed a strict load on the first two corpus cases,
      and the other 90 JSON files in the same case folder, all written by
      Python, were clean.

      The host already works around this in four places (`verify_run.py`,
      `snapshot_services.py`, `snapshot_tasks.py`, `procmon_parser.py` all
      read `utf-8-sig`), which is evidence the BOM had been met before and
      papered over at each reader rather than fixed at the writer.

      .NET resolves a relative path against the PROCESS working directory,
      not PowerShell's location, and this agent runs inside `Push-Location
      $Repo`. A relative path would therefore land somewhere other than where
      the caller reads, silently. It is refused rather than resolved, because
      guessing which of the two directories was meant is how that trap gets
      re-set.
  #>
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [string]$Text = ""
  )
  if (-not [System.IO.Path]::IsPathRooted($Path)) {
    throw "Write-Utf8NoBom needs an absolute path (.NET resolves relative paths against the process directory, not PowerShell's location): $Path"
  }
  $directory = Split-Path -Parent $Path
  if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
  }
  [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Write-Identity {
  <#
    Who am I and can I see the share. Both are recorded on every run because
    they are the two things that decide whether this agent can work at all,
    and neither is visible from the host.

    **A SYSTEM-context task may not be able to reach the share.** VirtualBox
    shared folders are mounted by VBoxService per interactive session; the
    redirector is not necessarily present in session 0. If that is what is
    happening, the transport and the trigger are coupled: a shared-folder
    exchange needs the agent to run as a logged-on user, and a SYSTEM trigger
    needs a transport SYSTEM can see -- a second virtual disk rather than a
    share.
  #>
  $who = try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { "unknown" }
  Write-Log "identity: $who"
  Write-Log "session : $([System.Diagnostics.Process]::GetCurrentProcess().SessionId)"
  $share = "\\VBOXSVR\ringforge"
  foreach ($probe in @($share, "\\VBOXSVR")) {
    $seen = try { Test-Path -LiteralPath $probe } catch { $false }
    Write-Log "probe   : $probe -> $seen"
  }
  $drives = try { (Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name }) -join "," } catch { "?" }
  Write-Log "drives  : $drives"
}

function Find-Exchange {
  <#
    Discovery rather than a hardcoded drive letter. VirtualBox auto-mount picks
    the first free letter, which is not stable across boots -- a snapshot taken
    when the share landed on E: will find it on F: the day a card reader is
    attached. The UNC path is stable and always present when Guest Additions
    are running, so it is tried first.
  #>
  param([string]$Configured, [string]$WorkDir)

  if ($Configured) {
    if (Test-Path -LiteralPath $Configured) { return $Configured }
    throw "the exchange was given as '$Configured' and does not exist"
  }

  $unc = "\\VBOXSVR\ringforge"
  if (Test-Path -LiteralPath $unc) { return $unc }

  # Fall back to whichever drive root holds the controller's work directory.
  foreach ($d in (Get-PSDrive -PSProvider FileSystem | Sort-Object Name)) {
    $candidate = Join-Path $d.Root $WorkDir
    if (Test-Path -LiteralPath $candidate) { return $d.Root }
  }

  throw ("no exchange found. Tried '$unc' and every filesystem drive root for " +
         "a '$WorkDir' directory. Are Guest Additions running and the share " +
         "attached?")
}

function Invoke-SelfUpdate {
  <#
    Apply the newest provisioning drop on the exchange, if it is newer than
    this clone.

    Runs the script *from the drop* rather than the copy in the clone. The
    clone's copy is by definition the old one, and a provisioning step that
    cannot deliver improvements to itself needs the trip to the console it
    exists to remove.

    The drop directory is named for the commit it carries, so the common case
    -- already up to date -- costs one `git rev-parse` and no work. A name
    that does not parse is treated as "might be newer" and applied, because
    the script itself is idempotent: the fetch and `--ff-only` merge are no-ops
    on a clone that already has the commit.
  #>
  param([string]$Exchange)

  $drop = Get-ChildItem -LiteralPath $Exchange -Directory -Filter "provision-*" `
    -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $drop) { Write-Log "self-update: no provisioning drop on the exchange"; return }

  $script = Join-Path $drop.FullName "provision_guest.ps1"
  if (-not (Test-Path -LiteralPath $script)) {
    Write-Log "self-update: $($drop.Name) carries no provision_guest.ps1"
    return
  }

  $head = ""
  try {
    Push-Location $Repo
    try { $head = (& git rev-parse --short HEAD).Trim() } finally { Pop-Location }
  } catch { }

  $wanted = $drop.Name -replace '^provision-', ''
  if ($head -and $wanted -and $wanted.StartsWith($head)) {
    Write-Log "self-update: already at $head, $($drop.Name) has nothing to add"
    return
  }

  Write-Log "self-update: applying $($drop.Name) over $head"
  & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass `
    -File $script -Drop $drop.FullName -Repo $Repo
  $code = $LASTEXITCODE

  $now = ""
  try {
    Push-Location $Repo
    try { $now = (& git rev-parse --short HEAD).Trim() } finally { Pop-Location }
  } catch { }
  # The commit is logged either way, and the log comes home. Which code a run
  # was analysed by is provenance, not a detail -- the host's manifest records
  # its own half and the two disagreeing has to be visible.
  Write-Log "self-update: exit $code, clone now at $now"
}


function Get-DeliveredSample {
  <#
    The one file that is not ours. `ringforge-*` are signals, anything else
    the host dropped is a run spec, and the names below are what this agent
    writes into the work directory itself; the sample is whatever remains.
    Returned newest-first so a re-delivery wins, though the host clears the
    directory before every run so there should only be one.

    **Our own files are excluded by name, and that is not optional.** Until
    21 Nov only `ringforge-*` and `.json` were, on the reasoning that the
    sample is looked for before anything else is written. That holds for one
    agent life. Ten held-out runs (HANDOFF, 19 Nov) were a guest restart
    mid-run: the second life found `scan.stderr.txt` or `detonate.stderr.txt`
    newer than the sample, analysed it, and signalled done. The main body now
    refuses a restarted run outright; this is the second line.
  #>
  param([string]$Work)

  $ours = @("agent.log", "scan.stderr.txt", "detonate.stderr.txt")
  Get-ChildItem -LiteralPath $Work -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notlike "ringforge-*" -and $_.Extension -ne ".json" -and
                   $ours -notcontains $_.Name } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
}

function Add-AgentStart {
  <#
    Append one line to `ringforge-agent-starts` in the work directory, and
    return how many lines it had before this one.

    The host recreates the work directory for every run, so the file's line
    count is the number of times the agent has started on this delivery, with
    no clock involved. The host reads it (`runcontrol.loop.check_integrity`)
    and voids a run with more than one. Never throws: a failure to count is
    not a reason to lose a run, and returns 0.
  #>
  param([string]$Work)
  $before = 0
  try {
    # Inside the try: `Join-Path` throws on a drive that does not exist.
    $path = Join-Path $Work "ringforge-agent-starts"
    if (Test-Path -LiteralPath $path) {
      $before = @(Get-Content -LiteralPath $path | Where-Object { $_.Trim() }).Count
    }
    $boot = try { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString("o") } catch { "?" }
    $line = "{0} pid {1} boot {2}" -f (Get-Date).ToUniversalTime().ToString("o"), $PID, $boot
    [System.IO.File]::AppendAllText($path, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
  } catch { }
  return $before
}

function Save-RestartEvidence {
  <#
    Write `ringforge-restart-evidence.json` into the work directory: what this
    guest's own records say about the restart that started this second agent
    life. Called just before a restarted agent refuses the run.

    **The restart's cause is otherwise lost.** The host voids the run and
    restores the baseline, which discards the guest's event logs with
    everything else. On 10 and 11 Dec three samples were voided on both
    attempts, every one between 02:51 and 05:59 local, each guest reset about
    25 minutes after its boot -- November's Windows Update signature, on a
    baseline whose receipt says November's fix (`guest_disable_update_restarts.ps1`)
    was applied. Which process asked for the restart, and which task woke it,
    is in here or nowhere.

    Kept, all from the first agent life's boot (5 minutes before it; else the
    last `-Hours`):
    * System events about restarts and shutdowns: 1074 (the process and its
      stated reason), 1076, 6005, 6006, 6008, 41, 109, and Windows Update
      Client 19, 20, 43, 44 (installs);
    * every scheduled task that ran since, with its result and action;
    * the update services' start modes and states;
    * Windows' pending-reboot flags.

    Never throws; bounded to 200 events and 200 tasks. Returns the path
    written, or "".
  #>
  param([string]$Work, [int]$Hours = 6)
  try {
    $since = (Get-Date).AddHours(-$Hours)
    try {
      $first = Get-Content -LiteralPath (Join-Path $Work "ringforge-agent-starts") -TotalCount 1 -ErrorAction Stop
      if ($first -match 'boot (\S+)') {
        $since = ([datetime]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture,
                                    [Globalization.DateTimeStyles]::AdjustToUniversal)).ToLocalTime().AddMinutes(-5)
      }
    } catch { }

    $evidence = [ordered]@{
      written = (Get-Date).ToUniversalTime().ToString("o")
      since   = $since.ToUniversalTime().ToString("o")
    }

    $evidence.events = @(
      try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since;
                                         Id = 1074, 1076, 6005, 6006, 6008, 41, 109, 19, 20, 43, 44 } -ErrorAction Stop |
          Sort-Object TimeCreated | Select-Object -First 200 | ForEach-Object {
            $text = ($_.Message -replace '\s+', ' ').Trim()
            if ($text.Length -gt 600) { $text = $text.Substring(0, 600) }
            [ordered]@{ time = $_.TimeCreated.ToUniversalTime().ToString("o"); id = $_.Id;
                        provider = $_.ProviderName; message = $text }
          }
      } catch { }
    )

    $evidence.tasks_run = @(
      try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
          $task = $_
          $info = try { $task | Get-ScheduledTaskInfo -ErrorAction Stop } catch { $null }
          if ($info -and $info.LastRunTime -and $info.LastRunTime -ge $since) {
            [ordered]@{ task = $task.TaskPath + $task.TaskName; state = [string]$task.State;
                        last_run = $info.LastRunTime.ToUniversalTime().ToString("o");
                        last_result = ('0x{0:X}' -f $info.LastTaskResult);
                        action = (@($task.Actions | ForEach-Object { ("{0} {1}" -f $_.Execute, $_.Arguments).Trim() }) -join ' ; ') }
          }
        } | Select-Object -First 200
      } catch { }
    )

    $services = [ordered]@{}
    foreach ($name in @('UsoSvc', 'wuauserv', 'WaaSMedicSvc', 'uhssvc', 'TrustedInstaller', 'BITS', 'DoSvc')) {
      $services[$name] = try {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
        if ($service) { "{0} {1}" -f $service.StartMode, $service.State } else { "absent" }
      } catch { "?" }
    }
    $evidence.services = $services

    $evidence.reboot_pending = [ordered]@{
      component_servicing = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
      windows_update      = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
      file_renames        = [bool]$(try { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations } catch { $null })
    }

    $path = Join-Path $Work "ringforge-restart-evidence.json"
    Write-Utf8NoBom -Path $path -Text ($evidence | ConvertTo-Json -Depth 5)
    return $path
  } catch {
    return ""
  }
}

function Copy-CaseTree {
  <#
    Copy the finished case to the exchange with robocopy, and throw if any of
    it failed.

    **Replaces `Copy-Item -Recurse`, which cannot pass MAX_PATH.** Two
    held-out installers lost their copy to it: `720kb.ndm` (17 Nov) and
    HeyboxChat (20 Nov), both on nested `node_modules` under `extracted\`
    past 260 characters. The verdict had been written and the copy threw
    part-way, so no `done` and a run timeout. robocopy handles long paths on
    both sides and, unlike `Copy-Item`, carries on past a file it cannot
    copy, so everything else still arrives -- the throw afterwards is so a
    partial copy is never signalled as a finished one.

    `/R:2 /W:5` because robocopy's defaults retry a failed file a million
    times at 30 s each, which would turn one bad file into a hung run.
    `/XJ` because a junction inside a case is not evidence, and the host
    refuses one anyway. Exit codes below 8 are success (1 = files copied).
  #>
  param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Destination,
    [Parameter(Mandatory = $true)][string]$Log
  )
  $null = & robocopy.exe $Source $Destination /E /XJ /R:2 /W:5 /NP /NFL /NDL "/LOG:$Log"
  $code = $LASTEXITCODE
  if ($code -ge 8) {
    $errors = try {
      @(Get-Content -LiteralPath $Log | Where-Object { $_ -match "ERROR " } | Select-Object -First 5) -join " | "
    } catch { "" }
    throw "robocopy exited $code copying the case to the exchange: $errors"
  }
  return $code
}

function Send-Progress {
  <#
    Copy the agent's log, and the orchestrator's stderr if there is one yet,
    to the exchange. Called after every stage and on every heartbeat.

    **Why this exists: two malware runs on 23 Sep ran to the host's limit and
    brought home nothing but `ringforge-ready`.** The log only went home after
    the case copy or inside the `catch`, so a run that hangs -- or whose agent
    is killed -- sent neither, and the next restore erased the guest's copy.
    Two hours each, and not one line saying where they stopped.

    Never throws and never returns output. Progress reporting that can fail a
    run would repeat the pruning mistake: a side job taking a finished
    detonation down with it.
  #>
  param([string]$Work, [string]$LocalRoot, [string]$LogFile)
  if (-not $Work) { return }
  try { Copy-Item -LiteralPath $LogFile -Destination (Join-Path $Work "agent.log") -Force } catch { }
  if ($LocalRoot) {
    foreach ($name in @("scan.stderr.txt", "detonate.stderr.txt")) {
      $stderr = Join-Path $LocalRoot $name
      if (Test-Path -LiteralPath $stderr) {
        try { Copy-Item -LiteralPath $stderr -Destination $Work -Force } catch { }
      }
    }
  }
}

function Write-Heartbeat {
  <#
    Write `ringforge-heartbeat` to the exchange: the time, which stage is
    running and for how long, whether its process is alive, and every process
    that was not running when the stage began.

    **From `ready` onwards, not from the detonation.** Until 10 Nov the first
    heartbeat came with the detonation, and static triage -- ~20 minutes --
    sent nothing: `bec14eeafcf1` timed out on `mal-112b-dll-r2` with
    `signalled ready` as the last line home and no heartbeat, so where it
    stopped could not be told. `-Stage` names the step (`ready`, `triage`,
    `detonate`); the `detonate` line reads as it always has.

    Read it after a timeout. A stale timestamp says the agent died and when;
    `alive False` with a fresh timestamp says the orchestrator exited and the
    agent did not move on; the process list shows what the sample started and
    whether the bench's own tools are still there. The name starts with
    `ringforge-`, so `Get-DeliveredSample` can never mistake it for a sample.
    Never throws.
  #>
  param([string]$Work, [datetime]$Since, $Process, [int[]]$BaselinePids,
        [string]$Stage = "detonate")
  if (-not $Work) { return }
  try {
    $now = Get-Date
    # No process yet (the `ready` beat) reads as `-`, not as alive: `-not
    # $null.HasExited` is $true in PowerShell, and it would say so.
    $alive = if (-not $Process) { "-" } else { try { -not $Process.HasExited } catch { "unknown" } }
    $new = @(Get-Process -ErrorAction SilentlyContinue |
             Where-Object { $BaselinePids -notcontains $_.Id } |
             Sort-Object Id |
             ForEach-Object { "  {0,6} {1}" -f $_.Id, $_.ProcessName })
    $lines = @(
      "utc       $($now.ToUniversalTime().ToString('o'))",
      ("elapsed   {0:N0}s" -f ($now - $Since).TotalSeconds),
      ("{0,-9} pid {1} alive {2}" -f $Stage, $(if ($Process) { try { $Process.Id } catch { '?' } } else { '-' }), $alive),
      "new processes since the $Stage stage began: $($new.Count)"
    ) + ($new | Select-Object -First 200)
    Write-Utf8NoBom -Path (Join-Path $Work "ringforge-heartbeat") -Text (($lines -join "`n") + "`n")
  } catch { }
}

function Invoke-Watched {
  <#
    Start a process, call `$OnTick` every `$HeartbeatSeconds` until it exits
    and once more after, and return its exit code.

    Replaces `Start-Process -Wait`, which blocks with no way to report
    anything, for the one step that has been seen to run for two hours.

    **And `-Wait` must not come back, because it is the likely reason for
    those two hours.** It waits for the process AND EVERYTHING IT STARTED --
    measured 24 Sep: a parent exiting at once and leaving a 15-second child
    held `-Wait` for 16.2s, where waiting on the process returned in 0.1s.
    The sample runs as a descendant of the orchestrator, so malware that
    installs itself and stays resident kept the old agent blocked after the
    analysis had finished, until the host's limit expired and the restore
    erased the finished case. That is exactly what mal-112's Vidar and
    Remcos runs looked like. This waits on the one process, and the heartbeat
    lists whatever the sample left running instead of waiting for it.

    **`.Handle` is read immediately, and removing that line breaks the exit
    code.** On Windows PowerShell 5.1, a `Start-Process -PassThru` object
    whose handle was never opened while the process lived reports an EMPTY
    `ExitCode` -- measured 23 Sep: `cmd /c exit 7` read back as nothing
    without it and as 7 with it. `-Wait` had been hiding that. An empty exit
    code would compare unequal to 4, so a containment refusal would be
    carried on past rather than stopping the sweep.

    `$OnTick` receives the process. Its failures and its output are both
    swallowed, so nothing it does can change what this returns.
  #>
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [string[]]$ArgumentList,
    [Parameter(Mandatory = $true)][string]$StdOut,
    [Parameter(Mandatory = $true)][string]$StdErr,
    [int]$HeartbeatSeconds = 60,
    [scriptblock]$OnTick = { }
  )
  $proc = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -NoNewWindow -PassThru `
    -RedirectStandardOutput $StdOut -RedirectStandardError $StdErr
  $null = $proc.Handle
  $interval = [Math]::Max(1, $HeartbeatSeconds) * 1000
  while (-not $proc.WaitForExit($interval)) {
    try { & $OnTick $proc | Out-Null } catch { }
  }
  $proc.WaitForExit()
  try { & $OnTick $proc | Out-Null } catch { }
  return $proc.ExitCode
}

function Remove-RawArtifacts {
  <#
    Hash and delete the files `$Specs` names under `$CaseHome`, and return
    what happened: `pruned` (one entry per file found), `prunedBytes` (gone)
    and `keptBytes` (meant to go, still there).

    **`$OnProgress` is called every `$ProgressSeconds` while it works, and
    that is why this is a function now.** On `f306` (11 Nov) pruning
    hashed 23 files, 13,416 MB, in 25 minutes and said nothing until the end.
    The run before it overran the host's window somewhere after `combine`,
    and which of pruning or the copy was still running could not be told.
    `$OnProgress` receives the files done, the files found and the bytes
    hashed so far. Its failures and output are swallowed, as `Invoke-Watched`
    does with `$OnTick`.

    **A file is recorded as removed only if it is gone.** A file still held
    open, such as Procmon's raw.pml when its /Terminate timed out, fails both
    the hash and the delete silently. Before this check it was recorded as
    pruned anyway: five benign-wide cases (Oct 2026) brought home a 2.8 GB
    raw.pml that pruned_artifacts.json said had been dropped.

    Throws only on what the caller already catches. The caller keeps every
    file and carries on to the copy, because a failed optimisation must
    not cost a finished run.
  #>
  param(
    [Parameter(Mandatory = $true)][string]$CaseHome,
    [Parameter(Mandatory = $true)][object[]]$Specs,
    [int]$ProgressSeconds = 60,
    [scriptblock]$OnProgress = { }
  )
  $found = @()
  foreach ($spec in $Specs) {
    foreach ($f in @(Get-ChildItem -LiteralPath $CaseHome -Recurse -File `
                       -Filter $spec.filter -ErrorAction SilentlyContinue)) {
      if ($spec.parent -and $f.Directory.Name -ne $spec.parent) { continue }
      $found += $f
    }
  }

  $pruned = @()
  $prunedBytes = 0
  $keptBytes = 0
  $hashedBytes = 0
  $lastTick = Get-Date
  $done = 0
  foreach ($f in $found) {
    $hash = try { (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { "" }
    Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
    $removed = -not (Test-Path -LiteralPath $f.FullName)
    if ($removed) { $prunedBytes += $f.Length } else { $keptBytes += $f.Length }
    $hashedBytes += $f.Length
    $done += 1
    $pruned += [pscustomobject][ordered]@{
      path    = $f.FullName.Substring($CaseHome.Length).TrimStart('\')
      bytes   = $f.Length
      sha256  = $hash
      removed = $removed
    }
    if (((Get-Date) - $lastTick).TotalSeconds -ge $ProgressSeconds) {
      try { & $OnProgress $done $found.Count $hashedBytes | Out-Null } catch { }
      $lastTick = Get-Date
    }
  }

  return [pscustomobject]@{
    pruned      = $pruned
    prunedBytes = $prunedBytes
    keptBytes   = $keptBytes
  }
}

# ---------------------------------------------------------------------------

try {
  Write-Log "=== agent starting ==="
  Write-Identity
  $exchange = Find-Exchange -Configured $configuredExchange -WorkDir $WorkDir
  $work = Join-Path $exchange $WorkDir
  Write-Log "exchange: $exchange"
  Write-Log "work    : $work"

  # **Before the work-directory check, deliberately.** That check throws
  # when the host has not delivered, which is exactly the boot a
  # provisioning drop is applied on. Running the update after it meant a
  # guest could never self-update unless a sample happened to be present,
  # which is the one case the gate below refuses to update on.
  # **Self-update, and only on a boot that is not a run.**
  #
  # Every code fix has needed a trip to the guest console, because there is no
  # remote-execution route in by design. The host already stages everything
  # required -- a bundle, wheels, and the provisioning script itself -- in a
  # `provision-<commit>` directory on the exchange, and the guest can apply it
  # unaided.
  #
  # **It is gated on there being no sample, and that gate is the whole
  # design.** The controller always delivers before it boots, so a sweep boot
  # always has a sample and never updates. Without that, a corpus could have
  # sample 1 and sample 60 analysed by different code with nothing recording
  # the change -- the exact provenance failure the manifest exists to prevent.
  #
  # **Residual risk, stated rather than buried.** The exchange is writable by
  # this guest, which means a sample running with administrator rights could
  # plant its own `provision-*` directory. It would gain nothing *in* the
  # guest, where it already has those rights, and the script runs here rather
  # than on the host -- but the exchange is the one thing that survives a
  # snapshot restore, so this is a persistence-across-revert path that did not
  # exist before. It is reachable only on a later boot that carries no sample,
  # which is a human provisioning boot rather than anything a sweep does.
  # The real fix is the read-only-in delivery the design already calls for,
  # and until that exists **pass -NoSelfUpdate for a malicious corpus.**
  if (-not $NoSelfUpdate) {
    if (Get-DeliveredSample -Work $work) {
      Write-Log "self-update: skipped, a sample is present (this is a run)"
    } else {
      try { Invoke-SelfUpdate -Exchange $exchange } catch {
        # Never fatal. A guest that refuses to analyse because an update
        # failed turns a code problem into lost corpus samples.
        Write-Log "self-update FAILED, continuing on the clone we have: $($_.Exception.Message)"
      }
    }
  }


  if (-not (Test-Path -LiteralPath $work)) {
    throw ("'$work' does not exist. The host creates it before boot, so this " +
           "means the guest booted without a delivery -- which the host will " +
           "record as a void run rather than as a quiet sample.")
  }

  $readyFile = Join-Path $work "ringforge-ready"
  $doneFile = Join-Path $work "ringforge-done"

  # **A restarted agent refuses the run.** `ready` already there means an
  # earlier life of this agent began this run: the host recreates the work
  # directory for every delivery, and only this agent writes `ready`. So the
  # guest restarted after the run started -- ten held-out runs on 13-19 Nov,
  # each a second life that analysed its own log file and signalled done.
  # Whatever the first life had begun is gone with the restart, and the
  # sample may have run already, so a second analysis of the same delivery
  # is not one run of the sample. Fail it; the host voids it and retries.
  # Counted first, so the host sees the restart even if this throw is the
  # last thing that works.
  $earlierLives = Add-AgentStart -Work $work
  if (Test-Path -LiteralPath $readyFile) {
    $was = try { (Get-Content -LiteralPath $readyFile -TotalCount 1) } catch { "?" }
    # The restart's cause, before anything else: the host's closing restore
    # discards the guest's own logs (`Save-RestartEvidence`, 11 Dec).
    $kept = Save-RestartEvidence -Work $work
    Write-Log "restarted mid-run; restart evidence: $(if ($kept) { $kept } else { 'NOT written' })"
    throw ("the agent restarted mid-run: ringforge-ready was already written " +
           "('$was'), and this is agent life $($earlierLives + 1) on this delivery. " +
           "The guest restarted after the run began; refusing to start another " +
           "run on the same delivery.")
  }

  # Wait for the sample. It is normally already there, because the host
  # delivers before it boots this machine.
  $deadline = (Get-Date).AddSeconds($WaitSeconds)
  $sample = $null
  while ((Get-Date) -lt $deadline) {
    $sample = Get-DeliveredSample -Work $work
    if ($sample) { break }
    Start-Sleep -Seconds 2
  }

  if (-not $sample) {
    # No `ready` written. The host times out and records a void run, which is
    # the correct outcome: nothing was observed.
    throw "no sample appeared in '$work' within ${WaitSeconds}s"
  }

  Write-Log "sample  : $($sample.Name) ($($sample.Length) bytes)"

  if (-not (Test-Path -LiteralPath $Repo)) {
    throw ("the workbench is not at '$Repo'. Pass -Repo, or clone it there. " +
           "Note that v1.12.0 moved the authored YARA rules into the package, " +
           "so a stale clone will not find them.")
  }

  # **`ready` goes out here and nowhere earlier.** Everything above can fail
  # without a run having started, and a `ready` with no run behind it would
  # turn a void run into a silent one.
  # The sample's name goes in it: the host checks it against what it
  # delivered (`runcontrol.loop.check_integrity`).
  "collection up at " + (Get-Date).ToUniversalTime().ToString("o") + " for " + $sample.Name |
    Set-Content -LiteralPath $readyFile -Encoding utf8
  Write-Log "signalled ready"
  Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
  # The first heartbeat, before anything can hang. A run that stops after
  # this line now leaves a timestamp saying when; see Write-Heartbeat.
  $readyBaseline = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
  Write-Heartbeat -Work $work -Since (Get-Date) -Process $null -BaselinePids $readyBaseline -Stage "ready"

  if ($WhatIfOnly) {
    Write-Log "WhatIfOnly: not detonating"
    "what-if, nothing detonated" | Set-Content -LiteralPath $doneFile -Encoding utf8
    Write-Log "signalled done"
    exit 0
  }

  # The run itself. Output lands in the work directory so the host collects it
  # from one bounded place rather than from the whole share.
  $caseName = [IO.Path]::GetFileNameWithoutExtension($sample.Name)

  # **The analysis runs on a LOCAL disk, never on the share.** Measured
  # 17 Sep on the first real detonation: with the case directory on
  # `\\VBOXSVR\...`, Procmon started, could not be terminated (rc=1), left
  # its `procmon/` directory completely empty, and took the orchestrator
  # down with it at "Exporting Procmon CSV" -- so no
  # `dynamic_run_summary.json` was written and `combine` reported the
  # dynamic module absent despite 891 MB of real evidence sitting on disk.
  # Procmon's backing file is written by its kernel driver, which does not
  # deal with a network share; procdump, running in user mode, wrote to the
  # same UNC path without complaint, which is why this was not obvious.
  #
  # Working locally also stops ~900 MB being streamed over a shared folder
  # *during* the run, and shrinks the window in which a machine executing
  # malware is writing into a host directory. The finished case is copied
  # to the exchange in one pass at the end, before `done` is signalled.
  $localRoot = "C:\ProgramData\RingForge\work"
  if (Test-Path -LiteralPath $localRoot) {
    Remove-Item -LiteralPath $localRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
  New-Item -ItemType Directory -Force -Path $localRoot | Out-Null
  if (-not (Test-Path -LiteralPath $localRoot)) {
    # Not a fallback to the share. Falling back would silently reproduce the
    # empty-Procmon failure this exists to prevent, and a case with no
    # process telemetry that looks complete is worse than a recorded void.
    throw "could not create the local work directory '$localRoot'"
  }
  Write-Log "local work: $localRoot"
  $env:CASE_ROOT_DIR = $localRoot

  Push-Location $Repo
  try {
    $py = Join-Path $Repo ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $py)) { $py = "python" }

    Write-Log "running static triage"
    # **Watched, with a heartbeat, like the detonation** -- it is ~20 minutes
    # and a hang in it used to leave no trace (see Write-Heartbeat).
    # Redirected straight to scan.json: the CLI forces UTF-8 on a redirected
    # stdout (`_force_utf8_streams`) and Python writes no BOM, which is what
    # the old capture-and-Write-Utf8NoBom existed to guarantee. stderr was
    # lost to a console before; it comes home now as scan.stderr.txt.
    $triageBaseline = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $triageStarted = Get-Date
    $scanExit = Invoke-Watched -FilePath $py `
      -ArgumentList @('-m', 'ringforge.cli', 'scan', $sample.FullName,
                      '--case', $caseName, '--json') `
      -StdOut (Join-Path $localRoot "scan.json") `
      -StdErr (Join-Path $localRoot "scan.stderr.txt") `
      -HeartbeatSeconds $HeartbeatSeconds `
      -OnTick {
        param($p)
        Write-Heartbeat -Work $work -Since $triageStarted -Process $p -BaselinePids $triageBaseline -Stage "triage"
        Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
      }
    if ($scanExit -ne 0) { Write-Log "static triage exited $scanExit" }
    Write-Log "static triage finished"
    Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile

    # **The detonation, which this agent did not do for its first 102
    # samples.** It ran `scan` and `combine` and nothing else, so every swept
    # sample was statically analysed and none was ever executed -- a case
    # folder full of capa and FLOSS output looks like a finished analysis
    # until you read `modules_run`. `scan` never runs anything; `detonate`
    # is the one that does.
    $caseHome = Join-Path $localRoot $caseName
    Write-Log "detonating (this EXECUTES the sample)"

    # **Both streams are captured, and the first failure proved why.** The
    # agent used to pipe stdout to a file and let stderr go to a console
    # nobody would ever see again: the orchestrator threw, `detonate.json`
    # came home empty, and the traceback died with the guest at the next
    # restore. The cause had to be inferred from a status log instead of
    # read. `Start-Process` rather than `2>` because PowerShell 5.1 wraps a
    # native command's stderr in ErrorRecords and sets `$?` to false even on
    # a clean exit, which would make every run look failed.
    $detonateOut = Join-Path $localRoot "detonate.json"
    $detonateErr = Join-Path $localRoot "detonate.stderr.txt"
    #
    # **Watched rather than waited on, with a heartbeat to the exchange.** This
    # is the step two malware runs sat in for two hours on 23 Sep, and a
    # blocking wait could report nothing until it returned -- which it never
    # did. See `Invoke-Watched` and `Write-Heartbeat`.
    $baselinePids = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $detonateStarted = Get-Date
    Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
    $detonateExit = Invoke-Watched -FilePath $py `
      -ArgumentList @('-m', 'ringforge.cli', 'detonate', $sample.FullName,
                      '--case-dir', $caseHome, '--json') `
      -StdOut $detonateOut -StdErr $detonateErr -HeartbeatSeconds $HeartbeatSeconds `
      -OnTick {
        param($p)
        Write-Heartbeat -Work $work -Since $detonateStarted -Process $p -BaselinePids $baselinePids
        Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
      }

    if ($detonateExit -eq 4) {
      # Containment refused the run. Fatal on purpose and it must stay fatal:
      # carrying on would detonate the rest of a sweep on a guest that can
      # reach the network. No `done` is written, so the host records a void
      # run rather than a thin one.
      throw "containment refused the detonation; see detonate.json"
    }
    if ($detonateExit -ne 0) {
      # Anything else is a coverage gap, not a reason to lose the case. The
      # static half is real evidence and `combine` reports the dynamic module
      # as absent, which is the distinction this project exists to keep --
      # "we could not look" is not "we looked and found nothing".
      Write-Log "DETONATION FAILED (exit $detonateExit); continuing so the case comes home with the gap recorded"
      $tail = try { (Get-Content -LiteralPath $detonateErr -Tail 5) -join " | " } catch { "" }
      if ($tail) { Write-Log "detonate stderr tail: $tail" }
    } else {
      Write-Log "detonation finished"
    }
    Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile

    Write-Log "combining"
    $combinedJson = (& $py -m ringforge.cli combine $caseHome --json) -join "`n"
    Write-Utf8NoBom -Path (Join-Path $localRoot "combined.json") -Text $combinedJson
    Write-Log "combine finished"
    Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
  }
  finally {
    Pop-Location
  }

  # **The one pass onto the share, and it happens before `done`.** The host
  # powers the guest off the moment `done` appears and then collects, so a
  # `done` written before this copy finishes would hand it a half-imported
  # case that looks complete. Ordering is the contract here exactly as it is
  # on the host side.
  # **Raw memory dumps are pruned before the copy, and their absence is
  # recorded rather than left to be noticed.** One benign sample brought home
  # 2.45 GB, almost all of it dumps: a 102-sample corpus would want ~250 GB
  # against 258 GB free, so space is the binding constraint on the sweep
  # rather than time.
  #
  # What is discarded is the *input* to the in-guest analysis, not its
  # output. The YARA scan, the PE carve, module integrity and the crash
  # evidence all run here, before this, and their results are small and
  # kept. What is lost is the ability to ask a *new* question of an old run.
  #
  # That is a real cost and this bench has paid it before: `rescan_memory_yara.py`
  # exists because runs had to be re-scanned once the authored rules were
  # found never to have reached the scan directory, and the 17 Sep proximity
  # fix was itself validated by rescanning a previous run's dumps. Pass
  # `-KeepRawArtifacts` whenever the run might be worth re-interrogating --
  # anything malicious, or a sample being worked rather than measured.
  #
  # Deliberately NOT conditional on the band. "Keep the evidence only when
  # the scoring already thinks it matters" throws away exactly the dumps that
  # would disprove a wrong verdict, which is the failure this whole day was
  # spent undoing.
  # **Wrapped, because this cost a finished run.** The first version threw on
  # `Measure-Object -Property` -- the entries were `[ordered]@{}`, which is a
  # dictionary rather than an object and has no properties to measure -- and
  # the exception propagated out of a detonation that had taken 34 minutes and
  # succeeded. No `done`, no case, a `run_timeout` and 0.4 MB collected.
  #
  # Saving disk is an optimisation. An optimisation that can destroy the
  # evidence it was meant to make room for has its priorities backwards, so a
  # failure here keeps the dumps and carries on to the copy.
  # What gets dropped, and why each one is an input rather than a result.
  #
  # Measured on the run that first pruned successfully: dumps were 1,115 MB
  # of a 2,450 MB case, and removing them left 1,273 MB -- because Procmon's
  # own three files were the rest and nobody had looked. `raw.pml` is the
  # native capture, `export.csv` is Procmon's CSV of it, and
  # `parsed_events.json` is this project's JSON of that CSV: the same events
  # in three encodings, 1,265 MB between them, against 0.2 MB for
  # `interesting_events.json`, which is the filtered set the scorer reads.
  #
  # All of them are consumed *during* the run, in the guest, before this
  # point. The only names that appear elsewhere in the codebase are in
  # `findings.py`, and that is an exclusion list -- paths the analyzer writes,
  # so the sample is not credited with them -- not a consumer.
  #
  # The Procmon three are scoped to a `procmon` parent so nothing similarly
  # named elsewhere in a case is caught by a bare filename.
  #
  # The ETW backends' and shadows' raw streams (Step 5, 4 Dec) are inputs in
  # the same sense: the kernel trace (`procmon\kernel.etl`), the provider trace
  # (`sysmon\providers.etl`) and the activity shadow's CSV of the kernel trace
  # (`procmon\export.etw.csv`), all read in the guest before this point. What
  # they came to is kept: `interesting_events.etw.json`, the Sysmon shadow's
  # `*.etw.json`, and the summary's `activity_shadow` and `sysmon_shadow`.
  $pruneSpecs = @(
    @{ filter = '*.dmp';              parent = $null    },
    @{ filter = 'raw.pml';            parent = 'procmon' },
    @{ filter = 'export.csv';         parent = 'procmon' },
    @{ filter = 'parsed_events.json'; parent = 'procmon' },
    @{ filter = '*.etl';              parent = $null    },
    @{ filter = 'export.etw.csv';     parent = 'procmon' }
  )

  $pruned = @()
  $prunedBytes = 0
  $keptBytes = 0
  if (-not $KeepRawArtifacts) {
    # **Logged and beaten before it starts, and every heartbeat while it
    # runs.** See `Remove-RawArtifacts`: 25 silent minutes on `f306`.
    Write-Log "pruning raw artifacts before the copy"
    Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
    $pruneStarted = Get-Date
    $pruneBaseline = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    Write-Heartbeat -Work $work -Since $pruneStarted -Process $null -BaselinePids $pruneBaseline -Stage "prune"
    try {
      $result = Remove-RawArtifacts -CaseHome $caseHome -Specs $pruneSpecs `
        -ProgressSeconds $HeartbeatSeconds -OnProgress {
          param($done, $total, $bytes)
          Write-Log ("  pruning: {0} of {1} file(s), {2:N0} MB hashed" -f $done, $total, ($bytes / 1MB))
          Write-Heartbeat -Work $work -Since $pruneStarted -Process $null -BaselinePids $pruneBaseline -Stage "prune"
          Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
        }
      $pruned = @($result.pruned)
      $prunedBytes = $result.prunedBytes
      $keptBytes = $result.keptBytes
      if ($pruned.Count -gt 0) {
        Write-Log ("pruned {0} raw artifact(s), {1:N0} MB, before the copy, in {2:N0}s" -f `
          @($pruned | Where-Object removed).Count, ($prunedBytes / 1MB),
          ((Get-Date) - $pruneStarted).TotalSeconds)
      }
      if ($keptBytes -gt 0) {
        Write-Log ("could not remove {0} raw artifact(s), {1:N0} MB, still in use -- they travel with the case" -f `
          @($pruned | Where-Object { -not $_.removed }).Count, ($keptBytes / 1MB))
      }
    } catch {
      # Saving disk is an optimisation, and an optimisation that can destroy
      # the evidence it was making room for has its priorities backwards.
      # This threw once and took a finished 34-minute detonation with it.
      Write-Log "PRUNING FAILED, keeping everything and carrying on: $($_.Exception.Message)"
      $pruned = @()
      $prunedBytes = 0
    }
  }

  Write-Log "copying the case to the exchange"
  Send-Progress -Work $work -LocalRoot $localRoot -LogFile $LogFile
  $copyStarted = Get-Date
  # One beat, not a stream: `Copy-Item` blocks. A stale `copy` heartbeat
  # after a timeout says the copy is what hung, which is the question
  # `f306`'s r2 left open.
  $copyBaseline = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
  Write-Heartbeat -Work $work -Since $copyStarted -Process $null -BaselinePids $copyBaseline -Stage "copy"
  # Into `<work>\<case>`, where `Copy-Item -Recurse` used to put it. The
  # robocopy log stays local and goes home only on failure, in the throw.
  $copyCode = Copy-CaseTree -Source $caseHome -Destination (Join-Path $work $caseName) `
    -Log (Join-Path $localRoot "copy.robocopy.log")
  Write-Log ("case copied in {0:N0}s (robocopy {1})" -f ((Get-Date) - $copyStarted).TotalSeconds, $copyCode)

  # Written after the copy, into the copy, so it describes what arrived. A
  # reader who finds memory_yara.json referring to files that are not there
  # gets an answer here rather than a mystery.
  $record = [ordered]@{
    kept        = [bool]$KeepRawArtifacts
    count       = @($pruned | Where-Object removed).Count
    # Accumulated in the loop rather than measured afterwards. Measuring is
    # what threw, and a total is not worth a second chance to lose the run.
    total_bytes = $prunedBytes
    # Meant to be pruned but still in use, so copied home with the case.
    not_removed_bytes = $keptBytes
    why         = ("These are inputs to the in-guest analysis, not its results. " +
                   "Memory dumps were consumed by the YARA scan, the PE carve, " +
                   "module integrity and the crash evidence. Procmon's raw.pml, " +
                   "export.csv and parsed_events.json are the same events in three " +
                   "encodings, all parsed here, and interesting_events.json -- the " +
                   "filtered set the scorer reads -- is kept. Every result is kept. " +
                   "What is no longer possible is asking a NEW question of this " +
                   "run. Use -KeepRawArtifacts to retain them.")
    dumps       = $pruned
  }
  try {
    Write-Utf8NoBom -Path (Join-Path $work "$caseName\pruned_artifacts.json") `
                    -Text ($record | ConvertTo-Json -Depth 4)
  } catch { Write-Log "could not write the pruning record: $($_.Exception.Message)" }
  foreach ($f in @("scan.json", "detonate.json", "detonate.stderr.txt", "combined.json")) {
    $src = Join-Path $localRoot $f
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $work -Force }
  }

  # The agent's own log goes home too. It is written to a local disk so that
  # a failure to *reach* the exchange is still recorded somewhere -- but the
  # next restore discards the guest's disk, so a copy that never leaves is a
  # copy nobody reads. This is what made the first detonation failure take an
  # hour to diagnose instead of a minute.
  try { Copy-Item -LiteralPath $LogFile -Destination (Join-Path $work "agent.log") -Force } catch { }

  "run finished at " + (Get-Date).ToUniversalTime().ToString("o") |
    Set-Content -LiteralPath $doneFile -Encoding utf8
  Write-Log "signalled done"
  exit 0
}
catch {
  # **No `done` on failure.** The host distinguishes a run that overran from one
  # that never started, and writing `done` here would collapse the two -- a
  # failed run would present as a finished one with thin results.
  Write-Log "FAILED: $($_.Exception.Message)"
  try {
    if ($work -ne "" -and (Test-Path -LiteralPath $work)) {
      # **Especially on this path.** A failed run is the one whose log is
      # worth reading, and it is also the one the host's closing restore is
      # about to erase. Best effort: if the exchange is what failed, there is
      # nothing to copy it to, and the guest-local copy is all there is.
      try { Copy-Item -LiteralPath $LogFile -Destination (Join-Path $work "agent.log") -Force } catch { }
      if ($localRoot) {
        foreach ($name in @("scan.stderr.txt", "detonate.stderr.txt", "copy.robocopy.log")) {
          $src = Join-Path $localRoot $name
          if (Test-Path -LiteralPath $src) {
            try { Copy-Item -LiteralPath $src -Destination $work -Force } catch { }
          }
        }
      }
      # **Last, after the logs.** Since 21 Nov the host stops waiting the
      # moment this appears and powers the guest off shortly after, so
      # anything copied after it could be cut off.
      "agent failed: $($_.Exception.Message)" |
        Set-Content -LiteralPath (Join-Path $work "ringforge-agent-error.txt") -Encoding utf8
    }
  } catch { }
  exit 1
}
