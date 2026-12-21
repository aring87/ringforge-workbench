<#
.SYNOPSIS
  Stops Windows Update from restarting the GUEST mid-run: disables the
  Update Orchestrator's scheduled tasks and the update services. Runs in the
  GUEST, elevated; does the work as SYSTEM. Refuses anywhere else.

.DESCRIPTION
  **Why the policy was not enough.** Between 13 and 19 Nov the analysis guest
  restarted itself on ten held-out runs, always between about 04:20 and 05:50
  local. On 21 Nov the guest's own event 1074 named the process:
  `C:\WINDOWS\uus\AMD64\MoUsoCoreWorker.exe`, "Operating System: Service
  pack (Planned)". `provision_guest.ps1` then set the classic policy values
  (`NoAutoUpdate`, `NoAutoRebootWithLoggedOnUsers`), and the baseline that
  carried them restarted anyway: booted with its clock at 04:05, it ran
  `Schedule Scan` (04:10), `Start Oobe Expedite Work` (04:20), `Schedule
  Work` (04:28) and restarted at 04:42. The OOBE expedite path is the
  expedited-update mechanism, and it does not consult those values.

  So this disables the machinery itself: every task under the Update
  Orchestrator, Windows Update and WaaSMedic task folders, and the services
  behind them (`UsoSvc`, `wuauserv`, `WaaSMedicSvc`, `uhssvc`). The tasks are
  protected from administrators, so the work runs as SYSTEM, through a
  one-shot scheduled task that this script registers, starts, waits for and
  removes.

  **Why disabling them was not enough either (21 Dec).** From about 10 Dec the
  guest restarted in the early morning again, on a baseline whose receipt had
  every service at start=4. Recreated with its clock at 04:05 on 21 Dec, with
  Task Scheduler history and process auditing on (HANDOFF, *Pick up here --
  21 Dec evening*):
  * `Upfc.exe /launchtype boot` ("Updateability From SCM"), which the service
    manager starts at every boot, switched `WaaSMedicSvc`, `wuauserv` and
    `UsoSvc` back on a minute after boot (System 7040). It does that at most
    once per some interval. Every run restores a snapshot taken before the
    interval ran out, so from that date every run's boot does it.
  * Five minutes after boot `\Microsoft\Windows\PI\Secure-Boot-Update` asked
    for a reboot for the Secure Boot certificate rollout
    (`RebootRequested3POROMDB`). The orchestrator took it up as
    `SecureBootKeyRollingUniqueId` and carried it out at 04:58, outside active
    hours, through MoUsoCoreWorker. The restore before each run means that
    update can never finish, so it asks again on every boot.
  * Disabled again and rebooted on the same date, `Upfc` left the services
    off, the Secure Boot task failed for want of the orchestrator, and nothing
    restarted.

  So the services' configuration is now locked as well: a deny entry first in
  each service's own security descriptor refuses "change config" and "start"
  to Everyone, SYSTEM included, which is what `Upfc` needs. The SYSTEM half
  then tries such a change itself and records the refusal, so the receipt
  shows the lock holding rather than only being set. The descriptors from
  before are recorded too; `sc.exe sdset <service> <before>` undoes it. And
  the Secure Boot task is disabled, so nothing asks for the reboot.

  **What the lock holds, and what it cannot (21 Dec, later).** Booted with
  its clock 20 days on, the locked guest did not restart in 115 minutes.
  `Upfc` started the Update Medic. The medic's attempts to reconfigure
  `UsoSvc` and `wuauserv` and to start them were refused (0x80070005), and
  so was `Schedule Scan`; neither service ran, and a second boot 40 days on
  went the same way. But the
  medic then wrote their start types straight into their registry keys
  (`UsoSvc` delayed-automatic, `wuauserv` manual), where the descriptor does
  not reach and no 7040 is logged. A deny entry on those keys was tried and
  does not hold: the medic logged "Retrying after resetting permission ...
  Successfully changed DACL after taking ownership". So this script does not
  touch the keys' permissions. What holds is the start right: in one boot
  nothing can start either service. A second boot from the same disk would
  start `UsoSvc` itself. Every run is one boot from a snapshot, and
  provisioning sets start=4 after the medic's moment at boot, so take a
  baseline only from a provisioning boot or a boot the medic skipped.

  **Only in the analysis guest.** A machine that never updates is wrong
  everywhere except a disposable guest that is restored from a snapshot for
  every run and has no internet during one. The script refuses to run unless
  the machine reports itself as a VirtualBox VM, so it cannot be pointed at a
  host by mistake.

  Each item is attempted and recorded, never assumed; the result is JSON so
  `provision_guest.ps1` can put it in its receipt.

.PARAMETER Result
  Where the SYSTEM half writes its JSON result.

.PARAMETER AsSystem
  Internal: this invocation is the SYSTEM half.
#>
[CmdletBinding()]
param(
  [string]$Result = "C:\ProgramData\RingForge\no-update-restarts.json",
  [switch]$AsSystem
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Add-DenyAce {
  <#
    `$Sddl` with `$Ace` as the first entry of its DACL, so it is checked before
    any allow. Unchanged when the entry is already there, so a second run adds
    nothing. Throws on a descriptor with no DACL rather than write one that
    would replace the service's permissions with a single entry.
  #>
  param([string]$Sddl, [string]$Ace)
  $Sddl = $Sddl.Trim()
  if ($Sddl.Contains($Ace)) { return $Sddl }
  $dacl = [regex]::Match($Sddl, 'D:[A-Z]*')
  if (-not $dacl.Success) { throw "no DACL in '$Sddl'" }
  $at = $dacl.Index + $dacl.Length
  return $Sddl.Substring(0, $at) + $Ace + $Sddl.Substring($at)
}

$model = try { "$((Get-CimInstance Win32_ComputerSystem).Model)" } catch { "" }
if ($model -notmatch "VirtualBox") {
  throw ("refusing: this machine reports model '$model', not a VirtualBox VM. " +
         "This script disables Windows Update and is for the disposable " +
         "analysis guest only.")
}

$taskPaths = @("\Microsoft\Windows\UpdateOrchestrator\",
               "\Microsoft\Windows\WindowsUpdate\",
               "\Microsoft\Windows\WaaSMedic\")
$services = @("UsoSvc", "wuauserv", "WaaSMedicSvc", "uhssvc")
# Tasks outside those folders: the Secure Boot servicing task asks for the
# restart the orchestrator carries out (21 Dec).
$singleTasks = @("\Microsoft\Windows\PI\Secure-Boot-Update")
# Locked against being switched back on. Deny SERVICE_CHANGE_CONFIG (DC) and
# SERVICE_START (RP) to Everyone, which includes SYSTEM; stopping and reading
# stay allowed, so a later provisioning can still stop them.
$lockServices = @("UsoSvc", "wuauserv", "WaaSMedicSvc")
$denyAce = "(D;;DCRP;;;WD)"

if (-not $AsSystem) {
  $dir = Split-Path -Parent $Result
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  Remove-Item -LiteralPath $Result -Force -ErrorAction SilentlyContinue
  $name = "RingForge disable update restarts (one-shot)"
  $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -AsSystem -Result `"$Result`""
  $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
  $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Force | Out-Null
  try {
    Start-ScheduledTask -TaskName $name
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Path -LiteralPath $Result) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 1
  } finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
  }
  if (-not (Test-Path -LiteralPath $Result)) { throw "the SYSTEM half wrote no result within 3 minutes" }
  Get-Content -LiteralPath $Result -Raw
  exit 0
}

# --- the SYSTEM half --------------------------------------------------------
$out = [ordered]@{
  when           = (Get-Date).ToUniversalTime().ToString("o")
  identity       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  tasks_disabled = @()
  tasks_failed   = @()
  tasks_absent   = @()
  services       = [ordered]@{}
  service_locks  = [ordered]@{}
  secureboot     = [ordered]@{}
  ok             = $false
}
try {
  foreach ($path in $taskPaths) {
    foreach ($task in @(Get-ScheduledTask -TaskPath $path -ErrorAction SilentlyContinue)) {
      $full = "$($task.TaskPath)$($task.TaskName)"
      try {
        Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop | Out-Null
        $out.tasks_disabled += $full
      } catch {
        $out.tasks_failed += "${full}: $($_.Exception.Message)"
      }
    }
  }
  foreach ($full in $singleTasks) {
    $cut = $full.LastIndexOf('\') + 1
    $task = Get-ScheduledTask -TaskPath $full.Substring(0, $cut) -TaskName $full.Substring($cut) -ErrorAction SilentlyContinue
    if (-not $task) { $out.tasks_absent += $full; continue }
    try {
      Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop | Out-Null
      $out.tasks_disabled += $full
    } catch {
      $out.tasks_failed += "${full}: $($_.Exception.Message)"
    }
  }
  foreach ($svc in $services) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    if (-not (Test-Path -LiteralPath $key)) { $out.services[$svc] = "absent"; continue }
    try { Stop-Service -Name $svc -Force -ErrorAction Stop } catch { }
    $note = ""
    try { Set-ItemProperty -LiteralPath $key -Name Start -Value 4 -ErrorAction Stop }
    catch { $note = " (could not set: $($_.Exception.Message))" }
    $start = try { (Get-ItemProperty -LiteralPath $key -Name Start).Start } catch { "?" }
    $state = try { "$((Get-Service -Name $svc).Status)" } catch { "?" }
    $out.services[$svc] = "start=$start status=$state$note"
  }
  # The lock, after start=4 is in place.
  foreach ($svc in $lockServices) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    if (-not (Test-Path -LiteralPath $key)) { $out.service_locks[$svc] = [ordered]@{ state = "absent" }; continue }
    $lock = [ordered]@{ state = ""; before = ""; refused_change = $false }
    try {
      $lock.before = ((@(& sc.exe sdshow $svc) | Where-Object { $_ -match '\S' }) -join '').Trim()
      if ($LASTEXITCODE -ne 0) { throw "sc sdshow exit $LASTEXITCODE" }
      $locked = Add-DenyAce -Sddl $lock.before -Ace $denyAce
      if ($locked -ne $lock.before) {
        $said = (@(& sc.exe sdset $svc $locked) -join ' ').Trim()
        if ($LASTEXITCODE -ne 0) { throw "sc sdset exit ${LASTEXITCODE}: $said" }
      }
      $now = ((@(& sc.exe sdshow $svc) | Where-Object { $_ -match '\S' }) -join '').Trim()
      # The proof: a start-type change, as Upfc makes, tried as SYSTEM.
      # `sc config` opens the service for SERVICE_CHANGE_CONFIG whatever the
      # value, so access denied (5) is the lock holding; and the value asked
      # for is the one already set, so a lock that does not hold changes
      # nothing.
      $said = (@(& sc.exe config $svc start= disabled) -join ' ').Trim()
      $code = $LASTEXITCODE
      $lock.refused_change = ($code -eq 5)
      $lock.state = if ($now.Contains($denyAce) -and $lock.refused_change) { "locked" }
                    else { "NOT locked: sdshow '$now'; sc config exit ${code}: $said" }
    } catch {
      $lock.state = "FAILED: $($_.Exception.Message)"
    }
    $out.service_locks[$svc] = $lock
  }
  # Recorded, not changed: whether Secure Boot servicing has a restart waiting.
  $sb = "HKLM:\SYSTEM\CurrentControlSet\Control\Secureboot"
  try { $out.secureboot["AvailableUpdates"] = '0x{0:X}' -f [int](Get-ItemProperty -LiteralPath $sb -Name AvailableUpdates -ErrorAction Stop).AvailableUpdates } catch { }
  try {
    $servicing = Get-Item -LiteralPath "$sb\Servicing" -ErrorAction Stop
    foreach ($n in $servicing.GetValueNames()) {
      if ($n -like "RebootRequested*" -or $n -eq "UEFICA2023Status") { $out.secureboot[$n] = "$($servicing.GetValue($n))" }
    }
  } catch { }
  # The two that run the restart path must be off and locked; WaaSMedicSvc
  # and uhssvc are recorded either way, because their keys can refuse even
  # SYSTEM.
  $out.ok = ($out.services["UsoSvc"] -like "start=4*") -and
            ($out.services["wuauserv"] -like "start=4*") -and
            (@($out.tasks_disabled | Where-Object { $_ -like "\Microsoft\Windows\UpdateOrchestrator\*" }).Count -gt 0) -and
            ($out.service_locks["UsoSvc"].state -eq "locked") -and
            ($out.service_locks["wuauserv"].state -eq "locked")
} catch {
  $out["error"] = $_.Exception.Message
}
[System.IO.File]::WriteAllText($Result, ($out | ConvertTo-Json -Depth 4),
  (New-Object System.Text.UTF8Encoding($false)))
