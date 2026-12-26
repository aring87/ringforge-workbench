from __future__ import annotations

import csv
import ipaddress
import re
import subprocess
import uuid
import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from verdict import (
    CATEGORY_POINTS,
    MAX_CONTEXT_SCORE,
    STRONG_CATEGORY_BONUS,
    Category,
    band,
)

from dynamic_analysis.bench_profile import bench_profile
from dynamic_analysis.containment import detonation_refusal
from dynamic_analysis.dll_launch import plan_dll_launch
from dynamic_analysis.diff_services import diff_services
from dynamic_analysis.diff_tasks import diff_scheduled_tasks
from dynamic_analysis.dropped_file_triage import (
    apply_installer_scratch,
    collect_dropped_file_candidates,
    enrich_dropped_files,
    started_and_persisted,
    summarize_dropped_files,
)
from dynamic_analysis.fakenet_runner import (
    FakeNetSession,
    fakenet_status,
    parse_fakenet_log,
)
from dynamic_analysis.attack_mapping import map_run, summarize_attack
from dynamic_analysis.crash_evidence import (
    CrashDumpCollector,
    collect_crashes,
    empty_crash_summary,
    summarize_abnormal_termination,
    wer_local_dump_status,
)
from dynamic_analysis.findings import summarize_dynamic_findings
from dynamic_analysis.powershell_logging import (
    collect as collect_scriptblocks,
    empty_summary as empty_powershell_summary,
    powershell_logging_status,
)
from dynamic_analysis.memory_dump import (
    DEFAULT_MAX_PROCESSES,
    DEFAULT_MAX_TOTAL_MB,
    DEFAULT_MAX_WORKING_SET_MB,
    DEFAULT_SPAWN_REDUMP_SECONDS,
    DEFAULT_MEMORY_DUMP_BACKEND,
    MEMORY_DUMP_BACKENDS,
    MemoryDumpSession,
    memory_dump_status,
    successful_dumps,
    reconcile_with_sysmon,
    sample_descendant_pids,
    summarize_memory_dumps,
)
from dynamic_analysis.module_integrity import (
    BUDGET_SECONDS as MODULE_INTEGRITY_BUDGET_SECONDS,
    analyze_dump as analyze_module_integrity,
    assess_dumps as assess_module_dumps,
    summarize_module_integrity,
)
from dynamic_analysis.pe_carve import (
    carve_dumps,
    summarize_pe_carve,
)
from dynamic_analysis.memory_yara import (
    memory_yara_status,
    scan_memory_dumps,
    summarize_memory_yara,
)
from dynamic_analysis.network_capture import (
    CAPTURE_BACKENDS,
    COMMON_PORTS,
    DEFAULT_CAPTURE_BACKEND,
    DEFAULT_PCAP_PARSER,
    PCAP_PARSERS,
    PacketCapture,
    capture_status,
    extract_network_iocs,
    is_baseline_domain,
    is_local_discovery_domain,
    network_isolation_status,
    parse_pcap,
)
from dynamic_analysis.procmon_runner import (
    ProcmonError,
    export_procmon_csv,
    start_procmon_capture,
    terminate_procmon_capture,
)
from dynamic_analysis import etw_activity, etw_sysmon
from dynamic_analysis.etw_session import (
    ACTIVITY_BACKENDS,
    DEFAULT_ACTIVITY_BACKEND,
    DEFAULT_SYSMON_BACKEND,
    SYSMON_BACKENDS,
    EtwSessionError,
    KernelTrace,
    ProviderTrace,
    kernel_trace_status,
)
from dynamic_analysis.procmon_parser import (
    find_interesting_events,
    parse_procmon_csv,
    summarize_interesting_events,
    summarize_procmon_events,
)
from dynamic_analysis.deferred_stage import (
    assess_deferred_stage,
    describe_for_status,
)
from dynamic_analysis.procmon_config import describe_procmon_filter
from dynamic_analysis.run_progress import (
    _check,
    _flag,
    did_not_load,
    exit_code_of,
    exit_code_text,
)
from dynamic_analysis.ntdll_unhooking import (
    collect_ntdll_unhooking,
    empty_ntdll_unhooking,
)
from dynamic_analysis.vm_artifact_reads import (
    collect_vm_artifact_reads,
    correlate_vm_check_with_silence,
    empty_vm_artifact_reads,
    empty_vm_check_correlation,
)
from dynamic_analysis.snapshot_services import (
    snapshot_services,
    snapshot_services_with_status,
)
from dynamic_analysis.snapshot_tasks import (
    snapshot_scheduled_tasks,
    snapshot_scheduled_tasks_with_status,
)
from dynamic_analysis.sysmon_collector import (
    collect as collect_sysmon,
    mark_start as sysmon_mark_start,
    summarize_sysmon_events,
    sysmon_status,
)
from ringforge.resources import app_root
from dynamic_analysis.utils import (
    ANALYZER_TOOL_IMAGE_MARKERS,
    ensure_dir,
    is_windows_response_process,
    file_size,
    md5_file,
    sha1_file,
    sha256_file,
    utc_now_iso,
    write_json,
)
from static_triage_engine.proc import no_window

StatusCallback = Optional[Callable[[str], None]]
CancelEvent = Optional[threading.Event]


class DynamicAnalysisCancelled(Exception):
    """Raised when the analyst cancels a dynamic analysis run."""


class ContainmentError(Exception):
    """Raised when the guest can reach the internet and a run was requested.

    Its own type rather than a generic failure because the caller has to be
    able to tell "we refused to detonate" from "the run broke": one is the
    control working and the other is a bug.
    """


def _cancel_requested(cancel_event: CancelEvent) -> bool:
    return bool(cancel_event is not None and cancel_event.is_set())


def _raise_if_cancelled(cancel_event: CancelEvent) -> None:
    if _cancel_requested(cancel_event):
        raise DynamicAnalysisCancelled("Dynamic analysis cancelled by analyst.")



#: Longest sample-derived component allowed in a case or run directory name.
#:
#: Windows still caps a path at 260 characters unless long paths are enabled,
#: and this name appears twice in every artifact path:
#:
#:   cases\<name>\dynamic_analysis\dynamic_runs\<name>_<timestamp>_<id>\metadata\...
#:
#: MalwareBazaar delivers every sample named as its full SHA-256, so a real
#: sample is 64 characters and the two copies alone consume ~155 before the
#: repo root, the fixed directories, or any filename. The first live sample
#: failed at "The filename or extension is too long" for exactly this reason.
#:
#: 24 keeps a hash prefix long enough to stay recognisable and to remain
#: effectively unique within a case directory, while leaving room for the rest
#: of the path.
_MAX_NAME_COMPONENT = 24


def _slugify(value: str, fallback: str = "dynamic_test") -> str:
    text = (value or "").strip().lower()
    text = re.sub(r"[^a-z0-9._-]+", "_", text)
    text = text.strip("._-")
    if len(text) > _MAX_NAME_COMPONENT:
        text = text[:_MAX_NAME_COMPONENT].rstrip("._-")
    return text or fallback


def _build_run_case_dir(base_case_dir: Path, run_id: str, test_name: str | None = None) -> Path:
    runs_root = base_case_dir / "dynamic_runs"
    ensure_dir(runs_root)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    safe_test = _slugify(test_name or "dynamic_test", fallback="dynamic_test")
    short_id = run_id.split("-")[0]
    run_dir = runs_root / f"{safe_test}_{timestamp}_{short_id}"
    ensure_dir(run_dir)
    return run_dir


def build_case_paths(case_dir: str | Path) -> dict[str, Path]:
    base = Path(case_dir)

    paths = {
        "base": base,
        "metadata": base / "metadata",
        "procmon": base / "procmon",
        "persistence": base / "persistence",
        "files": base / "files",
        "reports": base / "reports",
        "autoruns": base / "autoruns",
        "network": base / "network",
        "sysmon": base / "sysmon",
        "memory": base / "memory",
    }

    for p in paths.values():
        ensure_dir(p)

    return paths


def collect_sample_info(sample_path: str | Path) -> dict[str, Any]:
    sample = Path(sample_path)

    return {
        "sample_path": str(sample),
        "sample_name": sample.name,
        "size": file_size(sample),
        "md5": md5_file(sample),
        "sha1": sha1_file(sample),
        "sha256": sha256_file(sample),
    }

def build_dynamic_launch_command(sample_path: str | Path, run_dir: str | Path | None = None) -> list[str]:
    sample = Path(sample_path)
    suffix = sample.suffix.lower()

    if run_dir is None:
        run_dir = sample.parent

    run_dir = Path(run_dir)

    # Before the extension: a DLL named `.exe` is the sideloading shape, and
    # CreateProcess on it fails with WinError 193. See `dll_launch`.
    dll = plan_dll_launch(sample)
    if dll is not None:
        return list(dll["command"])

    if suffix == ".exe":
        return [str(sample)]

    if suffix == ".msi":
        return [
            "msiexec.exe",
            "/i",
            str(sample),
            "/qn",
            "/norestart",
            "/L*v",
            str(run_dir / "msi_install.log"),
        ]

    if suffix == ".ps1":
        return [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(sample),
        ]

    if suffix in [".bat", ".cmd"]:
        return [
            "cmd.exe",
            "/c",
            str(sample),
        ]

    raise ValueError(f"Unsupported sample type for dynamic execution: {suffix}")

def run_sample(
    sample_path: str | Path,
    timeout_seconds: int,
    minimum_observation_seconds: int = 30,
    post_exit_observation_seconds: int = 120,
    installer_observation_mode: bool = True,
    adaptive_observation: bool = True,
    max_observation_seconds: int = 600,
    observation_extension_seconds: int = 30,
    activity_probe: Optional[Callable[[], bool]] = None,
    cancel_event: CancelEvent = None,
    status_cb: StatusCallback = None,
    on_launch: Optional[Callable[[int], None]] = None,
) -> dict[str, Any]:
    """
    Launch the sample and observe runtime behavior.

    Installer-style behavior:
    - Procmon should not stop just because the initial launcher/bootstrapper exits.
    - The run observes for at least minimum_observation_seconds.
    - If the initial process exits, RingForge keeps observing for
      post_exit_observation_seconds so child installers, msiexec handoffs,
      services, scheduled tasks, and background setup activity can be captured.
    - Analyst cancellation is honored during observation.

    Adaptive window:
    - timeout_seconds is the base window, and on its own it is a guess about
      how long a sample will stay dormant. One AgentTesla binary sat dormant
      for 21, 37, 38, 41, 44 and 83 seconds across six runs of the same file,
      so there is no fixed number that is right twice.
    - When the base window expires while the sample is *still running and has
      not yet been seen to do anything*, the window is extended in
      observation_extension_seconds steps up to max_observation_seconds. That
      is the only case where waiting longer can change the result: a sample
      that has exited, or that has already acted, has given the run what it
      came for.
    - activity_probe reports whether anything has been observed yet. Without
      one, adaptive extension is unavailable and the base window stands --
      recorded as such, because extending blindly would turn every quiet run
      into a ten-minute one.

    Returns the observation record rather than a bare exit code: how long the
    run actually watched, and why it stopped, decides whether a quiet report
    means a quiet sample. ``exit_code`` carries what this used to return.

    on_launch receives the sample's PID immediately after launch. Memory
    dumping needs the PID while the process is alive, and the exit code this
    function returns arrives far too late for that.
    """
    sample = Path(sample_path)

    _raise_if_cancelled(cancel_event)

    start_time = time.monotonic()
    dll_launch = plan_dll_launch(sample)
    launch_cmd = build_dynamic_launch_command(sample)
    # A hosted DLL goes as a string: rundll32 wants the comma outside the
    # quotes, which no list form produces for a path with a space.
    popen_arg: list[str] | str = (dll_launch["command_line"] if dll_launch
                                  else launch_cmd)

    if dll_launch:
        _emit(status_cb,
              f"DLL sample: hosted by {dll_launch['host']}, export "
              f"{dll_launch['export']} ({dll_launch['export_reason']}).")
    _emit(status_cb, f"Launch command: {' '.join(launch_cmd)}")

    proc = subprocess.Popen(popen_arg, creationflags=no_window())

    if on_launch is not None:
        # A failure in a telemetry hook must never take down the detonation.
        try:
            on_launch(proc.pid)
        except Exception as error:
            _emit(status_cb, f"Launch hook warning: {error}")

    exit_code: int | None = None
    process_exit_time: float | None = None
    last_notice_second = -1

    can_extend = bool(adaptive_observation and activity_probe is not None)
    window_seconds = int(timeout_seconds)
    extensions = 0
    activity_seen = False

    def _observed_activity() -> bool:
        """Whether the sample has been seen to act. Sticky, and never raises.

        A probe that throws must not end the observation early, and must not
        be read as activity either -- the last known answer stands.
        """
        nonlocal activity_seen
        if activity_seen or activity_probe is None:
            return activity_seen
        try:
            activity_seen = bool(activity_probe())
        except Exception as error:
            _emit(status_cb, f"Activity probe warning: {error}")
        return activity_seen

    def _result(ended_because: str, elapsed: float) -> dict[str, Any]:
        # Asked here, not only on the extension path. A Formbook run ended
        # through post-exit observation without the window ever expiring, so
        # the probe was never consulted and the record said
        # activity_observed: false -- for a sample that had spawned four
        # processes. "Never asked" and "nothing happened" must not look alike.
        _observed_activity()
        return {
            "exit_code": -1 if exit_code is None else int(exit_code),
            # **This is the root, and only the root.** `proc` is the process the
            # harness launched -- for a `.ps1` sample that is `powershell.exe`,
            # which exits once it has injected and leaves the payload running.
            # `0bw` read this as the sample being finished for four runs while
            # `SecurityHealthHost.exe` went on clipping for at least an hour
            # afterwards. What survives teardown is in the memory session's
            # `descendants_alive_at_end`; this field cannot answer that and is
            # named the way it is for compatibility rather than accuracy.
            "sample_exited": exit_code is not None,
            "root_exited": exit_code is not None,
            "elapsed_seconds": int(elapsed),
            "base_window_seconds": int(timeout_seconds),
            "window_seconds": window_seconds,
            "max_observation_seconds": int(max_observation_seconds),
            "adaptive_observation": bool(adaptive_observation),
            "adaptive_available": can_extend,
            "extensions": extensions,
            "extended": extensions > 0,
            "activity_observed": activity_seen,
            "ended_because": ended_because,
            # Who the root process is. For a DLL it is the bench's rundll32,
            # and the crash attribution reads this to keep that host from
            # counting as a process a loader chose to hollow.
            "launch": {
                "hosted": bool(dll_launch),
                "command": launch_cmd,
                "root_pid": proc.pid,
                **({k: dll_launch[k] for k in
                    ("host_image", "export", "export_reason", "machine")}
                   if dll_launch else {}),
            },
        }

    while True:
        if _cancel_requested(cancel_event):
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass

            raise DynamicAnalysisCancelled(
                "Dynamic analysis cancelled during sample observation."
            )

        now = time.monotonic()
        elapsed = now - start_time

        current_exit = proc.poll()
        if exit_code is None and current_exit is not None:
            exit_code = int(current_exit)
            process_exit_time = now
            _emit(
                status_cb,
                f"Initial sample process exited with code {exit_code}; continuing observation for installer/background activity.",
            )

        if elapsed >= window_seconds:
            still_running = proc.poll() is None

            # The one case where waiting longer can still change the result.
            if (
                can_extend
                and still_running
                and not _observed_activity()
                and window_seconds < max_observation_seconds
            ):
                window_seconds = min(
                    window_seconds + int(observation_extension_seconds),
                    int(max_observation_seconds),
                )
                extensions += 1
                _emit(
                    status_cb,
                    f"Sample is still running and nothing has been observed yet; "
                    f"extending observation to {window_seconds}s "
                    f"(cap {int(max_observation_seconds)}s).",
                )
            else:
                if still_running:
                    try:
                        proc.terminate()
                    except Exception:
                        pass

                if not still_running or not can_extend:
                    ended_because = "window_elapsed"
                elif _observed_activity():
                    ended_because = "window_elapsed_after_activity"
                else:
                    # Still running, still silent, and out of extensions. This
                    # is the case that produces a clean-looking report for a
                    # sample that had simply not started yet.
                    ended_because = "extension_cap_reached"

                return _result(ended_because, elapsed)

        minimum_elapsed = elapsed >= minimum_observation_seconds

        if not installer_observation_mode:
            if exit_code is not None and minimum_elapsed:
                return _result("sample_exited", elapsed)

        if installer_observation_mode and exit_code is not None and minimum_elapsed:
            post_exit_elapsed = 0
            if process_exit_time is not None:
                post_exit_elapsed = int(now - process_exit_time)

            if post_exit_elapsed >= post_exit_observation_seconds:
                _emit(
                    status_cb,
                    f"Post-exit observation completed after {post_exit_elapsed} seconds.",
                )
                return _result("post_exit_observation_complete", elapsed)

        elapsed_int = int(elapsed)
        if elapsed_int % 30 == 0 and elapsed_int != last_notice_second:
            last_notice_second = elapsed_int
            if exit_code is None:
                _emit(
                    status_cb,
                    f"Observation still running... elapsed={elapsed_int}s window={window_seconds}s",
                )
            else:
                post_exit_elapsed = int(now - process_exit_time) if process_exit_time else 0
                _emit(
                    status_cb,
                    f"Post-exit observation still running... elapsed={elapsed_int}s post_exit={post_exit_elapsed}s/{post_exit_observation_seconds}s window={window_seconds}s",
                )

        time.sleep(1)


#: Wall-clock of the previous `_emit`, so every status line can carry how long
#: the step before it took. Module-level because the passes that need timing are
#: spread across a 900-line teardown and threading a timer through all of them
#: would be a bigger change than the problem deserves.
_LAST_EMIT_AT: float | None = None

#: Below this, the elapsed marker is noise -- most lines are instant and a
#: `+0s` on every one of them makes the slow ones harder to spot, not easier.
_EMIT_TIMING_FLOOR_SECONDS = 2.0


#: Where every status line is also written, so the run's narrative survives the
#: window that displayed it. `None` disables the file and leaves `_emit`
#: screen-only, which is what every caller outside a real run wants.
_STATUS_LOG_PATH: "Path | None" = None


def _reset_emit_clock(log_path: "Path | str | None" = None) -> None:
    """Start a fresh timing sequence, optionally teeing status to a file.

    **Why the file exists.** The Output pane is a Tk text widget and nothing
    ever wrote it to disk, so the one artefact that says *which pass ran when*
    died with the window. That cost three runs: `33fe6c3b` stalled with no
    record of where, `eb3e1273` produced five minutes of silence with no record
    of what it was doing, and `fa23508d` was closed before its timings could be
    read. The summary JSON preserves every *result* and none of the *sequence*.

    Written next to `dynamic_run_summary.json` so exporting the case directory
    keeps it -- the same rule the report and the summary already follow.
    """
    global _LAST_EMIT_AT, _STATUS_LOG_PATH
    _LAST_EMIT_AT = None
    _STATUS_LOG_PATH = Path(log_path) if log_path else None
    if _STATUS_LOG_PATH is None:
        return
    try:
        _STATUS_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        # Truncate: one file per run, and a run that restarts should not append
        # to the previous attempt's timings and read as one continuous sequence.
        with _STATUS_LOG_PATH.open("w", encoding="utf-8") as handle:
            handle.write(f"# status log, {datetime.now(timezone.utc).isoformat()}\n")
    except OSError:
        # A log nobody can write is not worth failing a detonation over, and a
        # silent screen-only run is the behaviour that existed before this.
        _STATUS_LOG_PATH = None


def _write_status_line(message: str, at: float) -> None:
    """Append one line to the status log, if a run configured one.

    Timestamped independently of the pane so the file is readable on its own:
    the `[+Ns]` tag says how long a step took, and the wall-clock says when.
    Never raises -- losing the log must not lose the run.
    """
    if _STATUS_LOG_PATH is None:
        return
    try:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with _STATUS_LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(f"[{stamp}] {message}\n")
    except OSError:
        pass


def _emit(status_cb: StatusCallback, message: str) -> None:
    """A status line, tagged with how long the previous step took.

    **Why the timing is here rather than at each call site.** Run `33fe6c3b`
    spent 24 of 27 minutes somewhere in teardown and the pane could not say
    where: every pass emits one line when it *starts*, so the slow one is
    identified only by being the last line printed, and a pass that is slow is
    indistinguishable from one that is stuck. Run `eb3e1273` then showed the
    first diagnosis of that -- the module-integrity cache -- was wrong, because
    `modules_compared: 380` was a total across five dumps and not a per-dump
    count that would have thrashed a 96-entry cache.
    
    Guessing twice is enough. Timing `_emit` itself makes the pane a per-pass
    profile for every pass at once, including ones nobody has suspected yet,
    and costs one `perf_counter` call per line.

    The elapsed figure belongs to the step *before* this line, not to this one.
    """
    global _LAST_EMIT_AT
    now = time.perf_counter()
    # Tag before the callback check, not inside it. A headless run has no pane
    # and the file is then the only record there is -- tagging only when
    # somebody is watching would leave exactly that case untimed.
    elapsed = None if _LAST_EMIT_AT is None else now - _LAST_EMIT_AT
    if elapsed is not None and elapsed >= _EMIT_TIMING_FLOOR_SECONDS:
        message = f"{message}   [+{elapsed:.0f}s]"
    if status_cb:
        status_cb(message)
    _write_status_line(message, now)
    _LAST_EMIT_AT = now


def _seconds_between(started_at: str, ended_at: str) -> int:
    start_dt = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    end_dt = datetime.fromisoformat(ended_at.replace("Z", "+00:00"))
    duration = int((end_dt - start_dt).total_seconds())
    return max(duration, 0)


def _sum_numeric_values(data: dict[str, Any]) -> int:
    total = 0
    for value in data.values():
        if isinstance(value, (int, float)):
            total += int(value)
    return total


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def recorders_for(procmon_enabled: bool, activity_backend: str, sysmon_enabled: bool,
                  sysmon_backend: str, activity_shadow: str = "", sysmon_shadow: str = "") -> dict[str, bool]:
    """Which recorders a run starts, from its two switches, two backends and
    two shadows.

    The kernel trace serves either ETW backend, or either ETW shadow, and is
    recorded once. Procmon runs only as the activity backend -- decided here,
    by the backend, and never by whether a kernel trace exists, because the
    Sysmon backend can start one beside Procmon, and a Procmon left unstopped
    and unexported would cost the run its activity.

    A shadow is ETW recorded beside Procmon or Sysmon for measuring the switch,
    as `autoruns_shadow_backend` is for Autoruns: the scorer reads only the
    primary. A shadow of the primary itself measures nothing, so it is none.
    """
    shadow_activity = procmon_enabled and activity_backend == "procmon" and activity_shadow == "etw"
    shadow_sysmon = sysmon_enabled and sysmon_backend == "sysmon" and sysmon_shadow == "etw"
    etw_sysmon = (sysmon_enabled and sysmon_backend == "etw") or shadow_sysmon
    return {
        "procmon": procmon_enabled and activity_backend == "procmon",
        "kernel_trace": (procmon_enabled and activity_backend == "etw") or shadow_activity or etw_sysmon,
        "provider_trace": etw_sysmon,
        "sysmon": sysmon_enabled and sysmon_backend == "sysmon",
        "activity_shadow": shadow_activity,
        "sysmon_shadow": shadow_sysmon,
    }


def _shadow_backend(config: dict[str, Any], key: str) -> str:
    """"" or "etw": the only shadow there is, beside the default tools."""
    value = str(config.get(key) or "").lower()
    if value not in ("", "etw"):
        raise ValueError(f"{key} must be '' or 'etw', not {value!r}")
    return value


def measure_activity_shadow(etl_path: Path, csv_path: Path, config_path: str | None, *, sample_pid: int | None,
                            sample_name: str, out_dir: Path, status_cb=None) -> dict[str, Any]:
    """The ETW activity shadow, read the way the run read Procmon's.

    **Measurement only.** The kernel trace is converted through the same
    Procmon config into `export.etw.csv`, and its rows go through the same
    findings, VM-artifact, ntdll and dropped-file passes, each with its own
    lineage. What comes back is compact -- counts, hits and names -- because
    the guest prunes the raw streams before the copy, and the comparison is
    made from these on the host, run by run (`compare_backend_shadows.py`).
    Nothing here feeds the score.
    """
    _emit(status_cb, "Reading the ETW activity shadow...")
    result: dict[str, Any] = {"backend": "etw"}
    try:
        result["conversion"] = etw_activity.etl_to_procmon_csv(etl_path, csv_path, config_path)
        events = parse_procmon_csv(csv_path)
        interesting = find_interesting_events(events)
        write_json(out_dir / "interesting_events.etw.json", interesting)
        findings = summarize_dynamic_findings(events, interesting, sample_pid=sample_pid, sample_name=sample_name)
        resolved = findings.get("descendant_pids")
        pids = set(resolved) if resolved is not None else None
        vm_reads = collect_vm_artifact_reads(events, descendant_pids=pids)
        unhooking = collect_ntdll_unhooking(events, descendant_pids=pids)
        dropped = collect_dropped_file_candidates(events, descendant_pids=pids)
        dropped_files = enrich_dropped_files(dropped)
        dropped_summary = summarize_dropped_files(dropped_files)
        # What the score reads, kept whole beside the primary's, so the host
        # can rescore the run with the shadow swapped in. The dropped files go
        # as the list: the installer-scratch rule is applied to the primary's
        # at the run's end, and the host applies it to these the same way
        # (`runcontrol.rescore.dropped_part`).
        write_json(out_dir / "dynamic_findings.etw.json", findings)
        write_json(out_dir / "dropped_files.etw.json", dropped_files)
        result.update({
            "categories": summarize_procmon_events(events),
            "interesting": summarize_interesting_events(interesting),
            "findings_counts": findings.get("counts", {}),
            "descendant_pids": sorted(pids) if pids is not None else None,
            "vm_artifact_hits": sorted({str(h.get("artifact") or h.get("name") or "")
                                        for h in vm_reads.get("hits", []) or []}),
            "ntdll_unhooking": unhooking.get("counts", {}),
            "dropped_candidates": sorted({Path(str(c.get("path", ""))).name.lower() for c in dropped}),
            "dropped_suspicious": int(dropped_summary.get("suspicious", 0) or 0),
        })
    except Exception as error:      # MemoryError included: a shadow must never cost the run
        result["error"] = f"{type(error).__name__}: {error}"
        _emit(status_cb, f"ETW activity shadow not read: {error}")
    return result


#: The only network shadows: pktmon capturing beside dumpcap, and the other
#: parser reading the primary capture.
CAPTURE_SHADOWS = ("", "pktmon")


def measure_network_shadow(primary_pcap: Path, primary_parser: str, shadow_parser: str,
                           shadow_pcap: Path | None, fakenet_summary: dict[str, Any], out_dir: Path,
                           status_cb=None) -> dict[str, Any]:
    """The network shadows, read the way the run read its capture.

    **Measurement only**, as the ETW shadows are. `shadow_parser` reads the
    primary capture with the other parser; `shadow_pcap` is pktmon's capture
    of the same run, read with the primary parser. Each summary gets its IOCs
    from the same `extract_network_iocs` (with the run's FakeNet log) and is
    kept whole as `network_summary.<parser or pktmon>.json`, so the host can
    rescore the run with it swapped in. Nothing here feeds the score.
    """
    variants = []
    if shadow_parser:
        variants.append(("parser", primary_pcap, shadow_parser, f"network_summary.{shadow_parser}.json"))
    if shadow_pcap is not None:
        variants.append(("capture", shadow_pcap, primary_parser, "network_summary.pktmon.json"))
    result: dict[str, Any] = {}
    for name, pcap, parser, filename in variants:
        _emit(status_cb, f"Reading the network {name} shadow ({parser} on {pcap.name})...")
        try:
            if not Path(pcap).is_file():
                result[name] = {"parser": parser, "error": f"no capture file: {Path(pcap).name}"}
                continue
            summary = parse_pcap(pcap, parser=parser)
            summary["iocs"] = extract_network_iocs(summary, fakenet_summary)
            write_json(out_dir / filename, summary)
            hosts = sorted({str(r.get("host", "")) for r in summary.get("http_requests", []) or []
                            if isinstance(r, dict)} - {""})
            result[name] = {
                "parser": parser, "pcap": Path(pcap).name, "parsed": summary.get("parsed"),
                "note": summary.get("note", ""), "counts": summary.get("counts", {}),
                "ioc_counts": (summary["iocs"] or {}).get("counts", {}),
                "dns_queries": sorted(set(summary.get("dns_queries", []) or []))[:200],
                "tls_sni": sorted(set(summary.get("tls_sni", []) or []))[:200],
                "http_hosts": hosts[:200],
                "unique_destinations": sorted(set(summary.get("unique_destinations", []) or []))[:200],
            }
        except Exception as error:      # a shadow must never cost the run
            result[name] = {"parser": parser, "error": f"{type(error).__name__}: {error}"}
            _emit(status_cb, f"Network {name} shadow not read: {error}")
    return result


def _spans(ranges: list[tuple[int, int, int]]) -> set[tuple[int, int]]:
    """Memory ranges merged where they touch.

    `MiniDumpWriteDump` cuts contiguous memory at different places from one
    call to the next: two native dumps of the same suspended Python on 4 Dec
    held the same 17,293,312 bytes in range lists 13 and 4 entries apart. What
    a dump covers is the union, so that is what is compared."""
    spans: list[list[int]] = []
    for va, _, size in sorted((int(r[0]), 0, int(r[2])) for r in ranges):
        if spans and va <= spans[-1][0] + spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], va + size - spans[-1][0])
        else:
            spans.append([va, size])
    return {(va, size) for va, size in spans}


def _compare_dump_pair(primary: Path, shadow: Path) -> dict[str, Any]:
    """Two images of one frozen process, read as the pipeline reads them."""
    from dynamic_analysis import minidump

    def read(path: Path) -> tuple[set[str], set[tuple[int, int]], int]:
        dump = minidump.parse(path)
        modules = {str(m.get("path", "")).lower() for m in dump.modules()}
        ranges = _spans(dump.memory_ranges())
        return modules, ranges, sum(size for _, size in ranges)

    p_modules, p_ranges, p_bytes = read(primary)
    s_modules, s_ranges, s_bytes = read(shadow)
    return {"modules_equal": p_modules == s_modules, "ranges_equal": p_ranges == s_ranges,
            "modules_only_primary": len(p_modules - s_modules), "modules_only_shadow": len(s_modules - p_modules),
            "ranges_only_primary": len(p_ranges - s_ranges), "ranges_only_shadow": len(s_ranges - p_ranges),
            "memory_bytes": [p_bytes, s_bytes]}


def measure_memory_shadow(memory_dump_result: dict[str, Any], crash_dumps: list[dict[str, Any]], *,
                          carve: bool, integrity: bool, integrity_budget: float, yara: bool,
                          sample_path: Path, rules_dir: str | None, yara_timeout: int,
                          carve_hosts: set[int], memory_dir: Path, status_cb=None) -> dict[str, Any]:
    """The shadow dumper's images, read the way the run read the primary's.

    **Measurement only.** Each dump the session took has the other dumper's
    image beside it, taken inside the same suspension (`shadow_backend`).
    Every pair is compared module for module and range for range, and the
    shadow images -- with the run's own crash dumps, which do not depend on
    the dumper -- go through the same carve, module-integrity and YARA
    passes. Their summaries are kept whole as `*.shadow.json` for the host's
    rescore. Nothing here feeds the score.
    """
    _emit(status_cb, "Reading the memory dump shadow...")
    pairs = [(d, d["shadow"]) for d in memory_dump_result.get("dumps", []) or []
             if isinstance(d, dict) and isinstance(d.get("shadow"), dict)]
    shadow_records = [{**{k: v for k, v in d.items() if k != "shadow"}, **s} for d, s in pairs if s.get("success")]
    result: dict[str, Any] = {
        "backend": (memory_dump_result.get("shadow_backend") or ""),
        "dumps_attempted": len(pairs),
        "dumps_succeeded": len(shadow_records),
        "only_primary_succeeded": sum(1 for d, s in pairs if d.get("success") and not s.get("success")),
        "only_shadow_succeeded": sum(1 for d, s in pairs if s.get("success") and not d.get("success")),
        "shadow_errors": [str(s.get("error", ""))[:200] for _, s in pairs if s.get("error")][:10],
        "seconds": [sum(int(d.get("duration_seconds") or 0) for d, _ in pairs),
                    sum(int(s.get("duration_seconds") or 0) for _, s in pairs)],
    }
    compared, different = 0, []
    for primary, shadow in pairs:
        if not (primary.get("success") and shadow.get("success")):
            continue
        try:
            pair = _compare_dump_pair(Path(primary["path"]), Path(shadow["path"]))
        except Exception as error:      # an unreadable image is a finding, not a crash
            pair = {"error": f"{type(error).__name__}: {error}"}
        compared += 1
        if pair.get("error") or not (pair["modules_equal"] and pair["ranges_equal"]):
            different.append({"name": primary.get("name"), "pid": primary.get("pid"),
                              "offset": primary.get("offset_seconds"), **pair})
    result["pairs_compared"] = compared
    result["pairs_different"] = different[:20]
    result["pairs_different_count"] = len(different)

    scannable = shadow_records + list(crash_dumps)
    passes: list[tuple[str, Any]] = []
    if carve and scannable:
        passes.append(("pe_carve", lambda: summarize_pe_carve(carve_dumps(
            dump_records=scannable, output_dir=memory_dir / "carved.shadow", status_cb=status_cb,
            host_pids=carve_hosts))))
    if integrity and scannable:
        def integrity_pass():
            assessed, budget = assess_module_dumps(scannable, integrity_budget, analyze=analyze_module_integrity,
                                                   emit=lambda message: _emit(status_cb, message))
            summary = summarize_module_integrity(assessed)
            summary["budget"] = budget
            return summary
        passes.append(("module_integrity", integrity_pass))
    if yara and scannable:
        passes.append(("memory_yara", lambda: summarize_memory_yara(scan_memory_dumps(
            dump_records=scannable, sample_path=sample_path, rules_dir=rules_dir, timeout=yara_timeout,
            status_cb=status_cb))))
    for name, run in passes:
        try:
            summary = run()
            write_json(memory_dir / f"{name}_summary.shadow.json", summary)
            result[name] = {"counts": summary.get("counts", {}),
                            "memory_only_rules": summary.get("memory_only_rules")}
        except Exception as error:      # a shadow must never cost the run
            result[name] = {"error": f"{type(error).__name__}: {error}"}
            _emit(status_cb, f"Memory shadow {name} not read: {error}")
    return result


def measure_sysmon_shadow(kernel_etl: Path, provider_etl: Path | None, *, sample_pid: int | None,
                          sample_name: str, out_dir: Path, status_cb=None) -> dict[str, Any]:
    """The ETW Sysmon shadow, summarised the way the run summarised Sysmon's.

    **Measurement only**, as the activity shadow is: its own lineage from its
    own process creates, Sysmon's own summary, the events and summary kept
    beside Sysmon's as `*.etw.json`, and a compact record for the host's
    comparison. Nothing here feeds the score.
    """
    _emit(status_cb, "Reading the ETW Sysmon shadow...")
    result: dict[str, Any] = {"backend": "etw"}
    try:
        events, result["conversion"] = etw_sysmon.convert(kernel_etl, provider_etl)
        pids = sample_descendant_pids(events, sample_pid=sample_pid, sample_name=sample_name) or None
        summary = summarize_sysmon_events(events, descendant_pids=pids)
        write_json(out_dir / "sysmon_events.etw.json", events)
        write_json(out_dir / "sysmon_summary.etw.json", summary)
        result.update({
            "total_events": summary.get("total_events", 0),
            "counts": summary.get("counts", {}),
            "high_severity_count": summary.get("high_severity_count", 0),
            "injection_events": len(summary.get("injection_events", []) or []),
            "dns_queries": list(summary.get("dns_queries", []) or []),
            "highlights": [[h.get("event_id"), h.get("severity"), h.get("title"), str(h.get("detail", ""))[:160]]
                           for h in summary.get("highlights", []) or []],
            "lineage_resolved": summary.get("lineage_resolved"),
            "provider_trace": provider_etl is not None,
        })
    except Exception as error:      # a shadow must never cost the run
        result["error"] = f"{type(error).__name__}: {error}"
        _emit(status_cb, f"ETW Sysmon shadow not read: {error}")
    return result


def start_kernel_trace(etl_path: Path, result: dict[str, Any], status_cb=None,
                       trace_factory=KernelTrace) -> KernelTrace | None:
    """Start an ETW trace -- the kernel trace, or with `trace_factory=
    ProviderTrace` the Sysmon stand-in's providers; None if it would not.

    The same rule as Procmon's start: a recorder that will not start is a
    coverage gap, not a dead run. `result["start"]` says what happened.
    """
    trace = None
    try:
        trace = trace_factory(etl_path)
        _emit(status_cb, f"Starting {trace.what} (ETW)...")
        result["start"] = trace.start()
    except (EtwSessionError, OSError) as error:
        what = trace.what if trace is not None else "the trace"
        result["start"] = {"started": False, "error": str(error)}
        _emit(status_cb, f"{_sentence(what)} did not start, continuing without it: {error}")
        return None
    if result["start"].get("stale_session_stopped"):
        _emit(status_cb, f"Stopped {trace.what} an earlier run left running.")
    return trace


def stop_kernel_trace(trace: KernelTrace, result: dict[str, Any], status_cb=None) -> None:
    """Stop it, whatever else went wrong: a session outlives this process, so
    one not stopped here goes on writing until the guest reboots. Called from
    the run's teardown, for the kernel trace and the provider trace alike."""
    if not trace.running:
        return
    _emit(status_cb, f"Stopping {trace.what}...")
    try:
        result["stop"] = trace.stop()
    except Exception as error:
        result["stop"] = {"stopped": False, "error": str(error)}
        _emit(status_cb, f"{_sentence(trace.what)} stop warning: {error}")
        return
    lost = int(result["stop"].get("events_lost") or 0)
    if lost:
        _emit(status_cb, f"{_sentence(trace.what)} lost {lost} event(s).")


def convert_sysmon_traces(kernel_etl: Path, provider_etl: Path | None, result: dict[str, Any],
                          status_cb=None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The ETW Sysmon backend's events, and a collection status shaped like
    `sysmon_collector.collect`'s. Raises as `collect` can; the caller's
    handler turns that into a failed collection, not a dead run."""
    _emit(status_cb, "Converting the traces into Sysmon's events...")
    events, stats = etw_sysmon.convert(kernel_etl, provider_etl)
    result["conversion"] = stats
    status = {"success": True, "error": "", "backend": "etw", "conversion": stats}
    if provider_etl is None:
        status["diagnosis"] = ("The provider trace did not run, so DNS queries, LSASS opens and WMI "
                               "bindings were not seen; the kernel trace's events are all there is.")
    return events, status


def convert_kernel_trace(etl_path: Path, csv_path: Path, config_path: str | None, result: dict[str, Any],
                         status_cb=None) -> bool:
    """The trace into the CSV Procmon's export would have written, through the
    same config's filter, so the chain after it cannot tell the two apart.

    False, with `result["conversion"]["error"]`, when it fails: one collector
    must not take the others' evidence with it, the rule Procmon's export
    follows too.
    """
    _emit(status_cb, "Converting the kernel trace into Procmon's rows...")
    try:
        conversion = etw_activity.etl_to_procmon_csv(etl_path, csv_path, config_path)
    except Exception as error:
        result["conversion"] = {"error": f"{type(error).__name__}: {error}"}
        _emit(status_cb, f"Kernel trace conversion failed, continuing without it: {error}")
        return False
    result["conversion"] = conversion
    _emit(status_cb, f"Kernel trace: {conversion.get('events', 0)} events, {conversion.get('rows_kept', 0)} rows.")
    return True


def _build_capture_quality(
    *,
    procmon_enabled: bool,
    procmon_started: bool,
    sample_launch_attempted: bool,
    exit_code: int | None,
    procmon_summary: dict[str, Any],
    activity_label: str = "Procmon",
) -> dict[str, Any]:
    """`activity_label` names the recorder in the details ("Procmon", or
    "kernel trace" for the ETW backend); the checks' names stay `procmon_*`."""
    total_events = _sum_numeric_values(procmon_summary)
    procmon = activity_label == "Procmon"
    recorder = "Procmon capture" if procmon else f"The {activity_label}"
    subject = activity_label if procmon else f"The {activity_label}"

    checks = [
        {
            "name": "sample_launch_attempted",
            "passed": sample_launch_attempted,
            "detail": "Sample launch was attempted." if sample_launch_attempted else "Sample launch was not attempted.",
        },
        {
            "name": "sample_exit_captured",
            "passed": exit_code is not None,
            "detail": f"Sample exit code captured: {exit_code}" if exit_code is not None else "Sample exit code not captured.",
        },
    ]

    if procmon_enabled:
        checks.extend(
            [
                {
                    "name": "procmon_started",
                    "passed": procmon_started,
                    "detail": f"{recorder} started." if procmon_started else f"{subject} did not start.",
                },
                {
                    "name": "procmon_events_parsed",
                    "passed": total_events > 0,
                    "detail": f"Parsed {total_events} {activity_label} events."
                    if total_events > 0
                    else f"No {activity_label} events were parsed.",
                },
            ]
        )

    passed_count = sum(1 for c in checks if c.get("passed"))
    score = int((passed_count / len(checks)) * 100) if checks else 0
    
    if not procmon_enabled:
        return {
            "score": score,
            "status": "limited",
            "procmon_total_events": 0,
            "checks": checks,
            "note": "Procmon was disabled by analyst. Process/file/registry/network telemetry was not collected.",
        }

    if score >= 90:
        status = "good"
    elif score >= 60:
        status = "partial"
    else:
        status = "poor"

    return {
        "score": score,
        "status": status,
        "procmon_total_events": total_events,
        "checks": checks,
    }


def _build_behavior_summary(
    findings_summary: dict[str, Any],
    task_diff_summary: dict[str, Any],
    service_diff_summary: dict[str, Any],
    autoruns_diff_summary: dict[str, Any],
    sysmon_summary: dict[str, Any] | None = None,
    network_summary: dict[str, Any] | None = None,
    fakenet_summary: dict[str, Any] | None = None,
    memory_summary: dict[str, Any] | None = None,
    memory_yara_summary: dict[str, Any] | None = None,
) -> dict[str, int]:
    counts = findings_summary.get("counts", {}) if isinstance(findings_summary, dict) else {}
    task_counts = task_diff_summary.get("counts", {}) if isinstance(task_diff_summary, dict) else {}
    service_counts = service_diff_summary.get("counts", {}) if isinstance(service_diff_summary, dict) else {}
    autoruns_counts = autoruns_diff_summary.get("counts", {}) if isinstance(autoruns_diff_summary, dict) else {}

    sysmon = sysmon_summary if isinstance(sysmon_summary, dict) else {}
    network_counts = (
        network_summary.get("counts", {}) if isinstance(network_summary, dict) else {}
    )
    fakenet_counts = (
        fakenet_summary.get("counts", {}) if isinstance(fakenet_summary, dict) else {}
    )
    memory_counts = (
        memory_summary.get("counts", {}) if isinstance(memory_summary, dict) else {}
    )
    memory_yara = memory_yara_summary if isinstance(memory_yara_summary, dict) else {}
    memory_yara_counts = memory_yara.get("counts", {}) or {}

    return {
        "interesting_events": int(counts.get("interesting_events", 0) or 0),
        "process_creates": int(counts.get("process_creates", 0) or 0),
        "network_events": int(counts.get("network_events", 0) or 0),
        "file_write_events": int(counts.get("file_write_events", 0) or 0),
        "persistence_hits": int(counts.get("persistence_hits", 0) or 0),
        "suspicious_new_or_modified_tasks": int(task_counts.get("suspicious_new_or_modified", 0) or 0),
        "suspicious_new_or_modified_services": int(service_counts.get("suspicious_new_or_modified", 0) or 0),
        "autoruns_new_entries": int(autoruns_counts.get("new_entries", 0) or 0),
        "autoruns_modified_entries": int(autoruns_counts.get("modified_entries", 0) or 0),
        "autoruns_suspicious_new_or_modified": int(autoruns_counts.get("suspicious_new_or_modified", 0) or 0),
        # Sysmon covers the behaviours Procmon cannot see at all.
        "sysmon_total_events": int(sysmon.get("total_events", 0) or 0),
        "sysmon_high_severity": int(sysmon.get("high_severity_count", 0) or 0),
        "sysmon_injection_events": len(sysmon.get("injection_events", []) or []),
        "sysmon_dns_queries": len(sysmon.get("dns_queries", []) or []),
        # Packet capture and simulated internet reveal intent even when the
        # connection never completes.
        "network_dns_queries": int(network_counts.get("dns_queries", 0) or 0),
        "network_http_requests": int(network_counts.get("http_requests", 0) or 0),
        "network_unique_destinations": int(network_counts.get("unique_destinations", 0) or 0),
        "network_unusual_ports": int(network_counts.get("unusual_ports", 0) or 0),
        "fakenet_dns_requests": int(fakenet_counts.get("dns_requests", 0) or 0),
        "fakenet_http_requests": int(fakenet_counts.get("http_requests", 0) or 0),
        # The dump counts are collection coverage: they say what could be
        # scanned, not what the sample did.
        "memory_processes_observed": int(memory_counts.get("processes_observed", 0) or 0),
        "memory_dumps_succeeded": int(memory_counts.get("dumps_succeeded", 0) or 0),
        "memory_dumps_mb": int(memory_counts.get("total_mb", 0) or 0),
        # The YARA counts are the behaviour. memory_only_rules is the one that
        # matters: a payload visible in memory and not on disk.
        "memory_yara_matches": int(memory_yara_counts.get("total_matches", 0) or 0),
        "memory_yara_dumps_matched": int(memory_yara_counts.get("dumps_with_matches", 0) or 0),
        "memory_only_rules": int(memory_yara_counts.get("memory_only_rules", 0) or 0),
    }



# ---------------------------------------------------------------------------
# Autorunsc / Autoruns persistence snapshot support
# ---------------------------------------------------------------------------

AUTORUNS_SUSPICIOUS_PATH_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\recycle",
)

#: Autorun entries created by the analysis tooling rather than by the sample.
#: Shared with the Sysmon summariser, which has to make the same judgement about
#: driver loads, so the definition lives in utils and this name is kept as the
#: autoruns-facing alias.
ANALYZER_AUTORUN_MARKERS = ANALYZER_TOOL_IMAGE_MARKERS

AUTORUNS_HIGH_SIGNAL_CATEGORIES = (
    "logon",
    "scheduled tasks",
    "services",
    "drivers",
    "winlogon",
    "appinit",
    "image hijacks",
    "known dlls",
    "boot execute",
    "wmi",
)


def _default_autorunsc_path() -> Path:
    """Where a bundled Autorunsc is expected to live: <app_root>/tools/.

    Derived from the application root rather than from this file, so a
    frozen build looks beside its executable rather than inside the
    directory PyInstaller unpacked the code into.
    """
    return app_root() / "tools" / "autorunsc64.exe"


#: Was 180, and on this bench that was not enough: the "before" snapshot timed
#: out on ~40% of `benign-wide` runs (Oct 2026), most likely the USB drive's
#: write stalls, and a timed-out snapshot leaves the empty CSV that
#: `trusted_autoruns_diff` now refuses to score. Refusing it stops the false
#: evidence; only more time recovers the measurement. 600 s costs nothing on a
#: run where autorunsc finishes, and two of them fit well inside the run
#: timeouts sweeps use (7,200-10,800 s).
DEFAULT_AUTORUNS_TIMEOUT_SECONDS = 600


def _run_autorunsc_snapshot(
    *,
    autorunsc_path: str | Path,
    output_csv: Path,
    deep_scan: bool = False,
    timeout_seconds: int = DEFAULT_AUTORUNS_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """
    Run autorunsc and save a CSV snapshot.

    Fast/default mode:
        autorunsc64.exe -accepteula -a * -c

    Deep mode:
        adds -h -s for hashes and signature verification.

    Returns a small status dictionary for inclusion in run_config/summary.
    """
    exe = Path(autorunsc_path)
    output_csv.parent.mkdir(parents=True, exist_ok=True)

    result = {
        "enabled": True,
        "tool_path": str(exe),
        "output_csv": str(output_csv),
        "deep_scan": bool(deep_scan),
        "success": False,
        "returncode": None,
        "error": "",
    }

    if not exe.exists():
        result["error"] = f"autorunsc executable not found: {exe}"
        return result

    args = [str(exe), "-accepteula", "-a", "*", "-c"]
    if deep_scan:
        args.extend(["-h", "-s"])

    try:
        with output_csv.open("w", encoding="utf-8", errors="replace", newline="") as f:
            proc = subprocess.run(
                args,
                stdout=f,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds, creationflags=no_window(),
            )

        result["returncode"] = int(proc.returncode)
        result["stderr"] = (proc.stderr or "").strip()[:4000]
        result["success"] = output_csv.exists() and output_csv.stat().st_size > 0

        if proc.returncode not in (0, 1):
            # Autorunsc may return non-zero in some environments while still
            # producing useful output, so do not fail the whole dynamic run.
            result["error"] = f"autorunsc returned {proc.returncode}"

    except subprocess.TimeoutExpired:
        result["error"] = f"autorunsc timed out after {timeout_seconds} seconds"
    except Exception as e:
        result["error"] = str(e)

    return result


#: Where an Autoruns snapshot comes from. **"native" is the default since 3 Dec**
#: (`dynamic_analysis.asep`, Step 5 of `docs/ROADMAP.md`, agreed by the user):
#: compared with Autorunsc in the guest it matched every task, service and
#: driver, and it needs nothing a release cannot ship. "autorunsc" stays
#: selectable, and can run beside it as a shadow (`autoruns_shadow_backend`).
AUTORUNS_BACKENDS = ("autorunsc", "native")
DEFAULT_AUTORUNS_BACKEND = "native"


def _autoruns_shadow_for(config: dict[str, Any], primary: str) -> dict[str, Any]:
    """The shadow a run takes, or {} for none. A shadow of the primary
    backend would measure nothing, so it is none too."""
    backend = str(config.get("autoruns_shadow_backend") or "").lower()
    if backend and backend not in AUTORUNS_BACKENDS:
        raise ValueError(f"autoruns_shadow_backend must be one of {AUTORUNS_BACKENDS}, not {backend!r}")
    return {"backend": backend} if backend and backend != primary else {}


def _shadow_snapshot(shadow: dict[str, Any], side: str, *, autoruns_dir: Path,
                     autorunsc_path: str | Path, deep_scan: bool, timeout_seconds: int) -> None:
    """The shadow backend's snapshot for one side ("before" or "after").

    **Measurement only.** With `autoruns_shadow_backend` set, a run takes a
    second pair of snapshots with the other backend and diffs them too, so
    one detonation records what both would have reported. That is how
    switching the default is measured (3 Dec): per run, with nothing else
    different, rather than against a run of the same sample weeks before.
    The scorer reads only the primary diff.
    """
    backend = shadow["backend"]
    csv_path = autoruns_dir / f"autoruns_{side}.{backend}.csv"
    shadow[f"{side}_status"] = _take_autoruns_snapshot(
        backend=backend, autorunsc_path=autorunsc_path, output_csv=csv_path,
        deep_scan=deep_scan, timeout_seconds=timeout_seconds)
    if side != "after":
        return
    before = shadow.get("before_status") or {}
    after = shadow["after_status"]
    if before.get("success") and after.get("success"):
        shadow["diff"] = diff_autoruns_snapshots(autoruns_dir / f"autoruns_before.{backend}.csv", csv_path)
    else:
        failed = "before" if not before.get("success") else "after"
        shadow["diff"] = {"available": False, "counts": {},
                          "reason": f"the shadow {failed} snapshot failed: "
                                    + str((before if failed == "before" else after).get("error") or "not taken")}


def _take_autoruns_snapshot(
    *,
    backend: str,
    autorunsc_path: str | Path,
    output_csv: Path,
    deep_scan: bool = False,
    timeout_seconds: int = DEFAULT_AUTORUNS_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """One Autoruns snapshot, from the backend the run is configured with.

    Both write the same CSV, so the diff, the suspicion rules and the scorer
    cannot tell them apart; the status says which produced it.
    """
    if backend == "native":
        from dynamic_analysis import asep

        return asep.snapshot(output_csv)
    result = _run_autorunsc_snapshot(autorunsc_path=autorunsc_path, output_csv=output_csv,
                                     deep_scan=deep_scan, timeout_seconds=timeout_seconds)
    result.setdefault("backend", "autorunsc")
    return result


def _read_autoruns_csv(csv_path: Path) -> list[dict[str, str]]:
    """
    Read Autorunsc CSV output.

    Handles both formats:
      1. Banner lines followed by the CSV header
      2. CSV header on the first line

    Fast mode header usually looks like:
      Time,Entry Location,Entry,Enabled,Category,Profile,Description,Company,Image Path,Version,Launch String

    Deep mode may include extra hash/signature columns:
      Time,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,...
    """
    if not csv_path.exists() or csv_path.stat().st_size == 0:
        return []

    raw_text = ""
    for enc in ("utf-8-sig", "utf-16", "utf-16-le", "cp1252"):
        try:
            raw_text = csv_path.read_text(encoding=enc, errors="replace")
            if "Entry Location" in raw_text and "Image Path" in raw_text:
                break
        except Exception:
            continue

    if not raw_text:
        return []

    raw_lines = [line.strip("\ufeff") for line in raw_text.splitlines() if line.strip()]
    if not raw_lines:
        return []

    header_index = None
    for idx, line in enumerate(raw_lines):
        normalized = line.strip().lower().replace("\ufeff", "")
        if normalized.startswith("time,entry location,entry"):
            header_index = idx
            break

    if header_index is None:
        for idx, line in enumerate(raw_lines):
            lower = line.lower()
            if "entry location" in lower and "image path" in lower and "launch string" in lower:
                header_index = idx
                break

    if header_index is None:
        return []

    csv_lines = raw_lines[header_index:]
    rows: list[dict[str, str]] = []

    try:
        reader = csv.DictReader(csv_lines)
        for row in reader:
            if not row:
                continue

            normalized = {
                str(k or "").strip().replace("\ufeff", ""): str(v or "").strip()
                for k, v in row.items()
                if k is not None
            }

            if not any(normalized.get(k, "") for k in ("Entry", "Image Path", "Launch String", "Entry Location")):
                continue

            rows.append(normalized)
    except Exception:
        return []

    return rows


def _autoruns_identity(row: dict[str, str]) -> str:
    """
    Build a stable identity for an autorun entry.
    """
    parts = [
        row.get("Entry Location", ""),
        row.get("Entry", ""),
        row.get("Category", ""),
        row.get("Profile", ""),
        row.get("Image Path", ""),
        row.get("Launch String", ""),
    ]
    return "||".join(str(p).strip().lower() for p in parts)


def _autoruns_content_fingerprint(row: dict[str, str]) -> str:
    """
    Build a broad fingerprint so modified entries can be detected.
    """
    keys = [
        "Enabled",
        "Description",
        "Signer",
        "Company",
        "Image Path",
        "Version",
        "Launch String",
        "MD5",
        "SHA-1",
        "SHA-256",
        "PESHA-256",
    ]
    return "||".join(str(row.get(k, "")).strip().lower() for k in keys)


def _is_analyzer_autorun(row: dict[str, str]) -> bool:
    """True when an autorun entry was created by the analysis tooling."""
    haystack = " ".join(
        str(row.get(key, "")) for key in
        ("Entry", "Image Path", "Launch String", "Description", "Company", "Entry Location")
    ).lower()

    if any(marker in haystack for marker in ANALYZER_AUTORUN_MARKERS):
        return True

    # Anything registered out of the workbench's own tools directory.
    tools_dir = str(_default_autorunsc_path().parent).lower()
    return bool(tools_dir and tools_dir in haystack)


def _is_suspicious_autorun(row: dict[str, str]) -> bool:
    signer = row.get("Signer", "").lower()
    company = row.get("Company", "").lower()
    image_path = row.get("Image Path", "").lower()
    launch = row.get("Launch String", "").lower()
    category = row.get("Category", "").lower()
    enabled = row.get("Enabled", "").lower()

    if enabled and enabled not in {"enabled", "true", "yes"}:
        return False

    # An entry that names nothing cannot be evidence of anything. Autoruns emits
    # rows carrying only a category and a location -- section markers, and keys
    # whose value could not be read -- and one of those counted toward
    # `autoruns_suspicious` on the Remcos run, inflating two genuine Run keys to
    # three. It qualified purely by having category "Logon" and no signer, which
    # is true of every blank row.
    if not (row.get("Entry", "").strip() or image_path.strip() or launch.strip()):
        return False

    if any(marker in image_path or marker in launch for marker in AUTORUNS_SUSPICIOUS_PATH_MARKERS):
        return True

    if "verified" not in signer and not ("microsoft" in signer or "microsoft" in company):
        if any(cat in category for cat in AUTORUNS_HIGH_SIGNAL_CATEGORIES):
            return True

    return False


def _summarize_autorun_row(row: dict[str, str]) -> dict[str, str]:
    return {
        "time": row.get("Time", ""),
        "entry_location": row.get("Entry Location", ""),
        "entry": row.get("Entry", ""),
        "enabled": row.get("Enabled", ""),
        "category": row.get("Category", ""),
        "profile": row.get("Profile", ""),
        "description": row.get("Description", ""),
        "signer": row.get("Signer", ""),
        "company": row.get("Company", ""),
        "image_path": row.get("Image Path", ""),
        "launch_string": row.get("Launch String", ""),
        "sha256": row.get("SHA-256", ""),
    }


def diff_autoruns_snapshots(before_csv: Path, after_csv: Path) -> dict[str, Any]:
    before_rows = _read_autoruns_csv(before_csv)
    after_rows = _read_autoruns_csv(after_csv)

    before_by_id = {_autoruns_identity(row): row for row in before_rows}
    after_by_id = {_autoruns_identity(row): row for row in after_rows}

    before_ids = set(before_by_id)
    after_ids = set(after_by_id)

    all_new_ids = sorted(after_ids - before_ids)
    removed_ids = sorted(before_ids - after_ids)
    common_ids = sorted(before_ids & after_ids)

    # Split the analyzer's own registrations out before anything is counted, so
    # they cannot reach the findings or the score.
    analyzer_ids = [i for i in all_new_ids if _is_analyzer_autorun(after_by_id[i])]
    new_ids = [i for i in all_new_ids if i not in set(analyzer_ids)]

    modified_ids = []
    for entry_id in common_ids:
        if _is_analyzer_autorun(after_by_id[entry_id]):
            continue
        if _autoruns_content_fingerprint(before_by_id[entry_id]) != _autoruns_content_fingerprint(after_by_id[entry_id]):
            modified_ids.append(entry_id)

    new_entries = [_summarize_autorun_row(after_by_id[i]) for i in new_ids]
    analyzer_entries = [_summarize_autorun_row(after_by_id[i]) for i in analyzer_ids]
    removed_entries = [_summarize_autorun_row(before_by_id[i]) for i in removed_ids]
    modified_entries = [
        {
            "before": _summarize_autorun_row(before_by_id[i]),
            "after": _summarize_autorun_row(after_by_id[i]),
        }
        for i in modified_ids
    ]

    suspicious_new = [
        _summarize_autorun_row(after_by_id[i])
        for i in new_ids
        if _is_suspicious_autorun(after_by_id[i])
    ]

    suspicious_modified = [
        {
            "before": _summarize_autorun_row(before_by_id[i]),
            "after": _summarize_autorun_row(after_by_id[i]),
        }
        for i in modified_ids
        if _is_suspicious_autorun(after_by_id[i])
    ]

    counts = {
        "before_total": len(before_rows),
        "after_total": len(after_rows),
        "new_entries": len(new_entries),
        "removed_entries": len(removed_entries),
        "modified_entries": len(modified_entries),
        "suspicious_new_entries": len(suspicious_new),
        "suspicious_modified_entries": len(suspicious_modified),
        "suspicious_new_or_modified": len(suspicious_new) + len(suspicious_modified),
        "analyzer_entries": len(analyzer_entries),
    }

    return {
        "counts": counts,
        "new_entries": new_entries[:100],
        "removed_entries": removed_entries[:100],
        "modified_entries": modified_entries[:100],
        "suspicious_new_entries": suspicious_new[:100],
        "suspicious_modified_entries": suspicious_modified[:100],
        # Kept visible so the tooling registering itself is verifiable rather
        # than silently dropped.
        "analyzer_entries": analyzer_entries[:100],
    }



#: The band model and its constants now live in `verdict/`, shared with every
#: other analysis module -- see `docs/SCORING.md`. They are imported at the top
#: of this file rather than redefined here, because two copies of a threshold is
#: how the two halves of a model drift apart without anything ever failing.
#:
#: What stays local is *authoring*: deciding that three memory-only rules is
#: emphatic and one is the canary. That reasoning belongs next to the data it
#: was checked against, which is here.

#: Which run summaries can make each category fire, by summary name.
#:
#: This exists so an absence can be read. A summary carries `available: False`
#: when its collector was disabled for the run or failed to start, and without
#: this map a run with Sysmon switched off reports exactly the silence of a run
#: where Sysmon watched and saw nothing -- only one of which is evidence.
#:
#: **Module-level so it can be tested for drift.** A category added without a
#: line here would default to "collected" forever and quietly claim coverage it
#: never had; `test_category_coverage` compares this against what the scorer
#: actually emits.
#:
#: A category counts as collected when *any* of its sources ran, because any one
#: of them can make it fire. That understates uncertainty where a category has
#: three routes and two are dark -- carrying the missing sources rather than a
#: single bit is a question for the combiner.
CATEGORY_SOURCES: dict[str, tuple[str, ...]] = {
    "packed_payload": ("memory_yara_summary",),
    "process_injection": ("sysmon_summary", "crash_summary", "pe_carve_summary"),
    "credential_access_or_tampering": ("sysmon_summary",),
    "persistence_installed": ("task_diff_summary", "service_diff_summary",
                              "autoruns_diff_summary"),
    "payload_dropped": ("dropped_files_summary",),
    "external_contact": ("network_summary", "fakenet_summary"),
    "scripted_execution": ("powershell_summary",),
}

#: Sources a category cannot be called looked-at without, even when another of
#: its sources ran.
#:
#: **Autoruns is the only collector that sees every autostart location.** It
#: runs with `-a *`: the Run keys, the startup folders, Winlogon, image
#: hijacks, WMI, and the services and scheduled tasks as well. The task and
#: service diffs each see one location. So a run whose Autoruns baseline failed
#: never looked at the Run keys or the startup folders, and "any source ran"
#: still read `persistence_installed` as collected because the other two had:
#: 39 of the 799 real runs (1 Dec), every one `autorunsc timed out after 180
#: seconds`. The converse holds: with Autoruns working, a dark task or service
#: diff loses detail, not the category.
CATEGORY_REQUIRES: dict[str, tuple[str, ...]] = {
    "persistence_installed": ("autoruns_diff_summary",),
}


def run_record_gaps(record: Mapping[str, Any] | None) -> tuple[str, dict[str, str]]:
    """What the run's own record says was never watched.

    Returns why the sample's code never ran ("" when it ran, or when the
    record cannot say), and a reason for each scored summary the record says
    measured nothing, whatever the summary itself carries.

    **Read from the run summary's own keys** -- `exit_code`, `procmon_enabled`,
    `capture_quality`, `autoruns_enabled` and the two Autoruns statuses. The
    orchestrator passes them live and `runcontrol.rescore` passes the stored
    summary, so an old run rescored gets the answer the live run would. A key
    the record lacks is not a gap: older summaries lack some.

    Found 1 Dec over the 799 real runs, each scored as a full look before:
    * **The sample never ran**, 38 runs: 26 exited 0xC0000135 (a DLL not
      found), 12 0x80131700 (the .NET runtime would not load). A detonation in
      which the sample's code never ran watched nothing of it, so nothing
      about it is collected.
    * **Procmon never started**, 19 runs. Dropped files are read only from
      Procmon's file writes. Sysmon resolves the sample's tree itself, and the
      capture and the diverter see the network whoever connects, so nothing
      else goes dark with it.
    * **An Autoruns snapshot failed**, 39 runs. The orchestrator already marks
      that diff unavailable; this also covers Autoruns switched off, which
      left the diff an empty dict that read as collected.
    """
    if not isinstance(record, Mapping):
        return "", {}

    did_not_run = ""
    if did_not_load(record):
        did_not_run = (f"the sample did not run: it exited "
                       f"{exit_code_text(exit_code_of(record))}, so nothing it "
                       f"does was watched")

    dark: dict[str, str] = {}
    if _flag(record.get("procmon_enabled")) is False:
        dark["dropped_files_summary"] = (
            "Procmon was switched off, and dropped files are read from its file writes")
    elif _check(record, "procmon_events_parsed") is False:
        why = ("Procmon did not start" if _check(record, "procmon_started") is False
               else "Procmon recorded no events")
        dark["dropped_files_summary"] = (
            f"{why}, and dropped files are read from its file writes")

    if _flag(record.get("autoruns_enabled")) is False:
        dark["autoruns_diff_summary"] = "Autoruns was switched off for this run"
    else:
        for side in ("before", "after"):
            status = record.get(f"autoruns_{side}_status")
            if isinstance(status, Mapping) and _flag(status.get("success")) is False:
                dark["autoruns_diff_summary"] = (
                    f"the Autoruns {side} snapshot failed "
                    f"({status.get('error') or 'no error recorded'})")
                break

    return did_not_run, dark

#: Distinct memory-only rules that make the packed-payload category strong.
#:
#: One rule is the memory canary: a single marker string, built at runtime, and
#: the whole point of that control is that it produces exactly one. Three
#: independent rules agreeing about a payload that was unreadable at rest is a
#: different claim -- mimikatz.upx produced five, live AgentTesla three.
STRONG_MEMORY_ONLY_RULES = 3


def _parse_offsets(value: Any) -> list[int]:
    """Dump offsets from a list or a "5, 15, 20" string.

    The GUI hands this over as text, so a stray comma or a blank entry must
    fall back to the profile default rather than failing the run. Sorted and
    deduplicated because the watcher pops them in order and two identical
    offsets would write two identical images.
    """
    if not value:
        return []

    if isinstance(value, str):
        parts = [p.strip() for p in value.replace(";", ",").split(",")]
    else:
        parts = list(value)

    offsets: set[int] = set()
    for part in parts:
        try:
            seconds = int(str(part).strip())
        except (TypeError, ValueError):
            continue
        if seconds > 0:
            offsets.add(seconds)

    return sorted(offsets)


def _parse_redump_seconds(value: Any) -> int:
    """The spawn re-dump delay, from a number or a GUI text field.

    Unlike the offsets, `0` is meaningful here -- it turns the second dump off
    -- so blank and zero cannot share a fallback. Blank, or anything that is not
    a number, takes the default; a real `0` disables.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return DEFAULT_SPAWN_REDUMP_SECONDS
    try:
        seconds = int(str(value).strip())
    except (TypeError, ValueError):
        return DEFAULT_SPAWN_REDUMP_SECONDS
    return max(0, seconds)


def _sample_process_names(findings_summary: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Process names the lineage filter already attributed to the sample.

    Returns ``(names, windows_response_dropped)``. The second is what lineage
    resolved into the tree correctly and this function then removed, because
    Windows starting a process *in response to* the sample is not the sample
    acting -- see `WINDOWS_RESPONSE_PROCESSES`. Returned rather than discarded so
    the caller can report it: the 06 Aug 21:15 run put WER's `192.0.2.123:443` in
    `sample_destinations`, and a run that quietly removed it would look identical
    to a run where WER never connected.

    Only the *child* of a spawn record: the parent of the first spawn is the
    analyzer's own python.exe, and taking it would attribute the workbench's
    network activity to the sample -- which is the failure this whole function
    exists to avoid.
    """
    findings = findings_summary if isinstance(findings_summary, dict) else {}
    names: set[str] = set()

    # Already lineage-filtered where lineage could be resolved.
    for entry in findings.get("top_network_processes", []) or []:
        name = str(entry.get("process_name", "") or "").strip().lower()
        if name:
            names.add(name)

    # spawned_processes is *not* purely the sample's tree. A LOLBin or an
    # encoded command line is kept as a finding whoever started it, which is
    # right for the report and wrong here: a mimikatz control run listed
    # cmd.exe, reg.exe and rundll32.exe as the sample's processes, all of them
    # Windows' own scheduled maintenance that fired because the observation
    # window ran long. Only descendants count.
    #
    # When lineage could not be resolved nothing carries the flag, and
    # filtering on it would empty the set silently. The findings degrade the
    # same way -- counting everything rather than nothing -- so this does too.
    lineage_resolved = bool(findings.get("lineage_resolved"))
    for entry in findings.get("spawned_processes", []) or []:
        if lineage_resolved and not entry.get("descends_from_sample"):
            continue
        name = str(entry.get("child_process_name", "") or "").strip().lower()
        if name:
            names.add(name)

    dropped = {name for name in names if is_windows_response_process(name)}
    return names - dropped, dropped


def _is_loopback(host: str) -> bool:
    """Whether this destination cannot leave the machine.

    **Measured on the benign corpus, 18 Sep.** `aura-wallpaper-editor`
    connected to `127.0.0.1:11001` -- its own wallpaper service, over local
    IPC -- and that single connection made `external_contact` *strong*,
    banding a signed benign sample `Corroborated` at 70. The category is named
    external contact and its reason says "a destination that is not part of
    the Windows baseline"; loopback is neither. The guest's internet NIC has
    its cable pulled, so external contact is impossible there by construction,
    which is what made the verdict obviously wrong rather than merely
    surprising.

    Only loopback is excluded, deliberately. Private ranges must NOT be: the
    bench's own host-only network is 192.168.56.0/24, and a sample reaching
    across a LAN is exactly the lateral movement this is meant to catch.
    Link-local and multicast (a sample doing its own SSDP would look the same)
    are arguable and unmeasured, so they are left alone rather than widened on
    a hunch.
    """
    text = host.strip().strip("[]")
    if not text:
        return False
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return text.lower() == "localhost"


def _sample_pids(findings_summary: dict[str, Any] | None) -> set[str] | None:
    """The PIDs of the sample's tree, as text; None when lineage was not resolved."""
    findings = findings_summary if isinstance(findings_summary, dict) else {}
    pids = findings.get("descendant_pids") if findings.get("lineage_resolved") else None
    return {str(pid) for pid in pids} if pids else None


def _attributed_connections(
    fakenet_summary: dict[str, Any] | None, sample_names: set[str],
    sample_pids: set[str] | None = None,
) -> dict[str, Any]:
    """Connection attempts FakeNet's diverter recorded for the sample.

    The diverter names the process behind each connection, which makes it the
    only per-process network attribution a run gets -- the pcap cannot say who
    sent a packet, and on the AgentTesla run it never saw the FTP session at
    all: ``unusual_ports`` was 0 while the diverter had the sample on
    ``:21`` and ``:60009``, the passive data port.

    Everything not attributable to the sample is counted rather than dropped,
    so a run where the diverter saw traffic it could not place is
    distinguishable from one where the sample was quiet.

    **By PID as well as by name, where both are known.** A sample that starts
    its own `svchost.exe` shares that name with a dozen of Windows', and by
    name alone it was charged for their SSDP and mDNS (`239.255.255.250:1900`,
    `224.0.0.251:5353`), which is `external_contact`, strong. Over the 592
    held-out runs scored on 26 Dec the PID took away only those two, from 6
    malware runs and one benign installer.
    """
    fakenet = fakenet_summary if isinstance(fakenet_summary, dict) else {}
    destinations: list[str] = []
    unusual: list[str] = []
    loopback: list[str] = []
    unattributed = 0

    for request in fakenet.get("process_requests", []) or []:
        process = str(request.get("process", "") or "").strip().lower()
        destination = str(request.get("destination", "") or "").strip()
        pid = str(request.get("pid", "") or "").strip()
        if process not in sample_names or (sample_pids and pid and pid not in sample_pids):
            unattributed += 1
            continue
        if destination and destination not in destinations:
            destinations.append(destination)
        host_text, _, port_text = destination.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            continue
        if port in COMMON_PORTS:
            continue
        # Recorded, never scored. A sample talking to its own service over
        # loopback is a fact worth keeping -- it is how a client/service pair
        # behaves, and a reader may want it -- but it is not contact with
        # anything outside the machine, and `external_contact` is strong on a
        # single unusual port. See `_is_loopback`.
        if _is_loopback(host_text):
            if destination not in loopback:
                loopback.append(destination)
            continue
        if destination not in unusual:
            unusual.append(destination)

    return {
        "destinations": destinations,
        "unusual_ports": unusual,
        "loopback": loopback,
        "unattributed_requests": unattributed,
    }


def _injection_reason(
    *,
    image_timestamp_mismatch_in_target: int = 0,
    module_header_mismatch_in_target: int = 0,
    unmapped_pe_in_hollowing_target: int = 0,
    hollowing_target_crashes: int = 0,
    image_timestamp_mismatches: int = 0,
    module_header_mismatches: int = 0,
    unmapped_pe_images: int = 0,
    unmapped_memory_crashes: int = 0,
    sysmon_injections: int = 0,
    unmapped_pe_in_bench_host: int = 0,
) -> str:
    """Why `process_injection` fired, naming the route that actually fired it.

    Extracted from an inline conditional chain that **had no branch for two of
    the five routes**. `module_header_mismatches` and `image_timestamp_mismatches`
    outside a hollowing target both fell through to the final `else`, which says
    *"Sysmon recorded process injection (CreateRemoteThread)."*

    That is not a cosmetic slip. On run `677547d9` Dridex hollowed a copy of
    itself: 10 `header_mismatch` verdicts, `sysmon_injections` **0**, and the
    card rendered `detail: "0 injection event(s) ..."` directly above
    `reason: "Sysmon recorded process injection"`. The score was right and the
    sentence under it was false, which is worse than saying nothing.

    Ordered strongest first, and the in-target routes lead because they are what
    `strong` rests on. The final line is reachable only when `sysmon_injections`
    is the reason, so it can no longer be reached by a run where Sysmon saw
    nothing.
    """
    if image_timestamp_mismatch_in_target:
        return ("Windows recorded a different image timestamp for a binary "
                "loaders commonly hollow than the file it was started from -- "
                "the process was running something other than its own image.")
    if module_header_mismatch_in_target:
        return ("A loaded module in a binary loaders commonly hollow disagrees "
                "with the file on disk it claims to be.")
    if unmapped_pe_in_hollowing_target:
        return ("A PE image was found in the memory of a binary loaders "
                "commonly hollow, at an address that process's own module list "
                "does not cover -- an executable the loader never mapped.")
    if hollowing_target_crashes:
        return ("A binary loaders commonly hollow, started by the sample, "
                "faulted at an address with no module mapped there -- it was "
                "executing injected code.")
    # Decisive wherever it sits, and no longer conditioned on the process's
    # name: framework assemblies are excluded by their own metadata now, so
    # what reaches this count is an image nothing explains. This is the route
    # that was missing the payload in `SecurityHealthHost.exe`.
    # Before the general sentence, because "the process" there would be the
    # bench's own rundll32 -- true, and it hides the useful part: a DLL put an
    # executable into the host it was given. Not hollowing; nobody had to
    # hollow a process the bench started for the sample. As strong as any
    # unmapped image, so only the words change.
    if unmapped_pe_in_bench_host:
        return ("A PE image is present in the memory of the rundll32 the "
                "bench started to host this DLL, at an address no loaded "
                "module covers -- the DLL unpacked or loaded an executable "
                "the loader never mapped. This is not hollowing: the bench "
                "chose the host.")
    if unmapped_pe_images:
        return ("A PE image is present in process memory at an address no "
                "loaded module covers, and it is not a framework assembly the "
                "process mapped to read -- an executable the loader never "
                "mapped.")
    # The two routes the old chain omitted. Both are real evidence of a hollow;
    # they are only not `strong` because the host is not a binary loaders
    # commonly hollow -- a sample that hollows a copy of itself, which is what
    # four of five samples run so far actually do.
    if image_timestamp_mismatches:
        return ("A running image does not match the file it was started from. "
                "The process is not one loaders commonly hollow, so this is "
                "reported without being treated as decisive on its own.")
    if module_header_mismatches:
        return ("A loaded module disagrees with the file on disk it claims to "
                "be -- a different build at the same base. The process is not "
                "one loaders commonly hollow, so this is reported without being "
                "treated as decisive on its own.")
    if unmapped_memory_crashes:
        return ("A process in the sample's tree faulted at an address with "
                "no module mapped there. In a managed process that can also "
                "be JIT-compiled code, so this is reported without being "
                "treated as decisive on its own.")
    if sysmon_injections:
        return "Sysmon recorded process injection (CreateRemoteThread)."
    # Unreachable while `present` requires one of the five, and stated rather
    # than defaulted: a category that fired for no nameable reason is a bug in
    # the caller, not a sentence to invent.
    return "No injection route reported a finding."


def _evidence_categories(
    *,
    memory_only_rules: list[Any],
    sysmon_injections: int,
    unmapped_memory_crashes: int,
    hollowing_target_crashes: int,
    unmapped_pe_images: int,
    unmapped_pe_in_hollowing_target: int,
    unmapped_pe_in_bench_host: int = 0,
    image_timestamp_mismatches: int = 0,
    image_timestamp_mismatch_in_target: int = 0,
    module_header_mismatches: int = 0,
    module_header_mismatch_in_target: int = 0,
    sysmon_high: int,
    suspicious_tasks: int,
    suspicious_services: int,
    autoruns_suspicious: int,
    suspicious_dropped: int,
    notable_domains: int,
    host_domains: int,
    external_destinations: int,
    unusual_ports: int,
    suspicious_scriptblocks: int,
) -> list[dict[str, Any]]:
    """The independent kinds of evidence a run can produce.

    Each entry is one claim about the sample, and they are deliberately
    unequal in kind rather than in weight: "it unpacked something", "it
    injected", "it installed persistence", "it called home". Corroboration
    across them is what the verdict is built on, so a category must fire at
    most once however many events back it -- otherwise a single chatty
    behaviour outvotes three quiet ones and the model is volume-driven again.

    ``present`` is the observation; ``strong`` is the observation being
    emphatic enough that it does not need corroborating.
    """
    persistence_total = suspicious_tasks + suspicious_services + autoruns_suspicious

    return [
        {
            "name": "packed_payload",
            "present": bool(memory_only_rules),
            "strong": len(memory_only_rules) >= STRONG_MEMORY_ONLY_RULES,
            "detail": f"{len(memory_only_rules)} rule(s) matched memory but not disk",
            "reason": (
                "YARA matched in process memory but not on disk "
                f"({', '.join(str(r) for r in memory_only_rules[:3])}), indicating a "
                "payload that was packed or encrypted at rest."
            )
            if memory_only_rules
            else "",
        },
        {
            "name": "process_injection",
            # Sysmon Event 8 is CreateRemoteThread, and process hollowing does
            # not use it -- NtUnmapViewOfSection, WriteProcessMemory and
            # SetThreadContext raise nothing. A Formbook sample hollowed
            # RegSvcs.exe and this category stayed silent, which made
            # "injection has never fired" partly a statement about the
            # detector rather than about the samples.
            #
            # A crash whose faulting module is unknown says code was executing
            # where no image is mapped. That is the same claim by a different
            # route, and it costs nothing: Windows already logged it.
            #
            # Only *strong* when the process is one loaders hollow, though.
            # In a managed process, JIT-compiled code also lives in private
            # allocations with no module mapped, so an ordinary .NET
            # application faulting in its own JITted code produces the same
            # record. The identity of the process is what separates them:
            # nothing legitimate starts RegSvcs.exe and has it fault in
            # anonymous memory.
            #
            # The third route is a PE image sitting in a dump at an address the
            # process's own module list does not cover. It is the same claim
            # again -- code is present that the loader did not map -- and it is
            # deliberately folded in here rather than scored as its own
            # category. A hollow produces the crash and the foreign image from
            # one event, and a category that fires twice for one behaviour is
            # the volume-driven model this design exists to avoid.
            #
            # Its value is that it does not need the payload to crash. Event 25
            # is silent on this technique and the crash route only fires when
            # something faults, so a loader that hollows and runs cleanly was
            # invisible to both.
            # Two further routes, folded in for exactly the reason the carver
            # was: they are the same claim reached differently, and a hollow
            # that fired all five would otherwise outvote three quiet
            # categories on its own.
            #
            # The WER route compares the TimeDateStamp Windows recorded for the
            # *running* image against the file it was started from. It needs no
            # dump at all, which is why it is here: on run d7cc5044 the watcher
            # missed the hollowed child entirely -- it lived 3.03 seconds -- and
            # this was the only route that saw the hollow while it happened.
            #
            # The module-integrity route compares a loaded module's executable
            # sections against its own file. Measured against 300 modules
            # across 12 ordinary programs it produced zero mismatches, so the
            # benign rate behind `strong` here is not a guess.
            #
            # Both are `strong` only in a binary loaders hollow, the same test
            # the other three routes use. The reason is the same too: a
            # long-running process still holding an image that has since been
            # patched on disk produces a legitimate mismatch, and Windows
            # servicing does that to something on every update. A hollowing
            # target is spawned on demand and short-lived, so it cannot have
            # outlived an update -- and nothing legitimate starts RegSvcs.exe.
            "present": (
                sysmon_injections > 0
                or unmapped_memory_crashes > 0
                or unmapped_pe_images > 0
                or image_timestamp_mismatches > 0
                or module_header_mismatches > 0
            ),
            # **The carve route no longer asks whose process it is.** The
            # `hollowing_target` test was a proxy for "this image is
            # unexplained", and it was the wrong proxy twice over. It let run
            # `c14cb5b6` grade **strong** on four framework assemblies inside a
            # legitimately spawned `csc.exe` -- reproduced exactly by a benign
            # `Add-Type`, same four images, same counts -- while the genuine
            # 258 KB payload in `SecurityHealthHost.exe` scored **nothing**,
            # because that LOLBin is not on the list. A sample picks a host
            # precisely because it is not on anyone's list.
            #
            # What made the proxy necessary was benign unmapped images, and
            # `framework_assembly` now removes them at the source, by the
            # image's own metadata rather than by the process's name.
            #
            # **The benign rate behind this, stated as what it is: 16 ordinary
            # processes on one host, zero unmapped PE images.** 12 programs on
            # 13 Aug plus 4 managed applications on 20 Aug. Those sweeps also
            # produced 870 module comparisons, but that number belongs to the
            # module-integrity pass above, not to this one --
            # `benign_baseline.py` reports *this* metric per process, so 16 is
            # the denominator here and 870 is not.
            #
            # **And note what the corpus cannot hold.** Both sweeps are ordinary
            # *running* processes; the one benign case known to produce unmapped
            # images is a *compile*, which cannot be dumped on that host at all
            # (`MiniDumpWriteDump` -> `0x80070005`). Measured in the guest it
            # gave `unmapped` 2 and 4. So this zero says ordinary desktop
            # software does not produce unmapped images -- it does not by itself
            # carry `strong` on any unmapped image anywhere. What answers the
            # compile is `framework_assembly`, not this count.
            #
            # Note the JIT argument does not apply here, only to the crash
            # route below. JITted code is an anonymous allocation; it is not a
            # PE image with a parseable header, so it cannot reach this count.
            "strong": (
                sysmon_injections >= 2
                or hollowing_target_crashes > 0
                or unmapped_pe_images > 0
                or image_timestamp_mismatch_in_target > 0
                or module_header_mismatch_in_target > 0
            ),
            "detail": (
                f"{sysmon_injections} injection event(s), "
                f"{unmapped_memory_crashes} crash(es) in unmapped memory "
                f"({hollowing_target_crashes} in a process loaders hollow), "
                f"{unmapped_pe_images} unmapped PE image(s) in memory "
                f"({unmapped_pe_in_hollowing_target} in a process loaders hollow, "
                f"{unmapped_pe_in_bench_host} in the bench's DLL host), "
                f"{image_timestamp_mismatches} running image(s) not matching the "
                f"file on disk ({image_timestamp_mismatch_in_target} in a process "
                f"loaders hollow), "
                f"{module_header_mismatches} loaded module(s) disagreeing with "
                f"their file ({module_header_mismatch_in_target} in a process "
                f"loaders hollow)"
            ),
            "reason": _injection_reason(
                image_timestamp_mismatch_in_target=image_timestamp_mismatch_in_target,
                module_header_mismatch_in_target=module_header_mismatch_in_target,
                unmapped_pe_in_hollowing_target=unmapped_pe_in_hollowing_target,
                unmapped_pe_in_bench_host=unmapped_pe_in_bench_host,
                hollowing_target_crashes=hollowing_target_crashes,
                image_timestamp_mismatches=image_timestamp_mismatches,
                module_header_mismatches=module_header_mismatches,
                unmapped_pe_images=unmapped_pe_images,
                unmapped_memory_crashes=unmapped_memory_crashes,
                sysmon_injections=sysmon_injections,
            ),
        },
        {
            "name": "credential_access_or_tampering",
            "present": sysmon_high > 0,
            "strong": sysmon_high >= 3,
            "detail": f"{sysmon_high} high-signal Sysmon event(s)",
            "reason": (
                "Sysmon recorded high-signal behaviour (credential access, process "
                "tampering, or WMI persistence)."
            ),
        },
        {
            "name": "persistence_installed",
            "present": persistence_total > 0,
            "strong": persistence_total >= 2,
            "detail": (
                f"{suspicious_tasks} task(s), {suspicious_services} service(s), "
                f"{autoruns_suspicious} autoruns entry(s)"
            ),
            "reason": (
                "A suspicious scheduled task, service or startup entry appeared "
                "that was not present before the run."
            ),
        },
        {
            "name": "payload_dropped",
            "present": suspicious_dropped > 0,
            "strong": suspicious_dropped >= 2,
            "detail": f"{suspicious_dropped} suspicious dropped file(s)",
            "reason": "The sample wrote a file that triages as suspicious.",
        },
        {
            "name": "external_contact",
            # Under FakeNet every destination resolves locally, so the name the
            # sample asked for is the evidence -- not the address it got.
            # Scoring external IPs alone reported the AgentTesla run, which
            # authenticated to its C2 and uploaded stolen data, as having
            # contacted nothing.
            #
            # Both halves are attributed to the sample. The host's own lookups
            # and connections are counted separately and never scored.
            #
            # A connection on a non-standard port makes this present in its own
            # right, and not only strong. A Remcos run dialled a hard-coded
            # 62.60.226.68:24042 with no DNS lookup at all, so notable_domains
            # was 0; FakeNet diverted the connection so the pcap logged none and
            # external_destinations was 0 too. The diverter's per-process record
            # had it, attribution resolved it to the sample's own smng.exe, and
            # `sample_unusual_ports` named it exactly -- and then the category
            # never fired, because `strong` is only ever consulted for a
            # category that is already present. A C2 contact the pipeline
            # watched, attributed and flagged scored nothing, and the run landed
            # a whole verdict band low.
            "present": (
                notable_domains > 0
                or external_destinations > 0
                or unusual_ports > 0
            ),
            "strong": unusual_ports > 0,
            "detail": (
                f"{notable_domains} non-baseline domain(s) from the sample, "
                f"{external_destinations} external destination(s), "
                f"{unusual_ports} connection(s) on a non-standard port "
                f"({host_domains} further non-baseline lookup(s) by other "
                f"processes, not scored)"
            ),
            "reason": (
                "The sample resolved or connected to a destination that is not "
                "part of the Windows baseline."
            ),
        },
        {
            "name": "scripted_execution",
            "present": suspicious_scriptblocks > 0,
            "strong": suspicious_scriptblocks >= 2,
            "detail": f"{suspicious_scriptblocks} suspicious script block(s)",
            "reason": "PowerShell executed script text that triages as suspicious.",
        },
    ]


def trusted_autoruns_diff(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    """The Autoruns diff, or an unavailable marker when it measured nothing.

    **An empty "before" snapshot is not a baseline.** When `autorunsc` times
    out before the run it leaves a 0-byte CSV, the diff then reads every
    autostart entry on the guest as new, and `persistence_installed` went
    strong on it: 106 "new" entries, identical across unrelated benign
    programs. Found 2 Oct in `benign-wide` (10 of 26 runs, all banding
    Corroborated 50 on it) and present on 4 samples of `mal-112b` too -- every
    time with `autoruns_before_status` reading "timed out after 180 seconds".

    A diff whose "before" side is empty while its "after" side is not is
    treated as not collected, the same as a collector that never ran. Judged
    from the counts alone, so a stored run summary -- which keeps only the
    counts -- gets the same answer at rescore as it would at detonation.
    """
    if not isinstance(summary, dict):
        return summary
    if summary.get("available") is False:
        return summary
    counts = summary.get("counts", {}) or {}
    before = int(counts.get("before_total", 0) or 0)
    after = int(counts.get("after_total", 0) or 0)
    if before == 0 and after > 0:
        return {
            "available": False,
            "reason": (f"the before snapshot is empty against {after} entries after, "
                       "so the diff cannot tell new entries from existing ones"),
            "counts": {},
        }
    return summary


def comparable_snapshot_diff(
    diff: dict[str, Any],
    before_status: dict[str, Any] | None,
    after_status: dict[str, Any] | None,
    what: str,
) -> dict[str, Any]:
    """A task or service diff, or an unavailable marker when the two sides differ.

    **Both snapshots must have succeeded, by the same method.** Each collector
    falls back from its PowerShell cmdlet to a command-line tool when the
    cmdlet times out, and the two produce differently shaped records -- so a
    "before" taken one way against an "after" taken the other compares every
    entry as modified. Found 6 Oct on `benign-wide` `crashhelper_e66cae5f`:
    `Get-ScheduledTask` timed out before the run, the fallback `schtasks.exe`
    took the baseline, the cmdlet took the after, and all 260 tasks read as
    modified -- 99 of them suspicious, which alone put a Mozilla crash helper
    at Corroborated. A failed "before" is worse still: an empty baseline makes
    every entry new, the same fault as an empty Autoruns snapshot.

    Not collected, rather than zero: the run could not see whether anything
    changed, which is a different statement from "nothing changed".
    """
    before = before_status if isinstance(before_status, dict) else {}
    after = after_status if isinstance(after_status, dict) else {}
    if not (before.get("success") and after.get("success")):
        failed = "before" if not before.get("success") else "after"
        reason = f"the {failed} {what} snapshot failed"
    elif before.get("method") != after.get("method"):
        reason = (f"the {what} snapshots were taken by different methods "
                  f"({before.get('method')} before, {after.get('method')} after), "
                  "so every entry compares as changed")
    else:
        return diff
    return {"available": False, "reason": reason, "counts": {}}


def _stored_diff_counts(diff: Any) -> dict[str, Any]:
    """A diff as the run summary stores it: its counts, flat, plus any marker.

    Flat because every run summary already written stores it that way and
    `runcontrol.rescore` reads that form back. The unavailable marker rides
    along so a rescore reads an unmeasured diff as unmeasured.
    """
    if not isinstance(diff, dict):
        return {}
    stored = dict(diff.get("counts", {}) or {})
    if diff.get("available") is False:
        stored.update(available=False, reason=diff.get("reason", ""))
    return stored


def calculate_dynamic_score(
    findings_summary: dict[str, Any],
    task_diff_summary: dict[str, Any],
    service_diff_summary: dict[str, Any],
    dropped_files_summary: dict[str, Any],
    autoruns_diff_summary: dict[str, Any] | None = None,
    sysmon_summary: dict[str, Any] | None = None,
    network_summary: dict[str, Any] | None = None,
    fakenet_summary: dict[str, Any] | None = None,
    memory_yara_summary: dict[str, Any] | None = None,
    powershell_summary: dict[str, Any] | None = None,
    crash_summary: dict[str, Any] | None = None,
    pe_carve_summary: dict[str, Any] | None = None,
    module_integrity_summary: dict[str, Any] | None = None,
    run_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The run's verdict, from its evidence and from what it was able to watch.

    `run_record` is the run summary's own keys, or a dict of the same keys: see
    `run_record_gaps`. Without it, nothing is read as unwatched beyond what the
    summaries themselves say, which is how every caller before 1 Dec scored.
    """
    # **What the run's record says measured nothing is dropped before anything
    # is counted**, as the live run already drops a diff against a failed
    # snapshot: it is not evidence, and the coverage check below must see it
    # unavailable too. Reassigned, not shadowed, for that reason.
    did_not_run, dark = run_record_gaps(run_record)

    def _unless_dark(name: str, summary: Any) -> Any:
        if name in dark and (not isinstance(summary, dict) or summary.get("available", True)):
            return {"available": False, "reason": dark[name], "counts": {}}
        return summary

    dropped_files_summary = _unless_dark("dropped_files_summary", dropped_files_summary)
    autoruns_diff_summary = _unless_dark("autoruns_diff_summary",
                                         trusted_autoruns_diff(autoruns_diff_summary))

    counts = findings_summary.get("counts", {}) if isinstance(findings_summary, dict) else {}
    task_counts = task_diff_summary.get("counts", {}) if isinstance(task_diff_summary, dict) else {}
    service_counts = service_diff_summary.get("counts", {}) if isinstance(service_diff_summary, dict) else {}
    dropped = dropped_files_summary if isinstance(dropped_files_summary, dict) else {}
    autoruns_counts = (
        autoruns_diff_summary.get("counts", {})
        if isinstance(autoruns_diff_summary, dict)
        else {}
    )

    sysmon = sysmon_summary if isinstance(sysmon_summary, dict) else {}
    network_counts = (
        network_summary.get("counts", {}) if isinstance(network_summary, dict) else {}
    )
    fakenet_counts = (
        fakenet_summary.get("counts", {}) if isinstance(fakenet_summary, dict) else {}
    )

    interesting_events = int(counts.get("interesting_events", 0) or 0)
    process_creates = int(counts.get("process_creates", 0) or 0)
    network_events = int(counts.get("network_events", 0) or 0)
    file_write_events = int(counts.get("file_write_events", 0) or 0)
    suspicious_path_hits = int(counts.get("suspicious_path_hits", 0) or 0)
    persistence_hits = int(counts.get("persistence_hits", 0) or 0)
    lolbin_processes = int(counts.get("lolbin_processes", 0) or 0)

    suspicious_tasks = int(task_counts.get("suspicious_new_or_modified", 0) or 0)
    suspicious_services = int(service_counts.get("suspicious_new_or_modified", 0) or 0)
    suspicious_dropped = int(dropped.get("suspicious", 0) or 0)

    autoruns_new = int(autoruns_counts.get("new_entries", 0) or 0)
    autoruns_modified = int(autoruns_counts.get("modified_entries", 0) or 0)
    autoruns_suspicious = int(autoruns_counts.get("suspicious_new_or_modified", 0) or 0)

    sysmon_injections = len(sysmon.get("injection_events", []) or [])
    sysmon_high = int(sysmon.get("high_severity_count", 0) or 0)

    memory_yara = memory_yara_summary if isinstance(memory_yara_summary, dict) else {}
    memory_yara_counts = memory_yara.get("counts", {}) or {}
    memory_only_rules = list(memory_yara.get("memory_only_rules", []) or [])
    memory_yara_matches = int(memory_yara_counts.get("total_matches", 0) or 0)

    network_unusual_ports = int(network_counts.get("unusual_ports", 0) or 0)
    fakenet_dns = int(fakenet_counts.get("dns_requests", 0) or 0)

    # A capture records the whole host. Scoring raw domain and request counts
    # charges the sample for Windows' own certificate-revocation and telemetry
    # traffic, so only non-baseline indicators count toward the score.
    ioc_counts = (
        network_summary.get("iocs", {}).get("counts", {})
        if isinstance(network_summary, dict) and isinstance(network_summary.get("iocs"), dict)
        else {}
    )
    if ioc_counts:
        network_destinations = int(ioc_counts.get("external_ips", 0) or 0)
        network_http = int(ioc_counts.get("notable_urls", 0) or 0)
    else:
        network_destinations = int(network_counts.get("unique_destinations", 0) or 0)
        network_http = int(network_counts.get("http_requests", 0) or 0)

    # Which domains *the sample* asked for.
    #
    # Not FakeNet's log and not the pcap: both record the whole host. A single
    # AgentTesla run had ten names in the FakeNet log, nine of them Windows' own
    # -- telemetry, Edge, PTR lookups -- while OneDrive, M365Copilot and
    # msedgewebview2 all connected during the window. Those nine happened to
    # classify as baseline, so the count came out right by luck; one
    # non-baseline lookup by any of those processes would have scored as the
    # sample's C2 contact.
    #
    # Sysmon's DNS list is attributed and already has analyzer and noise
    # lookups removed, which makes it the only honest source here. This is the
    # same rule the findings already follow: attribute by lineage or by
    # requesting process, never by a list of everything else.
    sysmon_domains = [
        name
        for name in (sysmon.get("dns_queries", []) or [])
        if not is_baseline_domain(name) and not is_local_discovery_domain(name)
    ]
    notable_domains = len(set(sysmon_domains))

    # Everything the host asked for that was *not* the sample's, kept so a run
    # that could not attribute is distinguishable from a quiet one.
    host_domains = len(
        {
            name
            for name in (
                (fakenet_summary or {}).get("dns_requests", [])
                if isinstance(fakenet_summary, dict)
                else []
            )
            if not is_baseline_domain(name) and not is_local_discovery_domain(name)
        }
    ) - notable_domains

    sample_names, windows_response_names = _sample_process_names(findings_summary)
    attributed = _attributed_connections(fakenet_summary, sample_names, _sample_pids(findings_summary))

    powershell = powershell_summary if isinstance(powershell_summary, dict) else {}
    suspicious_scriptblocks = int(
        (powershell.get("counts", {}) or {}).get("blocks_suspicious", 0) or 0
    )

    crashes = crash_summary if isinstance(crash_summary, dict) else {}
    unmapped_memory_crashes = int(
        (crashes.get("counts", {}) or {}).get("crashes_in_unmapped_memory", 0) or 0
    )
    hollowing_target_crashes = int(
        (crashes.get("counts", {}) or {}).get("crashes_in_hollowing_target", 0) or 0
    )

    carved = pe_carve_summary if isinstance(pe_carve_summary, dict) else {}
    carve_counts = carved.get("counts", {}) or {}
    unmapped_pe_images = int(carve_counts.get("unmapped_images", 0) or 0)
    unmapped_pe_in_hollowing_target = int(
        carve_counts.get("unmapped_in_hollowing_target", 0) or 0
    )
    unmapped_pe_in_bench_host = int(
        carve_counts.get("unmapped_in_bench_host", 0) or 0
    )

    # The WER route. `available` is checked rather than the count alone: a run
    # that could compare nothing must not read the same as one that compared
    # and agreed.
    stamps = (crashes.get("image_timestamps", {}) or {})
    stamp_counts = stamps.get("counts", {}) or {}
    image_timestamp_mismatches = (
        int(stamp_counts.get("mismatch", 0) or 0) if stamps.get("available") else 0
    )
    image_timestamp_mismatch_in_target = (
        int(stamp_counts.get("mismatch_in_hollowing_target", 0) or 0)
        if stamps.get("available") else 0
    )

    # The module-integrity route, same contract.
    integrity = module_integrity_summary if isinstance(module_integrity_summary, dict) else {}
    integrity_counts = integrity.get("counts", {}) or {}
    module_header_mismatches = (
        int(integrity_counts.get("header_mismatch", 0) or 0)
        if integrity.get("available") else 0
    )
    module_header_mismatch_in_target = (
        int(integrity.get("header_mismatch_in_hollowing_target", 0) or 0)
        if integrity.get("available") else 0
    )

    # --- Context: how busy the run was ------------------------------------
    #
    # Volume is not evidence. Two runs of the same control produced scores nine
    # points apart on identical code, purely from background noise, so this is
    # clamped as a whole: it can colour a verdict but it must never set one.
    context_score = 0
    context_score += min(interesting_events, 10)
    context_score += min(process_creates, 10)
    context_score += min(network_events, 10)
    context_score += min(file_write_events, 10)
    context_score += min(suspicious_path_hits, 10) * 2
    context_score += min(persistence_hits, 10) * 3
    context_score += min(lolbin_processes, 3) * 2
    context_score += min(autoruns_new, 5)
    context_score += min(autoruns_modified, 5)
    context_score += min(memory_yara_matches, 10)
    context_score += min(network_destinations, 10)
    context_score += min(network_http, 10)
    context_score += min(fakenet_dns, 10)
    context_score = min(context_score, MAX_CONTEXT_SCORE)

    # --- Evidence: what the sample was actually seen to do -----------------
    categories = _evidence_categories(
        memory_only_rules=memory_only_rules,
        sysmon_injections=sysmon_injections,
        unmapped_memory_crashes=unmapped_memory_crashes,
        hollowing_target_crashes=hollowing_target_crashes,
        unmapped_pe_images=unmapped_pe_images,
        unmapped_pe_in_hollowing_target=unmapped_pe_in_hollowing_target,
        unmapped_pe_in_bench_host=unmapped_pe_in_bench_host,
        image_timestamp_mismatches=image_timestamp_mismatches,
        image_timestamp_mismatch_in_target=image_timestamp_mismatch_in_target,
        module_header_mismatches=module_header_mismatches,
        module_header_mismatch_in_target=module_header_mismatch_in_target,
        sysmon_high=sysmon_high,
        suspicious_tasks=suspicious_tasks,
        suspicious_services=suspicious_services,
        autoruns_suspicious=autoruns_suspicious,
        suspicious_dropped=suspicious_dropped,
        notable_domains=notable_domains,
        host_domains=max(host_domains, 0),
        external_destinations=network_destinations,
        # The diverter's per-process record, not the pcap's host-wide count.
        # The pcap missed the AgentTesla FTP session entirely.
        unusual_ports=len(attributed["unusual_ports"]) or network_unusual_ports,
        suspicious_scriptblocks=suspicious_scriptblocks,
    )

    # --- Which collectors were actually able to look ------------------------
    #
    # A summary carries `available: False` when its collector was disabled for
    # the run or failed to start; no key at all means it ran. Without this, a
    # run with Sysmon switched off reports exactly the silence of a run where
    # Sysmon watched and saw nothing -- and only one of those is evidence.
    #
    # A category counts as collected when *any* of its sources ran, because any
    # one of them can make it fire. That understates uncertainty where a
    # category has three routes and two are dark; carrying the missing sources
    # rather than a single bit is a question for the combiner, not for here.
    summaries = {
        "memory_yara_summary": memory_yara_summary,
        "sysmon_summary": sysmon_summary,
        "crash_summary": crash_summary,
        "pe_carve_summary": pe_carve_summary,
        "task_diff_summary": task_diff_summary,
        "service_diff_summary": service_diff_summary,
        "autoruns_diff_summary": autoruns_diff_summary,
        "dropped_files_summary": dropped_files_summary,
        "network_summary": network_summary,
        "fakenet_summary": fakenet_summary,
        "powershell_summary": powershell_summary,
    }
    # The run's record has already darkened what it says measured nothing (top
    # of this function); `CATEGORY_REQUIRES` and a sample that never ran are
    # applied here. See `run_record_gaps`.
    def _dark(name: str) -> str | None:
        source = summaries.get(name) or {}
        if source.get("available", True):
            return None
        return str(source.get("reason") or source.get("note") or f"{name} was not collected")

    uncollected_reasons: dict[str, str] = {}
    for entry in categories:
        feeds = CATEGORY_SOURCES.get(entry["name"], ())
        missing = [why for why in map(_dark, CATEGORY_REQUIRES.get(entry["name"], ())) if why]
        if did_not_run:
            why = did_not_run
        elif missing:
            why = missing[0]
        elif feeds and all(_dark(name) for name in feeds):
            why = "; ".join(dict.fromkeys(_dark(name) for name in feeds))
        else:
            why = ""
        # **What fired stays collected.** A category the run saw is evidence
        # whatever else was dark, and `Category` refuses present-but-uncollected.
        entry["collected"] = entry["present"] or not why
        if not entry["collected"]:
            uncollected_reasons[entry["name"]] = why

    # --- Verdict: corroboration, not volume --------------------------------
    #
    # The bands moved to `verdict/` in Phase 1 of `docs/SCORING.md` so that
    # static, spec and the rest band the same way. They are unchanged by the
    # move, and `test_score_discrimination.py` passing untouched is the check
    # that says so -- if that file ever needs editing to accommodate this call,
    # the model drifted and that is a finding rather than a chore.
    #
    # `third_party_dissent` is not passed here on purpose. VirusTotal is a
    # case-level fact, not a run-level one, and a dynamic run has no business
    # knowing about it.
    banded = band(
        [
            Category(
                name=entry["name"],
                module="dynamic",
                collected=entry["collected"],
                present=entry["present"],
                strong=entry["strong"],
                detail=entry.get("detail", ""),
                reason=entry.get("reason", ""),
            )
            for entry in categories
        ],
        context_score=context_score,
    )

    present = [c for c in categories if c["present"]]
    strong = [c for c in present if c["strong"]]

    # Why each unknown category is unknown, in the record beside the list.
    # Only when there is one, so a rescore of a run with nothing dark writes
    # back exactly what it read.
    coverage = {"uncollected_reasons": uncollected_reasons} if uncollected_reasons else {}

    score = banded.score
    severity = banded.severity
    verdict = banded.verdict

    # Retained under their original names: the report and the controls read
    # these. The floor is the single-category case -- one decisive observation
    # with nothing corroborating it -- which is what the old qualitative
    # escalation was reaching for.
    floor_applied = banded.severity_floor_applied
    floor_reason = banded.severity_floor_reason

    return {
        "score": score,
        "severity": severity,
        "verdict": verdict,
        "context_score": context_score,
        # Only what fired. An absent category is not a finding, and listing all
        # seven every run would bury the two that matter.
        "evidence_categories": present,
        # **The whole set, for the combiner.** `evidence_categories` is written
        # for a reader; this is written for `verdict.combine`, which needs the
        # absent and uncollected ones too -- pooling across modules is only
        # meaningful if each module says what it looked for, not just what it
        # found. Deriving the missing entries from the present ones would work
        # today and break the first time a category is added.
        "categories": [
            {
                "name": entry["name"],
                "module": "dynamic",
                "collected": entry["collected"],
                "present": entry["present"],
                "strong": entry["strong"],
                "detail": entry.get("detail", ""),
                "reason": entry.get("reason", ""),
            }
            for entry in categories
        ],
        "evidence_counts": {
            "categories_present": len(present),
            "categories_strong": len(strong),
            # New in Phase 1. A category whose collector never ran is unknown,
            # not absent, and a reader who cannot see the difference will read
            # a disabled collector as a clean result.
            "categories_unknown": banded.categories_unknown,
        },
        "coverage_complete": banded.coverage_complete,
        "uncollected_categories": list(banded.unknown_names),
        **coverage,
        # What was attributed to the sample versus what the host did anyway.
        # Kept because a scorer that quietly reads host-wide telemetry is
        # indistinguishable from one that does not, until a sample proves it.
        "network_attribution": {
            "sample_processes": sorted(sample_names),
            "sample_domains": sorted(set(sysmon_domains)),
            "sample_destinations": attributed["destinations"],
            "sample_unusual_ports": attributed["unusual_ports"],
            # Kept out of the score, kept in the record. See `_is_loopback`.
            "sample_loopback": attributed["loopback"],
            "other_process_requests": attributed["unattributed_requests"],
            "other_non_baseline_domains": max(host_domains, 0),
            # Removed from the sample's set after lineage put them there, and
            # named rather than counted: WER connecting to report the sample's own
            # crash is not the sample reaching a C2, and the two must not read
            # alike. Their requests fall into other_process_requests above.
            "windows_response_processes": sorted(windows_response_names),
        },
        "severity_floor_applied": floor_applied,
        "severity_floor_reason": floor_reason,
        # One model now, shared with static and the rest. The dynamic-only
        # `dynamic-corroboration-v3` retires with this change; output carrying
        # it came from before the modules were unified.
        "score_model": banded.score_model,
        "score_notes": [
            "The verdict comes from how many independent kinds of evidence agree, "
            "not from the total. Volume is capped at "
            f"{MAX_CONTEXT_SCORE} points so background noise cannot move a band.",
            "One kind of evidence on its own is Medium / Needs Review. That is "
            "deliberately where the benign memory canary lands, and it is the "
            "band a single unexplained observation belongs in.",
            "A category counts as strong when it is emphatic in its own right: "
            f"{STRONG_MEMORY_ONLY_RULES}+ distinct rules matching memory but not "
            "disk, a connection to a non-standard port, repeat injection, or a "
            "crash inside a binary loaders hollow. One strong category, or two "
            "of any kind, reaches High.",
            "Three agreeing categories, or two strong ones, is Likely Malicious. "
            "Nothing a legitimate installer does produces that combination.",
            "Absence of a category means it was not observed, which is not the "
            "same as it not happening. Check the telemetry coverage and any "
            "warnings before reading a low verdict as a clean one.",
        ],
    }

def run_dynamic_analysis(
    config: dict[str, Any],
    status_cb: StatusCallback = None,
    cancel_event: CancelEvent = None,
) -> dict[str, Any]:
    # Fresh timing sequence, so the first line of a run is not tagged with the
    # gap since whatever ran before it.
    _reset_emit_clock()
    sample_path = Path(config["sample_path"])
    root_case_dir = Path(config["case_dir"])
    timeout_seconds = int(config.get("timeout_seconds", 180))
    
    minimum_observation_seconds = int(config.get("minimum_observation_seconds", 30))
    post_exit_observation_seconds = int(config.get("post_exit_observation_seconds", 120))
    installer_observation_mode = bool(config.get("installer_observation_mode", True))

    # The base window above is a guess about dormancy, and dormancy is not a
    # property of the sample: one AgentTesla binary sat quiet for between 21 and
    # 83 seconds across six runs of the same file.
    #
    # The cap is *total* observation, not extra: the window starts at
    # timeout_seconds and grows toward this. So it has to clear the sleep being
    # outlasted with room to watch what happens afterwards. 600s covers the
    # five-minute evasion sleep this exists for and leaves five minutes to
    # observe the wake; a 300s cap would buy four extension steps and could not
    # catch that sleep at all.
    #
    # It only ever applies to a sample still running and still silent. Anything
    # that exits, or spawns, ends on the normal path, so a high cap costs
    # nothing on a run that goes normally.
    #
    # Where it does cost is a sample that is resident by design. A mimikatz
    # control sat at its interactive prompt -- alive and childless, which the
    # probe cannot distinguish from a crypter asleep -- and ran to the full cap
    # for nothing: 1148s against 271s on a fixed window. That is what the
    # per-run switch is for, and both control READMEs say to turn it off.
    # Lowering the cap is the wrong lever; it penalises the real samples this
    # is meant to catch without fixing the resident case.
    adaptive_observation = bool(config.get("adaptive_observation", True))
    max_observation_seconds = max(
        int(config.get("max_observation_seconds", 600)), timeout_seconds
    )
    observation_extension_seconds = int(config.get("observation_extension_seconds", 30))

    run_profile = str(config.get("run_profile", "standard") or "standard").strip().lower()
    if run_profile not in {"quick", "standard", "deep"}:
        run_profile = "standard"

    run_id = str(config.get("run_id") or uuid.uuid4())
    test_name = str(config.get("test_name") or sample_path.stem or "dynamic_test")

    # Create separate folder per test run.
    run_case_dir = _build_run_case_dir(root_case_dir, run_id=run_id, test_name=test_name)

    _emit(status_cb, f"Preparing case folders in run directory: {run_case_dir}")
    paths = build_case_paths(run_case_dir)

    run_config_path = paths["metadata"] / "run_config.json"
    sample_info_path = paths["metadata"] / "sample_info.json"
    run_summary_path = paths["metadata"] / "dynamic_run_summary.json"

    # From here on every status line is also written to disk. Done as soon as
    # the case directory exists rather than at the top of the run, because the
    # path is what makes the log exportable -- the handful of lines before this
    # are setup and carry no timings worth keeping.
    _reset_emit_clock(paths["metadata"] / "status.log")

    procmon_enabled = bool(config.get("procmon_enabled", False))
    procmon_path = config.get("procmon_path")
    procmon_config_path = config.get("procmon_config_path")
    # Who records the activity the pipeline reads as Procmon's CSV: "procmon"
    # (default) or "etw", a kernel trace converted into the same CSV through
    # the same config's filter (`etw_session`, `etw_activity`).
    # `procmon_enabled` stays the switch for collecting activity at all, so
    # everything downstream of the CSV is the same for both. Checked here,
    # before anything starts, so a typo cannot cost a run its activity.
    activity_backend = str(config.get("activity_backend") or DEFAULT_ACTIVITY_BACKEND).lower()
    if activity_backend not in ACTIVITY_BACKENDS:
        raise ValueError(f"activity_backend must be one of {ACTIVITY_BACKENDS}, not {activity_backend!r}")
    activity_label = "Procmon" if activity_backend == "procmon" else "kernel trace"
    kernel_trace: KernelTrace | None = None
    etw_activity_result: dict[str, Any] = {}

    # Read here rather than at capture start so a run that never gets that far
    # still records which filter it would have used.
    procmon_filter = describe_procmon_filter(procmon_config_path)

    procmon_backing = paths["procmon"] / "raw.pml"
    activity_etl = paths["procmon"] / "kernel.etl"
    procmon_csv = paths["procmon"] / "export.csv"
    procmon_json = paths["procmon"] / "parsed_events.json"
    procmon_interesting_json = paths["procmon"] / "interesting_events.json"
    vm_artifact_reads_json = paths["procmon"] / "vm_artifact_reads.json"
    vm_check_bail_json = paths["procmon"] / "vm_check_and_bail.json"
    ntdll_unhooking_json = paths["procmon"] / "ntdll_unhooking.json"

    tasks_before_json = paths["persistence"] / "tasks_before.json"
    tasks_after_json = paths["persistence"] / "tasks_after.json"
    task_diffs_json = paths["persistence"] / "task_diffs.json"

    services_before_json = paths["persistence"] / "services_before.json"
    services_after_json = paths["persistence"] / "services_after.json"
    service_diffs_json = paths["persistence"] / "service_diffs.json"

    autoruns_enabled = bool(config.get("autoruns_enabled", True))
    autoruns_deep_scan = bool(config.get("autoruns_deep_scan", run_profile == "deep"))
    autoruns_timeout_seconds = int(config.get("autoruns_timeout_seconds",
                                              DEFAULT_AUTORUNS_TIMEOUT_SECONDS))
    autorunsc_path = Path(config.get("autorunsc_path") or _default_autorunsc_path())
    autoruns_backend = str(config.get("autoruns_backend") or DEFAULT_AUTORUNS_BACKEND).lower()
    if autoruns_backend not in AUTORUNS_BACKENDS:
        raise ValueError(f"autoruns_backend must be one of {AUTORUNS_BACKENDS}, not {autoruns_backend!r}")
    autoruns_shadow = _autoruns_shadow_for(config, autoruns_backend)

    autoruns_before_csv = paths["autoruns"] / "autoruns_before.csv"
    autoruns_after_csv = paths["autoruns"] / "autoruns_after.csv"
    autoruns_diff_json = paths["autoruns"] / "autoruns_diff.json"

    dropped_files_json = paths["files"] / "dropped_files.json"
    dropped_files_summary_json = paths["files"] / "dropped_files_summary.json"
    findings_json = paths["reports"] / "dynamic_findings.json"

    # --- Tier 1 telemetry: Sysmon, packet capture, simulated internet -------
    sysmon_enabled = bool(config.get("sysmon_enabled", True))
    sysmon_path = config.get("sysmon_path") or ""
    # "sysmon" (default) or "etw": Sysmon's events from the kernel trace and a
    # provider trace (`etw_sysmon`), into the same `sysmon_events.json`, so the
    # summary, the lineage and the score read them unchanged. Checked before
    # anything starts, as the activity backend is.
    sysmon_backend = str(config.get("sysmon_backend") or DEFAULT_SYSMON_BACKEND).lower()
    if sysmon_backend not in SYSMON_BACKENDS:
        raise ValueError(f"sysmon_backend must be one of {SYSMON_BACKENDS}, not {sysmon_backend!r}")
    provider_trace: ProviderTrace | None = None
    etw_sysmon_result: dict[str, Any] = {}
    provider_etl = paths["sysmon"] / "providers.etl"
    # ETW beside Procmon and Sysmon, for measuring the switch run by run
    # (`recorders_for`); "" for none.
    activity_shadow_backend = _shadow_backend(config, "activity_shadow_backend")
    sysmon_shadow_backend = _shadow_backend(config, "sysmon_shadow_backend")
    activity_shadow_result: dict[str, Any] = {}
    sysmon_shadow_result: dict[str, Any] = {}
    recorders = recorders_for(procmon_enabled, activity_backend, sysmon_enabled, sysmon_backend,
                              activity_shadow_backend, sysmon_shadow_backend)
    sysmon_evtx = paths["sysmon"] / "sysmon_events.evtx"
    sysmon_events_json = paths["sysmon"] / "sysmon_events.json"
    sysmon_summary_json = paths["sysmon"] / "sysmon_summary.json"
    powershell_blocks_json = paths["sysmon"] / "powershell_scriptblocks.json"

    pcap_enabled = bool(config.get("pcap_enabled", True))
    dumpcap_path = config.get("dumpcap_path") or ""
    # Who captures ("auto", "dumpcap", "pktmon") and who reads the capture
    # ("tshark", "native"): see `network_capture.CAPTURE_BACKENDS`. Checked
    # here, before anything starts, so a typo cannot cost a run its capture.
    capture_backend = str(config.get("capture_backend") or DEFAULT_CAPTURE_BACKEND).lower()
    if capture_backend not in CAPTURE_BACKENDS:
        raise ValueError(f"capture_backend must be one of {CAPTURE_BACKENDS}, not {capture_backend!r}")
    pcap_parser = str(config.get("pcap_parser") or DEFAULT_PCAP_PARSER).lower()
    if pcap_parser not in PCAP_PARSERS:
        raise ValueError(f"pcap_parser must be one of {PCAP_PARSERS}, not {pcap_parser!r}")
    # Measurement only (`measure_network_shadow`): pktmon capturing beside
    # dumpcap, and the other parser reading the primary capture. A shadow of
    # the primary itself measures nothing, so it is none.
    capture_shadow_backend = str(config.get("capture_shadow_backend") or "").lower()
    if capture_shadow_backend not in CAPTURE_SHADOWS:
        raise ValueError(f"capture_shadow_backend must be one of {CAPTURE_SHADOWS}, "
                         f"not {capture_shadow_backend!r}")
    pcap_shadow_parser = str(config.get("pcap_shadow_parser") or "").lower()
    if pcap_shadow_parser and pcap_shadow_parser not in PCAP_PARSERS:
        raise ValueError(f"pcap_shadow_parser must be one of {PCAP_PARSERS}, not {pcap_shadow_parser!r}")
    if pcap_shadow_parser == pcap_parser:
        pcap_shadow_parser = ""
    shadow_capture: PacketCapture | None = None
    network_shadow_result: dict[str, Any] = {}
    network_interface = config.get("network_interface") or ""
    capture_filter = config.get("capture_filter") or ""
    pcap_file = paths["network"] / "capture.pcapng"
    network_summary_json = paths["network"] / "network_summary.json"
    network_iocs_json = paths["network"] / "network_iocs.json"

    fakenet_enabled = bool(config.get("fakenet_enabled", False))
    fakenet_path = config.get("fakenet_path") or ""
    fakenet_config_path = config.get("fakenet_config_path") or ""
    fakenet_summary_json = paths["network"] / "fakenet_summary.json"

    # --- Tier 2 telemetry: process memory dumps -----------------------------
    memory_dump_enabled = bool(config.get("memory_dump_enabled", True))
    procdump_path = config.get("procdump_path") or ""
    # "procdump" (default) or "native": see `memory_dump.MEMORY_DUMP_BACKENDS`.
    memory_dump_backend = str(config.get("memory_dump_backend") or DEFAULT_MEMORY_DUMP_BACKEND).lower()
    if memory_dump_backend not in MEMORY_DUMP_BACKENDS:
        raise ValueError(f"memory_dump_backend must be one of {MEMORY_DUMP_BACKENDS}, "
                         f"not {memory_dump_backend!r}")
    # Measurement only (`measure_memory_shadow`): the other dumper on every
    # dump, inside the same suspension; "" for none.
    memory_dump_shadow_backend = str(config.get("memory_dump_shadow_backend") or "").lower()
    if memory_dump_shadow_backend and memory_dump_shadow_backend not in MEMORY_DUMP_BACKENDS:
        raise ValueError(f"memory_dump_shadow_backend must be one of {MEMORY_DUMP_BACKENDS}, "
                         f"not {memory_dump_shadow_backend!r}")
    memory_shadow_result: dict[str, Any] = {}
    memory_dumps_json = paths["memory"] / "memory_dumps.json"

    # Offsets are seconds after the sample launches.
    #
    # Every profile opens with an early dump. The later offsets are where an
    # unpacked payload is actually expected, but a loader that unpacks, injects
    # and exits within a few seconds is gone before any of them come due -- and
    # the exit trigger cannot save it, because by the time the exit is detected
    # the process is no longer readable. A first detonation showed exactly this:
    # the launched process exited at ~1s and only a surviving child was ever
    # dumped. The early dump is pre-unpacking and mediocre on its own; it is the
    # difference between a mediocre image and none at all.
    # No set of offsets is right for every family, which is why they are
    # overridable per run. Formbook spawned its hollowing target at +20s and
    # exited immediately after, so standard's [5, 25] bracketed the entire
    # interesting window: the sample was captured once, at +5s, before it had
    # unpacked anything, and never again. Two runs produced nine dumps and no
    # image of the sample at the moment that mattered.
    default_offsets = {
        "quick": [4, 15],
        "standard": [5, 25],
        "deep": [3, 20, 60],
    }[run_profile]
    memory_dump_offsets = _parse_offsets(config.get("memory_dump_offsets")) or default_offsets

    # The guard rails, overridable for the same reason. The process cap in
    # particular is a property of the chain being analysed, not of the tool.
    memory_max_processes = int(
        config.get("memory_dump_max_processes") or DEFAULT_MAX_PROCESSES
    )
    memory_max_working_set_mb = int(
        config.get("memory_dump_max_working_set_mb") or DEFAULT_MAX_WORKING_SET_MB
    )
    memory_max_total_mb = int(
        config.get("memory_dump_max_total_mb") or DEFAULT_MAX_TOTAL_MB
    )

    # Seconds after a child appears to dump it a second time. Measured from the
    # spawn rather than from launch, because what it is waiting for -- a loader
    # unmapping its child and writing a payload into it -- happens on the
    # child's clock, while dormancy before the spawn varies run to run.
    # `0` disables it. See DEFAULT_SPAWN_REDUMP_SECONDS for why 10.
    memory_spawn_redump_seconds = _parse_redump_seconds(
        config.get("memory_dump_spawn_redump_seconds")
    )

    # A crashing descendant is the case the scheduled offsets cannot cover: a
    # hollowed process that lives four seconds falls between them, and the
    # crash dump is taken at the one moment the payload is both written and
    # running.
    # Containment. allow_uncontained is deliberately not exposed in the GUI:
    # detonating with a live network path should take a deliberate edit rather
    # than a checkbox somebody can leave ticked.
    allow_uncontained = bool(config.get("allow_uncontained", False))
    contained_gateway = str(config.get("contained_gateway", "") or "").strip()

    crash_evidence_enabled = bool(config.get("crash_evidence_enabled", True))
    crash_dumps_json = paths["memory"] / "crash_dumps.json"
    crash_events_json = paths["sysmon"] / "crash_events.json"

    memory_yara_enabled = bool(config.get("memory_yara_enabled", True))
    yara_rules_dir = config.get("yara_rules_dir") or ""
    memory_yara_timeout = int(config.get("memory_yara_timeout_seconds", 300))
    memory_yara_json = paths["memory"] / "memory_yara.json"

    # Structure rather than signature: a PE image at an address no module covers
    # was not mapped by the loader. It is the one question a dump answers that
    # YARA cannot, and it does not need anyone to have written a rule for the
    # family -- the 05 Aug payload matched nothing in the set and was still
    # conclusive from its headers alone.
    pe_carve_enabled = bool(config.get("pe_carve_enabled", True))
    pe_carve_json = paths["memory"] / "carved_pe.json"
    pe_carve_dir = paths["memory"] / "carved"
    module_integrity_enabled = bool(config.get("module_integrity_enabled", True))
    module_integrity_budget = float(config.get("module_integrity_budget_seconds",
                                               MODULE_INTEGRITY_BUDGET_SECONDS))
    terminate_survivors_enabled = bool(config.get("terminate_survivors", True))
    module_integrity_json = paths["memory"] / "module_integrity.json"

    # Preflight so the report records exactly which telemetry was possible.
    if not sysmon_enabled:
        sysmon_preflight = {"available": False, "note": "Sysmon collection disabled for this run."}
    elif sysmon_backend == "etw":
        sysmon_preflight = {**kernel_trace_status(), "backend": "etw"}
    else:
        sysmon_preflight = sysmon_status(sysmon_path)
    pcap_preflight = capture_status(dumpcap_path, backend=capture_backend,
                                    parser=pcap_parser) if pcap_enabled else {
        "available": False, "note": "Packet capture disabled for this run."
    }
    fakenet_preflight = fakenet_status(fakenet_path) if fakenet_enabled else {
        "available": False, "note": "Simulated internet disabled for this run."
    }
    memory_preflight = memory_dump_status(procdump_path, backend=memory_dump_backend) if memory_dump_enabled else {
        "available": False, "note": "Process memory dumps disabled for this run."
    }
    memory_yara_preflight = (
        memory_yara_status(yara_rules_dir or None)
        if (memory_dump_enabled and memory_yara_enabled)
        else {"available": False, "note": "Memory YARA scanning disabled for this run."}
    )
    crash_dump_preflight = wer_local_dump_status() if crash_evidence_enabled else {
        "available": False, "note": "Crash evidence collection disabled for this run."
    }
    if crash_evidence_enabled and not crash_dump_preflight.get("available"):
        _emit(status_cb, f"Crash dumps: {crash_dump_preflight.get('note', '')}")

    # Containment check. A second adapter lets a sample bypass FakeNet entirely
    # and reach real infrastructure, and nothing in the resulting artifacts
    # would say so, hence checking before the sample is ever launched.
    isolation = network_isolation_status(
        dumpcap_path or None, contained_gateway=contained_gateway
    )
    if isolation.get("level") != "ok":
        _emit(status_cb, f"CONTAINMENT WARNING: {isolation.get('note', '')}")
        for path in isolation.get("egress", []):
            _emit(
                status_cb,
                f"  egress: {path.get('adapter') or '?'} "
                f"({path.get('interface_ip')} -> {path.get('gateway')}) "
                f"[{path.get('reaches', '?')}]",
            )
    else:
        _emit(status_cb, f"Network isolation: {isolation.get('note', '')}")

    # Refused, not warned about.
    #
    # This used to emit the line above and launch anyway, which made the
    # containment control a piece of documentation: WORKFLOW says "do not
    # detonate anything in the armed state" and nothing enforced it. A test
    # detonation run while armed produced no prompt, no dialog and no abort --
    # exactly the silent failure the warning text describes.
    #
    # **And until 1 Dec it refused `uncontained` only**, which the route test
    # above never answers on a physical workstation: there it reads `ok` or,
    # with an IPv6 route, `warning`. `containment.detonation_refusal` is the
    # rule the window applies too: physical hardware and `warning` are refused
    # as well. See that module for the measurement.
    #
    # Deliberately raised before any telemetry starts, so there is nothing to
    # tear down and nothing half-collected to interpret.
    machine = bench_profile()
    if machine.get("looks_like_vm") is None:
        _emit(status_cb, f"Bench profile: could not tell whether this is an "
                         f"analysis VM ({machine.get('note', '')}).")
    refusal = detonation_refusal(isolation, machine)
    if refusal and not allow_uncontained:
        raise ContainmentError(
            f"{refusal} Refusing to launch the sample. Set allow_uncontained "
            "in the run config if you intend to detonate anyway."
        )
    if refusal and allow_uncontained:
        _emit(
            status_cb,
            "PROCEEDING UNCONTAINED because allow_uncontained was set. The "
            "sample can reach real infrastructure, and every network finding "
            f"below describes live traffic. ({refusal})",
        )

    sysmon_summary: dict[str, Any] = {}
    powershell_preflight: dict[str, Any] = {}
    powershell_summary: dict[str, Any] = empty_powershell_summary("not collected")
    sysmon_status_result: dict[str, Any] = {"success": False, "error": "not run"}
    network_summary: dict[str, Any] = {}
    network_iocs: dict[str, Any] = {}
    fakenet_summary: dict[str, Any] = {}
    pcap_start_result: dict[str, Any] = {"started": False}
    pcap_stop_result: dict[str, Any] = {}
    fakenet_start_result: dict[str, Any] = {"started": False}
    fakenet_stop_result: dict[str, Any] = {}

    crash_summary: dict[str, Any] = empty_crash_summary("not collected")
    abnormal_termination: dict[str, Any] = {"chain_crashed": False}
    vm_artifact_reads: dict[str, Any] = empty_vm_artifact_reads("not collected")
    vm_check_bail: dict[str, Any] = empty_vm_check_correlation("not collected")
    ntdll_unhooking: dict[str, Any] = empty_ntdll_unhooking("not collected")
    crash_dump_result: dict[str, Any] = {"collected": False, "note": "not collected"}
    crash_collector: CrashDumpCollector | None = None
    # Shared by the crash-event and crash-dump collectors below. Seeded with
    # the sample's own name so a run whose Sysmon lineage came back empty can
    # still attribute the obvious case.
    crash_names: set[str] = {sample_path.name.lower()}
    # The sample's process tree, shared by the crash-event and crash-dump
    # collectors. Declared here so the dump collector still has it when crash
    # evidence is disabled -- and passed to *both*, which it was not: the dump
    # collector attributed by name only, so a crash dump of the sample's own
    # child reported attributed_to_sample: false. See CrashDumpCollector.collect.
    crash_pids: set[int] | None = None

    memory_dump_result: dict[str, Any] = {}
    memory_summary: dict[str, Any] = {}
    survivors_terminated: list[dict[str, Any]] = []
    survivors_by_name: dict[str, Any] = {}
    memory_start_result: dict[str, Any] = {"started": False}
    memory_yara_result: dict[str, Any] = {}
    memory_yara_summary: dict[str, Any] = {}
    pe_carve_result: dict[str, Any] = {}
    pe_carve_summary: dict[str, Any] = {}
    module_integrity_result: list[dict[str, Any]] = []
    module_integrity_summary: dict[str, Any] = {}

    sysmon_since: str = ""
    packet_capture: PacketCapture | None = None
    fakenet_session: FakeNetSession | None = None
    memory_session: MemoryDumpSession | None = None

    started_at = utc_now_iso()
    exit_code: int | None = None

    # Pre-seeded so a run cancelled or failed before launch still describes its
    # observation window rather than omitting the field entirely.
    observation: dict[str, Any] = {
        "exit_code": -1,
        "sample_exited": False,
        "elapsed_seconds": 0,
        "base_window_seconds": timeout_seconds,
        "window_seconds": timeout_seconds,
        "max_observation_seconds": max_observation_seconds,
        "adaptive_observation": adaptive_observation,
        "adaptive_available": False,
        "extensions": 0,
        "extended": False,
        "activity_observed": False,
        "ended_because": "not observed",
    }

    sample_info: dict[str, Any] = {}
    procmon_summary: dict[str, int] = {}
    procmon_interesting_summary: dict[str, int] = {}
    dropped_files_summary: dict[str, int] = {}
    dropped_files: list[dict[str, Any]] = []
    findings_summary: dict[str, Any] = {}
    task_diff_summary: dict[str, Any] = {}
    service_diff_summary: dict[str, Any] = {}
    autoruns_diff_summary: dict[str, Any] = {}

    autoruns_before_status: dict[str, Any] = {
        "enabled": autoruns_enabled,
        "success": False,
        "error": "not run",
    }
    autoruns_after_status: dict[str, Any] = {
        "enabled": autoruns_enabled,
        "success": False,
        "error": "not run",
    }

    tasks_before: Any = []
    services_before: Any = []
    tasks_status: dict[str, Any] = {"success": False, "method": "", "error": "not run"}
    services_status: dict[str, Any] = {"success": False, "method": "", "error": "not run"}
    tasks_after_status: dict[str, Any] = {"success": False, "method": "", "error": "not run"}
    services_after_status: dict[str, Any] = {"success": False, "method": "", "error": "not run"}

    procmon_started = False
    sample_launch_attempted = False
    cancelled = False
    cancellation_reason = ""

    # Populated by the launch callback. A dict rather than a plain int because
    # the callback assigns from an inner scope.
    sample_pid_seen: dict[str, int] = {}

    try:
        _raise_if_cancelled(cancel_event)

        _emit(status_cb, "Writing run configuration...")
        stored_config = dict(config)
        stored_config["resolved_run_case_dir"] = str(run_case_dir)
        stored_config["run_id"] = run_id
        stored_config["run_profile"] = run_profile
        stored_config["test_name"] = test_name
        write_json(run_config_path, stored_config)

        _raise_if_cancelled(cancel_event)

        _emit(status_cb, "Collecting sample hashes and metadata...")
        sample_info = collect_sample_info(sample_path)
        write_json(sample_info_path, sample_info)

        _raise_if_cancelled(cancel_event)

        _emit(status_cb, "Snapshotting scheduled tasks (before)...")
        tasks_before, tasks_status = snapshot_scheduled_tasks_with_status()
        write_json(tasks_before_json, tasks_before)
        if not tasks_status.get("success"):
            _emit(
                status_cb,
                f"Scheduled task snapshot unavailable: {tasks_status.get('error', 'unknown error')}",
            )
        elif tasks_status.get("fallback_used"):
            _emit(
                status_cb,
                f"Scheduled tasks collected via {tasks_status.get('method')} "
                "(the CIM provider was unavailable).",
            )

        _raise_if_cancelled(cancel_event)

        _emit(status_cb, "Snapshotting services (before)...")
        services_before, services_status = snapshot_services_with_status()
        write_json(services_before_json, services_before)
        if not services_status.get("success"):
            _emit(
                status_cb,
                f"Service snapshot unavailable: {services_status.get('error', 'unknown error')}",
            )
        elif services_status.get("fallback_used"):
            _emit(
                status_cb,
                f"Services collected via {services_status.get('method')} "
                "(the CIM provider was unavailable).",
            )

        _raise_if_cancelled(cancel_event)

        if autoruns_enabled:
            _emit(status_cb, "Snapshotting Autoruns entries (before)...")
            autoruns_before_status = _take_autoruns_snapshot(
                backend=autoruns_backend,
                autorunsc_path=autorunsc_path,
                output_csv=autoruns_before_csv,
                deep_scan=autoruns_deep_scan,
                timeout_seconds=autoruns_timeout_seconds,
            )
            if not autoruns_before_status.get("success"):
                _emit(
                    status_cb,
                    f"Autoruns before snapshot warning: {autoruns_before_status.get('error', 'unknown error')}",
                )
            if autoruns_shadow:
                _emit(status_cb, f"Snapshotting Autoruns entries (before, {autoruns_shadow['backend']} shadow)...")
                _shadow_snapshot(autoruns_shadow, "before", autoruns_dir=paths["autoruns"],
                                 autorunsc_path=autorunsc_path, deep_scan=autoruns_deep_scan,
                                 timeout_seconds=autoruns_timeout_seconds)
        else:
            _emit(status_cb, "Autoruns snapshot disabled.")

        # Autorunsc cannot be interrupted from here once subprocess.run is
        # already inside _run_autorunsc_snapshot, but cancellation is honored
        # immediately after that snapshot returns.
        _raise_if_cancelled(cancel_event)

        # Start order matters. FakeNet installs a traffic diverter and must be
        # in place before anything connects; the packet capture then records
        # the diverted traffic; Sysmon's window opens last so it contains as
        # little analyzer setup noise as possible.
        if fakenet_enabled:
            if fakenet_preflight.get("available"):
                _emit(status_cb, "Starting simulated internet (FakeNet-NG)...")
                fakenet_session = FakeNetSession(
                    output_dir=paths["network"],
                    fakenet_path=fakenet_path or None,
                    config_path=fakenet_config_path or None,
                )
                fakenet_start_result = fakenet_session.start()
                if not fakenet_start_result.get("started"):
                    _emit(
                        status_cb,
                        f"FakeNet-NG warning: {fakenet_start_result.get('error', 'unknown error')}",
                    )
                    fakenet_session = None
            else:
                _emit(status_cb, f"Simulated internet unavailable: {fakenet_preflight.get('note', '')}")

        _raise_if_cancelled(cancel_event)

        if pcap_enabled:
            if pcap_preflight.get("available"):
                # **A preflight that is available can still be compromised.**
                # dumpcap on disk with no Npcap driver starts cleanly and
                # captures nothing, so the run log has to say so before the
                # silence gets read as an absence of network activity.
                pcap_warning = str(pcap_preflight.get("warning") or "")
                if pcap_warning:
                    _emit(status_cb, f"Packet capture warning: {pcap_warning}.")
                _emit(status_cb, "Starting packet capture...")
                packet_capture = PacketCapture(
                    output_path=pcap_file,
                    interface=network_interface or None,
                    dumpcap_path=dumpcap_path or None,
                    capture_filter=capture_filter,
                    backend=capture_backend,
                )
                pcap_start_result = packet_capture.start()
                if pcap_start_result.get("started"):
                    _emit(
                        status_cb,
                        f"Packet capture running on {pcap_start_result.get('interface', 'default interface')} "
                        f"via {pcap_start_result.get('backend', '?')}.",
                    )
                    if capture_shadow_backend == "pktmon":
                        if pcap_start_result.get("backend") == "pktmon":
                            network_shadow_result["capture_start"] = {
                                "started": False, "note": "the capture itself is pktmon; a machine runs one"}
                        else:
                            shadow_capture = PacketCapture(output_path=paths["network"] / "capture.pktmon.pcapng",
                                                           backend="pktmon")
                            network_shadow_result["capture_start"] = shadow_capture.start()
                            if not network_shadow_result["capture_start"].get("started"):
                                _emit(status_cb, "Packet capture shadow (pktmon) did not start: "
                                                 f"{network_shadow_result['capture_start'].get('error', '')}")
                                shadow_capture = None
                else:
                    _emit(
                        status_cb,
                        f"Packet capture warning: {pcap_start_result.get('error', 'unknown error')} "
                        "(capture needs Administrator rights).",
                    )
                    packet_capture = None
            else:
                _emit(status_cb, f"Packet capture unavailable: {pcap_preflight.get('note', '')}")

        _raise_if_cancelled(cancel_event)

        # Once, for whichever of the activity and Sysmon backends reads it.
        if recorders["kernel_trace"]:
            kernel_trace = start_kernel_trace(activity_etl, etw_activity_result, status_cb)

        # For the ETW Sysmon backend or its shadow; it needs the kernel trace.
        if recorders["provider_trace"] and kernel_trace is not None:
            provider_trace = start_kernel_trace(provider_etl, etw_sysmon_result, status_cb,
                                                trace_factory=ProviderTrace)

        if sysmon_enabled and sysmon_backend == "etw":
            if kernel_trace is not None:
                # The window still opens: the PowerShell and crash-evidence
                # queries are bounded by it, whoever records Sysmon's events.
                sysmon_since = sysmon_mark_start()
                _emit(status_cb, f"Sysmon's events from ETW: window opened at {sysmon_since}.")
            else:
                _emit(status_cb, "Sysmon's events from ETW unavailable: the kernel trace did not start.")
        elif sysmon_enabled:
            if sysmon_preflight.get("available"):
                sysmon_since = sysmon_mark_start()
                _emit(status_cb, f"Sysmon collection window opened at {sysmon_since}.")
            else:
                _emit(status_cb, f"Sysmon unavailable: {sysmon_preflight.get('note', '')}")

        _raise_if_cancelled(cancel_event)

        if procmon_enabled and activity_backend == "etw":
            if not procmon_filter.get("captures_registry_reads"):
                _emit(status_cb, f"Procmon filter: {procmon_filter.get('note', '')}")
            procmon_started = kernel_trace is not None
        elif recorders["procmon"]:
            _emit(status_cb, "Starting Procmon capture...")
            # Said out loud at launch rather than only in the summary. A filter
            # that cannot see the thing a run was set up to look for is worth
            # knowing about now, not after the teardown.
            if not procmon_filter.get("captures_registry_reads"):
                _emit(status_cb, f"Procmon filter: {procmon_filter.get('note', '')}")
            # **A collector that will not start is a coverage gap, not a dead
            # run.** Everything else here degrades that way already; Procmon
            # did not, and it cost two full detonations on 17 Sep -- the
            # capture never began, and the failure surfaced twenty-five
            # minutes later as an exception out of the export, losing the
            # memory dumps, Sysmon, network capture and persistence diffs that
            # had all worked. `procmon_started` stays False, the export block
            # is skipped, and `_build_capture_quality` already reports
            # "Procmon did not start."
            try:
                start_procmon_capture(
                    procmon_path=procmon_path,
                    backing_file=procmon_backing,
                    config_path=procmon_config_path if procmon_config_path else None,
                )
                procmon_started = True
            except ProcmonError as error:
                _emit(status_cb,
                      f"Procmon did not start, continuing without it: {error}")

        _raise_if_cancelled(cancel_event)

        # The watcher must be running before the sample launches, because it is
        # handed the PID the moment Popen returns and the earliest dump offset
        # is measured from there.
        if memory_dump_enabled:
            if memory_preflight.get("available"):
                _emit(
                    status_cb,
                    "Starting process memory dump watcher "
                    f"(offsets: {', '.join(f'+{o}s' for o in memory_dump_offsets)}"
                    + (
                        f"; children re-dumped +{memory_spawn_redump_seconds}s "
                        "after they appear"
                        if memory_spawn_redump_seconds
                        else "; spawn re-dump disabled"
                    )
                    + ")...",
                )
                memory_session = MemoryDumpSession(
                    output_dir=paths["memory"],
                    procdump_path=procdump_path or None,
                    dump_offsets=list(memory_dump_offsets),
                    max_processes=memory_max_processes,
                    max_working_set_mb=memory_max_working_set_mb,
                    max_total_mb=memory_max_total_mb,
                    spawn_redump_seconds=memory_spawn_redump_seconds,
                    status_cb=status_cb,
                    backend=memory_dump_backend,
                    shadow_backend=memory_dump_shadow_backend,
                )
                memory_start_result = memory_session.start()
                if memory_start_result.get("shadow_error"):
                    _emit(status_cb, f"Memory dump shadow off: {memory_start_result['shadow_error']}")
                if not memory_start_result.get("started"):
                    _emit(
                        status_cb,
                        f"Memory dump warning: {memory_start_result.get('error', 'unknown error')}",
                    )
                    memory_session = None
                elif memory_preflight.get("tree_note"):
                    _emit(status_cb, f"Memory dump: {memory_preflight['tree_note']}")
            else:
                _emit(status_cb, f"Memory dumps unavailable: {memory_preflight.get('note', '')}")

        # Before launch, for the same reason FakeNet's listener roots are: the
        # dump folder is shared with the whole machine, and afterwards there is
        # no way to tell this run's crash dumps from an older one's.
        if crash_evidence_enabled and crash_dump_preflight.get("available"):
            crash_collector = CrashDumpCollector(
                output_dir=paths["memory"] / "crash_dumps",
                dump_folder=crash_dump_preflight.get("dump_folder") or None,
            )
            crash_collector.snapshot()

        _raise_if_cancelled(cancel_event)


        # The dump watcher is already tracking the sample's process tree, so it
        # is the cheapest honest answer to "has this sample done anything yet".
        # Without it -- not elevated, or procdump missing -- there is no probe,
        # and the window stays fixed rather than extending on no evidence.
        activity_probe = (
            memory_session.activity_observed if memory_session is not None else None
        )

        _emit(
            status_cb,
            f"Launching sample and observing for at least {minimum_observation_seconds} seconds "
            f"(post-exit observation: {post_exit_observation_seconds} seconds, "
            f"installer mode: {installer_observation_mode}, base window: {timeout_seconds} seconds, "
            f"adaptive: {'up to ' + str(max_observation_seconds) + 's' if (adaptive_observation and activity_probe) else 'unavailable'})...",
        )

        sample_launch_attempted = True

        def _on_sample_launch(pid: int) -> None:
            # Recorded unconditionally, not only when dumping is on: findings
            # needs the sample's PID to keep the analyzer-lineage filter from
            # walking into the sample's own children.
            sample_pid_seen["pid"] = pid
            if memory_session is not None:
                memory_session.set_root_pid(pid)

        observation = run_sample(
            sample_path,
            timeout_seconds,
            minimum_observation_seconds=minimum_observation_seconds,
            post_exit_observation_seconds=post_exit_observation_seconds,
            installer_observation_mode=installer_observation_mode,
            adaptive_observation=adaptive_observation,
            max_observation_seconds=max_observation_seconds,
            observation_extension_seconds=observation_extension_seconds,
            activity_probe=activity_probe,
            cancel_event=cancel_event,
            status_cb=status_cb,
            on_launch=_on_sample_launch,
        )
        exit_code = observation.get("exit_code")
        _emit(
            status_cb,
            f"Sample observation completed with exit code {exit_code} after "
            f"{observation.get('elapsed_seconds', 0)}s ({observation.get('ended_because', '')}).",
        )
        if observation.get("ended_because") == "extension_cap_reached":
            _emit(
                status_cb,
                "WARNING: the sample was still running and had done nothing "
                f"observable when the {max_observation_seconds}s cap was reached. "
                "The findings below describe a sample that may simply not have "
                "started yet.",
            )

    except DynamicAnalysisCancelled as cancel_error:
        cancelled = True
        cancellation_reason = str(cancel_error)
        exit_code = -2
        _emit(status_cb, cancellation_reason)

    finally:
        # Stopped first, and unconditionally: a cancelled run must not leave a
        # watcher thread still dumping gigabytes into the case directory.
        if memory_session is not None:
            _emit(status_cb, "Stopping process memory dump watcher...")
            try:
                memory_dump_result = memory_session.stop()
                memory_summary = summarize_memory_dumps(memory_dump_result)
                write_json(memory_dumps_json, memory_dump_result)

                counts = memory_summary.get("counts", {})
                _emit(
                    status_cb,
                    f"Memory dumps: {counts.get('dumps_succeeded', 0)} written "
                    f"from {counts.get('processes_observed', 0)} observed process(es) "
                    f"({counts.get('total_mb', 0)} MB).",
                )

                # **Said out loud, because the guest is not safe to reuse.**
                # Teardown terminates the root only, so anything it injected is
                # still running now. Nothing used to report that, and the result
                # was two detonations' behaviour in one log: the previous run's
                # payload was still substituting clipboard contents when the
                # next run started. Revert before the next sample.
                still_alive = memory_dump_result.get("descendants_alive_at_end") or []
                if still_alive:
                    named = ", ".join(
                        f"{p.get('name') or 'pid'} ({p.get('pid')})" for p in still_alive[:6]
                    )
                    _emit(
                        status_cb,
                        f"WARNING: {len(still_alive)} process(es) from the sample tree are "
                        f"STILL RUNNING after teardown: {named}. Only the launched root is "
                        f"terminated. Revert the VM before the next run, or its results will "
                        f"describe both samples.",
                    )
                for failure in memory_summary.get("failures", []):
                    _emit(
                        status_cb,
                        f"Memory dump failed for pid {failure.get('pid')}: "
                        f"{failure.get('error', 'unknown error')}",
                    )
            except Exception as error:
                memory_dump_result = {"stopped": False, "error": str(error)}
                memory_summary = summarize_memory_dumps(memory_dump_result)
                _emit(status_cb, f"Memory dump stop warning: {error}")

        # Both traces, whatever else went wrong; then Procmon if it was the
        # activity backend. Decided by the backend, not by whether a kernel
        # trace exists: the Sysmon backend may have started one beside Procmon.
        if provider_trace is not None:
            stop_kernel_trace(provider_trace, etw_sysmon_result, status_cb)
        if kernel_trace is not None:
            stop_kernel_trace(kernel_trace, etw_activity_result, status_cb)
        if recorders["procmon"] and procmon_started:
            _emit(status_cb, "Stopping Procmon capture...")
            try:
                terminate_procmon_capture(procmon_path)
            except Exception as error:
                _emit(status_cb, f"Procmon stop warning: {error}")

        # Tear down in reverse order, and unconditionally: a cancelled run must
        # not leave a packet capture running or, worse, FakeNet's traffic
        # diverter still installed on the host.
        if packet_capture is not None:
            _emit(status_cb, "Stopping packet capture...")
            try:
                pcap_stop_result = packet_capture.stop()
                if pcap_stop_result.get("error"):
                    _emit(status_cb, f"Packet capture stop warning: {pcap_stop_result['error']}")
            except Exception as error:
                pcap_stop_result = {"stopped": False, "error": str(error)}
                _emit(status_cb, f"Packet capture stop warning: {error}")

        # The pktmon shadow too, unconditionally: pktmon is a machine-wide
        # session, and one left running would refuse the next run's.
        if shadow_capture is not None:
            _emit(status_cb, "Stopping the packet capture shadow (pktmon)...")
            try:
                network_shadow_result["capture_stop"] = shadow_capture.stop()
            except Exception as error:
                network_shadow_result["capture_stop"] = {"stopped": False, "error": str(error)}
                _emit(status_cb, f"Packet capture shadow stop warning: {error}")

        if fakenet_session is not None:
            _emit(status_cb, "Stopping simulated internet...")
            try:
                fakenet_stop_result = fakenet_session.stop()
                if fakenet_stop_result.get("error"):
                    _emit(status_cb, f"FakeNet-NG stop warning: {fakenet_stop_result['error']}")
            except Exception as error:
                fakenet_stop_result = {"stopped": False, "error": str(error)}
                _emit(status_cb, f"FakeNet-NG stop warning: {error}")

        # **What the sample left running is terminated here**, once every
        # capture has stopped and before the analysis that is most of the run.
        # Teardown ends the launched root only, so a resident sample used to
        # keep running through all of it. Measured 29 Sep on GuLoader
        # `f306f95f4a9b`: memory YARA ran 5-8x slower than on the same
        # family's dumps before, two scans hit YARA's own timeout, and the run
        # missed the host's limit with its analysis finished. The dumps, crash
        # images and captures are all taken by now, so nothing is lost. Only the
        # watcher's own sample-tree handles are touched, identity-checked, and
        # Error Reporting is left to finish -- see
        # `memory_dump.terminate_survivors`.
        if memory_session is not None and terminate_survivors_enabled:
            try:
                survivors_terminated = memory_session.terminate_survivors()
                ended = [s for s in survivors_terminated if s.get("result") == "terminated"]
                left = [s for s in survivors_terminated
                        if s.get("result") in ("still_running", "access_denied", "failed")]
                if ended:
                    _emit(
                        status_cb,
                        f"Terminated {len(ended)} process(es) the sample left running: "
                        + ", ".join(f"{s.get('name') or 'pid'} ({s.get('pid')})"
                                    for s in ended[:6]),
                    )
                if left:
                    _emit(
                        status_cb,
                        f"WARNING: {len(left)} sample process(es) could not be terminated: "
                        + ", ".join(f"{s.get('name') or 'pid'} ({s.get('pid')}, {s.get('result')})"
                                    for s in left[:6]),
                    )
            except Exception as error:
                _emit(status_cb, f"Terminating leftover sample processes failed: {error}")

            # Then by name: the tracked tree misses a loader that re-launches
            # itself faster than the watcher polls -- `f306`, three copies
            # alive through two hours of analysis while the step above found
            # nothing. See `memory_dump.terminate_by_name` for what makes a
            # name safe to match.
            try:
                survivors_by_name = memory_session.terminate_by_name(sample_path.name)
                by_name = survivors_by_name.get("outcomes", []) or []
                ended_by_name = [s for s in by_name if s.get("result") == "terminated"]
                left_by_name = [s for s in by_name
                                if s.get("result") in ("still_running", "access_denied", "failed")]
                if survivors_by_name.get("refused"):
                    _emit(status_cb, "Name-match termination skipped: "
                          + str(survivors_by_name["refused"]))
                if ended_by_name:
                    _emit(
                        status_cb,
                        f"Terminated {len(ended_by_name)} process(es) by the sample's "
                        f"name ({survivors_by_name.get('name')}) the tracked tree had lost: "
                        + ", ".join(str(s.get("pid")) for s in ended_by_name[:10]),
                    )
                if left_by_name:
                    _emit(
                        status_cb,
                        f"WARNING: {len(left_by_name)} process(es) named "
                        f"{survivors_by_name.get('name')} could not be terminated: "
                        + ", ".join(f"{s.get('pid')} ({s.get('result')})"
                                    for s in left_by_name[:6]),
                    )
            except Exception as error:
                _emit(status_cb, f"Name-match termination failed: {error}")

            # Said when it is true, because silence here used to read the same
            # as a step that never ran -- which is how `f306`'s three copies
            # went unnoticed until a heartbeat listed them.
            found_any = any(
                s.get("result") in ("terminated", "still_running", "access_denied", "failed")
                for s in (survivors_terminated
                          + list(survivors_by_name.get("outcomes", []) or []))
            )
            if not found_any:
                _emit(status_cb, "Survivor check: nothing of the sample's was left running.")

        if sysmon_enabled and sysmon_since:
            _emit(status_cb, "Collecting Sysmon telemetry...")
            try:
                if sysmon_backend == "etw":
                    # The traces were stopped above, in this same teardown.
                    sysmon_events, sysmon_status_result = convert_sysmon_traces(
                        activity_etl, provider_etl if provider_trace is not None else None,
                        etw_sysmon_result, status_cb)
                else:
                    sysmon_events, sysmon_summary, sysmon_status_result = collect_sysmon(
                        since_utc=sysmon_since,
                        evtx_path=sysmon_evtx,
                    )

                # The summary `collect` returns carries no attribution: lineage
                # comes from the ProcessCreate records inside the very stream it
                # is summarising, so it cannot be known before the events are in
                # hand. Re-summarised rather than filtered afterwards, so every
                # count in it describes one decision.
                #
                # Without this a dwm.exe CreateRemoteThread whose target Sysmon
                # could not resolve became the run's only high-severity finding
                # and took the score from 70 to 90 -- a band, on the Desktop
                # Window Manager.
                sysmon_pids = sample_descendant_pids(
                    sysmon_events,
                    sample_pid=sample_pid_seen.get("pid"),
                    sample_name=sample_path.name,
                ) or None
                sysmon_summary = summarize_sysmon_events(
                    sysmon_events, descendant_pids=sysmon_pids
                )
                if sysmon_pids is None:
                    _emit(
                        status_cb,
                        "Sysmon: lineage could not be resolved, so every event in "
                        "the window is counted. Treat the attribution as unproven.",
                    )
                elif sysmon_summary.get("other_process_events_excluded"):
                    _emit(
                        status_cb,
                        f"Sysmon: {sysmon_summary['other_process_events_excluded']} "
                        "event(s) belonged to processes outside the sample's tree "
                        "and are listed separately.",
                    )

                write_json(sysmon_events_json, sysmon_events)
                write_json(sysmon_summary_json, sysmon_summary)

                high = int(sysmon_summary.get("high_severity_count", 0) or 0)
                _emit(
                    status_cb,
                    f"Sysmon collected {sysmon_summary.get('total_events', 0)} events "
                    f"({high} high-severity).",
                )
                if not sysmon_status_result.get("success"):
                    _emit(
                        status_cb,
                        f"Sysmon collection warning: {sysmon_status_result.get('error', 'unknown error')}",
                    )
                if sysmon_status_result.get("diagnosis"):
                    _emit(status_cb, f"Sysmon: {sysmon_status_result['diagnosis']}")
            except Exception as error:
                sysmon_status_result = {"success": False, "error": str(error)}
                _emit(status_cb, f"Sysmon collection warning: {error}")

        # Measurement only, after Sysmon's own collection: the traces were
        # stopped above, in this same teardown.
        if recorders["sysmon_shadow"] and kernel_trace is not None:
            sysmon_shadow_result = measure_sysmon_shadow(
                activity_etl, provider_etl if provider_trace is not None else None,
                sample_pid=sample_pid_seen.get("pid"), sample_name=sample_path.name,
                out_dir=paths["sysmon"], status_cb=status_cb)

        # After Sysmon, not before it. Script blocks are attributed by the PID
        # that ran them, and Sysmon's ProcessCreate records are what resolve the
        # sample's tree. Collected first -- as this was -- the only filter is
        # the time window, and a mimikatz control that spawned nothing reported
        # 24 blocks "from the sample" because Windows Troubleshooting ran during
        # the run.
        if sysmon_since:
            _emit(status_cb, "Collecting PowerShell script blocks...")
            try:
                powershell_preflight = powershell_logging_status()
                sample_pids = sample_descendant_pids(
                    sysmon_events,
                    sample_pid=sample_pid_seen.get("pid"),
                    sample_name=sample_path.name,
                ) or None
                if sample_pids is None:
                    _emit(
                        status_cb,
                        "PowerShell: lineage could not be resolved, so every block "
                        "in the window is counted. Treat the attribution as unproven.",
                    )
                scriptblocks, powershell_summary = collect_scriptblocks(
                    sysmon_since, sample_pids=sample_pids
                )
                write_json(powershell_blocks_json, scriptblocks)
                counts = powershell_summary.get("counts", {}) or {}
                if powershell_summary.get("collected"):
                    _emit(
                        status_cb,
                        f"PowerShell: {counts.get('blocks_from_sample', 0)} script block(s) "
                        f"from the sample, {counts.get('blocks_suspicious', 0)} suspicious "
                        f"({counts.get('analyzer_blocks_excluded', 0)} analyzer, "
                        f"{counts.get('other_process_blocks_excluded', 0)} other-process "
                        "block(s) excluded).",
                    )
                else:
                    _emit(status_cb, f"PowerShell script blocks: {powershell_summary.get('note', '')}")
            except Exception as error:
                powershell_summary = empty_powershell_summary(f"collection failed: {error}")
                _emit(status_cb, f"PowerShell collection warning: {error}")

        # Crash evidence, after Sysmon for the same reason: attribution needs
        # the lineage Sysmon's ProcessCreate records resolve.
        if crash_evidence_enabled and sysmon_since:
            _emit(status_cb, "Collecting crash evidence...")
            try:
                crash_pids = sample_descendant_pids(
                    sysmon_events,
                    sample_pid=sample_pid_seen.get("pid"),
                    sample_name=sample_path.name,
                ) or None
                crash_names |= {
                    str(p.get("name", "") or "").lower()
                    for p in (memory_summary.get("observed_processes", []) or [])
                }
                crash_names -= {""}

                # A DLL's root is the bench's rundll32. Attributed by its PID,
                # never by its name -- Windows' own maintenance runs rundll32,
                # and the name would claim those crashes as the sample's.
                launch = (observation or {}).get("launch", {}) or {}
                crash_hosts: set[int] = set()
                if launch.get("hosted"):
                    crash_names.discard(str(launch.get("host_image", "")).lower())
                    if launch.get("root_pid"):
                        crash_hosts.add(int(launch["root_pid"]))

                crash_records, crash_summary = collect_crashes(
                    sysmon_since, sample_pids=crash_pids, sample_names=crash_names,
                    host_pids=crash_hosts,
                )
                write_json(crash_events_json, crash_records)

                counts = crash_summary.get("counts", {}) or {}
                unmapped = int(counts.get("crashes_in_unmapped_memory", 0) or 0)
                if counts.get("crashes"):
                    _emit(
                        status_cb,
                        f"Crashes: {counts.get('crashes', 0)} in the sample's tree, "
                        f"{unmapped} inside unmapped memory "
                        f"({counts.get('other_process_crashes_excluded', 0)} other-process "
                        "crash(es) excluded).",
                    )
                if unmapped:
                    for entry in crash_summary.get("unmapped_memory_crashes", []):
                        _emit(
                            status_cb,
                            f"  {entry.get('process')} faulted at {entry.get('fault_offset')} "
                            f"({entry.get('exception_code')}) with no module mapped there -- "
                            "code was running in injected memory.",
                        )
            except Exception as error:
                crash_summary = empty_crash_summary(f"collection failed: {error}")
                _emit(status_cb, f"Crash evidence warning: {error}")

        if crash_collector is not None:
            try:
                crash_dump_result = crash_collector.collect(
                    sample_names=crash_names, sample_pids=crash_pids
                )
                write_json(crash_dumps_json, crash_dump_result)
                counts = crash_dump_result.get("counts", {}) or {}
                if counts.get("dumps"):
                    _emit(
                        status_cb,
                        f"Crash dumps: {counts.get('dumps', 0)} collected "
                        f"({counts.get('attributed', 0)} from the sample's tree).",
                    )
                elif crash_dump_result.get("note"):
                    _emit(status_cb, f"Crash dumps: {crash_dump_result['note']}")
            except Exception as error:
                crash_dump_result = {"collected": False, "note": str(error)}
                _emit(status_cb, f"Crash dump collection warning: {error}")

        # Sysmon's process tree is a kernel callback and misses nothing; the
        # dump watcher polls twice a second and misses whatever does not
        # outlive an interval. Comparing them is the only way a process that
        # lived milliseconds gets mentioned at all -- it cannot be dumped, but
        # it can stop being invisible.
        if memory_summary and sysmon_events:
            try:
                missed = reconcile_with_sysmon(
                    memory_dump_result,
                    sysmon_events,
                    sample_pid=sample_pid_seen.get("pid"),
                    sample_name=sample_path.name,
                )
                memory_summary["missed_descendants"] = missed
                memory_summary.setdefault("counts", {})["missed_descendants"] = len(missed)
                for record in missed:
                    _emit(
                        status_cb,
                        f"Sysmon saw pid {record['pid']} descend from the sample, "
                        "but it exited before the watcher could dump it.",
                    )
            except Exception as error:
                _emit(status_cb, f"Memory/Sysmon reconciliation warning: {error}")

        if cancelled:
            _emit(status_cb, "Skipping after snapshots and Procmon export because run was cancelled.")
        else:
            _emit(status_cb, "Snapshotting scheduled tasks (after)...")
            tasks_after, tasks_after_status = snapshot_scheduled_tasks_with_status()
            write_json(tasks_after_json, tasks_after)

            _emit(status_cb, "Diffing scheduled tasks...")
            task_diff_summary = comparable_snapshot_diff(
                diff_scheduled_tasks(tasks_before, tasks_after),
                tasks_status, tasks_after_status, "scheduled task")
            if task_diff_summary.get("available") is False:
                _emit(status_cb, f"Scheduled tasks not diffed: {task_diff_summary['reason']}")
            write_json(task_diffs_json, task_diff_summary)

            _emit(status_cb, "Snapshotting services (after)...")
            services_after, services_after_status = snapshot_services_with_status()
            write_json(services_after_json, services_after)

            _emit(status_cb, "Diffing services...")
            service_diff_summary = comparable_snapshot_diff(
                diff_services(services_before, services_after),
                services_status, services_after_status, "service")
            if service_diff_summary.get("available") is False:
                _emit(status_cb, f"Services not diffed: {service_diff_summary['reason']}")
            write_json(service_diffs_json, service_diff_summary)

            # Gated on the export having produced a CSV, not merely on Procmon
            # having been asked to start. Everything below parses that file,
            # and an empty or absent one must skip the chain rather than be
            # parsed into zero events -- "Procmon ran and saw nothing" is
            # precisely the false-clean this project exists to prevent.
            procmon_exported = False
            if procmon_enabled and procmon_started and activity_backend == "etw":
                procmon_exported = convert_kernel_trace(
                    activity_etl, procmon_csv, procmon_config_path or None, etw_activity_result, status_cb)
                procmon_started = procmon_exported
            elif recorders["procmon"] and procmon_started:
                _emit(status_cb, "Exporting Procmon CSV...")
                try:
                    export_procmon_csv(
                        procmon_path=procmon_path,
                        backing_file=procmon_backing,
                        csv_path=procmon_csv,
                    )
                    procmon_exported = True
                except ProcmonError as error:
                    # Belt and braces behind the start check. Procmon can also
                    # die mid-run, and the export is the last step before the
                    # summary is written -- so an exception here discarded every
                    # other collector's evidence for the sake of one. Measured
                    # 17 Sep: two detonations lost their memory dumps, Sysmon,
                    # network capture and persistence diffs to this.
                    _emit(status_cb,
                          f"Procmon export failed, continuing without it: {error}")
                    procmon_started = False

            if procmon_exported:
                # **A MemoryError here drops Procmon, not the detonation.** The
                # same rule as the export's ProcmonError handler above: one
                # collector must not take the others' evidence with it. Measured
                # 29 Sep on Amadey `5d2d7935d6fa`, a 1,697 MB CSV: the export
                # finished, then writing every parsed event raised MemoryError and
                # the dumps, Sysmon, network and persistence diffs went with it.
                # `write_json` now streams, which removed that instance; this is
                # the guard for the next one. Everything this block derives is
                # reset to its not-collected default, so a half-built chain cannot
                # be scored as a whole one.
                try:
                    _emit(status_cb, "Parsing Procmon events...")
                    events = parse_procmon_csv(procmon_csv)
                    write_json(procmon_json, events)
                    procmon_summary = summarize_procmon_events(events)

                    _emit(status_cb, "Filtering interesting Procmon events...")
                    interesting_events = find_interesting_events(events)
                    write_json(procmon_interesting_json, interesting_events)
                    procmon_interesting_summary = summarize_interesting_events(interesting_events)

                    # Findings first, because the dropped-file triage needs the
                    # lineage this resolves. Attributing drops without it counted
                    # two libraries written by msedgewebview2 as the sample's, and
                    # took payload_dropped to strong on a loader that drops nothing.
                    _emit(status_cb, "Building dynamic findings summary...")
                    findings_summary = summarize_dynamic_findings(
                        events,
                        interesting_events,
                        sample_pid=sample_pid_seen.get("pid"),
                        sample_name=sample_path.name,
                    )
                    write_json(findings_json, findings_summary)

                    # Did the sample's chain end by crash? A deliberate
                    # anti-analysis bail and a broken payload leave the same trace
                    # from outside, so this is not scored -- it is a guard against a
                    # crashed chain reading as a clean run. Built here because it
                    # needs the sample's lineage and its spawned WerFault.
                    resolved = findings_summary.get("descendant_pids")
                    abnormal_termination = summarize_abnormal_termination(
                        crash_summary,
                        process_records=findings_summary.get("spawned_processes", []),
                        descendant_pids=set(resolved) if resolved is not None else None,
                    )
                    if abnormal_termination.get("chain_crashed"):
                        tail = (
                            " (seen only via WerFault, no Application Error event)"
                            if abnormal_termination.get("witnessed_only_by_werfault")
                            else ""
                        )
                        _emit(
                            status_cb,
                            "Abnormal termination: a process in the sample's tree "
                            f"crashed{tail}. A deliberate bail is indistinguishable "
                            "from a broken payload -- treat a quiet result as "
                            "inconclusive.",
                        )

                    # What the sample read, as opposed to what it did. Gap 4's other
                    # half: an anti-analysis bail and a broken payload look the same
                    # from outside, and the one thing that separates them is whether
                    # the sample enumerated the hypervisor first. Not scored --
                    # reading SystemBiosVersion is not malicious -- and taken over
                    # the full event stream rather than the interesting events,
                    # because a read is deliberately never high signal.
                    _emit(status_cb, "Collecting registry reads of VM artifacts...")
                    vm_artifact_reads = collect_vm_artifact_reads(
                        events,
                        descendant_pids=set(resolved) if resolved is not None else None,
                    )
                    write_json(vm_artifact_reads_json, vm_artifact_reads)

                    if not vm_artifact_reads.get("collection_available"):
                        _emit(
                            status_cb,
                            "This Procmon config captured no registry reads, so a VM "
                            "check could not have been seen. Use "
                            "ringforge/_data/procmon-configs/dynamic_registry_reads.pmc to "
                            "collect them.",
                        )
                    else:
                        vm_counts = vm_artifact_reads.get("counts", {})
                        _emit(
                            status_cb,
                            f"Registry reads: {vm_artifact_reads.get('sample_reads', 0)} by the "
                            f"sample's tree, {vm_counts.get('artifacts_read', 0)} of them naming a "
                            f"VM artifact ({vm_counts.get('vm_specific', 0)} VM-specific), "
                            f"{vm_artifact_reads.get('background_reads', 0)} by other processes.",
                        )

                    # A process that opens ntdll.dll as a *file* is asking for a
                    # clean copy off disk, which is how user-mode unhooking starts.
                    # Load Image is excluded deliberately: every process maps ntdll,
                    # so counting that would fire on the whole machine. Not scored
                    # until a live run shows the background rate.
                    # Gap 4's active half, built on the reads just collected: a
                    # sample that checks for a hypervisor and then stops. Not
                    # scored, and its threshold is declared uncalibrated -- no run
                    # has yet produced a VM read for it to be aimed with.
                    vm_check_bail = correlate_vm_check_with_silence(
                        vm_artifact_reads,
                        events,
                        descendant_pids=set(resolved) if resolved is not None else None,
                    )
                    write_json(vm_check_bail_json, vm_check_bail)
                    if vm_check_bail.get("verdict") == "checked_then_quiet":
                        _emit(
                            status_cb,
                            "The sample read a VM-specific artifact and then went "
                            "quiet. Read an otherwise-empty run as inconclusive "
                            "rather than clean.",
                        )

                    _emit(status_cb, "Checking for self-unhooking reads of ntdll...")
                    ntdll_unhooking = collect_ntdll_unhooking(
                        events,
                        descendant_pids=set(resolved) if resolved is not None else None,
                    )
                    write_json(ntdll_unhooking_json, ntdll_unhooking)

                    if not ntdll_unhooking.get("collection_available"):
                        _emit(
                            status_cb,
                            "This capture recorded no file opens, so a read of ntdll "
                            "could not have been seen.",
                        )
                    else:
                        nt_counts = ntdll_unhooking.get("counts", {})
                        _emit(
                            status_cb,
                            f"System DLL opens: {nt_counts.get('ntdll_opens_by_sample', 0)} of "
                            f"ntdll by the sample's tree "
                            f"({nt_counts.get('ntdll_opens_in_hollowing_target', 0)} in a "
                            f"hollowing target), "
                            f"{nt_counts.get('system_dll_opens_by_others', 0)} by other "
                            f"processes.",
                        )

                    _emit(status_cb, "Triaging dropped-file candidates...")
                    resolved_pids = findings_summary.get("descendant_pids")
                    dropped_candidates = collect_dropped_file_candidates(
                        events,
                        descendant_pids=set(resolved_pids) if resolved_pids is not None else None,
                    )
                    dropped_files = enrich_dropped_files(dropped_candidates)
                    write_json(dropped_files_json, dropped_files)

                    dropped_files_summary = summarize_dropped_files(dropped_files)
                    write_json(dropped_files_summary_json, dropped_files_summary)
                except MemoryError:
                    events = []
                    interesting_events = []
                    procmon_summary = {}
                    procmon_interesting_summary = {}
                    findings_summary = {}
                    abnormal_termination = {"chain_crashed": False}
                    vm_artifact_reads = empty_vm_artifact_reads("procmon ran out of memory")
                    vm_check_bail = empty_vm_check_correlation("procmon ran out of memory")
                    ntdll_unhooking = empty_ntdll_unhooking("procmon ran out of memory")
                    dropped_files = []
                    dropped_files_summary = {}
                    procmon_started = False
                    # A stream cut off part-way is invalid JSON that looks like
                    # a file; better absent, as the export does with its CSV.
                    try:
                        Path(procmon_json).unlink(missing_ok=True)
                    except OSError:
                        pass
                    _emit(status_cb,
                          "Procmon analysis ran out of memory, continuing without it.")

            # Measurement only, after Procmon's own chain, so a shadow that
            # runs out of memory has nothing of the primary's to take with it.
            if recorders["activity_shadow"] and kernel_trace is not None:
                activity_shadow_result = measure_activity_shadow(
                    activity_etl, paths["procmon"] / "export.etw.csv", procmon_config_path or None,
                    sample_pid=sample_pid_seen.get("pid"), sample_name=sample_path.name,
                    out_dir=paths["procmon"], status_cb=status_cb)

            # Network artifacts are parsed even when Procmon is off, since the
            # capture stands on its own.
            if pcap_stop_result.get("pcap_exists"):
                _emit(status_cb, "Parsing packet capture...")
                try:
                    network_summary = parse_pcap(pcap_file, parser=pcap_parser)
                    network_summary["capture"] = pcap_stop_result
                    write_json(network_summary_json, network_summary)

                    if network_summary.get("parsed"):
                        counts = network_summary.get("counts", {})
                        _emit(
                            status_cb,
                            f"Network: {counts.get('dns_queries', 0)} DNS, "
                            f"{counts.get('tls_sni', 0)} TLS SNI, "
                            f"{counts.get('http_requests', 0)} HTTP, "
                            f"{counts.get('unique_destinations', 0)} destinations.",
                        )
                    else:
                        _emit(status_cb, f"Packet capture not parsed: {network_summary.get('note', '')}")
                except Exception as error:
                    _emit(status_cb, f"Packet capture parse warning: {error}")

            if fakenet_stop_result.get("log_exists"):
                _emit(status_cb, "Parsing simulated internet log...")
                try:
                    fakenet_summary = parse_fakenet_log(fakenet_stop_result.get("log_path", ""))
                    fakenet_summary["session"] = fakenet_stop_result
                    write_json(fakenet_summary_json, fakenet_summary)

                    counts = fakenet_summary.get("counts", {})
                    _emit(
                        status_cb,
                        f"Simulated internet served {counts.get('dns_requests', 0)} DNS and "
                        f"{counts.get('http_requests', 0)} HTTP requests.",
                    )
                except Exception as error:
                    _emit(status_cb, f"Simulated internet parse warning: {error}")

            # Lifted out of the session record and written whether or not the
            # log parsed. A file the sample uploaded is the run's most valuable
            # artifact, and it must not be reachable only through a nested key
            # that a failed log parse can cost.
            received_files = fakenet_stop_result.get("received_files")
            if isinstance(received_files, dict):
                fakenet_summary["received_files"] = received_files
                received_counts = received_files.get("counts", {}) or {}
                if received_counts.get("files"):
                    _emit(
                        status_cb,
                        f"Simulated internet received {received_counts.get('files', 0)} file(s) "
                        f"from the sample ({received_counts.get('overwritten', 0)} overwriting a "
                        f"served file); collected into {received_files.get('output_dir', '')}.",
                    )
                elif received_files.get("note"):
                    _emit(status_cb, f"Simulated internet: {received_files['note']}")
                write_json(fakenet_summary_json, fakenet_summary)

            # **After both parsers, and outside either block.** The IOC set is
            # built from the pcap *and* FakeNet, and it used to be built inside
            # the pcap block -- which runs before FakeNet's log is parsed, so
            # the merge could never have seen it. It also meant a run with no
            # pcap produced no IOC file at all, even when the simulated
            # internet had recorded every name the sample asked for.
            try:
                network_iocs = extract_network_iocs(network_summary, fakenet_summary)
                write_json(network_iocs_json, network_iocs)
                # Attach so scoring can use the baseline-filtered counts.
                network_summary["iocs"] = network_iocs
                if network_iocs.get("pcap_blind"):
                    _emit(status_cb, f"Network IOCs: {network_iocs.get('note', '')}")
            except Exception as error:
                _emit(status_cb, f"Network IOC extraction warning: {error}")

            # Measurement only, after the primary's IOCs, with the same FakeNet log.
            shadow_stop = network_shadow_result.get("capture_stop") or {}
            shadow_pcap = Path(shadow_stop["pcap_path"]) if shadow_stop.get("pcap_exists") else None
            if (pcap_shadow_parser and pcap_stop_result.get("pcap_exists")) or shadow_pcap is not None:
                network_shadow_result.update(measure_network_shadow(
                    pcap_file, pcap_parser,
                    pcap_shadow_parser if pcap_stop_result.get("pcap_exists") else "",
                    shadow_pcap, fakenet_summary, paths["network"], status_cb))

            # Scanned last: it is the slowest step in teardown, and it depends
            # on the dumps having been written and closed.
            # Crash dumps join the scan. A hollowed process that lives four
            # seconds falls between the scheduled offsets, so its crash image
            # is often the only one taken after the payload was written.
            scannable = successful_dumps(memory_dump_result) + [
                d
                for d in (crash_dump_result.get("dumps", []) or [])
                if d.get("success") and d.get("attributed_to_sample")
            ]
            # Carved before the YARA pass. It is seconds against minutes, and a
            # rule set that times out on a 400 MB image must not also cost the
            # structural finding, which needs no rules at all.
            if pe_carve_enabled and scannable:
                _emit(status_cb, "Searching memory dumps for unmapped PE images...")
                try:
                    # The DLL host, by PID, as the crash evidence does it.
                    launch = (observation or {}).get("launch", {}) or {}
                    carve_hosts = (
                        {int(launch["root_pid"])}
                        if launch.get("hosted") and launch.get("root_pid")
                        else set()
                    )
                    pe_carve_result = carve_dumps(
                        dump_records=scannable,
                        output_dir=pe_carve_dir,
                        status_cb=status_cb,
                        host_pids=carve_hosts,
                    )
                    pe_carve_summary = summarize_pe_carve(pe_carve_result)
                    write_json(pe_carve_json, pe_carve_result)
                except Exception as error:
                    pe_carve_result = {"carved": False, "error": str(error)}
                    pe_carve_summary = summarize_pe_carve(pe_carve_result)
                    _emit(status_cb, f"PE carve warning: {error}")

            # Over the same dumps, and deliberately after the carve: the two
            # answer opposite halves of one question. The carver finds a
            # payload mapped *beside* a real image; this finds one written
            # *over* it, which is the case gap 5 documents as its blind spot
            # because the module list is read from the memory the payload
            # now occupies.
            if memory_dump_enabled and module_integrity_enabled and scannable:
                # Per-dump progress, because this pass is the slowest thing in
                # the teardown and a slow one used to be indistinguishable from a
                # hung one. On run `33fe6c3b` it took 24 of 27 minutes over five
                # 200 MB `powershell.exe` dumps and emitted exactly one line, at
                # the start -- the same failure as an empty result from a
                # disabled collector looking like a sample that did nothing.
                _emit(status_cb,
                      f"Comparing loaded modules against their files "
                      f"({len(scannable)} dump(s), budget "
                      f"{module_integrity_budget:.0f}s)...")
                try:
                    # **Budgeted, latest dump of each process first.** 13
                    # GuLoader dumps at ~200 s each held this pass past the
                    # host's run limit, and the whole case was lost for the
                    # sake of the last few dumps. Per-dump progress is still
                    # emitted before the work -- five minutes of silence on
                    # run `eb3e1273` looked exactly like a hang. See
                    # `module_integrity.assess_dumps`.
                    module_integrity_result, integrity_budget = assess_module_dumps(
                        scannable,
                        module_integrity_budget,
                        analyze=analyze_module_integrity,
                        emit=lambda message: _emit(status_cb, message),
                    )
                    module_integrity_summary = summarize_module_integrity(
                        module_integrity_result)
                    module_integrity_summary["budget"] = integrity_budget
                    write_json(module_integrity_json, module_integrity_result)
                    if integrity_budget.get("budget_exhausted"):
                        _emit(status_cb,
                              f"Module integrity budget of "
                              f"{module_integrity_budget:.0f}s spent after "
                              f"{integrity_budget['dumps_assessed']} of "
                              f"{integrity_budget['dumps_total']} dump(s); not "
                              f"assessed: "
                              f"{', '.join(integrity_budget['dumps_not_assessed'])}")
                    counts = module_integrity_summary.get("counts", {})
                    if not module_integrity_summary.get("available"):
                        # Every module unmatched is a statement about the
                        # reference files, not about the sample. Say which.
                        _emit(status_cb,
                              "Module integrity: nothing could be compared -- no "
                              f"matching build on this host for any of "
                              f"{counts.get('no_reference', 0)} module(s)")
                    else:
                        _emit(status_cb,
                              f"Module integrity: {counts.get('replaced', 0)} replaced, "
                              f"{counts.get('patched', 0)} patched, "
                              f"{counts.get('identical', 0)} identical, "
                              f"{counts.get('no_reference', 0)} without a reference")
                except Exception as error:
                    module_integrity_summary = {"available": False, "error": str(error)}
                    _emit(status_cb, f"Module integrity warning: {error}")

            if memory_dump_enabled and memory_yara_enabled and scannable:
                if memory_yara_preflight.get("available"):
                    _emit(status_cb, "Scanning process memory with YARA...")
                    try:
                        memory_yara_result = scan_memory_dumps(
                            dump_records=scannable,
                            sample_path=sample_path,
                            rules_dir=yara_rules_dir or None,
                            timeout=memory_yara_timeout,
                            status_cb=status_cb,
                        )
                        memory_yara_summary = summarize_memory_yara(memory_yara_result)
                        write_json(memory_yara_json, memory_yara_result)

                        counts = memory_yara_summary.get("counts", {})
                        memory_only = memory_yara_summary.get("memory_only_rules", [])
                        _emit(
                            status_cb,
                            f"Memory YARA: {counts.get('total_matches', 0)} match(es) across "
                            f"{counts.get('dumps_scanned', 0)} dump(s); "
                            f"{len(memory_only)} rule(s) matched in memory but not on disk.",
                        )
                        if memory_yara_result.get("error"):
                            _emit(
                                status_cb,
                                f"Memory YARA warning: {memory_yara_result['error']}",
                            )
                    except Exception as error:
                        memory_yara_result = {"scanned": False, "error": str(error)}
                        memory_yara_summary = summarize_memory_yara(memory_yara_result)
                        _emit(status_cb, f"Memory YARA warning: {error}")
                else:
                    _emit(
                        status_cb,
                        f"Memory YARA unavailable: {memory_yara_preflight.get('note', '')} "
                        "The dumps are kept and can be scanned manually.",
                    )

            # Measurement only, after the primary's own passes.
            if memory_dump_enabled and memory_dump_result.get("shadow_backend"):
                launch = (observation or {}).get("launch", {}) or {}
                memory_shadow_result = measure_memory_shadow(
                    memory_dump_result,
                    [d for d in (crash_dump_result.get("dumps", []) or [])
                     if d.get("success") and d.get("attributed_to_sample")],
                    carve=pe_carve_enabled, integrity=module_integrity_enabled,
                    integrity_budget=module_integrity_budget,
                    yara=memory_yara_enabled and bool(memory_yara_preflight.get("available")),
                    sample_path=sample_path, rules_dir=yara_rules_dir or None, yara_timeout=memory_yara_timeout,
                    carve_hosts=({int(launch["root_pid"])} if launch.get("hosted") and launch.get("root_pid")
                                 else set()),
                    memory_dir=paths["memory"], status_cb=status_cb)

    if autoruns_enabled and not cancelled:
        _emit(status_cb, "Snapshotting Autoruns entries (after)...")
        autoruns_after_status = _take_autoruns_snapshot(
            backend=autoruns_backend,
            autorunsc_path=autorunsc_path,
            output_csv=autoruns_after_csv,
            deep_scan=autoruns_deep_scan,
            timeout_seconds=autoruns_timeout_seconds,
        )
        if not autoruns_after_status.get("success"):
            _emit(
                status_cb,
                f"Autoruns after snapshot warning: {autoruns_after_status.get('error', 'unknown error')}",
            )

        if not (autoruns_before_status.get("success") and autoruns_after_status.get("success")):
            # A failed snapshot still leaves its CSV behind, often empty, and
            # diffing against that reads every autostart entry as new. See
            # `trusted_autoruns_diff`, which guards the scorer the same way.
            failed = "before" if not autoruns_before_status.get("success") else "after"
            autoruns_diff_summary = {
                "available": False,
                "reason": f"the {failed} snapshot failed: "
                          + str((autoruns_before_status if failed == "before"
                                 else autoruns_after_status).get("error") or "unknown error"),
                "counts": {},
            }
            write_json(autoruns_diff_json, autoruns_diff_summary)
            _emit(status_cb, f"Autoruns not diffed: {autoruns_diff_summary['reason']}")
        elif autoruns_before_csv.exists() and autoruns_after_csv.exists():
            _emit(status_cb, "Diffing Autoruns snapshots...")
            autoruns_diff_summary = diff_autoruns_snapshots(autoruns_before_csv, autoruns_after_csv)
            write_json(autoruns_diff_json, autoruns_diff_summary)
        if autoruns_shadow:
            _emit(status_cb, f"Snapshotting Autoruns entries (after, {autoruns_shadow['backend']} shadow)...")
            _shadow_snapshot(autoruns_shadow, "after", autoruns_dir=paths["autoruns"],
                             autorunsc_path=autorunsc_path, deep_scan=autoruns_deep_scan,
                             timeout_seconds=autoruns_timeout_seconds)
    elif autoruns_enabled and cancelled:
        _emit(status_cb, "Skipping Autoruns after snapshot because run was cancelled.")

    ended_at = utc_now_iso()
    duration_seconds = _seconds_between(started_at, ended_at)
    timed_out = bool(exit_code == -1 and not cancelled)

    capture_quality = _build_capture_quality(
        procmon_enabled=procmon_enabled,
        procmon_started=procmon_started,
        sample_launch_attempted=sample_launch_attempted,
        exit_code=exit_code,
        procmon_summary=procmon_summary,
        activity_label=activity_label,
    )

    if cancelled:
        capture_quality["status"] = "cancelled"
        capture_quality["note"] = cancellation_reason or "Dynamic analysis was cancelled before full telemetry collection completed."
    elif timed_out:
        capture_quality["status"] = "timed_out"
        capture_quality["note"] = (
            f"Sample observation reached its {observation.get('window_seconds', timeout_seconds)}s "
            f"window before the sample exited ({observation.get('ended_because', '')}). "
            "This can be normal for GUI applications that remain open."
        )

    behavior_summary = _build_behavior_summary(
        findings_summary=findings_summary,
        task_diff_summary=task_diff_summary,
        service_diff_summary=service_diff_summary,
        autoruns_diff_summary=autoruns_diff_summary,
        sysmon_summary=sysmon_summary,
        network_summary=network_summary,
        fakenet_summary=fakenet_summary,
        memory_summary=memory_summary,
        memory_yara_summary=memory_yara_summary,
    )

    # **Installer scratch is set aside here, at the end, not at triage.** The
    # exemption is granted only on evidence that the files were not started
    # or persisted, and that evidence -- Sysmon, Procmon's process starts and
    # the three persistence diffs -- is complete only now. The files are
    # rewritten so what the case shows is what was scored, and
    # `runcontrol.rescore` makes the same call from the same files.
    if dropped_files:
        dropped_files = apply_installer_scratch(
            dropped_files, started_and_persisted(run_case_dir))
        dropped_files_summary = summarize_dropped_files(dropped_files)
        try:
            write_json(dropped_files_json, dropped_files)
            write_json(dropped_files_summary_json, dropped_files_summary)
        except OSError as error:
            _emit(status_cb, f"Could not rewrite the dropped-file record: {error}")

    score_data = calculate_dynamic_score(
        findings_summary=findings_summary,
        task_diff_summary=task_diff_summary,
        service_diff_summary=service_diff_summary,
        dropped_files_summary=dropped_files_summary,
        autoruns_diff_summary=autoruns_diff_summary,
        sysmon_summary=sysmon_summary,
        network_summary=network_summary,
        fakenet_summary=fakenet_summary,
        memory_yara_summary=memory_yara_summary,
        powershell_summary=powershell_summary,
        crash_summary=crash_summary,
        pe_carve_summary=pe_carve_summary,
        module_integrity_summary=module_integrity_summary,
        # The same keys, with the same values, as the summary below stores, so
        # `runcontrol.rescore` hands the scorer these facts from the stored file.
        run_record={
            "exit_code": exit_code,
            "procmon_enabled": procmon_enabled,
            "capture_quality": capture_quality,
            "autoruns_enabled": autoruns_enabled,
            "autoruns_before_status": autoruns_before_status,
            "autoruns_after_status": autoruns_after_status,
        },
    )

    if cancelled:
        score_data = {
            "score": 0,
            "severity": "Info",
            "verdict": "Cancelled",
        }

    # A run that installed a future-triggered persistence has a stage it will
    # never watch, and the verdict describes only the installer. The
    # orchestrator cannot observe that stage -- it spans a reboot and needs the
    # host to drive a logon, while this runs inside one boot in the guest -- so
    # it names the gap and hands over the procedure rather than staying quiet
    # about something it cannot close.
    deferred_stage = assess_deferred_stage(
        task_diff_summary=task_diff_summary,
        autoruns_diff_summary=autoruns_diff_summary,
        sample_name=sample_path.name,
    )
    deferred_line = describe_for_status(deferred_stage)
    if deferred_line:
        _emit(status_cb, deferred_line)

    summary = {
        "schema_version": "dynamic-1.0",
        "run_id": run_id,
        "run_profile": run_profile,
        "test_name": test_name,
        "run_case_dir": str(run_case_dir),
        "timeout_seconds": timeout_seconds,
        "minimum_observation_seconds": minimum_observation_seconds,
        "post_exit_observation_seconds": post_exit_observation_seconds,
        "installer_observation_mode": installer_observation_mode,
        # How long the run actually watched, and why it stopped. Without this a
        # report cannot distinguish a sample that did nothing from one that had
        # not started yet.
        "observation": observation,
        "sample": sample_info,
        "started_at_utc": started_at,
        "ended_at_utc": ended_at,
        "duration_seconds": duration_seconds,
        "exit_code": exit_code,
        "cancelled": bool(cancelled),
        "timed_out": timed_out,
        "cancellation_reason": cancellation_reason,
        "procmon_enabled": procmon_enabled,
        # Which filter ran, and whether it could see a registry read. The one
        # capture setting that was not in the record, on a run whose result
        # turned entirely on it.
        "procmon_filter": procmon_filter,
        # "procmon" or "etw", and with "etw" the kernel trace's start, stop
        # (events lost) and conversion counts. The checks keep their
        # `procmon_` names for both, so every reader of them works unchanged.
        "activity_backend": activity_backend,
        "etw_activity": etw_activity_result,
        "autoruns_enabled": autoruns_enabled,
        "autoruns_deep_scan": autoruns_deep_scan,
        "autoruns_before_status": autoruns_before_status,
        "autoruns_after_status": autoruns_after_status,
        "capture_quality": capture_quality,
        "behavior_summary": behavior_summary,
        "score": score_data["score"],
        "severity": score_data["severity"],
        "verdict": score_data["verdict"],
        # What the verdict was actually built from. Without this the band is an
        # assertion; with it the reader can check the reasoning and disagree.
        "score_detail": score_data,
        "procmon_summary": procmon_summary,
        "procmon_interesting_summary": procmon_interesting_summary,
        # Stored flat, with the unavailable marker when there is one -- see
        # `_stored_diff_counts`.
        "task_diff_summary": _stored_diff_counts(task_diff_summary),
        "service_diff_summary": _stored_diff_counts(service_diff_summary),
        "autoruns_diff_summary": _stored_diff_counts(autoruns_diff_summary),
        "autoruns_diff": autoruns_diff_summary,
        # Which backend produced the diff above, and the shadow's own when one
        # ran -- read by no scorer, kept for measuring the switch (3 Dec).
        "autoruns_backend": autoruns_backend,
        "autoruns_shadow": autoruns_shadow,
        # Named because a report that omits it reads as "nothing else
        # happened" when the truth is "nobody watched the rest".
        "deferred_stage": deferred_stage,
        "dropped_files_summary": dropped_files_summary,
        # The list, not just the counts. `payload_dropped` can reach strong off
        # this, and a reader could not previously see what the count was made of
        # -- a Remcos run reported 13 suspicious drops of which 11 did not exist.
        "dropped_files": dropped_files[:50],
        "findings": findings_summary,
        # --- Tier 1 telemetry ------------------------------------------------
        # `tasks_snapshot_status` and `services_snapshot_status` are the
        # *before* snapshots, named before the after ones were recorded.
        "tasks_snapshot_status": tasks_status,
        "tasks_after_snapshot_status": tasks_after_status,
        "services_after_snapshot_status": services_after_status,
        "services_snapshot_status": services_status,
        "sysmon_enabled": sysmon_enabled,
        # "sysmon" or "etw", and with "etw" the provider trace's start and
        # stop and the conversion's counts (the kernel trace's are under
        # `etw_activity`, which records it for either backend).
        "sysmon_backend": sysmon_backend,
        "etw_sysmon": etw_sysmon_result,
        # ETW recorded beside Procmon and Sysmon, read the same way, for the
        # host's run-by-run comparison; {} when no shadow ran. Never scored.
        "activity_shadow": activity_shadow_result,
        "sysmon_shadow": sysmon_shadow_result,
        # pktmon beside dumpcap, and the other parser on the primary capture:
        # the start, stop and a compact reading of each. Never scored.
        "network_shadow": network_shadow_result,
        # The other dumper's images of the same frozen processes: pair by pair,
        # and through the carve, integrity and YARA passes. Never scored.
        "memory_shadow": memory_shadow_result,
        "sysmon_preflight": sysmon_preflight,
        "sysmon_collection": sysmon_status_result,
        "sysmon_summary": sysmon_summary,
        "network_isolation": isolation,
        # What the containment gate saw of the machine itself, so a run
        # records why it was allowed: the guest should read `looks_like_vm:
        # true`, and a run that does not is the first thing to look at.
        "bench_profile": machine,
        "pcap_enabled": pcap_enabled,
        "capture_backend": capture_backend,
        "pcap_parser": pcap_parser,
        "pcap_preflight": pcap_preflight,
        "pcap_capture": pcap_stop_result,
        "network_summary": network_summary,
        "network_iocs": network_iocs,
        "fakenet_enabled": fakenet_enabled,
        "fakenet_preflight": fakenet_preflight,
        "fakenet_summary": fakenet_summary,
        # --- Tier 2 telemetry ------------------------------------------------
        "memory_dump_enabled": memory_dump_enabled,
        "memory_dump_backend": memory_dump_backend,
        "memory_dump_offsets": list(memory_dump_offsets),
        # The delay a `spawn-redump` row was taken at, and the one that a
        # "exited before its +Ns re-dump" skip was measured against. A run that
        # collected no re-dumps reads differently at 10s than at 0.
        "memory_dump_spawn_redump_seconds": memory_spawn_redump_seconds,
        # Recorded because "process cap reached" in the skipped list only makes
        # sense next to the cap that was reached.
        "memory_dump_limits": {
            "max_processes": memory_max_processes,
            "max_working_set_mb": memory_max_working_set_mb,
            "max_total_mb": memory_max_total_mb,
        },
        "memory_preflight": memory_preflight,
        "memory_dump_start": memory_start_result,
        "memory_summary": memory_summary,
        "memory_yara_enabled": memory_yara_enabled,
        "memory_yara_preflight": memory_yara_preflight,
        "memory_yara_summary": memory_yara_summary,
        "pe_carve_enabled": pe_carve_enabled,
        "pe_carve_summary": pe_carve_summary,
        "module_integrity_enabled": module_integrity_enabled,
        "module_integrity_budget_seconds": module_integrity_budget,
        "terminate_survivors_enabled": terminate_survivors_enabled,
        "survivors_terminated": survivors_terminated,
        "survivors_by_name": survivors_by_name,
        "module_integrity_summary": module_integrity_summary,
        "crash_evidence_enabled": crash_evidence_enabled,
        "crash_dump_preflight": crash_dump_preflight,
        "crash_summary": crash_summary,
        "abnormal_termination": abnormal_termination,
        "vm_artifact_reads": vm_artifact_reads,
        "vm_check_and_bail": vm_check_bail,
        "ntdll_unhooking": ntdll_unhooking,
        "crash_dumps": crash_dump_result,
        "powershell_preflight": powershell_preflight,
        "powershell_summary": powershell_summary,
    }

    # Mapped last, from the assembled summary, so it sees every source rather
    # than a subset that happens to be ready earlier.
    summary["attack_mapping"] = summarize_attack(map_run(summary))

    _emit(status_cb, "Writing final run summary...")
    write_json(run_summary_path, summary)

    if cancelled:
        _emit(status_cb, "Dynamic analysis cancelled. Partial summary written.")
    else:
        _emit(status_cb, "Dynamic analysis completed.")

    return summary
