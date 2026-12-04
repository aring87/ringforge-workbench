"""Process memory dumping for dynamic analysis runs.

Everything in tier 1 observes a sample from the outside: Procmon records the
syscalls, Sysmon records the injection, the pcap records the traffic. None of
them can see what the sample decrypted into its own address space. A packed
loader that unpacks, runs, and exits leaves a disk sample that matches nothing
and a memory image that matches immediately -- which is the whole reason to
dump.

Unlike every other collector here, this one cannot be a start-before /
stop-after pair. A memory dump is only meaningful while the process is alive,
so the session runs a watcher thread alongside the detonation, learns the
sample's PID from the orchestrator once it launches, and dumps at fixed offsets
into the observation window.

Dumping was done only with Sysinternals ProcDump, rather than
MiniDumpWriteDump through ctypes, on the belief that a 64-bit Python dumping a
32-bit target through the raw API produces a truncated dump that looks valid
and scans badly. **Measured 3 Dec, it does not:** the dump lists the 32-bit
modules beside the WOW64 layer, which is what the carver and the integrity
check read. So `backend="native"` (`dynamic_analysis.process_dump`) writes
the same `-ma` dump itself, as a child process exactly as ProcDump ran, for
ROADMAP Step 5: ProcDump cannot ship. ProcDump stays the default until the two
have been compared in the guest. See `process_dump`'s docstring.

Nothing here raises into the run. Every entry point degrades to a status dict
so a missing ProcDump, a denied OpenProcess, or a process that exited early
costs the dump and nothing else.
"""

from __future__ import annotations

import shutil
import subprocess
import ctypes
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from dynamic_analysis.sysmon_collector import is_elevated
from dynamic_analysis.utils import sha256_file
from ringforge.resources import app_root
from static_triage_engine.proc import no_window

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is a declared dependency
    psutil = None

StatusCallback = Optional[Callable[[str], None]]

#: How often the watcher re-reads the sample's process tree. Descendants have to
#: be recorded while they are alive: a dropper that spawns a child and exits
#: leaves nothing to enumerate from, so the tree is tracked continuously rather
#: than looked up when a dump is due.
_POLL_INTERVAL_SECONDS = 0.5

#: Default guard rails. A full (-ma) dump is the size of the working set, so an
#: unbounded run against something chatty fills the case directory with
#: gigabytes of browser heap.
#:
#: The process cap was 5, which is smaller than an ordinary loader chain. A
#: Formbook sample produced six -- itself, powershell.exe, conhost.exe,
#: RegSvcs.exe, a second RegSvcs.exe spawned by the first, and WerFault.exe --
#: and the cap fell exactly on the second RegSvcs, the process most likely to
#: hold the unpacked payload. It was recorded as "process cap reached" rather
#: than lost silently, which is how this was found, but the image is still gone.
#:
#: The total-size cap is the one that really protects the case directory, and it
#: is unchanged. Raising the process count only allows more *small* dumps.
#:
#: Raised again, from 12, when the delayed re-dump below was added: it takes a
#: second image of every child, so the same chain now consumes close to twice as
#: many. The cap counts dumps rather than distinct processes, and re-dumps are
#: the last to be taken -- so a cap that binds drops precisely the image the
#: re-dump exists to collect.
DEFAULT_MAX_PROCESSES = 20
DEFAULT_MAX_WORKING_SET_MB = 1024
DEFAULT_MAX_TOTAL_MB = 4096

#: Seconds after a descendant first appears to dump it a second time.
#:
#: The spawn dump fires the instant a child is seen, which is by construction
#: before anything has been written into it. A loader that hollows its child
#: creates it suspended, unmaps, writes the payload and only then resumes, so
#: the image captured at first sighting is an empty shell. Across three runs of
#: one .NET loader every RegSvcs.exe dump was ~15 MB of untouched host image,
#: and the payload was only ever recovered from a WER crash dump -- which exists
#: only because that particular payload crashed.
#:
#: A fixed offset from launch cannot substitute. The same binary spawned its
#: target at +20s, +24s and +42s across three runs, so an offset tuned to one
#: run misses the next; measured from the spawn instead, the delay is a property
#: of the technique rather than of the sample's dormancy.
#:
#: 10s is an estimate, not a measurement. Hollowing completes in well under a
#: second, so anything past ~1s captures the mapped payload; the pressure the
#: other way is that a payload which faults takes the process with it. It is
#: recorded in the run summary and overridable per run so the first runs that
#: use it can tune it.
DEFAULT_SPAWN_REDUMP_SECONDS = 10

#: Filename suffix per trigger, so two dumps of one process in the same second
#: are distinguishable on disk.
#:
#: **`root-exit` is suffixed `_rootexit`, and the distinction is not cosmetic.**
#: That trigger fires when the *root* dies and dumps everything still alive
#: beneath it, so its records describe live processes. Under the old name the
#: file read `SecurityHealthHost.exe_7972_t161_exit.dmp`, which four runs of
#: `0bw` took as evidence the payload exited at t161. It had not: it was still
#: running an hour later, holding the guest's clipboard. The filename is what an
#: analyst reads first and often all they read.
#:
#: `process-exit` stays mapped so images written before the rename can still be
#: interpreted -- a four-run misreading is precisely when someone goes back to
#: old dumps.
TRIGGER_SUFFIXES = {
    "root-exit": "_rootexit",
    "process-exit": "_exit",
    "spawn-redump": "_redump",
    "parent-at-spawn": "_atspawn",
}

#: Per-process dumper timeout, ProcDump's or the native child's. Full dumps of
#: a large working set are slow on a VM's virtual disk, but a hang here would
#: hold up the whole run teardown.
_DUMP_TIMEOUT_SECONDS = 300

#: Who writes the dump. "procdump" is Sysinternals ProcDump `-ma`; "native" is
#: `dynamic_analysis.process_dump`, the same API with the same flags, which
#: needs nothing installed. ProcDump stays the default until the two have been
#: compared in the guest (ROADMAP Step 5).
MEMORY_DUMP_BACKENDS = ("procdump", "native")
DEFAULT_MEMORY_DUMP_BACKEND = "procdump"


def _backend(value: object) -> str:
    backend = str(value or DEFAULT_MEMORY_DUMP_BACKEND).lower()
    if backend not in MEMORY_DUMP_BACKENDS:
        raise ValueError(f"memory dump backend must be one of {MEMORY_DUMP_BACKENDS}, not {backend!r}")
    return backend


#: `OpenProcess` access for suspend/resume, and nothing else. Deliberately not
#: `PROCESS_ALL_ACCESS`: this reaches into a process running malware, and the
#: narrowest right that does the job is the one to ask for.
_PROCESS_SUSPEND_RESUME = 0x0800


def _hold_process(pid: int) -> tuple[Optional[int], str]:
    """Suspend `pid` so it cannot exit before it is dumped.

    **The race this closes, measured.** A hollowed `SecurityHealthHost.exe` was
    captured on **1 of 5 attempts** across runs `33fe6c3b`, `eb3e1273`,
    `fa23508d`, `ff504255` and `59a705df`. The failures all read:

        Dump 1 error: Target process no longer running.
        0x8007012B  Only part of a ReadProcessMemory request was completed.

    The child passes the liveness check and then dies while ProcDump is still
    starting up. **Nothing that only makes the window smaller can fix that** --
    not a faster poll, not writing the dump in-process instead of shelling out.
    The process can always exit between the check and the attach. Suspending it
    removes the window rather than narrowing it.

    **This is NOT why `SecurityHealthHost.exe` was being missed, and the claim
    is narrowed rather than removed.** Run `c14cb5b6` held it successfully --
    `held=True, hold_error=''` -- and ProcDump failed anyway with the identical
    message, on a process that was demonstrably still alive 36 seconds later.
    ProcDump renders `0x8007012B` (`ERROR_PARTIAL_COPY`) as *"Target process no
    longer running"*, which is false and cost three runs before it was caught.

    The memory could not be read because the image was being rewritten
    mid-hollow -- **and the writer is the parent, not the victim.** Suspending
    the target freezes the wrong process. What this does prevent is a genuine
    exit race, which is real, cheap and measured; it is simply not the cause of
    that sample's misses.

    Returns `(handle, reason)`. The handle is None when the hold was refused,
    which is a real answer and not an error -- a process that has already exited
    cannot be held, and the dump path handles that as it did before. **`reason`
    is why**, because a bare None is indistinguishable from a hold that never
    ran, and that ambiguity cost a run: `0d469835` could not say whether
    `SecurityHealthHost.exe` was unheld because it had already gone or because
    `OpenProcess` refused it.

    **This changes what the sample experiences, and that is recorded rather than
    hidden.** ProcDump already freezes a process to image it, so the process
    being stopped is not new; what is new is that the freeze starts a second or
    two earlier. A parent waiting on a child with a short timeout could see a
    difference. Dumps taken this way carry `held: true` so a reader can tell.
    """
    try:
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll.dll")
        handle = kernel32.OpenProcess(_PROCESS_SUSPEND_RESUME, False, int(pid))
        if not handle:
            return None, f"OpenProcess failed, error {ctypes.get_last_error()}"
        status = ntdll.NtSuspendProcess(ctypes.c_void_p(handle))
        if status != 0:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
            return None, f"NtSuspendProcess returned {status & 0xFFFFFFFF:#010x}"
        return handle, ""
    except Exception as exc:
        # Never fail a dump because the hold failed; the old behaviour is the
        # fallback and it is merely racier.
        return None, f"{type(exc).__name__}: {exc}"


def _release_process(handle: Optional[int]) -> None:
    """Resume and close. Safe to call with None, and never raises.

    Every caller must reach this on every path. A process left suspended is
    worse than one that was never held: it hangs the sample's whole chain and
    the run reports a quiet machine.
    """
    if not handle:
        return
    try:
        ntdll = ctypes.WinDLL("ntdll.dll")
        ntdll.NtResumeProcess(ctypes.c_void_p(handle))
    except Exception:
        pass
    try:
        ctypes.WinDLL("kernel32.dll").CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        pass


def _decode_tool_output(raw: bytes) -> str:
    """Decode ProcDump's console output, which is UTF-16 on Windows.

    subprocess's text mode decodes with the locale codec, which turns UTF-16LE
    into every character followed by a null -- the failure report rendered
    "D u m p   1   e r r o r :   T a r g e t   p r o c e s s ..." instead of the
    message, making the one field that explains a failed dump unreadable.

    The BOM is not always present, so interleaved nulls are the reliable tell.
    """
    if not raw:
        return ""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")

    sample = raw[:512]
    odd = sample[1::2]
    if odd and odd.count(0) > (len(odd) * 0.7):
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _last_json_line(text: str) -> dict[str, Any]:
    """The native dumper's one-line JSON result, or {} when there is none."""
    import json

    for line in reversed((text or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                return {}
            return value if isinstance(value, dict) else {}
    return {}


class MemoryDumpError(Exception):
    pass


# ---------------------------------------------------------------------------
# Tool discovery
# ---------------------------------------------------------------------------

def _tools_dir() -> Path:
    """Beside the application, not beside the code -- see `app_root`."""
    return app_root() / "tools"


def find_procdump(configured: str | Path | None = None) -> Optional[Path]:
    """Locate a ProcDump binary. Returns ``None`` when not found.

    The 64-bit build is preferred: it can dump both 32- and 64-bit targets,
    while procdump.exe cannot dump a 64-bit process.
    """
    if configured:
        candidate = Path(configured)
        if candidate.exists():
            return candidate

    tools = _tools_dir()
    for name in ("procdump64.exe", "procdump.exe"):
        candidate = tools / name
        if candidate.exists():
            return candidate

    for name in ("procdump64.exe", "procdump.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)

    return None


def memory_dump_status(configured: str | Path | None = None,
                       backend: str = DEFAULT_MEMORY_DUMP_BACKEND) -> dict[str, Any]:
    """Preflight summary describing whether process memory can be dumped."""
    backend = _backend(backend)
    elevated = is_elevated()
    have_psutil = psutil is not None
    tree_note = (
        ""
        if have_psutil
        else "psutil is not installed; only the launched process will be dumped, "
             "not the children it spawns."
    )

    if backend == "native":
        from dynamic_analysis.process_dump import native_dump_status
        native = native_dump_status()
        available = bool(native.get("available")) and elevated
        if not native.get("available"):
            note = native.get("note") or "The native dumper is unavailable here."
        elif not elevated:
            note = (
                "The native dumper needs the workbench to run as Administrator: "
                "opening another process for a full memory dump requires debug "
                "privilege. Relaunch the workbench elevated."
            )
        else:
            note = ("Process memory will be dumped by the workbench itself "
                    "(MiniDumpWriteDump, as ProcDump -ma); ProcDump is not needed.")
        return {
            "available": bool(available),
            "backend": backend,
            "procdump_path": "",
            "elevated": bool(elevated),
            "psutil_available": have_psutil,
            "note": note,
            "tree_note": tree_note,
        }

    procdump = find_procdump(configured)
    available = procdump is not None and elevated

    if procdump is None:
        note = (
            "ProcDump not found. Place procdump64.exe under tools/ in the "
            "analysis VM (bootstrap_tools.ps1 installs it) to enable process "
            "memory dumps."
        )
    elif not elevated:
        note = (
            "ProcDump found, but the workbench is not running as Administrator. "
            "Opening another process for a full memory dump requires debug "
            "privilege. Relaunch the workbench elevated."
        )
    else:
        note = "ProcDump is available; process memory will be dumped during the run."

    return {
        "available": bool(available),
        "backend": backend,
        "procdump_path": str(procdump) if procdump else "",
        "elevated": bool(elevated),
        "psutil_available": have_psutil,
        "note": note,
        "tree_note": tree_note,
    }


# ---------------------------------------------------------------------------
# Dump lifecycle
# ---------------------------------------------------------------------------

class MemoryDumpSession:
    """Dumps the sample's process tree at fixed offsets into the run.

    Held as an object because the watcher thread has to outlive the call that
    starts it and span the whole detonation, the same way ``PacketCapture``
    holds its capture process.

    Usage from the orchestrator::

        session = MemoryDumpSession(output_dir=..., dump_offsets=[25])
        session.start()                     # before the sample launches
        ...                                 # run_sample(on_launch=session.set_root_pid)
        result = session.stop()             # after observation ends
    """

    def __init__(
        self,
        output_dir: str | Path,
        procdump_path: str | Path | None = None,
        dump_offsets: list[int] | None = None,
        max_processes: int = DEFAULT_MAX_PROCESSES,
        max_working_set_mb: int = DEFAULT_MAX_WORKING_SET_MB,
        max_total_mb: int = DEFAULT_MAX_TOTAL_MB,
        spawn_redump_seconds: int = DEFAULT_SPAWN_REDUMP_SECONDS,
        status_cb: StatusCallback = None,
        backend: str = DEFAULT_MEMORY_DUMP_BACKEND,
        shadow_backend: str = "",
    ):
        self.output_dir = Path(output_dir)
        self.procdump_path = procdump_path
        self.backend = _backend(backend)
        #: The other dumper, run on every dump inside the same suspension, for
        #: measuring the switch; "" for none, and a shadow of the primary is none.
        self.shadow_backend = _backend(shadow_backend) if shadow_backend else ""
        if self.shadow_backend == self.backend:
            self.shadow_backend = ""
        self.shadow_error = ""
        self.dump_offsets = sorted(set(int(o) for o in (dump_offsets or [25]) if int(o) >= 0))
        #: 0 disables the second dump entirely; the spawn dump is unaffected.
        self.spawn_redump_seconds = max(0, int(spawn_redump_seconds))
        self.max_processes = int(max_processes)
        self.max_working_set_mb = int(max_working_set_mb)
        self.max_total_mb = int(max_total_mb)
        self.status_cb = status_cb

        self.procdump: Optional[Path] = None
        self.started = False
        self.error = ""
        self._started_at: Optional[float] = None
        self._preexisting_names: set[str] = set()

        self._root_pid: Optional[int] = None
        self._root_pid_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        self._root_exit_handled = False
        #: PIDs already considered for a spawn dump, successful or not, so a
        #: process is never dumped twice or retried every tick.
        self._spawn_dumped: set[int] = set()
        #: PID -> elapsed seconds when it was first seen, which is what the
        #: second dump is measured from. Populated for every PID the spawn dump
        #: considers, including ones it could not capture: a child that was
        #: already gone cannot be re-dumped either, and recording it here keeps
        #: the two decisions reading from the same set.
        self._spawn_seen: dict[int, float] = {}
        #: PIDs already considered for the delayed second dump.
        self._redumped: set[int] = set()

        # PID -> descriptor, accumulated while processes are alive so a tree
        # that has already collapsed can still be reported.
        self._known: dict[int, dict[str, Any]] = {}

        # PID -> live psutil handle, captured while the process was running.
        # Liveness is checked through these rather than by re-opening the PID:
        # Windows recycles PIDs, and a recycled one would otherwise read as the
        # sample still running and get dumped in its place.
        self._procs: dict[int, Any] = {}
        self._dumps: list[dict[str, Any]] = []
        self._total_bytes = 0
        self._skipped: list[dict[str, Any]] = []

        # Parents already imaged at the moment they spawned something. Once per
        # parent rather than once per child: a loader that starts three copies of
        # RegSvcs inside 15 ms would otherwise produce three near-identical
        # images of itself.
        self._parent_dumped: set[int] = set()

        # Processes whose exit has already been recorded against the offsets that
        # were still pending, so the record is written once rather than on every
        # subsequent poll.
        self._exit_offsets_recorded: set[int] = set()

    # -- lifecycle --------------------------------------------------------

    def start(self) -> dict[str, Any]:
        """Start the watcher thread. Call before the sample is launched."""
        if self.backend == "native":
            from dynamic_analysis.process_dump import native_dump_status
            native = native_dump_status()
            if not native.get("available"):
                self.error = native.get("note") or "the native dumper is unavailable"
                return {"started": False, "error": self.error, "procdump_path": "",
                        "backend": self.backend}
        else:
            self.procdump = find_procdump(self.procdump_path)
            if self.procdump is None:
                self.error = "procdump not found"
                return {"started": False, "error": self.error, "procdump_path": "",
                        "backend": self.backend}

        # The shadow's own dumper. Unavailable, it costs only the shadow.
        if self.shadow_backend == "native":
            from dynamic_analysis.process_dump import native_dump_status
            native = native_dump_status()
            if not native.get("available"):
                self.shadow_error = native.get("note") or "the native dumper is unavailable"
        elif self.shadow_backend == "procdump":
            self.procdump = find_procdump(self.procdump_path)
            if self.procdump is None:
                self.shadow_error = "procdump not found"
        if self.shadow_error:
            self.shadow_backend = ""

        if not is_elevated():
            self.error = "not running as Administrator"
            return {
                "started": False,
                "error": self.error,
                "procdump_path": str(self.procdump) if self.procdump else "",
                "backend": self.backend,
            }

        self.output_dir.mkdir(parents=True, exist_ok=True)

        # What was running before the sample, for `terminate_by_name`: a name
        # already in use here is not the sample's alone, and a process created
        # before this moment is not the sample's at all.
        self._started_at = time.time()
        self._preexisting_names = set()
        if psutil is not None:
            for proc in psutil.process_iter():
                try:
                    self._preexisting_names.add(str(proc.name()).lower())
                except Exception:                       # noqa: BLE001
                    continue

        self._thread = threading.Thread(
            target=self._watch,
            name="ringforge-memory-dump",
            daemon=True,
        )
        self._thread.start()
        self.started = True

        return {
            "started": True,
            "error": "",
            "procdump_path": str(self.procdump) if self.procdump else "",
            "backend": self.backend,
            "dump_offsets": list(self.dump_offsets),
            "spawn_redump_seconds": self.spawn_redump_seconds,
            "shadow_backend": self.shadow_backend,
            "shadow_error": self.shadow_error,
        }

    def set_root_pid(self, pid: int) -> None:
        """Hand the watcher the sample's PID. Safe to call from any thread.

        The handle is opened here, on the caller's thread, because this runs
        microseconds after Popen returns. Deferring it to the watcher's first
        poll is late enough that a fast sample can already be gone, and a
        handle opened after the fact carries no proof it is the same process.
        """
        with self._lock:
            if self._root_pid is not None:
                return
            self._root_pid = int(pid)
            if psutil is not None:
                try:
                    self._procs[int(pid)] = psutil.Process(int(pid))
                except Exception:
                    pass
        self._root_pid_event.set()

    def activity_observed(self) -> bool:
        """True once the sample has been seen to spawn something.

        The observation window asks this to tell a sample that is still dormant
        from one that has already acted. Sticky by construction: ``_known``
        accumulates and is never pruned, so a child that has since exited still
        counts. A probe that only looked at live children would report a
        loader which spawned and collapsed as having done nothing, and the
        window would then extend for the full cap waiting for behaviour that
        had already happened.
        """
        with self._lock:
            root = self._root_pid
            return any(pid != root for pid in self._known)

    def terminate_survivors(self) -> list[dict[str, Any]]:
        """Terminate the sample's tree now that observation is over.

        Call after `stop()`. Uses the handles this watcher tracked -- see the
        module-level `terminate_survivors` for why that is the safe set, and
        for what each outcome means. Without psutil there are no handles and
        no identity check, so nothing is terminated.
        """
        if psutil is None:
            return []
        with self._lock:
            handles = dict(self._procs)

        def refresh() -> None:
            # Picks up anything spawned since the watcher stopped.
            self._refresh_tree()
            with self._lock:
                handles.update(self._procs)

        return terminate_survivors(handles, refresh=refresh)

    def terminate_by_name(self, sample_name: str) -> dict[str, Any]:
        """Terminate processes running the sample's own image name.

        Call after `terminate_survivors`. See the module-level function. A
        session that never started has no baseline, and refuses.
        """
        if self._started_at is None:
            return {"name": _image_name(sample_name), "outcomes": [],
                    "refused": "the watcher never started, so there is no "
                               "baseline of what was running before"}
        return terminate_by_name(sample_name, started_after=self._started_at,
                                 preexisting_names=self._preexisting_names)

    def stop(self, timeout: float = _DUMP_TIMEOUT_SECONDS + 30) -> dict[str, Any]:
        """Stop watching and return everything collected."""
        self._stop_event.set()
        # A watcher blocked waiting for a PID that never arrives -- a launch that
        # threw -- must not hold up teardown.
        self._root_pid_event.set()

        if self._thread is not None:
            self._thread.join(timeout=timeout)

        with self._lock:
            dumps = list(self._dumps)
            skipped = list(self._skipped)
            observed = list(self._known.values())
            total_bytes = self._total_bytes

        successful = [d for d in dumps if d.get("success")]

        # **What is still running when the run ends.**
        #
        # Teardown terminates the root and nothing else, so a hollowed child
        # outlives the run by design. That is tolerable and was never recorded,
        # which is how two detonations ended up in one clipboard log: the 19:57
        # payload was still running -- and still substituting -- when the 21:08
        # run started, because nobody had been told it survived.
        #
        # `sample_exited` in the observation record answers a different question:
        # it means the *root* returned an exit code. This answers the one that
        # decides whether the guest is safe to reuse, and the answer is usually
        # no.
        alive = []
        for info in observed:
            pid = info.get("pid")
            if pid is not None and pid != self._root_pid and self._pid_alive(int(pid)):
                alive.append({
                    "pid": int(pid),
                    "name": info.get("name", ""),
                    "image": info.get("image", ""),
                })

        return {
            "stopped": True,
            "started": self.started,
            "error": self.error,
            "procdump_path": str(self.procdump) if self.procdump else "",
            "backend": self.backend,
            "shadow_backend": self.shadow_backend,
            "root_pid": self._root_pid,
            "descendants_alive_at_end": alive,
            "root_alive_at_end": self._pid_alive(self._root_pid),
            "dump_offsets": list(self.dump_offsets),
            "spawn_redump_seconds": self.spawn_redump_seconds,
            "dumps": dumps,
            "skipped": skipped,
            "observed_processes": observed,
            "counts": {
                "processes_observed": len(observed),
                "dumps_attempted": len(dumps),
                "dumps_succeeded": len(successful),
                "dumps_skipped": len(skipped),
                "total_bytes": total_bytes,
            },
        }

    # -- watcher ----------------------------------------------------------

    def _emit(self, message: str) -> None:
        if self.status_cb:
            self.status_cb(message)

    def _watch(self) -> None:
        """Track the sample's process tree and dump it at each offset."""
        # The offsets are relative to the sample launching, not to this thread
        # starting, so the clock does not begin until the PID arrives.
        self._root_pid_event.wait()
        if self._stop_event.is_set() or self._root_pid is None:
            return

        launched_at = time.monotonic()
        pending = list(self.dump_offsets)

        try:
            self._watch_loop(launched_at, pending)
        finally:
            # Every exit from the loop is a point where a scheduled re-dump can
            # still be outstanding -- the tree collapsed, or the run ended
            # first. Recorded rather than dropped, so "the payload window closed
            # before we could look again" cannot read as "we looked and found
            # nothing".
            self._flush_pending_redumps(time.monotonic() - launched_at)

    def _watch_loop(self, launched_at: float, pending: list[int]) -> None:
        """The poll loop itself. Split out so every exit runs the flush above."""
        # Not `while pending`: a tree that has finished its scheduled offsets can
        # still spawn the process that matters. The loop now runs until the
        # session is stopped or nothing of the sample is left alive.
        while not self._stop_event.is_set():
            self._refresh_tree()

            elapsed = time.monotonic() - launched_at
            root_alive = self._pid_alive(self._root_pid)
            due = [o for o in pending if elapsed >= o]

            # A newly appeared descendant is dumped the moment it is seen.
            #
            # Fixed offsets cannot catch a crypter that sleeps: one real sample
            # sat dormant for 77 seconds, then launched a second copy of itself
            # which crashed within a couple of seconds. The +5s and +25s dumps
            # both captured the dormant launcher, the payload process was never
            # dumped at all, and the run reported a clean result. No choice of
            # offsets fixes that in general -- the delay differs per crypter, and
            # a missed window is indistinguishable from a quiet sample.
            #
            # The 0.5s poll is what makes this viable: the tree is already
            # walked on every tick, so a child only has to outlive one interval.
            #
            # A scheduled offset falling on the same tick still runs. The two
            # answer different questions -- what is new, versus what the whole
            # tree looks like at a chosen moment -- and the spawn dump excludes
            # the root, so they do not duplicate each other.
            self._dump_spawned_children(elapsed)

            # A process that dies with scheduled offsets still ahead of it takes
            # those images with it, and until this record existed nothing said
            # so. Recorded here rather than where the offsets fire, because
            # `_dump_tree` only ever sees live processes: a dead one is simply
            # absent from its target list, which is the silence this closes.
            self._record_offsets_pending_at_exit(elapsed, pending)

            # And again once the child has had time to be written into. The
            # spawn dump above necessarily catches it before that: a hollowing
            # loader creates its target suspended and only then unmaps and
            # writes, so first sighting is always an empty shell.
            self._dump_spawn_redumps(elapsed)

            # The root exiting is the last moment anything can be salvaged from
            # a tree that may be about to disappear entirely, so it triggers an
            # extra dump of whatever is still alive.
            #
            # Deliberately an addition rather than a substitution. Consuming the
            # next scheduled offset instead would dump a surviving child at the
            # moment its parent died -- typically seconds in, before it has
            # unpacked anything -- and then never again at the offset that was
            # chosen precisely because it is late enough to be interesting.
            #
            # Skipped when a scheduled dump is already due on this same tick,
            # which would otherwise write two near-identical images.
            #
            # That skip is recorded. A Formbook run exited at ~t24 with the
            # +25s offset due on the same tick, so the exit dump was suppressed
            # and the scheduled dump covered only the surviving children -- the
            # sample's own process was captured once, at +5s, before it had
            # spawned anything. Nothing in the report said the exit dump had
            # been skipped, which left "we chose not to" looking exactly like
            # "there was nothing to take".
            if not root_alive and not self._root_exit_handled:
                self._root_exit_handled = True
                self._record_root_never_dumped(elapsed)
                if not due:
                    # **`root-exit`, not `process-exit`.** This fires when the
                    # *root* dies and dumps everything still alive beneath it,
                    # so the old name described a process that had exited while
                    # labelling images of processes that had not. Four runs of
                    # `0bw` were read as "the payload exited at t161" on the
                    # strength of that word; the payload was still running, and
                    # still holding the clipboard, an hour later.
                    self._dump_tree(
                        offset=int(elapsed),
                        elapsed=elapsed,
                        trigger="root-exit",
                    )
                else:
                    with self._lock:
                        root = dict(self._known.get(self._root_pid or -1) or {})
                    self._record_skip(
                        {
                            "pid": self._root_pid,
                            "name": root.get("name", ""),
                        },
                        int(elapsed),
                        "exit dump not taken: a scheduled dump was due on the "
                        f"same tick (+{', +'.join(str(o) for o in due)}s)",
                    )

            for offset in due:
                pending.remove(offset)
                if self._stop_event.is_set():
                    return
                self._dump_tree(offset=offset, elapsed=elapsed, trigger="scheduled")

            # Nothing from the sample tree is running any more, so neither a
            # future offset nor a future spawn can produce anything.
            if not self._dump_targets():
                return

            self._stop_event.wait(_POLL_INTERVAL_SECONDS)

    def _dump_spawned_children(self, elapsed: float) -> bool:
        """Dump descendants seen for the first time. Returns True if any were.

        The root is excluded: it is covered by the scheduled offsets, and
        dumping it here would add a near-duplicate image at +0s.
        """
        root_pid = self._root_pid

        with self._lock:
            candidates = [
                dict(info)
                for pid, info in self._known.items()
                if pid != root_pid and pid not in self._spawn_dumped
            ]

        dumped_any = False
        for target in candidates:
            if self._stop_event.is_set():
                return dumped_any

            pid = int(target["pid"])
            # Marked before the attempt, not after. A process that dies during
            # the dump must not be retried on every subsequent tick.
            with self._lock:
                self._spawn_dumped.add(pid)

            # **Held before anything else touches it.** A child seen on this
            # tick can be gone before ProcDump attaches -- measured at 1 capture
            # in 5 on a hollowed `SecurityHealthHost.exe` -- and suspending it
            # removes that window instead of narrowing it. Everything below runs
            # against a process that cannot exit underneath it, including the
            # parent dump, which used to be several seconds of exposure on its
            # own. See `_hold_process`.
            held, hold_error = _hold_process(pid)
            if hold_error:
                self._emit(f"  could not hold pid {pid} before dumping: {hold_error}")
            try:
                if self._dump_spawned_child(target, pid, elapsed,
                                            held is not None, hold_error):
                    dumped_any = True
            finally:
                # Every path, without exception. A process left suspended hangs
                # the sample's whole chain and the run reports a quiet machine,
                # which is worse than never having held it.
                _release_process(held)
        return dumped_any

    def _dump_spawned_child(self, target: dict, pid: int, elapsed: float,
                            held: bool, hold_error: str = "") -> bool:
        """One child, with the process already suspended by the caller.

        Split out so the hold has a single `finally` covering every exit; this
        body has several.
        """
        dumped_any = False

        # The parent first, and before the liveness check on the child --
        # because the parent is the image worth having and it is the one with
        # a deadline. See `_dump_parent_at_spawn`.
        self._dump_parent_at_spawn(target, elapsed)

        if not self._pid_alive(pid):
            # Seen and gone inside one poll interval. Recorded rather than
            # ignored, because "we saw a child we could not capture" is a
            # finding -- it is exactly the case that produced a clean report
            # from a sample that had in fact staged a payload.
            self._record_skip(target, int(elapsed), "child exited before it could be dumped")
            return dumped_any

        with self._lock:
            total_mb = self._total_bytes / (1024 * 1024)
            already = len([d for d in self._dumps if d.get("success")])

        if already >= self.max_processes:
            self._record_skip(target, int(elapsed), "process cap reached")
            return dumped_any
        if total_mb >= self.max_total_mb:
            self._record_skip(target, int(elapsed), "total dump size cap reached")
            return dumped_any

        working_set = self._working_set_mb(pid)
        if working_set > self.max_working_set_mb:
            self._record_skip(
                target,
                int(elapsed),
                f"working set {working_set} MB exceeds the {self.max_working_set_mb} MB limit",
            )
            return dumped_any

        # Queued for the delayed second dump only once the spawn dump is
        # actually going ahead. A child that was already gone, or that a cap
        # turned away, has been recorded as skipped once already, and the
        # re-dump could only record the same thing a second time.
        with self._lock:
            self._spawn_seen[pid] = elapsed

        self._emit(
            f"Memory dump at +{int(elapsed)}s (process-spawn): "
            f"new process pid {pid} ({target.get('name') or '?'})"
        )

        record = self._dump_one(target, int(elapsed), "process-spawn")
        # Whether the watcher suspended this process to catch it. A reader
        # comparing two images of the same pid needs to know the second one was
        # taken from a process this harness stopped, not one that stopped
        # itself.
        record["held"] = held
        record["hold_error"] = hold_error
        with self._lock:
            self._dumps.append(record)
            self._total_bytes += int(record.get("size", 0) or 0)

        if record.get("success"):
            dumped_any = True
            self._emit(
                f"  dumped pid {record['pid']} ({record['name'] or '?'}) "
                f"-> {Path(record['path']).name} "
                f"({int(record.get('size', 0)) // (1024 * 1024)} MB)"
            )
        else:
            self._emit(
                f"  dump failed for pid {record['pid']} "
                f"({record['name'] or '?'}): {record.get('error', 'unknown error')}"
            )

        return dumped_any

        return dumped_any

    def _dump_parent_at_spawn(self, child: dict[str, Any], elapsed: float) -> None:
        """Image a process at the moment it starts a child.

        The one instant a loader is guaranteed to be holding its payload. It has
        decrypted the next stage and is about to write it into the process it just
        created -- so unlike every scheduled offset, this trigger is a property of
        the technique rather than a guess about timing.

        Seven runs of the same loader are the argument. Its dormancy has been
        +20, +23, +24, +42, +48 and +60s, so the window in which the parent is
        both unpacked and still alive is `[unpack, spawn + ~1s]` and moves by
        forty seconds between runs. A fixed offset lands inside it by luck: +25s
        found the payload on the run where dormancy was 48s and found nothing on
        the run where it was 23s, because the parent had already exited. No choice
        of offsets fixes that, which is the same argument that produced the spawn
        dump for children -- applied to the side of the pair that turned out to
        hold the evidence.

        **Ordered before the child's own dump, deliberately.** A dump takes
        seconds and the parent often has about one second left: on 06 Aug 21:15
        the root spawned `RegSvcs` at +23s and was gone by +24s. The child is the
        cheaper thing to lose -- across seven runs its spawn dump has been an
        empty shell every time, 11 to 15 MB with no unmapped image in it -- and
        losing it is recorded as a skip, so the cost is visible. `_dump_one`
        suspends its target, so the parent cannot exit part-way through its own
        dump once the dump has started.

        Once per parent. Caps are honoured and a refusal is recorded, the same as
        anywhere else.
        """
        parent_pid = child.get("parent_pid")
        try:
            parent_pid = int(parent_pid)
        except (TypeError, ValueError):
            return

        with self._lock:
            if parent_pid in self._parent_dumped:
                return
            # Only processes the watcher already tracks. The root's own parent is
            # the analyzer's python.exe, and dumping that would be both useless
            # and a 200 MB image of ourselves.
            parent = self._known.get(parent_pid)
            if parent is None:
                return
            parent = dict(parent)
            self._parent_dumped.add(parent_pid)

            total_mb = self._total_bytes / (1024 * 1024)
            already = len([d for d in self._dumps if d.get("success")])

        if not self._pid_alive(parent_pid):
            # It spawned the child and was gone within the poll interval. Worth a
            # record: it says the payload was in a process nobody could reach.
            self._record_skip(
                parent,
                int(elapsed),
                f"parent exited before it could be imaged at the spawn of pid {child.get('pid')}",
            )
            return

        if already >= self.max_processes:
            self._record_skip(parent, int(elapsed), "process cap reached")
            return
        if total_mb >= self.max_total_mb:
            self._record_skip(parent, int(elapsed), "total dump size cap reached")
            return

        working_set = self._working_set_mb(parent_pid)
        if working_set > self.max_working_set_mb:
            self._record_skip(
                parent,
                int(elapsed),
                f"working set {working_set} MB exceeds the {self.max_working_set_mb} MB limit",
            )
            return

        self._emit(
            f"Memory dump at +{int(elapsed)}s (parent-at-spawn): "
            f"pid {parent_pid} ({parent.get('name') or '?'}) as it started "
            f"pid {child.get('pid')} ({child.get('name') or '?'})"
        )

        record = self._dump_one(parent, int(elapsed), "parent-at-spawn")
        record["spawned_pid"] = child.get("pid")
        record["spawned_name"] = child.get("name", "")
        with self._lock:
            self._dumps.append(record)
            self._total_bytes += int(record.get("size", 0) or 0)

        if record.get("success"):
            self._emit(
                f"  dumped pid {record['pid']} ({record['name'] or '?'}) "
                f"-> {Path(record['path']).name} "
                f"({int(record.get('size', 0)) // (1024 * 1024)} MB)"
            )
        else:
            self._emit(
                f"  dump failed for pid {record['pid']} "
                f"({record['name'] or '?'}): {record.get('error', 'unknown error')}"
            )

    def _dump_spawn_redumps(self, elapsed: float) -> bool:
        """Dump spawned children again once they have had time to be written.

        The pairing is the point. The spawn dump says what the process looked
        like before the loader touched it and this one says what it looks like
        after, so a payload that appears between them is visible as a
        difference between two images of the same PID rather than having to be
        recognised in isolation.
        """
        if not self.spawn_redump_seconds:
            return False

        with self._lock:
            due_pids = [
                pid
                for pid, seen_at in self._spawn_seen.items()
                if pid not in self._redumped
                and elapsed >= seen_at + self.spawn_redump_seconds
            ]
            candidates = [
                dict(self._known[pid]) for pid in due_pids if pid in self._known
            ]

        dumped_any = False
        for target in candidates:
            if self._stop_event.is_set():
                return dumped_any

            pid = int(target["pid"])
            # Marked before the attempt, for the same reason as the spawn dump:
            # a failure must not become a retry on every subsequent tick.
            with self._lock:
                self._redumped.add(pid)

            if not self._pid_alive(pid):
                # The interesting case, and the reason this is recorded rather
                # than passed over. A hollowed process that faults takes the
                # payload with it, so "died before the re-dump" says the window
                # closed early -- and points at the WER crash dump as the only
                # remaining source for that image.
                self._record_skip(
                    target,
                    int(elapsed),
                    f"process exited before its +{self.spawn_redump_seconds}s re-dump",
                )
                continue

            with self._lock:
                total_mb = self._total_bytes / (1024 * 1024)
                already = len([d for d in self._dumps if d.get("success")])

            if already >= self.max_processes:
                self._record_skip(target, int(elapsed), "process cap reached")
                continue
            if total_mb >= self.max_total_mb:
                self._record_skip(target, int(elapsed), "total dump size cap reached")
                continue

            working_set = self._working_set_mb(pid)
            if working_set > self.max_working_set_mb:
                self._record_skip(
                    target,
                    int(elapsed),
                    f"working set {working_set} MB exceeds the {self.max_working_set_mb} MB limit",
                )
                continue

            self._emit(
                f"Memory dump at +{int(elapsed)}s (spawn-redump): "
                f"pid {pid} ({target.get('name') or '?'}), "
                f"{self.spawn_redump_seconds}s after it appeared"
            )

            record = self._dump_one(target, int(elapsed), "spawn-redump")
            with self._lock:
                self._dumps.append(record)
                self._total_bytes += int(record.get("size", 0) or 0)

            if record.get("success"):
                dumped_any = True
                self._emit(
                    f"  dumped pid {record['pid']} ({record['name'] or '?'}) "
                    f"-> {Path(record['path']).name} "
                    f"({int(record.get('size', 0)) // (1024 * 1024)} MB)"
                )
            else:
                self._emit(
                    f"  dump failed for pid {record['pid']} "
                    f"({record['name'] or '?'}): {record.get('error', 'unknown error')}"
                )

        return dumped_any

    def _record_offsets_pending_at_exit(self, elapsed: float, pending: list[int]) -> None:
        """Say which scheduled images a process took with it when it exited.

        The hole this closes cost the payload on a live run. On 06 Aug 21:15 the
        loader's own process was dumped at +1s, spawned `RegSvcs` at +23s and
        exited a second later, with the +25s offset never coming due for it. The
        run recorded 9 successful dumps, 1 skip and 2 failures, and **nothing at
        all** about the missing +25s image of the packer -- which is where the
        same offset had found the payload on the previous run. Read side by side,
        the two runs said `unmapped_images: 1` and `unmapped_images: 0`, and
        nothing distinguished "the packer held no payload" from "the dump that
        would have held it was never taken".

        `_record_root_never_dumped` covers only the harder case, a root that was
        never imaged at all, and returns silently when the root got even one
        dump. That early return is what made this invisible.
        """
        if not pending:
            return

        with self._lock:
            known = list(self._known.values())
            dumped_pids = {
                d.get("pid") for d in self._dumps if d.get("success")
            }

        root_pid = self._root_pid
        for info in known:
            pid = int(info.get("pid") or -1)
            if pid < 0 or pid in self._exit_offsets_recorded:
                continue
            if self._pid_alive(pid):
                continue

            self._exit_offsets_recorded.add(pid)

            # A root that was never dumped has its own, more specific record.
            # Two entries saying nearly the same thing about one process is the
            # kind of noise that makes a skip list stop being read.
            if pid == root_pid and pid not in dumped_pids:
                continue

            missed = ", ".join(f"+{o}s" for o in sorted(pending))
            self._record_skip(
                {"pid": pid, "name": info.get("name", "")},
                int(elapsed),
                f"process exited with scheduled offset(s) {missed} still pending, "
                "so those images were never taken",
            )

    def _record_root_never_dumped(self, elapsed: float) -> None:
        """Say so when the sample's own process was never captured.

        The root has exactly one route to being dumped: a scheduled offset that
        comes due while it is still alive. The spawn dump excludes it by design
        and the exit dump runs after it is already gone and unreadable. So a
        sample that spawns a child and exits inside the first offset is never
        imaged at all.

        That is the process that matters most on a dropper -- it is the one that
        did the unpacking. A Remcos run wrote five dumps, all of them of the
        dropped child, while the parent exited at ~t1 with the first offset at
        +5. `dumps_skipped` read 0, so the report could not distinguish "the
        packer was captured and held nothing" from "the packer was never
        looked at".
        """
        root_pid = self._root_pid
        if root_pid is None:
            return

        with self._lock:
            dumped = any(
                d.get("pid") == root_pid and d.get("success") for d in self._dumps
            )
            root = dict(self._known.get(root_pid) or {})

        if dumped:
            return

        pending = ", ".join(f"+{o}s" for o in self.dump_offsets)
        self._record_skip(
            {"pid": root_pid, "name": root.get("name", "")},
            int(elapsed),
            "the sample's own process exited before any scheduled offset came "
            f"due (offsets: {pending or 'none'}) and was never dumped; only the "
            "processes it spawned were captured",
        )

    def _flush_pending_redumps(self, elapsed: float) -> None:
        """Record re-dumps that were still owed when the watcher stopped."""
        if not self.spawn_redump_seconds:
            return

        with self._lock:
            outstanding = [
                dict(self._known[pid])
                for pid in self._spawn_seen
                if pid not in self._redumped and pid in self._known
            ]
            self._redumped.update(int(t["pid"]) for t in outstanding)

        for target in outstanding:
            # Which of the two ran out first is the whole content of this
            # record. "It died" says the payload window was shorter than the
            # delay and the delay wants lowering; "the run ended" says the
            # observation window was too short and the process may well still
            # have been holding the payload when the run was torn down.
            reason = (
                f"observation ended before its +{self.spawn_redump_seconds}s re-dump"
                if self._pid_alive(int(target["pid"]))
                else f"process exited before its +{self.spawn_redump_seconds}s re-dump"
            )
            self._record_skip(target, int(elapsed), reason)

    def _pid_alive(self, pid: int | None) -> bool:
        if pid is None:
            return False
        if psutil is None:
            # Without psutil there is no safe liveness check, so assume alive
            # and let ProcDump report the failure if the process has gone.
            return True

        with self._lock:
            process = self._procs.get(int(pid))
        if process is None:
            return False

        try:
            return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False

    def _refresh_tree(self) -> None:
        """Record the root process and its descendants as they appear."""
        root_pid = self._root_pid
        if root_pid is None:
            return

        if psutil is None:
            with self._lock:
                self._known.setdefault(
                    root_pid,
                    {"pid": root_pid, "name": "", "image": "", "parent_pid": None},
                )
            return

        # Walk out from every process still tracked, not just the root. A
        # dropper that launches a child and exits is the common shape, and
        # anchoring the walk on the root alone loses the grandchildren it
        # spawns after the parent is already gone.
        with self._lock:
            handles = list(self._procs.values())

        candidates: list[Any] = []
        seen: set[int] = set()
        for handle in handles:
            for process in [handle] + self._children_of(handle):
                if process.pid not in seen:
                    seen.add(process.pid)
                    candidates.append(process)

        for process in candidates:
            try:
                info = {
                    "pid": process.pid,
                    "name": process.name(),
                    "image": process.exe(),
                    "parent_pid": process.ppid(),
                }
            except Exception:
                # A process that vanished between enumeration and inspection, or
                # one whose image path is unreadable, is still worth recording.
                try:
                    info = {"pid": process.pid, "name": "", "image": "", "parent_pid": None}
                except Exception:
                    continue

            with self._lock:
                self._procs.setdefault(info["pid"], process)
                existing = self._known.get(info["pid"])
                if existing is None:
                    self._known[info["pid"]] = info
                else:
                    # Fill in details that were unreadable on an earlier pass.
                    for key, value in info.items():
                        if value and not existing.get(key):
                            existing[key] = value

    @staticmethod
    def _children_of(handle: Any) -> list[Any]:
        try:
            return list(handle.children(recursive=True))
        except Exception:
            return []

    def _dump_targets(self) -> list[dict[str, Any]]:
        """Pick which live processes to dump, root first."""
        with self._lock:
            known = list(self._known.values())

        root_pid = self._root_pid
        live = [p for p in known if self._pid_alive(p["pid"])]

        # Root first, then the rest in the order they were discovered, so a cap
        # keeps the sample itself and its earliest children rather than an
        # arbitrary slice.
        live.sort(key=lambda p: (p["pid"] != root_pid, p["pid"]))
        return live

    def _suspend(self, pid: int) -> bool:
        """Freeze a process for the duration of its dump. True if suspended.

        Two reasons, and the second is why this exists.

        A dump of a running process is a smear: ProcDump reads hundreds of
        megabytes while the target keeps writing, so the image is not a snapshot
        of any single instant.

        More importantly it removes a race that has already cost a payload. A
        spawned child is dumped the moment it appears, but one real sample's
        second-generation process exited mid-read -- ProcDump reported
        ERROR_PARTIAL_COPY and wrote nothing usable. A suspended process cannot
        run the code that would exit it, so the window shrinks from "however
        long the dump takes" to "however long between noticing and suspending".

        A missing handle is the only "cannot suspend" case, and it covers a
        missing psutil too: the handle map is populated only where psutil is
        present, so it is empty when psutil is not.
        """
        with self._lock:
            process = self._procs.get(int(pid))
        if process is None:
            return False

        try:
            process.suspend()
            return True
        except Exception:
            # Already gone, or access denied on a protected process. Neither is
            # worth failing the dump over -- it just proceeds unsuspended.
            return False

    def _resume(self, pid: int) -> None:
        """Unfreeze a process. Failures here are deliberately silent.

        Called only from a finally block. A process that died during its own
        dump cannot be resumed and does not need to be; the thing that must not
        happen is an exception on this path leaving the sample frozen for the
        rest of the run.

        Only ever called when the matching ``_suspend`` returned True, so a
        missing handle here means the process is gone, not that it is frozen.
        """
        with self._lock:
            process = self._procs.get(int(pid))
        if process is None:
            return

        try:
            process.resume()
        except Exception:
            pass

    def _working_set_mb(self, pid: int) -> int:
        if psutil is None:
            return 0
        with self._lock:
            process = self._procs.get(int(pid))
        if process is None:
            return 0
        try:
            return int(process.memory_info().rss / (1024 * 1024))
        except Exception:
            return 0

    def _dump_tree(self, offset: int, elapsed: float, trigger: str) -> None:
        targets = self._dump_targets()

        if not targets:
            self._emit(
                f"Memory dump at +{int(elapsed)}s ({trigger}): "
                "no live process remained from the sample."
            )
            return

        self._emit(
            f"Memory dump at +{int(elapsed)}s ({trigger}): "
            f"{len(targets)} live process(es) from the sample tree."
        )

        dumped = 0
        for target in targets:
            if self._stop_event.is_set():
                return

            if dumped >= self.max_processes:
                self._record_skip(target, offset, "process cap reached")
                continue

            with self._lock:
                total_mb = self._total_bytes / (1024 * 1024)
            if total_mb >= self.max_total_mb:
                self._record_skip(target, offset, "total dump size cap reached")
                continue

            working_set = self._working_set_mb(target["pid"])
            if working_set > self.max_working_set_mb:
                self._record_skip(
                    target,
                    offset,
                    f"working set {working_set} MB exceeds the {self.max_working_set_mb} MB limit",
                )
                continue

            record = self._dump_one(target, offset, trigger)
            with self._lock:
                self._dumps.append(record)
                self._total_bytes += int(record.get("size", 0) or 0)

            if record.get("success"):
                dumped += 1
                self._emit(
                    f"  dumped pid {record['pid']} ({record['name'] or '?'}) "
                    f"-> {Path(record['path']).name} "
                    f"({int(record.get('size', 0)) // (1024 * 1024)} MB)"
                )
            else:
                self._emit(
                    f"  dump failed for pid {record['pid']} "
                    f"({record['name'] or '?'}): {record.get('error', 'unknown error')}"
                )

    def _record_skip(self, target: dict[str, Any], offset: int, reason: str) -> None:
        with self._lock:
            self._skipped.append(
                {
                    "pid": target["pid"],
                    "name": target.get("name", ""),
                    "offset_seconds": offset,
                    "reason": reason,
                }
            )
        self._emit(f"  skipped pid {target['pid']} ({target.get('name') or '?'}): {reason}")

    def _dump_one(
        self, target: dict[str, Any], offset: int, trigger: str = "scheduled"
    ) -> dict[str, Any]:
        pid = int(target["pid"])
        name = target.get("name", "") or f"pid{pid}"
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
        # The trigger is part of the filename because an exit-triggered dump can
        # land on the same whole second as a scheduled one, and the two are
        # different evidence. The re-dump needs it for a sharper reason: a
        # scheduled offset landing on the same second would otherwise overwrite
        # the one image taken after the payload was written.
        suffix = TRIGGER_SUFFIXES.get(trigger, "")
        out_path = self.output_dir / f"{safe_name}_{pid}_t{offset}{suffix}.dmp"

        record: dict[str, Any] = {
            "pid": pid,
            "name": target.get("name", ""),
            "image": target.get("image", ""),
            "parent_pid": target.get("parent_pid"),
            "offset_seconds": offset,
            "trigger": trigger,
            # **Whether *this* process was alive when its image was taken.**
            #
            # A `root-exit` dump captures every process still running when the
            # root died, so a record can carry an exit-flavoured trigger while
            # describing a process that is very much alive. That is not a
            # hypothetical: `SecurityHealthHost.exe_7972_t161_exit.dmp` was read
            # across four runs as evidence the payload exited at t161, and it
            # exited nothing -- it was still clipping an hour later. The trigger
            # names the *tree's* event, this names the process's own state, and
            # nothing downstream should have to infer the second from the first.
            "alive_at_dump": self._pid_alive(pid),
            "path": str(out_path),
            "size": 0,
            "sha256": "",
            "success": False,
            "returncode": None,
            "duration_seconds": 0,
            "error": "",
            "backend": self.backend,
        }
        # Suspended for the dump, and resumed in the finally below whatever
        # happens. A leaked suspension would freeze the sample for the rest of
        # the run, which is worse than any dump failure it could prevent.
        suspended = self._suspend(pid)
        record["suspended"] = suspended
        try:
            self._run_dumper(self.backend, pid, out_path, record)
            # **The shadow, inside the same suspension** (measurement only,
            # `shadow_backend`): the other dumper sees the same frozen memory,
            # so the two images can be compared region for region rather than
            # a moment apart. The price is a freeze twice as long, which is why
            # it is a setting for a measurement sweep and nothing more.
            if self.shadow_backend:
                shadow_path = out_path.with_name(f"{out_path.stem}.{self.shadow_backend}.dmp")
                record["shadow"] = self._run_dumper(self.shadow_backend, pid, shadow_path, {
                    "path": str(shadow_path), "size": 0, "sha256": "", "success": False,
                    "returncode": None, "duration_seconds": 0, "error": "", "backend": self.shadow_backend})
        finally:
            if suspended:
                self._resume(pid)
        return record

    def _run_dumper(self, backend: str, pid: int, out_path: Path, record: dict[str, Any]) -> dict[str, Any]:
        """One dumper, one image, into `record`; the process already suspended."""
        tool = "the native dumper" if backend == "native" else "procdump"
        if backend == "native":
            from dynamic_analysis.process_dump import dump_command
            command = dump_command(pid, out_path)
        else:
            command = [str(self.procdump), "-accepteula", "-ma", str(pid), str(out_path)]

        started = time.monotonic()
        try:
            # Bytes, not text: ProcDump emits UTF-16 and the locale codec
            # mangles it. Decoded explicitly below.
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=_DUMP_TIMEOUT_SECONDS, creationflags=no_window(),
            )
            record["returncode"] = int(result.returncode)
            stdout_text = _decode_tool_output(result.stdout or b"")
            stderr_text = _decode_tool_output(result.stderr or b"")
            record["stderr"] = stderr_text.strip()[:2000]
        except subprocess.TimeoutExpired:
            record["error"] = f"{tool} timed out after {_DUMP_TIMEOUT_SECONDS} seconds"
            record["duration_seconds"] = int(time.monotonic() - started)
            return record
        except Exception as error:
            record["error"] = str(error)
            record["duration_seconds"] = int(time.monotonic() - started)
            return record

        record["duration_seconds"] = int(time.monotonic() - started)

        if backend == "native":
            # The child prints one JSON line. Its error is the reason worth
            # keeping (`OpenProcess failed: win32 error 5 ...`), and whether the
            # target was WOW64 is recorded beside the dump it describes.
            native = _last_json_line(stdout_text)
            if native:
                record["wow64"] = native.get("wow64")
                record["debug_privilege"] = native.get("debug_privilege")
                if native.get("error"):
                    stdout_text = str(native["error"])

        # ProcDump's exit code is not a reliable success signal -- it reports the
        # number of dumps written on some versions -- so the artifact decides.
        if out_path.exists() and out_path.stat().st_size > 0:
            record["size"] = out_path.stat().st_size
            record["success"] = True
            try:
                record["sha256"] = sha256_file(out_path)
            except Exception as error:
                record["sha256_error"] = str(error)
        else:
            # Collapsed to one line: ProcDump pads its output with blank lines
            # and timestamps, which made a one-sentence error span ten rows of
            # the report table.
            detail = " ".join((record.get("stderr") or stdout_text).split())
            record["error"] = (
                detail[-500:]
                or f"{tool} wrote no dump file (rc={result.returncode})"
            )

        return record


# ---------------------------------------------------------------------------
# Summarising
# ---------------------------------------------------------------------------

def summarize_memory_dumps(dump_result: dict[str, Any]) -> dict[str, Any]:
    """Aggregate a session result into the shape the run summary carries."""
    if not isinstance(dump_result, dict):
        return {"collected": False, "counts": {}, "dumps": []}

    dumps = dump_result.get("dumps", []) or []
    successful = [d for d in dumps if d.get("success")]
    counts = dump_result.get("counts", {}) or {}

    return {
        "collected": bool(successful),
        "counts": {
            "processes_observed": int(counts.get("processes_observed", 0) or 0),
            "dumps_attempted": len(dumps),
            "dumps_succeeded": len(successful),
            "dumps_skipped": int(counts.get("dumps_skipped", 0) or 0),
            "total_mb": int(int(counts.get("total_bytes", 0) or 0) / (1024 * 1024)),
        },
        "dumps": [
            {
                "pid": d.get("pid"),
                "name": d.get("name", ""),
                "image": d.get("image", ""),
                "offset_seconds": d.get("offset_seconds"),
                "trigger": d.get("trigger", ""),
                "path": d.get("path", ""),
                "size_mb": int(int(d.get("size", 0) or 0) / (1024 * 1024)),
                "sha256": d.get("sha256", ""),
                # A dump taken unsuspended is a smear rather than a snapshot,
                # so whether the freeze succeeded is part of reading the result.
                "suspended": bool(d.get("suspended", False)),
                # Whether *this harness* suspended the process to catch it,
                # as opposed to ProcDump freezing it to image it. Added to
                # both projections at once: the field was set on the record
                # and dropped here, so run `0d469835` reported `held` absent
                # on every row and read exactly like a guest running old code.
                "held": d.get("held"),
                "hold_error": d.get("hold_error", ""),
            }
            for d in successful
        ],
        "failures": [
            {
                "pid": d.get("pid"),
                "name": d.get("name", ""),
                "offset_seconds": d.get("offset_seconds"),
                # Without this, two attempts on the same PID from different
                # triggers -- a spawn dump and the root-exit sweep, say --
                # render as identical rows.
                "trigger": d.get("trigger", ""),
                "error": d.get("error", ""),
                # A failure is where the hold matters most: a suspended process
                # cannot report "Target process no longer running", so a
                # failure with `held: true` means something other than the race.
                "held": d.get("held"),
                "hold_error": d.get("hold_error", ""),
            }
            for d in dumps
            if not d.get("success")
        ],
        "skipped": dump_result.get("skipped", []),
        "observed_processes": dump_result.get("observed_processes", []),
    }


def _sysmon_process_creates(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """ProcessCreate records, normalised to what the reconciliation needs."""
    creates: list[dict[str, Any]] = []
    for event in events or []:
        if event.get("event_id") != 1:
            continue
        data = event.get("data", {}) or {}
        pid = _safe_pid(data.get("ProcessId"))
        if pid is None:
            continue
        creates.append(
            {
                "pid": pid,
                "parent_pid": _safe_pid(data.get("ParentProcessId")),
                "image": str(data.get("Image", "") or ""),
                "parent_image": str(data.get("ParentImage", "") or ""),
                "command_line": str(data.get("CommandLine", "") or ""),
                "timestamp": str(event.get("timestamp", "") or ""),
            }
        )
    return creates


def _safe_pid(value: object) -> Optional[int]:
    try:
        pid = int(str(value).strip())
    except Exception:
        return None
    return pid if pid > 0 else None


def _image_name(value: object) -> str:
    return str(value or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def sample_descendant_pids(
    sysmon_events: list[dict[str, Any]],
    sample_pid: int | None = None,
    sample_name: str = "",
) -> set[int]:
    """Every PID in the sample's tree, from Sysmon's ProcessCreate records.

    Sysmon's ProcessCreate is a kernel callback and misses nothing, which makes
    it the authority on lineage -- better than the dump watcher's poll, which
    only sees a child that outlives one interval.

    Seeded the same way the findings lineage is: the launched PID, plus any
    process running the sample's own image, because a dropper relaunching
    itself is the shape this exists for. Then walked transitively.

    Returns an empty set when there is nothing to seed from, which callers must
    read as "lineage could not be resolved" rather than "the sample had no
    descendants" -- the two want opposite handling.
    """
    creates = _sysmon_process_creates(sysmon_events)
    if not creates:
        return set()

    sample_image = _image_name(sample_name)

    descendants: set[int] = set()
    if sample_pid:
        descendants.add(int(sample_pid))
    if sample_image:
        for create in creates:
            if _image_name(create["image"]) == sample_image:
                descendants.add(create["pid"])

    if not descendants:
        return set()

    changed = True
    while changed:
        changed = False
        for create in creates:
            parent = create["parent_pid"]
            if parent in descendants and create["pid"] not in descendants:
                descendants.add(create["pid"])
                changed = True

    return descendants


def reconcile_with_sysmon(
    dump_result: dict[str, Any],
    sysmon_events: list[dict[str, Any]],
    sample_pid: int | None = None,
    sample_name: str = "",
) -> list[dict[str, Any]]:
    """Descendants Sysmon recorded that the watcher never saw.

    The watcher walks the process tree twice a second, so a child has to
    outlive one interval to be noticed at all. One AgentTesla sample created
    two copies of itself seven milliseconds apart: the second was dumped with
    three rules matching, the first was never observed, and nothing in the run
    said it had existed.

    Sysmon's ProcessCreate is a kernel callback and misses nothing, so the
    difference between its tree and the watcher's is precisely what the poll
    dropped.

    Reported, never dumped. A process that lived milliseconds is gone long
    before ProcDump could attach, and no poll interval fixes that -- shortening
    it only moves the threshold. What this fixes is a payload staged in a
    process nobody knew had run, which is the same failure the spawn trigger
    was built for one level down.
    """
    creates = _sysmon_process_creates(sysmon_events)
    if not creates:
        return []

    descendants = sample_descendant_pids(sysmon_events, sample_pid, sample_name)
    if not descendants:
        return []

    observed = {
        _safe_pid(p.get("pid"))
        for p in (dump_result.get("observed_processes", []) or [])
    }
    observed.discard(None)

    missed: list[dict[str, Any]] = []
    seen: set[int] = set()
    for create in creates:
        pid = create["pid"]
        if pid in observed or pid in seen or pid not in descendants:
            continue
        seen.add(pid)
        missed.append(create)

    return missed


def dump_paths(dump_result: dict[str, Any]) -> list[Path]:
    """Paths of the dumps that were actually written."""
    dumps = dump_result.get("dumps", []) if isinstance(dump_result, dict) else []
    return [Path(d["path"]) for d in dumps if d.get("success") and d.get("path")]


#: Never terminated, even when they sit in the sample's tree. Windows Error
#: Reporting writes the crash dumps the crash-evidence collector reads after
#: this runs; killing it mid-write destroys the one image a short-lived
#: hollowed process ever leaves.
SURVIVOR_EXEMPT_NAMES = frozenset({"werfault.exe", "wermgr.exe", "werfaultsecure.exe"})


def terminate_survivors(
    handles: dict[int, Any],
    *,
    refresh: Callable[[], None] = lambda: None,
    rounds: int = 2,
    wait_seconds: float = 5.0,
) -> list[dict[str, Any]]:
    """Terminate what is left of the sample's tree once observation is over.

    **Why.** Teardown terminates the launched root only, so a resident sample
    keeps running through the whole post-detonation analysis -- and the
    analysis is most of the run. Measured 29 Sep on GuLoader `f306f95f4a9b`,
    three of its processes alive throughout: memory YARA ran 5-8x slower than
    on the same family's dumps before (248-286 s per ~870 MB crash dump, two
    hitting YARA's own timeout, 1,670 s in all), and the agent's pruning step
    never finished before the host's limit. Every piece of evidence is
    collected by the time this runs; after it, the sample only competes.

    **Only processes the watcher tracked as the sample's tree, and only while
    each handle is still the same process.** `handles` are the watcher's
    `psutil.Process` objects, which remember their creation time: a PID that
    exited and was reused by something else reads as not running, and psutil
    6 refuses to signal a reused PID besides. `is_running()` is checked again
    immediately before each kill all the same. Error Reporting is exempt --
    see `SURVIVOR_EXEMPT_NAMES`.

    `refresh` re-walks the tree between rounds, because a resident loader
    that loses a child tends to spawn another.

    Returns one record per process examined: `terminated`, `exited`
    (gone before it was reached), `exempt`, `not_ours` (the PID now belongs
    to something else), `access_denied`, `failed`, or `still_running`.
    """
    outcomes: dict[int, dict[str, Any]] = {}

    def name_of(handle: Any) -> str:
        try:
            return str(handle.name())
        except Exception:                               # noqa: BLE001
            return ""

    for _round in range(max(1, rounds)):
        try:
            refresh()
        except Exception:                               # noqa: BLE001
            pass
        signalled = []
        for pid, handle in list(handles.items()):
            if outcomes.get(pid, {}).get("result") in ("terminated", "exempt", "not_ours"):
                continue
            name = name_of(handle)
            record = {"pid": int(pid), "name": name}
            try:
                if not handle.is_running():
                    prior = outcomes.get(pid, {}).get("result")
                    # Signalled last round and gone now is our kill landing
                    # late; never signalled and gone is its own exit.
                    record["result"] = "terminated" if prior == "still_running" else (prior or "exited")
                    outcomes[pid] = record
                    continue
            except Exception:                           # noqa: BLE001
                record["result"] = "not_ours"
                outcomes[pid] = record
                continue
            if name.lower() in SURVIVOR_EXEMPT_NAMES:
                record["result"] = "exempt"
                outcomes[pid] = record
                continue
            try:
                handle.kill()
                signalled.append(handle)
                record["result"] = "terminated"
            except Exception as error:                  # noqa: BLE001
                kind = type(error).__name__
                if kind == "NoSuchProcess":
                    # Either it exited just now, or psutil saw the PID reused.
                    record["result"] = "not_ours" if "reused" in str(error).lower() else "exited"
                elif kind == "AccessDenied":
                    record["result"] = "access_denied"
                else:
                    record["result"] = "failed"
                    record["error"] = f"{kind}: {error}"
            outcomes[pid] = record

        if signalled and psutil is not None:
            try:
                _gone, alive = psutil.wait_procs(signalled, timeout=wait_seconds)
            except Exception:                           # noqa: BLE001
                alive = []
            for handle in alive:
                outcomes[handle.pid]["result"] = "still_running"
        if not signalled:
            break

    return sorted(outcomes.values(), key=lambda r: r["pid"])


#: Names `terminate_by_name` refuses whatever else is true: Windows itself, and
#: the bench's own tools. A sample named after one of these is matched by
#: nothing -- the watcher's tracked tree is all that is ended for it.
NAME_MATCH_PROTECTED = frozenset({
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe",
    "dwm.exe", "sihost.exe", "taskhostw.exe", "runtimebroker.exe", "fontdrvhost.exe",
    "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "python.exe",
    "pythonw.exe", "rundll32.exe", "regsvr32.exe", "procmon.exe", "procmon64.exe",
    "procdump.exe", "procdump64.exe", "fakenet.exe", "dumpcap.exe", "sysmon.exe",
    "sysmon64.exe", "autorunsc.exe", "autorunsc64.exe", "vboxservice.exe",
    "vboxtray.exe",
    # The frozen build itself, whose `dump-process` is the native dumper.
    "ringforge.exe", "ringforge-gui.exe",
})


def terminate_by_name(
    image_name: str,
    *,
    started_after: float,
    preexisting_names: set[str],
    rounds: int = 2,
    wait_seconds: float = 5.0,
    iterate: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Terminate processes named as the sample is, created after it was launched.

    **Why the tracked tree is not enough.** GuLoader `f306f95f4a9b` re-launches
    itself in a chain, each copy's parent exiting before the watcher's poll sees
    the child -- 29 Sep, Sysmon recorded ~30 descendants the watcher never
    held a handle for. `terminate_survivors` found its whole tracked set
    already gone and ended nothing, while three copies ran on through two
    hours of analysis and the run missed the host's limit three times.

    **What makes a name safe to match, all three required:** the name is not
    Windows' or the bench's (`NAME_MATCH_PROTECTED`, and Error Reporting is
    exempt as everywhere); no process of that name was running before the
    detonation (`preexisting_names`), so the name belongs to the sample alone;
    and the process was created after `started_after`. Corpus samples are
    named by their hash, so on this bench the first two only ever refuse a
    misnamed sample -- which is what they are for.

    Returns `{"name", "refused", "outcomes"}`: `refused` is the reason nothing
    was examined, or empty; `outcomes` are `terminate_survivors` records.
    """
    name = _image_name(image_name)
    result: dict[str, Any] = {"name": name, "refused": "", "outcomes": []}
    if iterate is None:
        if psutil is None:
            result["refused"] = "psutil is not installed"
            return result
        iterate = psutil.process_iter
    if not name:
        result["refused"] = "no sample name"
        return result
    if name in NAME_MATCH_PROTECTED or name in SURVIVOR_EXEMPT_NAMES:
        result["refused"] = f"{name} is a Windows or bench process name"
        return result
    if name in {str(n).lower() for n in preexisting_names}:
        result["refused"] = (f"a process named {name} was running before the "
                             "detonation, so the name is not the sample's alone")
        return result

    handles: dict[int, Any] = {}

    def scan() -> None:
        # Re-run every round: a loader that loses a copy starts another.
        for proc in iterate():
            try:
                if (str(proc.name()).lower() == name
                        and float(proc.create_time()) >= started_after):
                    handles.setdefault(int(proc.pid), proc)
            except Exception:                           # noqa: BLE001
                continue

    result["outcomes"] = terminate_survivors(
        handles, refresh=scan, rounds=rounds, wait_seconds=wait_seconds)
    return result


def successful_dumps(dump_result: dict[str, Any]) -> list[dict[str, Any]]:
    """Dump records that produced a file on disk.

    The handoff point for the YARA pass: it scans exactly these, and keeps each
    record's pid, offset and trigger so a match can say which process it came
    from and when.
    """
    dumps = dump_result.get("dumps", []) if isinstance(dump_result, dict) else []
    return [d for d in dumps if d.get("success") and d.get("path")]
