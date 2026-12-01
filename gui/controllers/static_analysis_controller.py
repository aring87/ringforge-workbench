from __future__ import annotations

import json
import os
import queue
import threading
import time
import subprocess
import signal
from datetime import datetime
from pathlib import Path
from tkinter import messagebox

from gui.gui_utils import build_cli_args, choose_python_exe

from static_triage_engine.case_result import load_case_result
from static_triage_engine.combine_case import combine_case
from static_triage_engine.proc import no_window
# The window's decisions -- each row's status word, what a finished run means
# for the rows nothing was heard about, the run summary -- are in
# `run_progress`, where they have tests. The subfile patterns are re-exported
# here because this is where they used to live.
from static_triage_engine.run_progress import (  # noqa: F401
    SUBFILE_DONE_RE,
    SUBFILE_START_RE,
    SUBFILE_TRIAGE_RE,
    case_dir_from_console,
    case_home_of,
    case_layout,
    case_metadata,
    console_progress,
    final_pct,
    final_step_states,
    log_step_update,
    safe_case_name,
    static_dir_of,
    static_run_summary,
)


class StaticAnalysisController:
    """
    Static-analysis controller with RingForge case-home layout support.

    New preferred layout:

        cases\\<case_name>\\
            case_metadata.json
            static_analysis\\
                summary.json
                iocs.json
                pe_metadata.json
                lief_metadata.json
                report.md
                report.html
                report.pdf
                metadata\\
                    static_run_summary.json
            dynamic_analysis\\
            metadata\\
                static_run_summary.json
                combined_verdict.json
            combined_verdict.json

    How this works:

    The CLI already writes to:
        CASE_ROOT_DIR\\<case>

    So for the new layout, the GUI launches the CLI with:
        CASE_ROOT_DIR = cases\\<case_name>
        case          = static_analysis

    That makes the static engine write to:
        cases\\<case_name>\\static_analysis

    The controller still keeps the case home as:
        cases\\<case_name>

    This lets dynamic analysis later write to:
        cases\\<case_name>\\dynamic_analysis
    """

    def __init__(self, app):
        self.app = app
        self.cancel_event = threading.Event()

    # ---------------------------------------------------------------------
    # Folder layout helpers
    # ---------------------------------------------------------------------

    _safe_case_name = staticmethod(safe_case_name)

    def _case_layout(self, case_root: Path, case: str) -> tuple[Path, Path]:
        """Returns `(case_home_dir, static_output_dir)`."""
        return case_layout(case_root, case)

    def _normalize_case_home(self, path: Path) -> Path:
        return case_home_of(path)

    def _static_output_from_home_or_detected(self, path: Path) -> Path:
        return static_dir_of(path)

    def _ensure_case_layout(self, case_home_dir: Path, static_output_dir: Path, sample: Path):
        case_home_dir.mkdir(parents=True, exist_ok=True)
        static_output_dir.mkdir(parents=True, exist_ok=True)

        # Create module folders so the case home looks organized immediately.
        (case_home_dir / "static_analysis").mkdir(parents=True, exist_ok=True)
        (case_home_dir / "dynamic_analysis").mkdir(parents=True, exist_ok=True)
        (case_home_dir / "metadata").mkdir(parents=True, exist_ok=True)
        (static_output_dir / "metadata").mkdir(parents=True, exist_ok=True)

        metadata = case_metadata(case_home_dir, static_output_dir, sample,
                                 datetime.now().isoformat(timespec="seconds"))
        (case_home_dir / "case_metadata.json").write_text(
            json.dumps(metadata, indent=2),
            encoding="utf-8",
        )

    # ---------------------------------------------------------------------
    # Summary save
    # ---------------------------------------------------------------------

    def _save_static_test_summary(self, static_output_dir: Path, case_home_dir: Path | None = None):
        app = self.app

        try:
            static_output_dir = Path(static_output_dir)
            case_home_dir = Path(case_home_dir) if case_home_dir else self._normalize_case_home(static_output_dir)

            static_meta_dir = static_output_dir / "metadata"
            case_meta_dir = case_home_dir / "metadata"
            static_meta_dir.mkdir(parents=True, exist_ok=True)
            case_meta_dir.mkdir(parents=True, exist_ok=True)

            # From the case folder, not the Results tiles: the summary used
            # to copy whatever the screen held, and no band.
            payload = static_run_summary(
                test_name=app.case_var.get().strip() or case_home_dir.name,
                sample_path=app.sample_var.get().strip(),
                case_home=case_home_dir,
                static_dir=static_output_dir,
                completed_at=datetime.now().isoformat(timespec="seconds"),
                result=load_case_result(static_output_dir),
            )

            # Write in the static module folder.
            (static_meta_dir / "static_run_summary.json").write_text(
                json.dumps(payload, indent=2),
                encoding="utf-8",
            )

            # Compatibility / launcher-friendly copy at the case-home metadata level.
            (case_meta_dir / "static_run_summary.json").write_text(
                json.dumps(payload, indent=2),
                encoding="utf-8",
            )

            launcher = getattr(app, "launcher_frame", None)
            if launcher is not None and hasattr(launcher, "refresh_saved_tests"):
                try:
                    launcher.refresh_saved_tests()
                except Exception:
                    pass

        except Exception as e:
            app.output.insert("end", f"[warn] Could not save static test summary: {e}\n")
            app.output.see("end")

    # ---------------------------------------------------------------------
    # Start/cancel execution
    # ---------------------------------------------------------------------

    def start_analysis(self):
        app = self.app

        if app.worker_thread and app.worker_thread.is_alive():
            return

        try:
            sample, case, case_root, capa = app._validate_inputs()
        except Exception as e:
            messagebox.showerror("Analysis failed", str(e))
            app._set_static_running_state(False)
            return

        sample = Path(sample)
        case_root = Path(case_root)
        case = self._safe_case_name(case)

        case_home_dir, static_output_dir = self._case_layout(case_root, case)
        self._ensure_case_layout(case_home_dir, static_output_dir, sample)

        if not app.CLI_SCRIPT.exists():
            messagebox.showerror("Missing CLI", f"Could not find CLI script:\n{app.CLI_SCRIPT}")
            app._set_static_running_state(False)
            return

        extract, subfiles, limit, sm = app._effective_settings()
        
        if subfiles and int(limit) >= 15:
            proceed = messagebox.askyesno(
                "Deep Triage Notice",
                (
                    "This analysis may take several minutes.\n\n"
                    f"RingForge is configured to analyze up to {limit} extracted subfiles. "
                    "Large installers can appear idle while each extracted EXE/DLL is processed.\n\n"
                    "The Output window will show [subfile:start] and [subfile:done] progress messages.\n\n"
                    "Continue?"
                ),
            )
            if not proceed:
                app.running_var.set("Idle")
                return

        # Important:
        # We want the CLI to write to cases\\<case>\\static_analysis.
        # The CLI writes CASE_ROOT_DIR\\case, so pass:
        #   CASE_ROOT_DIR = cases\\<case>
        #   case          = static_analysis
        args = build_cli_args(sample, "static_analysis", extract, subfiles, limit, sm)

        vt_api_key = app.vt_api_key_var.get().strip()
        env_overrides = {
            "CASE_ROOT_DIR": str(case_home_dir),
            "PYTHONIOENCODING": "utf-8",
        }
        # Only a usable pair is handed over; otherwise the engine uses its
        # default, which is capa's embedded rules in the release zip.
        if capa.external:
            env_overrides["CAPA_RULES_DIR"] = str(capa.rules)
            env_overrides["CAPA_SIGS_DIR"] = str(capa.sigs)
        if vt_api_key:
            env_overrides["VT_API_KEY"] = vt_api_key

        py_exe = choose_python_exe()

        app.case_dir_detected = None
        app.static_case_dir_detected = static_output_dir
        app.case_home_dir_detected = case_home_dir

        app.stop_tail.set()
        app.stop_tail.clear()
        self.cancel_event.clear()
        app.active_process = None

        app._reset_progress()
        app._reset_result_summary()
        try:
            old_log = static_output_dir / "analysis.log"
            if old_log.exists():
                old_log.unlink()
        except Exception:
            pass
            
        app.output.delete("1.0", "end")
        app.output.insert("end", "Starting analysis:\n")
        app.output.insert("end", f"  sample={sample}\n")
        app.output.insert("end", f"  case={case}\n")
        app.output.insert("end", f"  case_home={case_home_dir}\n")
        app.output.insert("end", f"  static_output={static_output_dir}\n")
        app.output.insert("end", f"  {capa.note}\n\n")
        app.output.see("end")

        self.start_log_tail(static_output_dir)

        app.run_btn.configure(state="disabled")
        if getattr(app, "cancel_btn", None) is not None:
            app.cancel_btn.configure(state="normal")
        app.running_var.set("Running...")

        def worker():
            rc = 1
            try:
                cmd = [str(py_exe)] + [str(x) for x in args]
                env = os.environ.copy()
                env.update(env_overrides)

                creationflags = 0
                if os.name == "nt":
                    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    env=env,
                    creationflags=no_window(creationflags),
                )
                app.active_process = proc

                if proc.stdout is not None:
                    for line in iter(proc.stdout.readline, ""):
                        if self.cancel_event.is_set():
                            self._terminate_process(proc)
                            break

                        line_lower = line.lower()

                        # Suppress noisy Authenticode timestamp parser output.
                        # This is usually a non-fatal timestamp parsing warning from a signing
                        # parser, not a static-analysis failure.
                        if "can't parse pkcs9 tstinfo" in line_lower or "pkcs9 tstinfo" in line_lower:
                            app.output_q.put(
                                "[warn] Authenticode timestamp metadata could not be fully parsed; continuing analysis.\n"
                            )
                            continue

                        app.output_q.put(line)

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._terminate_process(proc)
                    proc.wait(timeout=5)

                rc = proc.returncode if proc.returncode is not None else 1
                was_cancelled = self.cancel_event.is_set()

                if was_cancelled:
                    rc = -1

            except Exception as e:
                app.output_q.put(f"[error] {e}\n")
                rc = 1
            finally:
                app.active_process = None
                if self.cancel_event.is_set():
                    app.output_q.put("\n[cancelled] analysis cancelled by user\n")

                app.output_q.put(f"\n[done] exit_code={rc}\n")
                app.after(0, lambda cancelled=self.cancel_event.is_set(): self.on_done(rc, cancelled))

        app.worker_thread = threading.Thread(target=worker, daemon=True)
        app.worker_thread.start()

    def cancel_analysis(self):
        app = self.app
        self.cancel_event.set()
        app.stop_tail.set()
        app.running_var.set("Cancelling...")

        proc = getattr(app, "active_process", None)
        if proc is not None:
            self._terminate_process(proc)

    def _terminate_process(self, proc):
        try:
            if proc.poll() is not None:
                return

            if os.name == "nt":
                try:
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=10, creationflags=no_window(),
                    )
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass

                time.sleep(0.5)

                if proc.poll() is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass

            else:
                try:
                    proc.send_signal(signal.SIGTERM)
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass

                time.sleep(0.5)

                if proc.poll() is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass

        except Exception:
            pass

    # ---------------------------------------------------------------------
    # Completion handling
    # ---------------------------------------------------------------------

    def on_done(self, rc: int, was_cancelled: bool = False):
        app = self.app

        app.stop_tail.set()
        app.current_log_path = None

        detected = Path(app.case_dir_detected) if getattr(app, "case_dir_detected", None) else None
        configured_static = Path(app.static_case_dir_detected) if getattr(app, "static_case_dir_detected", None) else None
        configured_home = Path(app.case_home_dir_detected) if getattr(app, "case_home_dir_detected", None) else None

        if detected:
            static_output_dir = self._static_output_from_home_or_detected(detected)
            case_home_dir = self._normalize_case_home(static_output_dir)
        elif configured_static:
            static_output_dir = configured_static
            case_home_dir = configured_home or self._normalize_case_home(static_output_dir)
        else:
            case_home_dir = configured_home
            static_output_dir = self._static_output_from_home_or_detected(case_home_dir) if case_home_dir else None

        if rc == 0 and static_output_dir:
            app._update_result_summary_from_case(static_output_dir)
            self._save_static_test_summary(static_output_dir, case_home_dir)

            try:
                combine_case(case_home_dir or static_output_dir, write_output=True)
            except Exception as e:
                app.output.insert("end", f"[warn] Case verdict refresh failed: {e}\n")
                app.output.see("end")

            # After static summary is updated, expose the case home to the rest
            # of the app so dynamic/spec modules use the shared case folder.
            if case_home_dir:
                app.case_dir_detected = case_home_dir
        elif static_output_dir:
            app._update_result_summary_from_case(static_output_dir)

        self._settle_steps(rc, was_cancelled, static_output_dir)

        app.run_btn.configure(state="normal")
        if getattr(app, "cancel_btn", None) is not None:
            app.cancel_btn.configure(state="disabled")
        app.running_var.set("Idle")

        if rc == 0:
            messagebox.showinfo("Completed", "Analysis completed successfully.")
        elif was_cancelled:
            app.status_var.set("Analysis cancelled.")
            messagebox.showinfo("Cancelled", "Analysis was cancelled.")
        else:
            messagebox.showwarning(
                "Completed",
                f"Analysis finished with exit code {rc}.\nCheck output for details.",
            )

    def _settle_steps(self, rc: int, was_cancelled: bool, static_output_dir: Path | None) -> None:
        """Give every row its final word, from the engine's own record.

        This used to mark every row still idle or running "done" after a
        successful run -- so a disabled extraction, a skipped strings pass and
        a step whose log line never arrived all read as finished scans.
        """
        app = self.app

        def _read(name: str):
            if not static_output_dir:
                return None
            try:
                return json.loads((Path(static_output_dir) / name).read_text(encoding="utf-8"))
            except Exception:
                return None

        report_written = bool(static_output_dir) and any(
            (Path(static_output_dir) / name).exists()
            for name in ("report.md", "report.html", "report.pdf"))
        shown = {key: widgets["status"].cget("text")
                 for key, widgets in app.step_widgets.items() if widgets.get("status") is not None}
        final = final_step_states(shown, rc=rc, cancelled=was_cancelled,
                                  runlog=_read("runlog.json"), summary=_read("summary.json"),
                                  report_written=report_written)
        for key, word in final.items():
            if key in shown and word != shown[key]:
                app._set_step(key, final_pct(word), word)
        app._recalc_overall()

    # ---------------------------------------------------------------------
    # Output/log handling
    # ---------------------------------------------------------------------

    def drain_output(self):
        app = self.app

        try:
            while True:
                line = app.output_q.get_nowait()

                if app.case_dir_detected is None:
                    cd = self.maybe_detect_case_dir_from_stdout(line)
                    if cd is not None:
                        # During the static run, this will normally be:
                        # cases\\<case>\\static_analysis
                        app.case_dir_detected = cd
                        app.static_case_dir_detected = self._static_output_from_home_or_detected(cd)
                        app.case_home_dir_detected = self._normalize_case_home(app.static_case_dir_detected)

                        app.output.insert("end", f"[info] Detected static_output: {app.static_case_dir_detected}\n")
                        app.output.insert("end", f"[info] Detected case_home: {app.case_home_dir_detected}\n")

                        self.start_log_tail(app.static_case_dir_detected)
                        app._update_result_summary_from_case(app.static_case_dir_detected)

                progress = console_progress(line)
                if progress is not None:
                    for update in progress.steps:
                        app._set_step(update.step, update.pct, update.status)
                    if progress.running is not None:
                        app.running_var.set(progress.running)
                    if progress.status is not None:
                        app.status_var.set(progress.status)
                    app._recalc_overall()

                app.output.insert("end", line)
                app.output.see("end")

                if line.startswith("[done]"):
                    target = getattr(app, "static_case_dir_detected", None) or getattr(app, "case_dir_detected", None)
                    if target:
                        app._update_result_summary_from_case(Path(target))

        except queue.Empty:
            pass

        app.after(100, self.drain_output)

    def start_log_tail(self, case_dir: Path):
        app = self.app
        log_path = Path(case_dir) / "analysis.log"

        if app.current_log_path == log_path and app.log_tail_thread and app.log_tail_thread.is_alive():
            return

        app.stop_tail.set()

        if app.log_tail_thread and app.log_tail_thread.is_alive():
            app.log_tail_thread.join(timeout=1.0)

        app.stop_tail.clear()
        app.current_log_path = log_path

        app.log_tail_thread = threading.Thread(
            target=self.tail_analysis_log,
            args=(log_path,),
            daemon=True,
        )
        app.log_tail_thread.start()

    def tail_analysis_log(self, log_path: Path):
        app = self.app

        deadline = time.time() + 60
        while not log_path.exists() and time.time() < deadline and not app.stop_tail.is_set():
            time.sleep(0.25)

        if not log_path.exists():
            return

        with log_path.open("r", encoding="utf-8", errors="replace") as f:
            while not app.stop_tail.is_set():
                line = f.readline()
                if not line:
                    time.sleep(0.25)
                    continue

                line = line.strip()
                if not line:
                    continue

                update = log_step_update(line)
                if update is not None:
                    app.after(0, lambda u=update: (
                        app._set_step(u.step, u.pct, u.status), app._recalc_overall()))

    def maybe_detect_case_dir_from_stdout(self, line: str):
        return case_dir_from_console(line)
