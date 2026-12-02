from __future__ import annotations

import queue
import threading
import webbrowser
from pathlib import Path
from typing import Optional, Tuple

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from gui import theme as T
from gui.components import HeaderBar, ScrollPage
from gui.extension_window import ExtensionAnalysisWindow
from gui.controllers import StaticAnalysisController, ResultController, PathActionsController
from gui.api_window import APIAnalysisWindow
from gui.dynamic_window import DynamicAnalysisWindow
from gui.spec_window import SpecAnalysisWindow
from gui.styles import apply_app_theme
from ringforge.resources import asset
from gui.gui_utils import (
    ROOT,
    DEFAULT_CASE_ROOT,
    DEFAULT_RULES_DIR,
    DEFAULT_SIGS_DIR,
    CLI_SCRIPT,
    STEP_DISPLAY_ORDER,
    STEP_LABELS,
    PRESETS,
    norm_path_str,
    load_config,
    save_config,
)
from static_triage_engine.run_progress import (
    CapaRules,
    capa_rules,
    case_name_for,
    followed_case_name,
    overall_percent,
    virustotal_key_source,
)
from gui.main_sections import (
    build_bottom_actions,
    build_header,
    build_middle_row,
    build_top_row,
    build_workspace,
)


class App(tk.Tk):
    def __init__(self):
        super().__init__()

        try:
            apply_app_theme(self)

            self.title("RingForge Workbench - Static Analysis")
            self.geometry("1460x1120+100+60")
            self.minsize(1240, 940)
            self.rowconfigure(0, weight=1)
            self.columnconfigure(0, weight=1)

            self.cfg = load_config()

            self.sample_var = tk.StringVar(value=self.cfg.get("sample_path", ""))
            self.case_var = tk.StringVar(value=self.cfg.get("case_name", ""))
            self.preset_var = tk.StringVar(value=self.cfg.get("preset", PRESETS[1].name))

            self.case_root_var = tk.StringVar(
                value=self.cfg.get("case_root_dir", str(DEFAULT_CASE_ROOT))
            )
            self.rules_var = tk.StringVar(
                value=self.cfg.get("capa_rules_dir", str(DEFAULT_RULES_DIR))
            )
            self.sigs_var = tk.StringVar(
                value=self.cfg.get("capa_sigs_dir", str(DEFAULT_SIGS_DIR))
            )
            self.vt_api_key_var = tk.StringVar(value=self.cfg.get("vt_api_key", ""))

            self.adv_enabled_var = tk.BooleanVar(value=self.cfg.get("adv_enabled", False))
            self.extract_var = tk.BooleanVar(value=self.cfg.get("extract", True))
            self.subfiles_var = tk.BooleanVar(value=self.cfg.get("subfiles", True))
            self.subfile_limit_var = tk.IntVar(
                value=int(self.cfg.get("subfile_limit", 25))
            )
            self.strings_lite_var = tk.BooleanVar(
                value=self.cfg.get("strings_lite", False)
            )
            self.no_strings_var = tk.BooleanVar(value=self.cfg.get("no_strings", False))

            self.status_var = tk.StringVar(value="")
            self.tools_status_var = tk.StringVar(value="")
            self.running_var = tk.StringVar(value="Idle")

            # Static-window-only result fields
            self.score_var = tk.StringVar(value="-")
            self.verdict_var = tk.StringVar(value="-")
            self.confidence_var = tk.StringVar(value="-")

            # VirusTotal fields
            self.vt_status_var = tk.StringVar(value="VirusTotal: disabled")
            self.vt_name_var = tk.StringVar(value="VT Name: -")
            self.vt_counts_var = tk.StringVar(
                value="Counts: mal=0 | susp=0 | harmless=0 | undetected=0"
            )
            self.vt_link = ""

            self.brand_logo_img = None

            self.open_case_btn = None
            self.open_html_btn = None
            self.open_pdf_btn = None
            self.run_btn = None
            self.cancel_btn = None
            self.dynamic_window = None
            self.spec_window = None
            self.api_window = None
            self.extension_window = None

            # Keep latest module results for other windows / unified report usage
            self.latest_static_result = {}
            self.latest_dynamic_result = {}
            self.latest_spec_result = {}
            self.latest_extension_result = {}

            self.output_q = queue.Queue()
            self.worker_thread = None
            self.log_tail_thread = None
            self.stop_tail = threading.Event()
            self.current_log_path = None

            self.case_dir_detected = None
            self.step_widgets = {}

            # The case name follows the sample unless somebody typed it: see
            # `followed_case_name`. A trace rather than the Browse button,
            # because a path is as often pasted in.
            self._last_sample = self.sample_var.get().strip()
            self.sample_var.trace_add("write", self._on_sample_changed)

            self.static_controller = StaticAnalysisController(self)
            self.result_controller = ResultController(self)
            self.path_actions = PathActionsController(self)
            self.CLI_SCRIPT = CLI_SCRIPT

            self._build_ui()

            self._apply_preset_if_needed()
            self._refresh_path_status()
            self.vt_api_key_var.trace_add(
                "write", lambda *_: self._refresh_path_status()
            )
            self._reset_progress()
            self._reset_result_summary()

            self.update_idletasks()
            self.deiconify()
            self._autosize_to_screen()
            self.lift()
            self.focus_force()

            self.after(100, self._drain_output)

        except Exception:
            import traceback
            traceback.print_exc()
            raise

    def open_extension_analysis_window(self):
        if self.extension_window is not None and self.extension_window.winfo_exists():
            self.extension_window.lift()
            self.extension_window.focus_force()
            return

        self.extension_window = ExtensionAnalysisWindow(self)
        self.extension_window.protocol(
            "WM_DELETE_WINDOW",
            lambda win=self.extension_window: (
                win._on_close() if hasattr(win, "_on_close") else win.destroy(),
                setattr(self, "extension_window", None),
            ),
        )

    def _autosize_to_screen(self):
        """
        Open large enough to show all major sections by default.
        Prefer maximized window state; fallback to near-fullscreen geometry.
        """
        try:
            self.state("zoomed")
            return
        except Exception:
            pass

        try:
            self.attributes("-zoomed", True)
            return
        except Exception:
            pass

        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        target_w = max(self.minsize()[0], min(screen_w - 40, 1920))
        target_h = max(self.minsize()[1], min(screen_h - 80, 1240))
        self.geometry(f"{target_w}x{target_h}+20+20")

    def _build_ui(self):
        outer = {"padx": T.SPACE_XL, "pady": T.SPACE_SM}

        # The page scrolls when the window is too short for it, rather than
        # squeezing Console and Results to a sliver (`ScrollPage`).
        self.page = ScrollPage(self, bg=T.BG)
        self.page.pack(fill="both", expand=True)
        page = self.page.inner

        self._build_top_banner(outer, page)
        build_header(self, page, outer)

        workspace = build_workspace(page, outer)
        build_top_row(self, workspace)
        build_middle_row(self, workspace)
        build_bottom_actions(self, workspace)

        self._sync_adv_state()
        self._update_effective_label()

    def _build_top_banner(self, outer, parent=None):
        logo_path = asset("anvil.png")

        header = HeaderBar(
            parent if parent is not None else self,
            "RingForge",
            subtitle="Static Analysis",
            description=(
                "Focused static triage, scoring, report generation, and analyst "
                "review for the selected sample."
            ),
            logo_path=logo_path if logo_path.exists() else None,
            logo_size=72,
            parent_bg=T.BG,
        )
        header.pack(fill="x", **outer)

        # HeaderBar owns the PhotoImage, but keep the old attribute alive so
        # nothing that referenced it breaks.
        self.brand_logo_img = getattr(header, "_logo_image", None)

    def open_spec_analysis_window(self):
        if self.spec_window is not None and self.spec_window.winfo_exists():
            self.spec_window.lift()
            self.spec_window.focus_force()
            return
        self.spec_window = SpecAnalysisWindow(self)
        self.spec_window.protocol(
            "WM_DELETE_WINDOW",
            lambda win=self.spec_window: (
                win.destroy(),
                setattr(self, "spec_window", None),
            ),
        )

    def open_api_analysis_window(self):
        if self.api_window is not None and self.api_window.winfo_exists():
            self.api_window.lift()
            self.api_window.focus_force()
            return
        self.api_window = APIAnalysisWindow(self)
        self.api_window.protocol(
            "WM_DELETE_WINDOW",
            lambda win=self.api_window: (
                win.destroy(),
                setattr(self, "api_window", None),
            ),
        )

    def _reset_result_summary(self):
        self.result_controller.reset_result_summary()

    def _clear_vt_key(self):
        self.vt_api_key_var.set("")
        self._save_cfg()
        self._refresh_path_status()

    def _open_virustotal(self):
        if self.vt_link:
            try:
                webbrowser.open(self.vt_link)
            except Exception as e:
                messagebox.showerror("VirusTotal", f"Could not open link:\n{e}")

    def _open_path(self, path):
        self.path_actions.open_path(path)

    def _ensure_case_dir(self):
        return self.path_actions.ensure_case_dir()

    def _open_api_html_report(self):
        self.path_actions.open_api_html_report()

    def _open_api_folder(self):
        self.path_actions.open_api_folder()

    def _open_case_files(self):
        self.path_actions.open_case_files()

    def _open_html_report(self):
        self.path_actions.open_html_report()

    def _open_pdf_report(self):
        self.path_actions.open_pdf_report()

    def _update_result_summary_from_case(self, case_dir: Path):
        self.result_controller.update_result_summary_from_case(case_dir)

    def _save_cfg(self):
        self.cfg["sample_path"] = self.sample_var.get().strip()
        self.cfg["case_name"] = self.case_var.get().strip()
        self.cfg["preset"] = self.preset_var.get().strip()
        self.cfg["case_root_dir"] = self.case_root_var.get().strip()
        self.cfg["capa_rules_dir"] = self.rules_var.get().strip()
        self.cfg["capa_sigs_dir"] = self.sigs_var.get().strip()
        self.cfg["vt_api_key"] = self.vt_api_key_var.get().strip()
        self.cfg["adv_enabled"] = bool(self.adv_enabled_var.get())
        self.cfg["extract"] = bool(self.extract_var.get())
        self.cfg["subfiles"] = bool(self.subfiles_var.get())
        self.cfg["subfile_limit"] = int(self.subfile_limit_var.get())
        self.cfg["strings_lite"] = bool(self.strings_lite_var.get())
        self.cfg["no_strings"] = bool(self.no_strings_var.get())
        save_config(self.cfg)
        self._update_effective_label()

    def _browse_sample(self):
        start = Path(self.sample_var.get()).parent if self.sample_var.get() else ROOT
        path = filedialog.askopenfilename(
            title="Select sample file",
            initialdir=str(start),
        )
        if not path:
            return
        # Setting the sample fires `_on_sample_changed`, which moves the case
        # name with it unless it was typed by hand.
        self.sample_var.set(norm_path_str(path))
        self._save_cfg()

    def _on_sample_changed(self, *_args):
        sample = self.sample_var.get().strip()
        previous = getattr(self, "_last_sample", "")
        self._last_sample = sample
        new = followed_case_name(self.case_var.get(), previous, sample)
        if new is not None:
            self.case_var.set(new)

    def _browse_case_root(self):
        start = Path(self.case_root_var.get()) if self.case_root_var.get() else ROOT
        chosen = filedialog.askdirectory(
            title="Select case output folder",
            initialdir=str(start),
        )
        if not chosen:
            return
        self.case_root_var.set(norm_path_str(chosen))
        self._save_cfg()

    def _browse_rules(self):
        start = Path(self.rules_var.get()) if self.rules_var.get() else ROOT
        chosen = filedialog.askdirectory(
            title="Select capa rules folder",
            initialdir=str(start),
        )
        if not chosen:
            return
        self.rules_var.set(norm_path_str(chosen))
        self._save_cfg()
        self._refresh_path_status()

    def _browse_sigs(self):
        start = Path(self.sigs_var.get()) if self.sigs_var.get() else ROOT
        chosen = filedialog.askdirectory(
            title="Select capa sigs folder",
            initialdir=str(start),
        )
        if not chosen:
            return
        self.sigs_var.set(norm_path_str(chosen))
        self._save_cfg()
        self._refresh_path_status()

    def _on_preset_changed(self):
        self._apply_preset_if_needed()
        self._save_cfg()

    def _on_preset_selected(self, event=None):
        self._on_preset_changed()
        try:
            event.widget.selection_clear()
        except Exception:
            pass
        self.after(50, lambda: self.focus_set())

    def _on_adv_toggle(self):
        self._sync_adv_state()
        self._save_cfg()

    def _sync_adv_state(self):
        advanced_on = bool(self.adv_enabled_var.get())
        state = "normal" if advanced_on else "disabled"

        for widget in getattr(self, "adv_widgets", []):
            try:
                widget.configure(state=state)
            except tk.TclError:
                pass

        # Labels stay enabled so ttk never swaps in a light disabled background;
        # only the text colour signals the disabled state.
        label = getattr(self, "subfile_limit_label", None)
        if label is not None:
            try:
                label.configure(
                    state="normal",
                    foreground=T.TEXT_SECONDARY if advanced_on else T.TEXT_DISABLED,
                )
            except tk.TclError:
                pass

        self._update_effective_label()

    def _on_strings_mode_changed(self):
        if self.no_strings_var.get():
            self.strings_lite_var.set(False)
        self._save_cfg()

    def _selected_preset(self):
        name = self.preset_var.get().strip()
        return next((p for p in PRESETS if p.name == name), PRESETS[1])

    def _apply_preset_if_needed(self):
        if self.adv_enabled_var.get():
            return
        p = self._selected_preset()
        self.extract_var.set(p.extract)
        self.subfiles_var.set(p.subfiles)
        self.subfile_limit_var.set(p.subfile_limit)
        self.no_strings_var.set(p.strings_mode.upper() == "SKIP")
        self.strings_lite_var.set(p.strings_mode.upper() == "LITE")
        self._update_effective_label()

    def _effective_settings(self) -> Tuple[bool, bool, int, str]:
        if self.adv_enabled_var.get():
            extract = bool(self.extract_var.get())
            subfiles = bool(self.subfiles_var.get())
            limit = int(self.subfile_limit_var.get())
            if self.no_strings_var.get():
                sm = "SKIP"
            elif self.strings_lite_var.get():
                sm = "LITE"
            else:
                sm = "FULL"
            return extract, subfiles, limit, sm
        p = self._selected_preset()
        return p.extract, p.subfiles, p.subfile_limit, p.strings_mode

    def _update_effective_label(self):
        extract, subfiles, limit, sm = self._effective_settings()
        self.effective_label.configure(
            text=f"Effective: extract={extract} | subfiles={subfiles} | subfile_limit={limit} | strings={sm}"
        )

    def _capa_rules(self) -> CapaRules:
        return capa_rules(self.rules_var.get(), self.sigs_var.get(),
                          default_rules=DEFAULT_RULES_DIR)

    def _refresh_path_status(self):
        capa = self._capa_rules()
        vt_source = virustotal_key_source(self.vt_api_key_var.get())
        # Short words: the line shares a row with the Run and Cancel buttons
        # and is cut off at the window's minimum width past ~50 characters.
        vt_word = {"window": "SET", "environment": "FROM ENV"}.get(vt_source, "MISSING")
        capa_word = {"folder": "OK", "default": "DEFAULT"}.get(capa.source, "BUILT-IN")
        self.tools_status_var.set(f"capa rules: {capa_word} | VirusTotal key: {vt_word}")

    def _validate_inputs(self) -> Tuple[Path, str, Path, CapaRules]:
        sample = Path(self.sample_var.get().strip())
        if not sample.exists():
            raise FileNotFoundError(f"Sample not found:\n{sample}")

        # The shared rule, so the Dynamic window derives the same folder.
        case = self.case_var.get().strip() or case_name_for(sample.stem)

        case_root = Path(self.case_root_var.get().strip())
        case_root.mkdir(parents=True, exist_ok=True)

        # **No longer a reason to refuse the run.** The release zip ships no
        # `tools/capa-rules` on purpose, and the engine falls back to capa's
        # embedded rules; this check refused every static analysis there.
        return sample, case, case_root, self._capa_rules()

    def _reset_progress(self):
        for w in self.steps_frame.winfo_children():
            w.destroy()
        self.step_widgets.clear()

        for i, step_key in enumerate(STEP_DISPLAY_ORDER):
            label = STEP_LABELS.get(step_key, step_key)

            # A status dot, the step name, its bar, and the status word.
            dot = tk.Canvas(
                self.steps_frame, width=8, height=8, bg=T.SURFACE,
                highlightthickness=0, bd=0, takefocus=0,
            )
            dot.grid(row=i, column=0, sticky="w", pady=5)
            dot_item = dot.create_oval(1, 1, 7, 7, fill=T.NEUTRAL, outline="")

            tk.Label(
                self.steps_frame, text=label, bg=T.SURFACE, fg=T.TEXT_SECONDARY,
                font=T.f_body(), anchor="w",
            ).grid(row=i, column=1, sticky="w", padx=(T.SPACE_SM, T.SPACE_MD))

            bar_var = tk.IntVar(value=0)
            ttk.Progressbar(
                self.steps_frame,
                orient="horizontal",
                mode="determinate",
                maximum=100,
                variable=bar_var,
                length=220,
            ).grid(row=i, column=2, sticky="e", padx=(T.SPACE_LG, T.SPACE_MD))

            status = tk.Label(
                self.steps_frame, text="idle", bg=T.SURFACE, fg=T.TEXT_MUTED,
                font=T.f_small_strong(), anchor="e", width=12,
            )
            status.grid(row=i, column=3, sticky="e")

            self.step_widgets[step_key] = {
                "var": bar_var,
                "status": status,
                "dot": dot,
                "dot_item": dot_item,
            }

        self.overall_var.set(0)
        self.overall_text.configure(text="0%")
        self._recalc_overall()

    def _set_step(self, step_key: str, pct: int, status: str):
        w = self.step_widgets.get(step_key)
        if not w:
            return
        w["var"].set(max(0, min(100, pct)))

        color, _soft = T.status_colors(status)
        w["status"].configure(text=status, foreground=color)

        dot = w.get("dot")
        if dot is not None:
            try:
                dot.itemconfigure(w["dot_item"], fill=color)
            except tk.TclError:
                pass

    def _recalc_overall(self):
        pct = overall_percent(
            self.step_widgets[step_key]["status"].cget("text")
            for step_key in STEP_DISPLAY_ORDER if step_key in self.step_widgets)
        self.overall_var.set(pct)
        self.overall_text.configure(text=f"{pct}%")

    def _start_log_tail(self, case_dir: Path):
        self.static_controller.start_log_tail(case_dir)

    def _tail_analysis_log(self, log_path: Path):
        self.static_controller.tail_analysis_log(log_path)

    def _maybe_detect_case_dir_from_stdout(self, line: str):
        return self.static_controller.maybe_detect_case_dir_from_stdout(line)

    def _open_dynamic_window(self):
        if self.dynamic_window is not None and self.dynamic_window.winfo_exists():
            self.dynamic_window.lift()
            self.dynamic_window.focus_force()
            return
        self.dynamic_window = DynamicAnalysisWindow(self)
        self.dynamic_window.protocol(
            "WM_DELETE_WINDOW",
            lambda win=self.dynamic_window: (
                win.destroy(),
                setattr(self, "dynamic_window", None),
            ),
        )

    def _set_static_running_state(self, running: bool):
        try:
            if self.run_btn is not None:
                self.run_btn.configure(state="disabled" if running else "normal")
        except Exception:
            pass

        try:
            if self.cancel_btn is not None:
                self.cancel_btn.configure(state="normal" if running else "disabled")
        except Exception:
            pass

    def _start_analysis(self):
        self._set_static_running_state(True)
        try:
            self.static_controller.start_analysis()
        except Exception:
            self._set_static_running_state(False)
            raise

    def _cancel_analysis(self):
        self.running_var.set("Cancelling...")
        self.status_var.set("Cancellation requested.")
        self._set_static_running_state(False)

        try:
            cancel_fn = getattr(self.static_controller, "cancel_analysis", None)
            if callable(cancel_fn):
                cancel_fn()
            else:
                self.status_var.set("Cancel button added. Controller cancel wiring is still needed.")
        except Exception as e:
            self.status_var.set(f"Cancel failed: {e}")

    def _on_done(self, rc: int):
        self._set_static_running_state(False)
        self.static_controller.on_done(rc)

    def _drain_output(self):
        self.static_controller.drain_output()