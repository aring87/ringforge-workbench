from __future__ import annotations

import json
import html
import os
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from dynamic_analysis.run_progress import run_facts
from static_triage_engine.combine_case import case_home, combine_case, write_verdict
from static_triage_engine.verdict_report import render_verdict_report
from gui import theme as T
from gui.components import Card, HeaderBar, RoundedButton, ScrolledText, StatTile, card_title
from gui.styles import apply_window_theme
from ringforge.resources import asset

try:
    import tkinter.scrolledtext as scrolledtext
except Exception:
    scrolledtext = None


from verdict.case_artifacts import (
    MODULES,
    build_findings,
    detect_artifacts,
    load_json,
    load_summary,
)
from verdict.case_summary import (
    extension_score_and_verdict,
    overall_verdict,
    spec_score_and_verdict,
)


class UnifiedReportWindow(tk.Toplevel):
    r"""
    Unified RingForge report window with the cleaned case-home layout.

    Preferred layout:

        cases\<case>\
            case_metadata.json
            combined_verdict.json
            metadata\
                static_run_summary.json
                combined_verdict.json

            static_analysis\
                summary.json
                iocs.json
                pe_metadata.json
                lief_metadata.json
                report.html
                report.md
                metadata\
                    static_run_summary.json

            dynamic_analysis\
                dynamic_runs\
                    <run_id>\
                        metadata\
                            dynamic_run_summary.json
                        procmon\
                        persistence\
                        files\
                        reports\
                            dynamic_findings.json
                reports\
                    dynamic_report.html

            unified_report\
                unified_report.json
                unified_report.html

    Legacy paths are still supported.
    """

    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent

        self.title("Unified RingForge Report")
        self.geometry("1180x820+150+100")
        self.minsize(980, 720)
        self.configure(bg=T.BG)
        self.transient(parent)

        self.case_dir = None
        self.output_report_path = None
        self.detected_artifacts = {}
        # The case combined from what it holds, at the last Scan or Generate.
        self.case_verdict = None
        self.combine_note = ""
        # (case folder, the verdict saved in it when this window first opened it)
        self.opened_with = (None, None)

        self.case_path_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="Ready")
        self.case_name_var = tk.StringVar(value="-")
        self.modules_var = tk.StringVar(value="-")
        self.report_path_var = tk.StringVar(value="-")
        self.overall_verdict_var = tk.StringVar(value="-")

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.destroy)

    # ---------------------------------------------------------------------
    # UI
    # ---------------------------------------------------------------------

    def _build_ui(self):
        apply_window_theme(self)

        outer = ttk.Frame(self, style="Card.TFrame", padding=12)
        outer.pack(fill="both", expand=True)

        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        self._build_top_banner(outer)

        header_card = Card(outer, parent_bg=T.BG)
        header_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        card_title(header_card.body, "Case Source")
        header = tk.Frame(header_card.body, bg=T.SURFACE)
        header.pack(fill="both", expand=True)
        header.columnconfigure(1, weight=1)

        ttk.Label(header, text="Path:").grid(row=0, column=0, sticky="w", padx=8, pady=(8, 6))
        ttk.Entry(header, textvariable=self.case_path_var).grid(row=0, column=1, sticky="ew", padx=8, pady=(8, 6))

        btns = ttk.Frame(header)
        btns.grid(row=0, column=2, sticky="e", padx=8, pady=(8, 6))

        # "Generate Report" is the primary action here; the rest support it.
        RoundedButton(btns, text="Browse", command=self._browse_case_dir, variant="secondary").pack(side="left", padx=(0, 6))
        RoundedButton(btns, text="Scan", command=self._scan_case_dir, variant="secondary").pack(side="left", padx=(0, 6))
        RoundedButton(btns, text="Generate Report", command=self._generate_report, variant="primary").pack(side="left", padx=(0, 6))
        RoundedButton(btns, text="Open Report Folder", command=self._open_report_folder, variant="secondary").pack(side="left")

        summary_card = Card(outer, parent_bg=T.BG)
        summary_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        card_title(summary_card.body, "Summary")
        summary = tk.Frame(summary_card.body, bg=T.SURFACE)
        summary.pack(fill="both", expand=True)
        summary.rowconfigure(0, weight=1)
        for col in range(4):
            summary.columnconfigure(col, weight=1, uniform="tile")

        # **Tiles, not `label: value` rows.** The case verdict is the headline
        # of this screen and it was set in body text beside three other fields.
        for col, (label, var) in enumerate((
                ("Case Name", self.case_name_var),
                ("Overall Verdict", self.overall_verdict_var),
                ("Modules Found", self.modules_var),
                ("Report Path", self.report_path_var))):
            body_text = label in ("Modules Found", "Report Path")
            tile = StatTile(summary, label, textvariable=var, parent_bg=T.SURFACE,
                            fit=not body_text)
            tile.grid(row=0, column=col, sticky="nsew",
                      padx=(0 if col == 0 else T.SPACE_SM, 0))
            if body_text:
                # Long paths and module lists are not metrics; keep them
                # readable rather than rendering them at metric size. 260 is
                # only the first layout's width; the tile then wraps them at
                # its own.
                tile.value.configure(font=T.f_body(), wraplength=260, justify="left")
            elif label == "Overall Verdict":
                self.verdict_tile = tile

        lower = ttk.Panedwindow(outer, orient="horizontal")
        lower.grid(row=3, column=0, sticky="nsew")

        left_panel = ttk.Frame(lower, padding=6)
        middle_panel = ttk.Frame(lower, padding=6)
        right_panel = ttk.Frame(lower, padding=6)

        lower.add(left_panel, weight=2)
        lower.add(middle_panel, weight=3)
        lower.add(right_panel, weight=4)

        for panel in (left_panel, middle_panel, right_panel):
            panel.columnconfigure(0, weight=1)
            panel.rowconfigure(1, weight=1)

        def pane(parent, title, placeholder):
            card = Card(parent, parent_bg=T.BG)
            card.grid(row=0, column=0, rowspan=2, sticky="nsew")
            card_title(card.body, title)
            holder = tk.Frame(card.body, bg=T.SURFACE)
            holder.pack(fill="both", expand=True)
            holder.columnconfigure(0, weight=1)
            holder.rowconfigure(0, weight=1)
            widget = self._make_text(holder)
            widget.grid(row=0, column=0, sticky="nsew")
            self._set_text(widget, placeholder)
            return widget

        self.artifacts_text = pane(
            left_panel, "Detected Artifacts", "No case scanned yet.")
        self.summary_text = pane(
            middle_panel, "Findings Summary",
            "Run a scan to summarize what is available.")
        self.preview_text = pane(
            right_panel, "Generated Report Preview",
            "Generate a report to preview the result.")

        footer = ttk.Frame(outer)
        footer.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        footer.columnconfigure(0, weight=1)

        ttk.Label(footer, textvariable=self.status_var, style="CardMuted.TLabel").grid(row=0, column=0, sticky="w")

    def _build_top_banner(self, parent):
        """Branded page header, shared with every other workbench window."""
        logo_path = asset("anvil.png")

        header = HeaderBar(
            parent,
            "RingForge",
            subtitle="Unified Report",
            description=(
                "Combine artifacts from any completed analysis modules into one "
                "consolidated report."
            ),
            logo_path=logo_path if logo_path.exists() else None,
            logo_size=72,
            parent_bg=T.BG,
        )
        header.grid(row=0, column=0, sticky="ew", pady=(0, T.SPACE_MD))
        self._banner_logo_img = getattr(header, "_logo_image", None)

    def _make_text(self, parent):
        return ScrolledText(
            parent,
            wrap="word",
            height=18,
            bg=T.SUNKEN,
            fg=T.TEXT_SECONDARY,
            insertbackground=T.ACCENT,
            selectbackground=T.ACCENT_SOFT,
            selectforeground=T.TEXT,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=10,
            pady=10,
            font=T.f_mono(10),
        )

    def _set_text(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _browse_case_dir(self):
        path = filedialog.askdirectory(
            title="Select case folder",
            parent=self,
        )
        if path:
            p = self._normalize_case_dir(Path(path))
            self.case_path_var.set(str(p))

    def _bring_to_front(self):
        try:
            self.lift()
            self.focus_force()
            self.after(50, self.lift)
        except Exception:
            pass

    # ---------------------------------------------------------------------
    # Path/data helpers
    # ---------------------------------------------------------------------

    def _normalize_case_dir(self, path: Path) -> Path:
        """
        If user browses directly into static_analysis or dynamic_analysis,
        normalize back to the shared case-home folder.
        """
        # The combiner's own list, so the case this window shows is the case
        # it combines: `browser_extension_analysis` was missing here.
        if case_home(path) != path:
            return case_home(path)

        # If user picks a specific dynamic run folder, walk back to case home:
        # cases\<case>\dynamic_analysis\dynamic_runs\<run_id>
        parts = [p.lower() for p in path.parts]
        if "dynamic_runs" in parts and "dynamic_analysis" in parts:
            try:
                idx = parts.index("dynamic_analysis")
                return Path(*path.parts[:idx])
            except Exception:
                pass

        return path

    # Artifact detection, candidate ordering and finding extraction all live
    # in `verdict.case_artifacts` now -- about 500 widget-free lines that
    # could not be imported without a display, and were carrying two defects
    # that a case page shows rather than reports. `_load_json_if_exists` and
    # `_existing_paths` went with them; nothing here called either any more.
    def _load_json_if_exists(self, path_str: str | Path):
        return load_json(path_str)

    def _detect_artifacts(self, case_dir: Path) -> dict:
        return detect_artifacts(case_dir)

    def _build_detailed_findings(self) -> dict:
        return build_findings(self.detected_artifacts)


    # Each of these took a candidate list written canonical-first and handed
    # it to a helper that sorted by modification time, so a legacy file that
    # had merely been touched more recently spoke for the case. First existing
    # candidate wins now; the ordering is in `verdict.case_artifacts`.
    def _latest_static_summary(self) -> dict | None:
        return load_summary(self.case_dir, "Static Analysis")

    def _latest_dynamic_summary(self) -> dict | None:
        return load_summary(self.case_dir, "Dynamic Analysis")

    def _latest_spec_summary(self) -> dict | None:
        return load_summary(self.case_dir, "Spec Analysis")

    def _latest_extension_summary(self) -> dict | None:
        return load_summary(self.case_dir, "Browser Extension Analysis")

    def _combined_summary(self) -> dict | None:
        if self.case_verdict is not None:
            return self.case_verdict
        return load_summary(self.case_dir, "Case Verdict")

    def _recombine(self, case_dir: Path) -> None:
        """Combine the case from what it holds now, and save it.

        **The report showed a saved verdict, not the case.** It read
        `combined_verdict.json`, which the Static and Dynamic windows, the CLI
        and a rescore write, and the Spec, Extension and API windows never
        did. So all 822 spec, extension and API cases measured on 1 Dec read
        "Insufficient Coverage" on the page with the old points score on the
        tile, a sample's case never showed its spec or extension banded apart,
        and 12 sweep cases still showed a verdict the static rules no longer
        give. Combining here is what those windows and `ringforge combine` do.
        (Those three windows save one too since 2 Dec; this still matters for
        a case saved before a rule change, or made before then.)

        **Saved only when a module ran,** so a folder picked by mistake is not
        left holding a verdict file. Where nothing in the folder combines and
        a saved verdict exists, the saved one is shown and nothing is written.
        """
        before = load_summary(case_dir, "Case Verdict")
        # The change is told against what the case held when it was opened
        # here: Generate combines again after Scan saved, and found no change.
        if self.opened_with[0] != case_dir:
            self.opened_with = (case_dir, before.get("verdict")
                                if isinstance(before, dict) else None)
        self.case_verdict = None
        try:
            verdict = combine_case(case_dir, write_output=False)
        except Exception as exc:
            messagebox.showwarning(
                "Unified Report",
                f"Could not combine this case, so the verdict saved in it is "
                f"shown, if there is one:\n{exc}")
            self.combine_note = "case not combined; showing the saved verdict"
            return

        if not verdict.get("modules_run"):
            if isinstance(before, dict) and before.get("verdict"):
                self.combine_note = ("nothing in this folder combines; "
                                     "showing the saved verdict")
                return
            self.case_verdict = verdict
            self.combine_note = "no module has run in this folder"
            return

        self.case_verdict = verdict
        try:
            write_verdict(case_dir, verdict)
        except OSError as exc:
            messagebox.showwarning("Unified Report",
                                   f"Could not save the case verdict:\n{exc}")
            self.combine_note = "case combined, not saved"
            return
        was = self.opened_with[1]
        now = verdict.get("verdict")
        self.combine_note = (f"case verdict combined and saved: was {was}, now {now}"
                             if was and was != now
                             else "case verdict combined and saved")


    # These three moved to `verdict/case_summary.py`, where they can be
    # tested. None of them ever touched a widget; they were data functions
    # living in a Toplevel, which is why the defect below went unnoticed for a
    # release. See that module for what changed and what deliberately did not.
    def _derive_spec_score_and_verdict(self, spec_summary: dict | None) -> tuple[int | None, str | None]:
        return spec_score_and_verdict(spec_summary)

    def _derive_extension_score_and_verdict(self, extension_summary: dict | None) -> tuple[int | None, str | None]:
        return extension_score_and_verdict(extension_summary)

    def _derive_overall_verdict(self, artifacts: dict) -> str:
        return overall_verdict(
            artifacts=artifacts,
            combined=self._combined_summary(),
            dynamic_summary=self._latest_dynamic_summary(),
            static_summary=self._latest_static_summary(),
            spec_summary=self._latest_spec_summary(),
            extension_summary=self._latest_extension_summary(),
        )

    # ---------------------------------------------------------------------
    # Scan/report generation
    # ---------------------------------------------------------------------

    def _scan_case_dir(self):
        raw = self.case_path_var.get().strip()
        if not raw:
            messagebox.showwarning("Unified Report", "Select a case folder first.")
            return

        case_dir = self._normalize_case_dir(Path(raw))
        if not case_dir.exists() or not case_dir.is_dir():
            messagebox.showerror("Unified Report", f"Folder not found:\n{case_dir}")
            return

        self._load_case(case_dir)

    def _load_case(self, case_dir: Path) -> None:
        """Combine the case, then show it: tile, modules, findings, how it ran."""
        self.case_dir = case_dir
        self.case_path_var.set(str(case_dir))
        self.case_name_var.set(case_dir.name)

        # Before detection, so the verdict file it saves is found and read.
        self._recombine(case_dir)

        artifacts = self._detect_artifacts(case_dir)
        self.detected_artifacts = artifacts

        found_modules = [name for name, meta in artifacts.items() if meta.get("found")]
        self.modules_var.set(", ".join(found_modules) if found_modules else "None")
        verdict = self._derive_overall_verdict(artifacts)
        self.overall_verdict_var.set(verdict)
        # The band the model wrote, coloured. `status_colors` learned the
        # corroboration sentences when the Static window's tile was fixed.
        tile = getattr(self, "verdict_tile", None)
        if tile is not None:
            tile.set_value_color(T.status_colors(verdict)[0])

        artifact_lines = []
        findings = self._build_detailed_findings()
        summary_lines = []

        for module_name, meta in artifacts.items():
            found = meta.get("found", False)
            label = "FOUND" if found else "NOT FOUND"
            artifact_lines.append(f"[{label}] {module_name}")
            for p in meta.get("paths", []):
                artifact_lines.append(f"  - {p}")

        # `MODULES` is the one place these names live. This dict was a second
        # copy and it named the last row `Combined Score`, which is what the
        # module was called before `combined_score.json` became
        # `combined_verdict.json` -- so the case verdict's findings never
        # rendered, on any case that had one.
        for module_name, key in MODULES.items():
            items = [
                str(item).strip()
                for item in findings.get(key, [])
                if str(item).strip()
            ]

            if not items:
                continue

            summary_lines.append(f"{module_name}:")
            for item in items:
                lower_item = item.lower().rstrip(":")

                if lower_item in {"analysis findings", "severity summary", "risk notes", "top findings", "evidence"}:
                    summary_lines.append(f"  {item}")
                elif item.startswith("Note:"):
                    summary_lines.append(f"    {item}")
                elif item.startswith("["):
                    summary_lines.append(f"    - {item}")
                else:
                    summary_lines.append(f"  - {item}")

            summary_lines.append("")

        run = run_facts(self._latest_dynamic_summary())
        if run:
            summary_lines += ["How the sample ran:"] + [f"  - {label}: {text}" for label, text in run] + [""]

        self._set_text(self.artifacts_text, "\n".join(artifact_lines) if artifact_lines else "No artifacts detected.")
        self._set_text(self.summary_text, "\n".join(summary_lines) if summary_lines else "Nothing found yet.")
        self.status_var.set(f"Scanned case folder: {case_dir} ({self.combine_note})")
        self._bring_to_front()

    def _generate_report(self):
        if self.case_dir is None:
            self._scan_case_dir()
            if self.case_dir is None:
                return
        else:
            # The case as it stands now: a run may have finished since Scan.
            self._load_case(self.case_dir)

        findings = self._build_detailed_findings()

        static_summary = self._latest_static_summary()
        dynamic_summary = self._latest_dynamic_summary()
        spec_summary = self._latest_spec_summary()
        combined_summary = self._combined_summary()

        static_score = None
        dynamic_score = None
        api_score = None
        spec_score = None
        extension_score = None
        combined_score = None

        combined_verdict = None
        combined_severity = None
        combined_categories = None
        combined_coverage = None

        if isinstance(combined_summary, dict):
            # `score` under `corroboration-v1`; `total_score` in case folders
            # written before the change. It is descriptive volume either way and
            # the verdict below is what the reader should be looking at.
            combined_score = combined_summary.get("score", combined_summary.get("total_score"))
            combined_verdict = combined_summary.get("verdict")
            combined_severity = combined_summary.get("severity")
            counts = combined_summary.get("counts", {})
            if isinstance(counts, dict) and counts:
                combined_categories = (
                    f"{counts.get('categories_present', 0)} present, "
                    f"{counts.get('categories_strong', 0)} emphatic, "
                    f"{counts.get('categories_unknown', 0)} not collected")
            if "coverage_complete" in combined_summary:
                combined_coverage = (
                    "complete" if combined_summary.get("coverage_complete")
                    else "INCOMPLETE -- a collector did not run")

            subscores = combined_summary.get("subscores", {})
            if isinstance(subscores, dict):
                static_score = subscores.get("static")
                dynamic_score = subscores.get("dynamic")
                spec_score = subscores.get("spec")
                # The combiner's, when it combined them; the old display
                # scores below only for a case it could not.
                extension_score = subscores.get("extension")
                api_score = subscores.get("api")
            else:
                static_score = combined_summary.get("static_score")
                dynamic_score = combined_summary.get("dynamic_score")
                spec_score = combined_summary.get("spec_score")

        if static_score is None and isinstance(static_summary, dict):
            static_score = static_summary.get("score") or static_summary.get("static_score")

        if dynamic_score is None and isinstance(dynamic_summary, dict):
            dynamic_score = dynamic_summary.get("score") or dynamic_summary.get("dynamic_score")

        if spec_score is None and isinstance(spec_summary, dict):
            spec_score = spec_summary.get("score") or spec_summary.get("spec_score")

            if spec_score is None:
                derived_spec_score, _derived_spec_verdict = self._derive_spec_score_and_verdict(spec_summary)
                spec_score = derived_spec_score
        
        api_findings = findings.get("api", [])
        if api_score is None and api_findings:
            api_score = "Present"

        extension_summary = self._latest_extension_summary()

        if extension_score is not None:
            pass
        elif isinstance(extension_summary, dict):
            derived_extension_score, _derived_extension_verdict = self._derive_extension_score_and_verdict(extension_summary)
            extension_score = derived_extension_score if derived_extension_score is not None else "Present"
        else:
            extension_findings = findings.get("extension", [])
            if extension_findings:
                extension_score = "Present"

        data = {
            "case_name": self.case_dir.name,
            "case_path": str(self.case_dir),
            "overall_verdict": self._derive_overall_verdict(self.detected_artifacts),
            "combined_score": combined_score,
            # The whole verdict document, for the renderer. The flattened
            # fields above stay because the Tk view reads individual values.
            "verdict_json": combined_summary if isinstance(combined_summary, dict) else None,
            "combined_verdict": combined_verdict,
            "combined_severity": combined_severity,
            "combined_categories": combined_categories,
            "combined_coverage": combined_coverage,
            "static_score": static_score,
            "dynamic_score": dynamic_score,
            "api_score": api_score,
            "spec_score": spec_score,
            "extension_score": extension_score,
            "modules": self.detected_artifacts,
            "findings": findings,
            "run": run_facts(dynamic_summary),
        }

        report_dir = self.case_dir / "unified_report"
        report_dir.mkdir(parents=True, exist_ok=True)

        json_path = report_dir / "unified_report.json"
        html_path = report_dir / "unified_report.html"

        try:
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            html_text = self._build_html_report(data)
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_text)

            self.output_report_path = html_path
            self.report_path_var.set(str(html_path))
            preview = html_text[:12000]
            if len(html_text) > 12000:
                preview += "\n\n[Preview truncated]"
            self._set_text(self.preview_text, preview)
            self.status_var.set(f"Unified report created: {html_path} ({self.combine_note})")
            self._bring_to_front()
        except Exception as e:
            messagebox.showerror("Unified Report", f"Could not generate report:\n{e}")
            self._bring_to_front()

    def _build_html_report(self, data: dict) -> str:
        """Render the case verdict page.

        **This used to be the page.** It opened with a twelve-row key/value
        table in which the verdict sat between the case path and five
        per-module subscores from the retired additive model, and the evidence
        -- the prose each category carries -- appeared nowhere. See
        `static_triage_engine/verdict_report.py` for the order the page uses now
        and why that order is the argument.
        """
        verdict = data.get("verdict_json")
        if not isinstance(verdict, dict) or not verdict:
            # **Not an empty report.** A case with no verdict document has not
            # been scored, and saying so is different from rendering a page of
            # blanks that reads like a clean result.
            return render_verdict_report(
                {
                    "band": "Nothing Collected",
                    "domain": "malware",
                    "verdict": "Insufficient Coverage",
                    "severity": "Unknown",
                    "counts": {},
                    "coverage_complete": False,
                    "modules_run": [],
                    "modules_absent": ["static", "dynamic", "spec", "api",
                                       "extension"],
                    "uncollected_categories": [],
                    "coverage": {},
                    "evidence": [],
                    "score_model": "",
                    "score": 0,
                },
                case_name=str(data.get("case_name", "")),
                case_path=str(data.get("case_path", "")),
            )

        return render_verdict_report(
            verdict,
            case_name=str(data.get("case_name", "")),
            case_path=str(data.get("case_path", "")),
            module_artifacts=data.get("modules") or {},
            # How the sample ran -- a DLL's host and export, the exit, the
            # window -- which the page never said (`run_progress.run_facts`).
            run=data.get("run") or [],
        )

    def _open_report_folder(self):
        if self.case_dir is None:
            messagebox.showinfo("Unified Report", "No case folder selected yet.")
            return

        report_dir = self.case_dir / "unified_report"
        # Looking is not writing: this made the folder it then opened, empty.
        if not report_dir.exists():
            messagebox.showinfo("Open Report Folder",
                                f"No report has been generated for this case yet:\n{report_dir}")
            return

        try:
            if os.name == "nt":
                os.startfile(str(report_dir))
            else:
                messagebox.showinfo("Open Report Folder", f"Report folder:\n{report_dir}")
            self.status_var.set(f"Opened report folder: {report_dir}")
        except Exception as e:
            messagebox.showerror("Open Report Folder", f"Could not open report folder:\n{e}")
