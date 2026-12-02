from __future__ import annotations
import re
import urllib.request
import urllib.parse
import shutil
import tempfile
import tkinter as tk
import webbrowser
import os
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from gui import theme as T
from gui.components import Card, HeaderBar, RoundedButton, ScrolledText, ScrollPage, StatTile, card_title
from gui.styles import apply_window_theme
from ringforge.resources import app_root, asset
from typing import Any, Optional

try:
    from PIL import Image, ImageTk
except Exception:
    Image = None
    ImageTk = None

from gui.api_window import APIAnalysisWindow
from static_triage_engine.api_spec_analysis import analyze_api_spec as engine_analyze_api_spec
from static_triage_engine.combine_case import save_case_verdict
from static_triage_engine.spec_report import (
    WINDOW_TILES,
    build_spec_report,
    spec_case_name,
    window_view,
    write_spec_outputs,
)


class SpecAnalysisWindow(tk.Toplevel):
    def __init__(self, app: "App"):
        super().__init__(app)
        self.app = app
        self.title("API Spec Analysis")
        self.geometry("1880x1080")
        self.minsize(1600, 900)
        self.configure(bg=T.BG)

        self.spec_path_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="Idle")
        self.summary_var = tk.StringVar(
            value="Load an OpenAPI or Swagger spec to analyze endpoints, authentication, and API risk indicators."
        )

        # Verdict, Format, Version, Endpoints, Auth: `spec_report.WINDOW_TILES`.
        self.tile_vars = {name: tk.StringVar(value="-") for name in WINDOW_TILES}
        self.verdict_value_label = None

        self.last_spec_dir: Optional[Path] = None
        self.last_html_report: Optional[Path] = None
        self.last_json_report: Optional[Path] = None
        self.last_result: Optional[dict[str, Any]] = None

        self.brand_logo_img = None

        self._configure_styles()
        self._build_ui()
        self.transient(app)
        self.grab_set()

    # -------------------------------------------------------------------------
    # STYLES
    # -------------------------------------------------------------------------

    def _configure_styles(self) -> None:
        # One shared theme for the whole workbench; see gui/styles.py.
        apply_window_theme(self)

        # Kept for the plain Tk widgets in this window, which ttk cannot style.
        self.colors = {
            "bg": T.BG,
            "panel": T.SURFACE,
            "panel_alt": T.RAISED,
            "border": T.BORDER,
            "text": T.TEXT,
            "muted": T.TEXT_MUTED,
            "accent": T.ACCENT,
            "entry_bg": T.SUNKEN,
            "tab_bg": T.RAISED,
        }

    # -------------------------------------------------------------------------
    # CASE HELPERS
    # -------------------------------------------------------------------------

    def _current_case_name(self, spec: Optional[str] = None) -> str:
        """`spec_report.spec_case_name`: after the spec, unless a case was typed."""
        case_field = self.app.case_var.get() if hasattr(self.app, "case_var") else ""
        sample = self.app.sample_var.get() if hasattr(self.app, "sample_var") else ""
        spec = self.spec_path_var.get() if spec is None else str(spec)
        return spec_case_name(case_field, sample, spec)

    def _case_dir(self, spec: Optional[str] = None) -> Path:
        """Where this window's case is, without creating anything."""
        case_root = (
            Path(self.app.case_root_var.get().strip())
            if hasattr(self.app, "case_root_var") and self.app.case_root_var.get().strip()
            else (app_root() / "cases")
        )
        return case_root / self._current_case_name(spec)

    def _ensure_spec_dir(self, spec: Optional[str] = None) -> Path:
        """The case's `spec_analysis` folder, created.

        Called only once there is something to write. It used to run first,
        so a refused file type, a path that did not exist, a URL that 404'd,
        or a press of Open Latest Report / Open Case Files before any analysis
        each left an empty case folder behind -- which `combine_case` then
        read as a malware case with nothing collected.
        """
        spec_dir = self._case_dir(spec) / "spec_analysis"
        spec_dir.mkdir(parents=True, exist_ok=True)
        self.last_spec_dir = spec_dir
        return spec_dir

    # -------------------------------------------------------------------------
    # UI
    # -------------------------------------------------------------------------

    def _build_ui(self) -> None:
        # **A page that scrolls rather than squeezing** (2 Dec), as the Static
        # window and the launcher do. At this window's own minimum size
        # (1600x900) the findings box got 83 px of the 108 it asks for, and the
        # CI runner's screen holds the window there.
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.page = ScrollPage(self, bg=T.BG)
        self.page.grid(row=0, column=0, sticky="nsew")
        page = self.page.inner
        page.columnconfigure(0, weight=1)
        page.rowconfigure(1, weight=1)

        self._build_top_banner({"padx": 10, "pady": (8, 10)}, page)

        content = ttk.Frame(page, style="App.TFrame")
        content.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=0)
        content.rowconfigure(1, weight=0)
        content.rowconfigure(2, weight=1)
        content.rowconfigure(3, weight=0)

        self._build_spec_controls(content)
        self._build_overview_cards(content)
        self._build_main_body(content)
        self._build_status_bar(content)

    def _build_top_banner(self, outer: dict[str, Any], parent: tk.Misc | None = None) -> None:
        """Branded page header, shared with every other workbench window."""
        logo_path = asset("anvil.png")

        header = HeaderBar(
            parent if parent is not None else self,
            "RingForge",
            subtitle="Spec Analysis",
            description=(
                "Review OpenAPI and Swagger definitions and surface risky or "
                "undocumented endpoints."
            ),
            logo_path=logo_path if logo_path.exists() else None,
            logo_size=72,
            parent_bg=T.BG,
        )
        header.grid(row=0, column=0, sticky="ew", padx=outer.get("padx", 10), pady=outer.get("pady", (8, 10)))
        self._banner_logo_img = getattr(header, "_logo_image", None)

    def _build_spec_controls(self, parent):
        top_card = Card(parent, parent_bg=T.BG)
        top_card.grid(row=0, column=0, sticky="ew")
        card_title(top_card.body, "Spec Input")
        top = tk.Frame(top_card.body, bg=T.SURFACE)
        top.pack(fill="both", expand=True)
        top.columnconfigure(1, weight=1)

        ttk.Label(top, text="API Spec", style="CardBody.TLabel").grid(
            row=0, column=0, sticky="w", padx=(12, 8), pady=10
        )

        ttk.Entry(top, textvariable=self.spec_path_var).grid(
            row=0, column=1, sticky="ew", padx=(0, 10), pady=10
        )

        btns = ttk.Frame(top, style="Card.TFrame")
        btns.grid(row=0, column=2, sticky="e", padx=(0, 10), pady=8)

        RoundedButton(
            btns,
            text="Browse",
            command=self._browse_spec,
            variant="secondary",
        ).pack(side="left", padx=(0, 8))

        RoundedButton(
            btns,
            text="Analyze Spec",
            command=self._parse_spec,
            variant="secondary",
        ).pack(side="left", padx=(0, 8))

        RoundedButton(
            btns,
            text="Open Latest Report",
            command=self._open_html_report,
            variant="secondary",
        ).pack(side="left", padx=(0, 8))

        RoundedButton(
            btns,
            text="Open Case Files",
            command=self._open_case_files,
            variant="secondary",
        ).pack(side="left", padx=(0, 8))

        RoundedButton(
            btns,
            text="Manual API Tester",
            command=self._open_manual_api_tester,
            variant="secondary",
        ).pack(side="left")

    def _build_overview_cards(self, parent: tk.Misc) -> None:
        metrics_card = Card(parent, parent_bg=T.BG)
        metrics_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        card_title(metrics_card.body, "Overview")
        metrics = tk.Frame(metrics_card.body, bg=T.SURFACE)
        metrics.pack(fill="both", expand=True)
        for i in range(5):
            metrics.columnconfigure(i, weight=1)

        for col, name in enumerate(WINDOW_TILES):
            value = self._build_metric_card(metrics, col, name, self.tile_vars[name])
            if name == "Verdict":
                self.verdict_value_label = value

    def _build_metric_card(self, parent: tk.Misc, col: int, title: str, var: tk.StringVar) -> ttk.Label:
        card = ttk.Frame(parent, style="SummaryCard.TFrame")
        card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0), pady=10)
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text=title, style="SummaryLabel.TLabel").grid(row=0, column=0, sticky="w", padx=12, pady=(10, 2))
        value = ttk.Label(card, textvariable=var, style="SummaryValue.TLabel")
        value.grid(row=1, column=0, sticky="w", padx=12, pady=(0, 10))
        return value

    def _build_main_body(self, parent: tk.Misc) -> None:
        body = ttk.Frame(parent, style="App.TFrame")
        body.grid(row=2, column=0, sticky="nsew", pady=(0, 8))
        body.columnconfigure(0, weight=0, minsize=520)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        self._build_left_sidebar(body)
        self._build_endpoint_inventory(body)

    def _build_left_sidebar(self, parent: tk.Misc) -> None:
        left = ttk.Frame(parent, style="Card.TFrame")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(0, weight=0)
        left.rowconfigure(1, weight=1)
        left.rowconfigure(2, weight=0)

        summary_card = Card(left, parent_bg=T.BG)
        summary_card.grid(row=0, column=0, sticky="ew")
        card_title(summary_card.body, "Summary")
        summary = tk.Frame(summary_card.body, bg=T.SURFACE)
        summary.pack(fill="both", expand=True)
        summary.columnconfigure(0, weight=1)

        self.summary_label = ttk.Label(
            summary,
            textvariable=self.summary_var,
            style="CardBody.TLabel",
            wraplength=420,
            justify="left",
        )
        self.summary_label.grid(row=0, column=0, sticky="w", padx=12, pady=12)

        self._build_findings(left, 1)

        # Shown until a spec is analysed, then removed to give its room to the
        # findings (see `_populate_result`); the Summary placeholder says the
        # same thing before then.
        self.getting_started_card = getting_started_card = Card(left, parent_bg=T.BG)
        getting_started_card.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        card_title(getting_started_card.body, "Getting Started")
        getting_started = tk.Frame(getting_started_card.body, bg=T.SURFACE)
        getting_started.pack(fill="both", expand=True)
        getting_started.columnconfigure(0, weight=1)

        ttk.Label(getting_started, text="API Spec Analysis", style="CardHeading.TLabel").grid(
            row=0, column=0, sticky="w", padx=12, pady=(10, 4)
        )
        ttk.Label(
            getting_started,
            text="Load an OpenAPI or Swagger definition to build endpoint inventory, summarize authentication, generate risk notes, and create an HTML report.",
            style="CardBody.TLabel",
            wraplength=420,
            justify="left",
        ).grid(row=1, column=0, sticky="w", padx=12)
        ttk.Label(
            getting_started,
            text="Supported formats: JSON, YAML, YML",
            style="CardMuted.TLabel",
        ).grid(row=2, column=0, sticky="w", padx=12, pady=(8, 10))

    #: Lines a findings tab asks for. It grows past this to whatever the column
    #: has left; this is only the floor, and a scrollbar covers the rest.
    FINDINGS_LINES = 6

    def _build_findings(self, parent: tk.Misc, row: int) -> None:
        """Risk notes, top risky endpoints and recommended tests, as tabs.

        **One card with three tabs, not three cards.** Three boxes each asked
        for 11-12 lines, a column of over 1,100 px that the default 1080-high
        window cannot hold, so grid squeezed every box to a single clipped line.
        Sharing the room equally still left each about three lines once every
        card had paid for its own title and padding. One card pays that once,
        and the tab that is showing gets the whole of what is left.
        """
        card = Card(parent, parent_bg=T.BG)
        card.grid(row=row, column=0, sticky="nsew", pady=(T.SPACE_MD, 0))
        card_title(card.body, "Findings")

        section = tk.Frame(card.body, bg=T.SURFACE)
        section.pack(fill="both", expand=True)
        section.columnconfigure(0, weight=1)
        section.rowconfigure(0, weight=1)

        self.findings_notebook = ttk.Notebook(section, style="Card.TNotebook")
        self.findings_notebook.grid(row=0, column=0, sticky="nsew")

        self.notes_text = self._findings_tab("Risk Notes")
        self.top_risky_text = self._findings_tab("Top Risky Endpoints")
        self.recommended_tests_text = self._findings_tab("Recommended Tests")

    def _findings_tab(self, title: str) -> tk.Text:
        tab = ttk.Frame(self.findings_notebook, style="Card.TFrame")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)
        self.findings_notebook.add(tab, text=title)

        text = ScrolledText(
            tab,
            height=self.FINDINGS_LINES,
            wrap="word",
            bg=self.colors["entry_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            selectbackground=self.colors["accent"],
            selectforeground=T.TEXT_ON_ACCENT,
            relief="flat",
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=self.colors["border"],
            highlightcolor=self.colors["border"],
            padx=10,
            pady=8,
            font=("Consolas", 10),
        )
        text.grid(row=0, column=0, sticky="nsew")

        return text

    def _build_endpoint_inventory(self, parent: tk.Misc) -> None:
        right_card = Card(parent, parent_bg=T.BG)
        right_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        card_title(right_card.body, "Endpoint Inventory")
        right = tk.Frame(right_card.body, bg=T.SURFACE)
        right.pack(fill="both", expand=True)
        right.columnconfigure(0, weight=1)
        right.rowconfigure(0, weight=1)
        right.rowconfigure(1, weight=0)

        table_wrap = ttk.Frame(right, style="Card.TFrame")
        table_wrap.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        table_wrap.columnconfigure(0, weight=1)
        table_wrap.columnconfigure(1, weight=0)
        table_wrap.rowconfigure(0, weight=1)

        cols = ("method", "path", "summary", "auth", "auth_source", "risk_level", "params", "flags")
        self.tree = ttk.Treeview(table_wrap, columns=cols, show="headings", height=22)

        headings = {
            "method": "Method",
            "path": "Path",
            "summary": "Summary",
            "auth": "Auth",
            "auth_source": "Auth Source",
            "risk_level": "Risk",
            "params": "Params",
            "flags": "Flags",
        }
        widths = {
            "method": 100,
            "path": 340,
            "summary": 420,
            "auth": 180,
            "auth_source": 110,
            "risk_level": 80,
            "params": 80,
            "flags": 220,
        }

        for col in cols:
            self.tree.heading(col, text=headings[col], anchor="w")
            self.tree.column(col, width=widths[col], minwidth=widths[col], anchor="w", stretch=(col in {"path", "summary"}))

        self.tree.grid(row=0, column=0, sticky="nsew")

        ysb = ttk.Scrollbar(table_wrap, orient="vertical", command=self.tree.yview)
        ysb.grid(row=0, column=1, sticky="ns")
        xsb = ttk.Scrollbar(right, orient="horizontal", command=self.tree.xview)
        xsb.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 8))

        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)

    def _build_status_bar(self, parent: tk.Misc) -> None:
        status_row = ttk.Frame(parent, style="App.TFrame")
        status_row.grid(row=3, column=0, sticky="ew")
        status_row.columnconfigure(0, weight=1)

        ttk.Label(status_row, textvariable=self.status_var, style="Muted.TLabel").grid(
            row=0, column=1, sticky="e", padx=(12, 0), pady=2
        )

    # -------------------------------------------------------------------------
    # INPUT HELPERS
    # -------------------------------------------------------------------------

    def _browse_spec(self) -> None:
        project_root = app_root()
        start = Path(self.spec_path_var.get()).parent if self.spec_path_var.get().strip() else project_root
        chosen = filedialog.askopenfilename(
            title="Select API spec",
            initialdir=str(start),
            filetypes=[("API Specs", "*.json *.yaml *.yml"), ("All Files", "*.*")],
            parent=self,
        )
        if chosen:
            self.spec_path_var.set(str(Path(chosen)))

    # The auth vocabulary lives in `static_triage_engine.spec_report` now and
    # is shared with the exported page: `normalize_auth_name`, `auth_line`,
    # `endpoint_auth`. It was duplicated here, so the screen said `bearer`
    # where the file said `bearerAuth`.
    #
    # `_format_endpoint_auth` went with it and had no callers at all -- it read
    # `auth_summary` and `auth` off an endpoint, which are keys an endpoint
    # does not carry; the applied schemes are under `auth_schemes_applied`.

    # -------------------------------------------------------------------------
    # RESULT POPULATION
    # -------------------------------------------------------------------------

    def _populate_result(self, result: dict[str, Any]) -> None:
        self._show(window_view(result))

    def _show(self, view: dict[str, Any]) -> None:
        """Put one attempt on screen, replacing everything the last one showed.

        The text is `spec_report.window_view`'s, shared with the tests; the
        table rows use the same builders as the exported page, so `upload` and
        the auth names read the same in both.
        """
        for item in self.tree.get_children():
            self.tree.delete(item)

        # Onboarding is done once there is an attempt; its room goes to the
        # result boxes above it.
        self.getting_started_card.grid_remove()

        for name, var in self.tile_vars.items():
            var.set(view["tiles"].get(name, "-"))
        if self.verdict_value_label is not None:
            try:
                fg, _bg = T.status_colors(view.get("severity") or view["tiles"].get("Verdict", ""))
                self.verdict_value_label.configure(foreground=fg)
            except Exception:
                pass

        self.summary_var.set(view["summary"])
        for widget, key in ((self.notes_text, "notes"), (self.top_risky_text, "top_risky"),
                            (self.recommended_tests_text, "recommended")):
            widget.delete("1.0", "end")
            widget.insert("1.0", view[key])

        for row in view["rows"]:
            self.tree.insert("", "end", values=row)

    # -------------------------------------------------------------------------
    # HTML RENDERING / REPORTS
    # -------------------------------------------------------------------------

    def _render_html(self, result: dict[str, Any]) -> str:
        """Thin delegation. The page is
        `static_triage_engine.spec_report`."""
        return build_spec_report(result)

    def _is_url(self, value: str) -> bool:
        text = (value or "").strip().lower()
        return text.startswith("http://") or text.startswith("https://")


    def _download_spec_url(self, url: str, spec_dir: Path) -> Path:
        """
        Download an OpenAPI/Swagger spec URL under `spec_dir` and return the
        local file path. `_parse_spec` hands it a scratch folder and moves the
        file into the case only once it has arrived.
        """
        spec_dir.mkdir(parents=True, exist_ok=True)

        parsed = urllib.parse.urlparse(url)
        name = Path(parsed.path).name or "downloaded_openapi_spec.json"

        # Preserve a useful extension when possible.
        if not Path(name).suffix:
            name = f"{name}.json"

        # Keep filename safe for Windows.
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._-")
        if not safe_name:
            safe_name = "downloaded_openapi_spec.json"

        output_dir = spec_dir / "downloaded_specs"
        output_dir.mkdir(parents=True, exist_ok=True)

        output_path = output_dir / safe_name

        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "RingForge-Workbench/1.0",
                "Accept": "application/json, application/yaml, text/yaml, */*",
            },
        )

        with urllib.request.urlopen(request, timeout=30) as response:
            content = response.read()

        if not content:
            raise ValueError("Downloaded spec was empty.")

        output_path.write_bytes(content)
        return output_path
    
    def _save_report_files(self, result: dict[str, Any]) -> tuple[Path, Path]:
        """Every file for this attempt: `spec_report.write_spec_outputs`."""
        spec_dir = self._ensure_spec_dir()
        src = Path(self.spec_path_var.get().strip())
        latest_json, latest_html = write_spec_outputs(
            spec_dir, result, src if src.exists() else None,
            datetime.now().strftime("%Y%m%d_%H%M%S"))
        self.last_json_report = latest_json
        self.last_html_report = latest_html
        return latest_json, latest_html

    # -------------------------------------------------------------------------
    # ACTIONS
    # -------------------------------------------------------------------------

    def _parse_spec(self) -> None:
        raw_input = self.spec_path_var.get().strip()

        if not raw_input:
            messagebox.showwarning(
                "Spec Analysis",
                "Select or enter an API spec file first.",
                parent=self,
            )
            self.status_var.set("No spec selected")
            return

        # Nothing is created in the case until there is a spec to analyse: a
        # download lands in a scratch folder first, and a refused or missing
        # file stops before any folder is made.
        scratch: Optional[Path] = None
        source_url = ""
        try:
            if self._is_url(raw_input):
                self.status_var.set("Downloading API spec URL...")
                self.update_idletasks()

                scratch = Path(tempfile.mkdtemp(prefix="ringforge-spec-"))
                spec_path = self._download_spec_url(raw_input, scratch)
                source_url = raw_input
            else:
                spec_path = Path(raw_input)

            refusal = ""
            if spec_path.suffix.lower() not in {".json", ".yaml", ".yml"}:
                refusal, status = "API Spec Analysis only accepts .json, .yaml, or .yml files.", "Invalid spec file type"
            elif not spec_path.exists():
                refusal, status = f"Spec file not found:\n{spec_path}", "Spec file not found"
            if refusal:
                self._show(window_view(None, refusal))
                messagebox.showerror("Spec Analysis", refusal, parent=self)
                self.status_var.set(status)
                return

            # Named after what was typed into the field -- the URL's file name
            # for a download -- unless the main window's case was typed.
            spec_dir = self._ensure_spec_dir(raw_input)
            if scratch is not None:
                # Kept in the case, and the URL is kept with the result: the
                # field used to be overwritten with the local copy and the
                # address it came from was recorded nowhere.
                target = spec_dir / "downloaded_specs" / spec_path.name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(spec_path, target)
                spec_path = target
                self.spec_path_var.set(str(spec_path))

            self.status_var.set("Analyzing spec...")
            self.update_idletasks()

            result = engine_analyze_api_spec(spec_path, spec_dir)
            if source_url and isinstance(result, dict):
                result["source_url"] = source_url

            # **A failed parse is shown and written like any other attempt.**
            # The engine has already written it where `combine_case` reads, so
            # the case says "Insufficient Coverage"; returning early here left
            # the previous spec's tiles on screen and its page as the latest.
            self.last_result = result
            self.app.latest_spec_result = result if isinstance(result, dict) else {}
            view = window_view(result)
            self._show(view)
            self._save_report_files(result)
            self.app.case_dir_detected = spec_dir.parent
            # The case verdict, saved as the Static and Dynamic windows save
            # theirs (agreed 2 Dec): the launcher listed every spec case as
            # "not combined yet" until it was opened in the Unified Report.
            saved = save_case_verdict(spec_dir.parent)
            # Which case it went into, now that it is not the main window's.
            self.status_var.set(f"{view['status']} -- case {spec_dir.parent.name}; {saved}")

            if result.get("returncode") != 0:
                messagebox.showerror(
                    "Spec Analysis",
                    result.get("error", "Unknown error"),
                    parent=self,
                )

        except Exception as e:
            self._show(window_view(None, f"Could not analyze spec: {e}"))
            messagebox.showerror(
                "Spec Analysis",
                f"Could not analyze spec:\n{e}",
                parent=self,
            )
            self.status_var.set("Spec analysis failed")
        finally:
            if scratch is not None:
                shutil.rmtree(scratch, ignore_errors=True)

    def _save_html_report(self) -> None:
        if not self.last_result:
            messagebox.showinfo(
                "Save HTML Report",
                "Parse a spec first so there is a report to save.",
                parent=self,
            )
            return

        _, html_path = self._save_report_files(self.last_result)
        self.status_var.set(f"Saved HTML report: {html_path.name}")
        messagebox.showinfo(
            "Save HTML Report",
            f"Saved spec HTML report:\n{html_path}",
            parent=self,
        )

    def _open_html_report(self) -> None:
        """
        Open the latest canonical Spec Analysis HTML report.

        Historical reports are stored under:
            spec_analysis/runs/<timestamp>_<spec_name>/spec_inventory.html

        The button should always open:
            spec_analysis/spec_inventory_latest.html
        """
        # Looking is not writing: this used to create the case folder.
        spec_dir = self.last_spec_dir or (self._case_dir() / "spec_analysis")

        latest_html = Path(spec_dir) / "spec_inventory_latest.html"

        if self.last_html_report and Path(self.last_html_report).exists():
            latest_html = Path(self.last_html_report)

        if not latest_html.exists():
            messagebox.showinfo(
                "Open HTML Report",
                "No Spec Analysis HTML report was found yet. Run Analyze Spec first.",
                parent=self,
            )
            self.status_var.set("No HTML report found")
            return

        try:
            webbrowser.open(latest_html.resolve().as_uri())
            self.status_var.set(f"Opened HTML report: {latest_html}")
        except Exception as e:
            messagebox.showerror(
                "Open HTML Report",
                f"Could not open HTML report:\n{latest_html}\n\n{e}",
                parent=self,
            )
            self.status_var.set("Could not open HTML report")

    def _open_case_files(self) -> None:
        # Looking is not writing: this used to create the folder it then
        # opened, empty.
        spec_dir = self.last_spec_dir or (self._case_dir() / "spec_analysis")

        if not spec_dir.exists():
            messagebox.showinfo("Open Case Files", "No spec case folder was found yet.", parent=self)
            return

        try:
            if hasattr(self.app, "_open_path"):
                self.app._open_path(spec_dir)
            elif os.name == "nt":
                os.startfile(str(spec_dir))
            else:
                webbrowser.open(spec_dir.resolve().as_uri())

            self.status_var.set(f"Opened case files: {spec_dir}")

        except Exception as e:
            messagebox.showerror(
                "Open Case Files",
                f"Could not open spec case folder:\n{spec_dir}\n\n{e}",
                parent=self,
            )

    def _open_manual_api_tester(self) -> None:
        APIAnalysisWindow(self.app)


SpecWindow = SpecAnalysisWindow
