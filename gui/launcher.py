from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import ttk

from gui import theme as T
from gui.components import Badge, Card, EmptyState, HeaderBar, RoundedButton, SectionTitle
from ringforge.resources import asset
from verdict.saved_cases import modules_text, saved_cases, when_text

#: The six analysis workflows, in launch order.
#: (attribute on app, title, glyph, category accent, description)
MODULES = [
    (
        "open_static_analysis",
        "Static Analysis",
        "◈",
        "ultrasonic",
        "Hash, PE metadata, capa capabilities, and VirusTotal enrichment for an executable.",
    ),
    (
        "open_dynamic_analysis",
        "Dynamic Analysis",
        "▶",
        "cyan",
        "Capture runtime process, file, and registry behaviour inside an instrumented VM.",
    ),
    (
        "open_api_analysis",
        "API Analysis",
        "⇄",
        "sky",
        "Send manual endpoint requests and score the responses for risk indicators.",
    ),
    (
        "open_spec_analysis",
        "Spec Analysis",
        "▤",
        "periwinkle",
        "Review OpenAPI or Swagger definitions and surface risky or undocumented endpoints.",
    ),
    (
        "open_extension_analysis",
        "Browser Extension Analysis",
        "◧",
        "azure",
        "Inspect Chrome and Edge extension manifests, permissions, and risk indicators.",
    ),
    (
        "open_unified_report",
        "Unified Report",
        "▦",
        "teal",
        "Combine artifacts from any completed modules into one consolidated analyst report.",
    ),
]

#: The saved-cases table. The tree column (`#0`) is the case folder's name, and
#: under it each module's record. **"Score" was the retired additive number**
#: for static, a run's context score for dynamic, and `combined_score.json`
#: for the case; the column is the verdict now -- the case's saved one on its
#: row, each module's own on the rows under it.
CASE_COLUMN = ("Case", 240)
#: Verdict fits the longest verdict the model gives, "No Findings, Coverage
#: Incomplete" -- what a fresh install reads -- which 170 cut off (2 Dec). The
#: width came out of Modules and Status, so the table is as wide as it was.
TEST_COLUMNS = [
    ("verdict", "Verdict", 220, "w"),
    ("modules", "Modules", 150, "w"),
    ("status", "Status", 180, "w"),
    ("when", "Last run", 130, "w"),
    ("subject", "Subject", 360, "w"),
]


class LauncherWindow(ttk.Frame):
    def __init__(self, parent, app, *args, **kwargs):
        super().__init__(parent, style="App.TFrame", *args, **kwargs)
        self.app = app
        self.configure(padding=T.SPACE_XL)

        for col in range(3):
            self.columnconfigure(col, weight=1, uniform="module")
        self.rowconfigure(4, weight=1)

        self.test_tree = None
        self.empty_state = None
        self.count_badge = None
        # Row id -> (case, the module record on that row or None for the case's own).
        self.row_cases = {}
        self._build()

    # -- layout -----------------------------------------------------------

    def _build(self):
        self._build_header()

        SectionTitle(
            self,
            "Analysis Modules",
            eyebrow="Workflows",
            # Only Dynamic Analysis read the selection; the line promised all six.
            subtitle=("Pick a module to open it. Select a saved case below first to open "
                      "Dynamic Analysis or the Unified Report on it."),
            parent_bg=T.BG,
        ).grid(row=1, column=0, columnspan=3, sticky="ew", pady=(T.SPACE_XL, T.SPACE_MD))

        for index, (attr, title, glyph, category, desc) in enumerate(MODULES):
            self._module_card(
                row=2 + index // 3,
                col=index % 3,
                title=title,
                glyph=glyph,
                accent=T.CATEGORY[category],
                desc=desc,
                command=getattr(self.app, attr),
            )

        self._build_recent_tests_panel()
        self._build_footer()

    def _build_header(self):
        logo = asset("anvil.png")

        header = HeaderBar(
            self,
            "RingForge",
            subtitle="Workbench",
            description=(
                "Unified software triage: static, dynamic, and behavioural analysis "
                "with scoring and consolidated reporting."
            ),
            logo_path=logo if logo.exists() else None,
            logo_size=72,
            parent_bg=T.BG,
        )
        header.grid(row=0, column=0, columnspan=3, sticky="ew")

        RoundedButton(
            header.actions,
            "Exit",
            command=self.app.destroy,
            variant="ghost",
            parent_bg=T.SURFACE,
        ).pack(side="right")

    def _module_card(self, row, col, title, glyph, accent, desc, command):
        def launch():
            self.focus_set()
            self.after(50, self.focus_set)
            command()

        card = Card(
            self,
            accent=accent,
            hover=True,
            parent_bg=T.BG,
            padding=(T.SPACE_LG + 4, T.SPACE_LG),
        )
        card.grid(row=row, column=col, sticky="nsew", padx=T.SPACE_SM, pady=T.SPACE_SM)
        self.rowconfigure(row, weight=0)

        body = card.body

        title_row = tk.Frame(body, bg=T.SURFACE)
        title_row.pack(fill="x")

        # The glyph sits on a chip tinted with the module's own accent, which
        # gives each card a spot of colour instead of a lone grey mark.
        chip_fill = T.mix(T.SURFACE, accent, 0.14)
        chip = Card(
            title_row,
            fill=chip_fill,
            border=T.mix(T.SURFACE, accent, 0.42),
            radius=T.RADIUS_SM,
            padding=(T.SPACE_SM, T.SPACE_XS),
            parent_bg=T.SURFACE,
            highlight=False,
        )
        chip.pack(side="left", padx=(0, T.SPACE_MD))
        tk.Label(
            chip.body, text=glyph, bg=chip_fill, fg=accent, font=T.font(14),
        ).pack()

        tk.Label(
            title_row, text=title, bg=T.SURFACE, fg=T.TEXT,
            font=T.f_subheading(), anchor="w", justify="left",
        ).pack(side="left", pady=(4, 0))

        desc_label = tk.Label(
            body, text=desc, bg=T.SURFACE, fg=T.TEXT_MUTED, font=T.f_small(),
            anchor="w", justify="left", wraplength=290,
        )
        desc_label.pack(anchor="w", fill="x", pady=(T.SPACE_MD, T.SPACE_LG))

        # Wrap to the card's real width instead of a fixed 290px. The cards are
        # a third of the window each, so on any reasonably sized window the fixed
        # value broke the copy into a narrow column with a wide empty gutter
        # beside it, and made every card taller than its content needed.
        def rewrap(event, label=desc_label):
            width = event.width - 2 * (T.SPACE_LG + 4) - T.SPACE_SM
            if width > 80:
                label.configure(wraplength=width)

        card.bind("<Configure>", rewrap, add="+")

        RoundedButton(
            body,
            "Open",
            command=launch,
            variant="accent",
            parent_bg=T.SURFACE,
            min_width=110,
        ).pack(anchor="w")

        # The whole card is a click target, not just the button.
        card.bind_click(launch)

    def _build_footer(self):
        footer = tk.Frame(self, bg=T.BG)
        footer.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(T.SPACE_LG, 0))

        RoundedButton(
            footer,
            "Refresh",
            command=self._refresh_saved_tests_no_focus,
            variant="secondary",
            icon="↻",
            parent_bg=T.BG,
        ).pack(side="left")

        tk.Label(
            footer,
            text="Cases are read from the configured case output root.",
            bg=T.BG, fg=T.TEXT_MUTED, font=T.f_small(),
        ).pack(side="left", padx=(T.SPACE_MD, 0))

    def _refresh_saved_tests_no_focus(self):
        self.focus_set()
        self.after(50, self.focus_set)
        self.refresh_saved_tests()

    def _build_recent_tests_panel(self):
        panel = Card(self, parent_bg=T.BG, padding=(T.SPACE_LG, T.SPACE_LG))
        panel.grid(
            row=4, column=0, columnspan=3, sticky="nsew",
            padx=T.SPACE_SM, pady=(T.SPACE_XL, 0),
        )

        body = panel.body
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)

        head = tk.Frame(body, bg=T.SURFACE)
        head.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, T.SPACE_MD))

        tk.Label(
            head, text="Saved Cases", bg=T.SURFACE, fg=T.TEXT,
            font=T.f_subheading(),
        ).pack(side="left")

        self.count_badge = Badge(head, "0 cases", status="idle", parent_bg=T.SURFACE)
        self.count_badge.pack(side="left", padx=(T.SPACE_SM, 0))

        # The table sits directly on the card surface rather than in a sunken
        # well, so its square corners never fight the card's rounded ones.
        table_wrap = tk.Frame(body, bg=T.SURFACE)
        table_wrap.grid(row=1, column=0, columnspan=2, sticky="nsew")
        table_wrap.columnconfigure(0, weight=1)
        table_wrap.rowconfigure(0, weight=1)

        self.test_tree = ttk.Treeview(
            table_wrap,
            columns=[c[0] for c in TEST_COLUMNS],
            show="tree headings",
            height=9,
            style="Card.Treeview",
            selectmode="browse",
        )

        self.test_tree.heading("#0", text=CASE_COLUMN[0], anchor="w")
        self.test_tree.column("#0", width=CASE_COLUMN[1], anchor="w", stretch=False)
        for key, heading, width, anchor in TEST_COLUMNS:
            # Heading alignment follows its column so the two never disagree.
            self.test_tree.heading(key, text=heading, anchor=anchor)
            self.test_tree.column(key, width=width, anchor=anchor, stretch=(key == "subject"))

        self.test_tree.grid(row=0, column=0, sticky="nsew")

        ysb = ttk.Scrollbar(table_wrap, orient="vertical", command=self.test_tree.yview)
        ysb.grid(row=0, column=1, sticky="ns")
        self.test_tree.configure(yscrollcommand=ysb.set)

        self.empty_state = EmptyState(
            table_wrap,
            "No saved cases yet",
            detail="Run any analysis module and completed cases will appear here.",
            glyph="◎",
            parent_bg=T.SURFACE,
        )

        self.refresh_saved_tests()

    def _get_case_roots(self):
        roots = []

        app_case_root_var = getattr(self.app, "case_root_var", None)
        if app_case_root_var is not None:
            try:
                value = app_case_root_var.get().strip()
                if value:
                    roots.append(Path(value))
            except Exception:
                pass

        project_root = getattr(self.app, "project_root", Path.cwd())
        default_cases = Path(project_root) / "cases"
        if default_cases not in roots:
            roots.append(default_cases)

        unique_roots = []
        seen = set()
        for root in roots:
            key = str(root).lower()
            if key not in seen:
                seen.add(key)
                unique_roots.append(root)

        return unique_roots

    # The rows were assembled here from whichever summary files this window
    # knew of -- `static_run_summary.json` only for static, never a spec, an
    # extension or an API test, and `combined_score.json` for the case -- and
    # each row was named after its file's `test_name`. `verdict.saved_cases`
    # reads every module from the lists the Unified Report uses, names every
    # row after its folder, and gives the case's saved verdict.
    def _load_saved_cases(self):
        return saved_cases(self._get_case_roots())

    def refresh_saved_tests(self):
        if self.test_tree is None:
            return

        for item in self.test_tree.get_children():
            self.test_tree.delete(item)
        self.row_cases = {}

        cases = self._load_saved_cases()

        # Zebra striping on the cases, a quieter tone for the records under
        # them, and red only for a run whose sample never ran. The stripe tags
        # set background only -- if they also set a foreground it competes with
        # the "failed" tag and the tint is lost.
        self.test_tree.tag_configure("even", background=T.SURFACE)
        self.test_tree.tag_configure("odd", background=T.mix(T.SURFACE, T.RAISED, 0.55))
        self.test_tree.tag_configure("record", foreground=T.TEXT_SECONDARY)
        self.test_tree.tag_configure("uncombined", foreground=T.TEXT_MUTED)
        self.test_tree.tag_configure("failed", foreground=T.DANGER)

        for index, case in enumerate(cases):
            stripe = "even" if index % 2 == 0 else "odd"
            tags = [stripe] + ([] if case["verdict_saved"] else ["uncombined"])
            parent = self.test_tree.insert(
                "", "end", text=case["name"], open=False,
                values=(case["verdict"], modules_text(case), case["status"],
                        when_text(case["when"]), case["subject"]),
                tags=tuple(tags),
            )
            self.row_cases[parent] = (case, None)
            for record in case["records"]:
                record_tags = [stripe, "record"] + (["failed"] if record["flagged"] else [])
                child = self.test_tree.insert(
                    parent, "end", text=record["label"],
                    values=(record["verdict"] or "-", "", record["status"],
                            when_text(record["when"]), record["subject"]),
                    tags=tuple(record_tags),
                )
                self.row_cases[child] = (case, record)

        self._update_table_chrome(len(cases))

    def _update_table_chrome(self, count: int) -> None:
        """Toggle the empty-state overlay and refresh the case counter."""
        if self.count_badge is not None:
            label = "1 case" if count == 1 else f"{count} cases"
            self.count_badge.set(label, status="info" if count else "idle")

        if self.empty_state is None:
            return

        if count:
            self.empty_state.place_forget()
        else:
            self.empty_state.place(relx=0, rely=0, relwidth=1, relheight=1)
            self.empty_state.lift()

    def get_selected_saved_test_context(self):
        """The selected case: its folder, and its sample where this machine has it.

        The case was looked up by the row's name, which came from a summary
        file and not the folder: 7 of 842 rows found another case, 6 none, and
        a miss fell back to reading every case in the root. The row is its
        case now. The sample is handed over only where this machine can open
        it -- a guest run records the guest's path.
        """
        if self.test_tree is None:
            return None

        selected = self.test_tree.selection()
        if not selected or selected[0] not in self.row_cases:
            return None

        case, record = self.row_cases[selected[0]]
        chosen = record or {}
        return {
            "test_name": case["name"],
            "analysis_type": chosen.get("module", "case"),
            "verdict": chosen.get("verdict") or case["verdict"],
            "status": chosen.get("status") or case["status"],
            "completed_at": when_text(chosen.get("when") or case["when"]),
            "sample_path": case["sample_on_host"],
            "case_dir": Path(case["case_dir"]),
        }
