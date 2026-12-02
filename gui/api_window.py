from __future__ import annotations

import json
import re
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from static_triage_engine.api_redaction import (
    redact,
    redact_fields,
    redact_findings,
)
from static_triage_engine.api_case import api_case_name, request_record, write_request_record
from static_triage_engine.combine_case import save_case_verdict
from static_triage_engine.api_report import band_for_page, build_api_report, window_analysis_text
from static_triage_engine.api_response_analysis import analyze_response, api_verdict
from gui import theme as T
from gui.components import Card, Checkbox, HeaderBar, RoundedButton, StatTile, card_title
from gui.styles import apply_window_theme
from ringforge.resources import app_root, asset

try:
    from PIL import Image, ImageTk
except Exception:
    Image = None
    ImageTk = None

try:
    import requests
except Exception:
    requests = None

#: Statuses the window shows before there is anything to analyse: a fresh or
#: cleared form, and a request still on its way. Not "no response received".
NOT_SENT = frozenset({"Waiting", "Sending...", "", "—"})


class APIAnalysisWindow(tk.Toplevel):
    PRESETS = {
        "HTTPBin GET Test": {
            "method": "GET",
            "url": "https://httpbin.org/get",
            "headers": {"User-Agent": "RingForge-Workbench/1.2"},
            "body": "",
            "notes": "Returns HTTP 200 with JSON showing your request details.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin POST JSON": {
            "method": "POST",
            "url": "https://httpbin.org/post",
            "headers": {
                "Content-Type": "application/json",
                "User-Agent": "RingForge-Workbench/1.2",
            },
            "body": {"sample": "value"},
            "notes": "Posts JSON to HTTPBin and returns the reflected payload and request metadata.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin PUT Test": {
            "method": "PUT",
            "url": "https://httpbin.org/put",
            "headers": {
                "Content-Type": "application/json",
                "User-Agent": "RingForge-Workbench/1.2",
            },
            "body": {"sample": "value"},
            "notes": "Sends a PUT request to HTTPBin and returns the reflected payload.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin PATCH Test": {
            "method": "PATCH",
            "url": "https://httpbin.org/patch",
            "headers": {
                "Content-Type": "application/json",
                "User-Agent": "RingForge-Workbench/1.2",
            },
            "body": {"sample": "value"},
            "notes": "Sends a PATCH request to HTTPBin and returns the reflected payload.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin DELETE Test": {
            "method": "DELETE",
            "url": "https://httpbin.org/delete",
            "headers": {"User-Agent": "RingForge-Workbench/1.2"},
            "body": "",
            "notes": "Sends a DELETE request to HTTPBin and returns request details.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin HEAD Test": {
            "method": "HEAD",
            "url": "https://httpbin.org/get",
            "headers": {"User-Agent": "RingForge-Workbench/1.2"},
            "body": "",
            "notes": "Sends a HEAD request and returns headers only.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "HTTPBin OPTIONS Test": {
            "method": "OPTIONS",
            "url": "https://httpbin.org/get",
            "headers": {"User-Agent": "RingForge-Workbench/1.2"},
            "body": "",
            "notes": "Sends an OPTIONS request to inspect supported methods.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "VirusTotal File Lookup": {
            "method": "GET",
            "url": "https://www.virustotal.com/api/v3/files/<sha256>",
            "headers": {
                "x-apikey": "<your_api_key_here>",
                "User-Agent": "RingForge-Workbench/1.2",
            },
            "body": "",
            "notes": "Looks up a file hash in VirusTotal. Replace <sha256> and provide your API key.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
        "Generic Multipart Upload": {
            "method": "POST",
            "url": "https://httpbin.org/post",
            "headers": {"User-Agent": "RingForge-Workbench/1.2"},
            "body": {"note": "test-upload"},
            "notes": "Sends a multipart form request. Select a file and adjust the form field name if needed.",
            "verify_ssl": True,
            "timeout": 60,
            "upload_file": "",
            "file_field": "file",
        },
    }

    HTTPBIN_METHOD_URLS = {
        "GET": "https://httpbin.org/get",
        "POST": "https://httpbin.org/post",
        "PUT": "https://httpbin.org/put",
        "PATCH": "https://httpbin.org/patch",
        "DELETE": "https://httpbin.org/delete",
        "HEAD": "https://httpbin.org/get",
        "OPTIONS": "https://httpbin.org/get",
    }

    def __init__(self, master: tk.Misc | None = None) -> None:
        super().__init__(master)

        if master is not None:
            try:
                self.transient(master)
            except Exception:
                pass

        self.title("Manual API Tester")
        self.geometry("1680x1080")
        self.minsize(1400, 960)
        self.configure(bg=T.BG)

        self.latest_report_path: Path | None = None
        # The last response's analysis, and the case record it was written to.
        self.last_result: dict | None = None
        self.last_case_record: Path | None = None
        self.brand_logo_img = None
        self._request_thread: threading.Thread | None = None

        self.method_var = tk.StringVar(value="GET")
        self.url_var = tk.StringVar(value="")
        self.upload_file_var = tk.StringVar(value="")
        self.file_field_var = tk.StringVar(value="file")
        self.verify_ssl_var = tk.BooleanVar(value=True)
        self.timeout_var = tk.IntVar(value=60)
        self.preset_var = tk.StringVar(value="HTTPBin GET Test")
        self.redact_report_var = tk.BooleanVar(value=True)
        self.active_case_var = tk.StringVar(value="-")
        # What saving the case verdict said after the last request.
        self.case_verdict_var = tk.StringVar(value="")

        self._configure_styles()
        self._build_ui()
        self._load_preset()
        self._refresh_active_case_display()
        
        try:
            self.lift()
            self.focus_set()
        except Exception:
            pass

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
        }

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        self._build_top_banner({"padx": 10, "pady": (8, 10)})

        content = ttk.Frame(self, style="App.TFrame")
        content.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=0)
        content.rowconfigure(1, weight=0)
        content.rowconfigure(2, weight=0)
        content.rowconfigure(3, weight=5)

        self._build_request_setup(content)
        self._build_request_editors(content)
        self._build_action_bar(content)
        self._build_response_section(content)

    def _build_top_banner(self, outer: dict[str, Any]) -> None:
        """Branded page header, shared with every other workbench window."""
        logo_path = asset("anvil.png")

        header = HeaderBar(
            self,
            "RingForge",
            subtitle="API Analysis",
            description=(
                "Send manual endpoint requests, inspect responses, and score "
                "findings for risk."
            ),
            logo_path=logo_path if logo_path.exists() else None,
            logo_size=72,
            parent_bg=T.BG,
        )
        header.grid(row=0, column=0, sticky="ew", padx=outer.get("padx", 10), pady=outer.get("pady", (8, 10)))
        self._banner_logo_img = getattr(header, "_logo_image", None)

    def _build_request_setup(self, parent: tk.Misc) -> None:
        card = Card(parent, parent_bg=T.BG)
        card.grid(row=0, column=0, sticky="ew", pady=(0, T.SPACE_SM))
        card_title(card.body, "Request Setup")

        frame = tk.Frame(card.body, bg=T.SURFACE)
        frame.pack(fill="x")
        frame.columnconfigure(0, weight=0, minsize=120)
        frame.columnconfigure(1, weight=1)

        label_padx = (12, 10)
        field_padx = (0, 12)

        ttk.Label(frame, text="Preset", style="Field.TLabel").grid(row=0, column=0, sticky="w", padx=label_padx, pady=(10, 6))
        preset_row = ttk.Frame(frame)
        preset_row.grid(row=0, column=1, sticky="w", padx=field_padx, pady=(10, 6))

        self.preset_combo = ttk.Combobox(
            preset_row,
            textvariable=self.preset_var,
            state="readonly",
            values=list(self.PRESETS.keys()),
            width=28,
        )
        self.preset_combo.grid(row=0, column=0, sticky="w")
        self.preset_combo.bind("<<ComboboxSelected>>", lambda e: self._load_preset())

        self.load_preset_btn = RoundedButton(preset_row, text="Load Preset", command=self._load_preset, width=12, variant="primary")
        self.load_preset_btn.grid(row=0, column=1, sticky="w", padx=(10, 0))

        ttk.Label(frame, text="Method", style="Field.TLabel").grid(row=1, column=0, sticky="w", padx=label_padx, pady=6)
        self.method_combo = ttk.Combobox(
            frame,
            textvariable=self.method_var,
            state="readonly",
            values=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
            width=10,
        )
        self.method_combo.grid(row=1, column=1, sticky="w", padx=field_padx, pady=6)
        self.method_combo.bind("<<ComboboxSelected>>", self._on_method_changed)

        ttk.Label(frame, text="URL", style="Field.TLabel").grid(row=2, column=0, sticky="w", padx=label_padx, pady=6)
        url_row = ttk.Frame(frame)
        url_row.grid(row=2, column=1, sticky="ew", padx=field_padx, pady=6)
        url_row.columnconfigure(0, weight=1)

        self.url_entry = ttk.Entry(url_row, textvariable=self.url_var)
        self.url_entry.grid(row=0, column=0, sticky="ew")
        self.verify_ssl_check = Checkbox(url_row, "Verify SSL", self.verify_ssl_var, parent_bg=T.BG)
        self.verify_ssl_check.grid(row=0, column=1, sticky="w", padx=(10, 8))
        self.timeout_spin = ttk.Spinbox(url_row, from_=1, to=600, textvariable=self.timeout_var, width=5)
        self.timeout_spin.grid(row=0, column=2, sticky="w", padx=(0, 4))
        ttk.Label(url_row, text="sec", style="Muted.TLabel").grid(row=0, column=3, sticky="w")

        ttk.Label(frame, text="File Upload", style="Field.TLabel").grid(row=3, column=0, sticky="w", padx=label_padx, pady=6)
        upload_row = ttk.Frame(frame)
        upload_row.grid(row=3, column=1, sticky="ew", padx=field_padx, pady=6)
        upload_row.columnconfigure(0, weight=1)

        self.upload_entry = ttk.Entry(upload_row, textvariable=self.upload_file_var)
        self.upload_entry.grid(row=0, column=0, sticky="ew")
        self.browse_btn = RoundedButton(upload_row, text="Browse...", command=self._browse_file, width=11, variant="secondary")
        self.browse_btn.grid(row=0, column=1, sticky="w", padx=(10, 18))
        ttk.Label(upload_row, text="Form Field", style="Field.TLabel").grid(row=0, column=2, sticky="w", padx=(0, 8))
        self.file_field_entry = ttk.Entry(upload_row, textvariable=self.file_field_var, width=12)
        self.file_field_entry.grid(row=0, column=3, sticky="w")

        ttk.Label(frame, text="Preset Description", style="Field.TLabel").grid(row=4, column=0, sticky="nw", padx=label_padx, pady=(6, 10))
        self.preset_notes = tk.Text(
            frame,
            height=2,
            wrap="word",
            bg=self.colors["entry_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            relief="flat",
            highlightthickness=1,
            highlightbackground=self.colors["border"],
            highlightcolor=self.colors["border"],
            bd=0,
            padx=10,
            pady=7,
            font=("Segoe UI", 10),
            cursor="arrow",
        )
        self.preset_notes.grid(row=4, column=1, sticky="ew", padx=field_padx, pady=(6, 10))
        self.preset_notes.configure(state="disabled")
        
        ttk.Label(frame, text="Active Case", style="Field.TLabel").grid(
            row=5,
            column=0,
            sticky="w",
            padx=label_padx,
            pady=(0, 10),
        )

        case_row = ttk.Frame(frame)
        case_row.grid(row=5, column=1, sticky="ew", padx=field_padx, pady=(0, 10))
        case_row.columnconfigure(0, weight=1)

        ttk.Entry(
            case_row,
            textvariable=self.active_case_var,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew")

        RoundedButton(
            case_row,
            text="Open Case API Folder",
            command=self.open_case_api_folder,
            variant="secondary",
        ).grid(row=0, column=1, sticky="e", padx=(10, 0))

        ttk.Label(case_row, textvariable=self.case_verdict_var,
                  style="Muted.TLabel").grid(row=1, column=0, columnspan=2, sticky="w")

    def _build_request_editors(self, parent: tk.Misc) -> None:
        card = Card(parent, parent_bg=T.BG)
        card.grid(row=1, column=0, sticky="nsew", pady=(0, T.SPACE_MD))
        card_title(card.body, "Request")

        frame = tk.Frame(card.body, bg=T.SURFACE)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(1, weight=1)

        ttk.Label(frame, text="Headers (JSON)", style="Field.TLabel").grid(row=0, column=0, sticky="w", padx=12, pady=(12, 6))
        ttk.Label(frame, text="Body / Payload (JSON or raw text)", style="Field.TLabel").grid(row=0, column=1, sticky="w", padx=12, pady=(12, 6))

        self.headers_text = self._build_textbox(frame, row=1, column=0)
        self.body_text = self._build_textbox(frame, row=1, column=1)
        
        self.headers_text.configure(height=7)
        self.body_text.configure(height=7)

    def _build_action_bar(self, parent):
        bar = ttk.Frame(parent, style="App.TFrame")
        bar.grid(row=2, column=0, sticky="ew", padx=10, pady=(6, 6))
        bar.columnconfigure(0, weight=1)
        bar.columnconfigure(1, weight=0)

        left = ttk.Frame(bar, style="App.TFrame")
        left.grid(row=0, column=0, sticky="w")

        RoundedButton(
            left,
            text="Send Request",
            command=self.send_request,
            variant="primary",
        ).grid(row=0, column=0, padx=(0, 6))

        RoundedButton(
            left,
            text="Clear",
            command=self.clear_form,
            variant="secondary",
        ).grid(row=0, column=1, padx=(0, 6))

        RoundedButton(
            left,
            text="Copy Response",
            command=self.copy_response,
            variant="secondary",
        ).grid(row=0, column=2, padx=(0, 6))

        RoundedButton(
            left,
            text="Pretty JSON",
            command=self.pretty_json_response,
            variant="secondary",
        ).grid(row=0, column=3)

        right = ttk.Frame(bar, style="App.TFrame")
        right.grid(row=0, column=1, sticky="e")

        Checkbox(
            right,
            "Redact report",
            self.redact_report_var,
            parent_bg=T.BG,
        ).grid(row=0, column=0, sticky="w", padx=(0, 10))

        RoundedButton(
            right,
            text="Save HTML Report",
            command=self.save_html_report,
            variant="secondary",
        ).grid(row=0, column=1, padx=(0, 6))

        RoundedButton(
            right,
            text="Open HTML Report",
            command=self.open_html_report,
            variant="secondary",
        ).grid(row=0, column=2)

    def _build_response_section(self, parent: tk.Misc) -> None:
        card = Card(parent, parent_bg=T.BG)
        card.grid(row=3, column=0, sticky="nsew", padx=T.SPACE_MD, pady=(0, T.SPACE_MD))
        card_title(card.body, "Response")

        outer = tk.Frame(card.body, bg=T.SURFACE)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(1, weight=1)

        summary = tk.Frame(outer, bg=T.SURFACE)
        summary.grid(row=0, column=0, sticky="ew", pady=(0, T.SPACE_MD))
        for idx in range(5):
            summary.columnconfigure(idx, weight=1)

        # The model's band for this response, first (agreed 1 Dec). The
        # window had no verdict at all, only severity counts.
        self.verdict_card = self._build_summary_card(summary, 0, "Verdict", "—")
        self.verdict_value = self.verdict_card[1]
        self.status_card = self._build_summary_card(summary, 1, "Status", "Waiting")
        self.time_card = self._build_summary_card(summary, 2, "Time", "—")
        self.type_card = self._build_summary_card(summary, 3, "Type", "—")
        self.size_card = self._build_summary_card(summary, 4, "Size", "—")

        self.status_value = self.status_card[1]
        self.time_value = self.time_card[1]
        self.type_value = self.type_card[1]
        self.size_value = self.size_card[1]

        self.response_notebook = ttk.Notebook(outer, style="Card.TNotebook")
        self.response_notebook.grid(row=1, column=0, sticky="nsew")

        self.analysis_tab = ttk.Frame(self.response_notebook, style="App.TFrame")
        self.body_tab = ttk.Frame(self.response_notebook, style="App.TFrame")
        self.headers_tab = ttk.Frame(self.response_notebook, style="App.TFrame")
        self.raw_tab = ttk.Frame(self.response_notebook, style="App.TFrame")

        self.response_notebook.add(self.analysis_tab, text="Analysis")
        self.response_notebook.add(self.body_tab, text="Body")
        self.response_notebook.add(self.headers_tab, text="Headers")
        self.response_notebook.add(self.raw_tab, text="Raw")

        self.response_analysis_text = self._build_textbox(self.analysis_tab, row=0, column=0, outer_pad=0)
        self.response_body_text = self._build_textbox(self.body_tab, row=0, column=0, outer_pad=0)
        self.response_headers_text = self._build_textbox(self.headers_tab, row=0, column=0, outer_pad=0)
        self.response_raw_text = self._build_textbox(self.raw_tab, row=0, column=0, outer_pad=0)
        
        for widget in (
            self.response_analysis_text,
            self.response_body_text,
            self.response_headers_text,
            self.response_raw_text,
        ):
            widget.configure(height=20)

        for tab in (self.analysis_tab, self.body_tab, self.headers_tab, self.raw_tab):
            tab.columnconfigure(0, weight=1)
            tab.rowconfigure(0, weight=1)

    def _build_summary_card(self, parent: tk.Misc, column: int, label: str, value: str):
        """One metric readout, from the shared kit.

        This was a hand-rolled `ttk.Frame` pretending to be a `StatTile` --
        same idea, different padding, different corner radius, no accent rail.
        `.value` is a `tk.Label`, so the `cget("text")` / `configure(text=...)`
        the window already does still works.
        """
        tile = StatTile(parent, label, value, parent_bg=T.SURFACE)
        tile.grid(row=0, column=column, sticky="ew",
                  padx=(0 if column == 0 else T.SPACE_SM, 0))
        return tile, tile.value

    def _build_textbox(self, parent: tk.Misc, row: int, column: int, outer_pad: int = 12) -> tk.Text:
        wrapper = ttk.Frame(parent, style="App.TFrame")
        wrapper.grid(row=row, column=column, sticky="nsew", padx=outer_pad, pady=(0, 8))
        wrapper.columnconfigure(0, weight=1)
        wrapper.rowconfigure(0, weight=1)

        text = tk.Text(
            wrapper,
            wrap="word",
            undo=True,
            height=12,
            bg=self.colors["entry_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            relief="flat",
            highlightthickness=1,
            highlightbackground=self.colors["border"],
            highlightcolor=self.colors["border"],
            padx=10,
            pady=8,
            font=("Consolas", 10),
        )
        text.grid(row=0, column=0, sticky="nsew")
        y_scroll = ttk.Scrollbar(wrapper, orient="vertical", command=text.yview)
        y_scroll.grid(row=0, column=1, sticky="ns")
        text.configure(yscrollcommand=y_scroll.set)
        return text

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select file to upload",
            parent=self,
        )
        if path:
            self.upload_file_var.set(path)

    def _load_preset(self) -> None:
        preset = self.PRESETS.get(self.preset_var.get())
        if not preset:
            return

        self.method_var.set(preset.get("method", "GET"))
        self.url_var.set(preset.get("url", ""))
        self.verify_ssl_var.set(bool(preset.get("verify_ssl", True)))
        self.timeout_var.set(int(preset.get("timeout", 60)))
        self.upload_file_var.set(preset.get("upload_file", ""))
        self.file_field_var.set(preset.get("file_field", "file"))

        self._set_text(self.headers_text, self._pretty_json_or_string(preset.get("headers", "")))
        self._set_text(self.body_text, self._pretty_json_or_string(preset.get("body", "")))

        self.preset_notes.configure(state="normal")
        self._set_text(self.preset_notes, str(preset.get("notes", "")))
        self.preset_notes.configure(state="disabled")
        self.preset_notes.configure(cursor="arrow")
    
    def _sync_httpbin_preset_from_method(self) -> None:
        method = self.method_var.get().strip().upper()
        current_url = self.url_var.get().strip()

        if "httpbin.org" not in current_url:
            return

        preset_map = {
            "GET": "HTTPBin GET Test",
            "POST": "HTTPBin POST JSON",
            "PUT": "HTTPBin PUT Test",
            "PATCH": "HTTPBin PATCH Test",
            "DELETE": "HTTPBin DELETE Test",
            "HEAD": "HTTPBin HEAD Test",
            "OPTIONS": "HTTPBin OPTIONS Test",
        }

        preset_name = preset_map.get(method)
        if preset_name and preset_name in self.PRESETS:
            self.preset_var.set(preset_name)

    def _on_method_changed(self, event=None) -> None:
        method = self.method_var.get().strip().upper()
        current_url = self.url_var.get().strip()

        if "httpbin.org" not in current_url:
            return

        preset_map = {
            "GET": "HTTPBin GET Test",
            "POST": "HTTPBin POST JSON",
            "PUT": "HTTPBin PUT Test",
            "PATCH": "HTTPBin PATCH Test",
            "DELETE": "HTTPBin DELETE Test",
            "HEAD": "HTTPBin HEAD Test",
            "OPTIONS": "HTTPBin OPTIONS Test",
        }

        preset_name = preset_map.get(method)
        if preset_name and preset_name in self.PRESETS:
            self.preset_var.set(preset_name)
            self._load_preset()

    def _set_text(self, widget: tk.Text, value: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)

    def _get_text(self, widget: tk.Text) -> str:
        return widget.get("1.0", "end").strip()

    def _pretty_json_or_string(self, value: Any) -> str:
        if isinstance(value, (dict, list)):
            return json.dumps(value, indent=2)
        return "" if value is None else str(value)

    def _safe_parse_json(self, text: str, field_name: str) -> Any:
        text = text.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{field_name} is not valid JSON.\n{exc}") from exc

    def _normalize_headers(self, raw: Any) -> dict[str, str]:
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise ValueError("Headers JSON must be an object/dictionary.")
        return {str(k): "" if v is None else str(v) for k, v in raw.items()}

    def _format_bytes(self, size: int | None) -> str:
        if size is None:
            return "—"
        units = ["B", "KB", "MB", "GB"]
        value = float(size)
        for unit in units:
            if value < 1024 or unit == units[-1]:
                return f"{int(value)} {unit}" if unit == "B" else f"{value:.2f} {unit}"
            value /= 1024
        return f"{size} B"
        
    def _analyze_response(
        self,
        *,
        method: str,
        url: str,
        status: str,
        content_type: str,
        headers: str,
        body: str,
        raw: str,
        elapsed: str,
        size: str,
    ) -> str:
        """Render what `api_response_analysis` decided.

        **This method used to be the analysis.** It searched one lowercased
        blob per source for a list of words, and `set-cookie` was on the
        sensitive-value list -- so every endpoint that sets a cookie, which is
        every login endpoint an analyst reaches for this tool to test, reported
        the only High finding it had. `debug` and `line ` were on the
        verbose-error list, so `{"debug": false}` read as leaked internals.

        `headers` is the response's, and `raw` is kept in the signature because
        the window still passes it; the engine reads the body for values and the
        headers for decisions the server made, which is the distinction that
        makes any of these findings mean something.
        """
        result = analyze_response(
            method=method,
            url=url,
            status=status,
            response_headers=headers,
            body=body or raw,
        )
        # `api_report.window_analysis_text`: a request that never completed
        # says so, where it used to read "No response findings generated".
        return window_analysis_text(
            result, method=method, url=url, status=status, elapsed=elapsed,
            content_type=content_type, size=size, error=body or raw)

    def _refresh_response_analysis(self) -> None:
        method = self.method_var.get().strip()
        url = self.url_var.get().strip()
        status = self.status_value.cget("text")
        elapsed = self.time_value.cget("text")
        content_type = self.type_value.cget("text")
        size = self.size_value.cget("text")
        headers = self._get_text(self.response_headers_text)
        body = self._get_text(self.response_body_text)
        raw = self._get_text(self.response_raw_text)

        verdict_value = getattr(self, "verdict_value", None)
        if status in NOT_SENT:
            # Nothing sent yet, or on its way: not "no response received".
            self._set_text(self.response_analysis_text,
                           "Sending..." if status == "Sending..." else "No request has been sent yet.")
            if verdict_value is not None:
                verdict_value.configure(text="—")
            self.last_result = None
            return

        result = analyze_response(method=method, url=url, status=status,
                                  response_headers=headers, body=body or raw)
        verdict = band_for_page(result, status)
        self.last_result = result
        self._set_text(self.response_analysis_text, window_analysis_text(
            result, method=method, url=url, status=status, elapsed=elapsed,
            content_type=content_type, size=size, error=body or raw, verdict=verdict))
        if verdict_value is not None:
            verdict_value.configure(text=verdict["verdict"])
            try:
                fg, _bg = T.status_colors(verdict["severity"])
                verdict_value.configure(fg=fg)
            except Exception:
                pass

    def _escape_html(self, value: str) -> str:
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
        
    def _redact_secrets(self, value: Any) -> str:
        """Thin delegation. The rules are
        `static_triage_engine.api_redaction`, where they can be tested --
        which matters more here than anywhere else in this workbench, because
        this is the only screen that routinely holds live credentials."""
        return redact(value)


    def _get_active_case_dir(self) -> Path:
        r"""
        Resolve the current RingForge case folder from the parent app context.

        Expected structure:
            cases\<case_name>\api_analysis\
                requests\<time>_<METHOD>_<path>.json   (one per request)
                manual_api_latest.json / .html          (Save HTML Report)

        **After the API's host, unless a case name was typed** (agreed 1 Dec),
        by `api_case.api_case_name`, the rule the spec and the extension use.
        The main window's case field follows the loaded sample, so a test went
        into the sample's case; and `case_dir_detected` -- whatever case
        another window last touched -- was checked first and overrode even a
        typed name. It is not consulted now.
        """
        case_root = app_root() / "cases"
        case_field = sample = ""

        app = getattr(self, "master", None)
        if app is not None:
            for attr, setter in (("case_root_var", "root"), ("case_var", "case"), ("sample_var", "sample")):
                var = getattr(app, attr, None)
                if var is None:
                    continue
                try:
                    value = var.get().strip()
                except Exception:
                    continue
                if setter == "root" and value:
                    case_root = Path(value)
                elif setter == "case":
                    case_field = value
                elif setter == "sample":
                    sample = value

        name = api_case_name(case_field, sample, self.url_var.get())
        safe = "".join(c if c.isalnum() or c in ("-", "_", ".", " ") else "_" for c in name).strip("._ ")
        return case_root / (safe or "api_case")
        
    def _refresh_active_case_display(self) -> None:
        try:
            self.active_case_var.set(str(self._get_active_case_dir()))
        except Exception:
            self.active_case_var.set("-")
            
    def open_case_api_folder(self) -> None:
        try:
            # Looking is not writing: this made the folder it then opened,
            # empty, before anything had been saved.
            case_api_dir = self._get_active_case_dir() / "api_analysis"
            if not case_api_dir.exists():
                messagebox.showinfo(
                    "Open Case API Folder",
                    f"Nothing has been saved to this case yet:\n{case_api_dir}",
                    parent=self,
                )
                return

            if hasattr(webbrowser, "open"):
                webbrowser.open(case_api_dir.resolve().as_uri())
            else:
                messagebox.showinfo(
                    "Open Case API Folder",
                    f"Case API folder:\n{case_api_dir}",
                    parent=self,
                )
        except Exception as e:
            messagebox.showerror(
                "Open Case API Folder",
                f"Could not open case API folder:\n{e}",
                parent=self,
            )
        
    def _save_latest_case_api_report(
        self,
        *,
        html_text: str,
        request_headers: str,
        request_body: str,
        response_headers: str,
        response_body: str,
        raw_output: str,
        analysis: str,
        redaction_status: str,
        output_html_path: Path,
        findings: list | None = None,
        counts: dict | None = None,
        verdict: dict | None = None,
    ) -> None:
        """`manual_api_latest.json`. Since 1 Dec it carries the engine's
        `findings`, `counts` and `verdict` (with its `categories`) beside the
        text, which is what a case verdict would need to band the test."""
        case_dir = self._get_active_case_dir()
        api_dir = case_dir / "api_analysis"
        api_dir.mkdir(parents=True, exist_ok=True)

        latest_html = api_dir / "manual_api_latest.html"
        latest_json = api_dir / "manual_api_latest.json"

        latest_html.write_text(html_text, encoding="utf-8", errors="replace")

        data = {
            "module": "manual_api_tester",
            "tool": "RingForge Manual API Tester",
            "saved_at": datetime.now().isoformat(timespec="seconds"),
            "redaction": redaction_status,
            "html_report": str(latest_html),
            "user_saved_html_report": str(output_html_path),
            "request": {
                "method": self.method_var.get().strip(),
                "url": self.url_var.get().strip(),
                "verify_ssl": bool(self.verify_ssl_var.get()),
                "timeout_seconds": int(self.timeout_var.get() or 0),
                "headers": request_headers,
                "body": request_body,
                "upload_file": self.upload_file_var.get().strip(),
                "file_field": self.file_field_var.get().strip(),
            },
            "response": {
                "status": self.status_value.cget("text"),
                "elapsed": self.time_value.cget("text"),
                "content_type": self.type_value.cget("text"),
                "size": self.size_value.cget("text"),
                "headers": response_headers,
                "body": response_body,
                "raw": raw_output,
            },
            "analysis": analysis,
            "findings": list(findings or []),
            "counts": dict(counts or {}),
            "verdict": dict(verdict or {}),
        }

        latest_json.write_text(
            json.dumps(data, indent=2, ensure_ascii=False),
            encoding="utf-8",
            errors="replace",
        )

    def clear_form(self) -> None:
        self.preset_var.set("HTTPBin GET Test")
        self.method_var.set("GET")
        self.url_var.set("")
        self.upload_file_var.set("")
        self.file_field_var.set("file")
        self.verify_ssl_var.set(True)
        self.timeout_var.set(60)

        self._set_text(self.headers_text, "")
        self._set_text(self.body_text, "")
        self._set_text(self.response_body_text, "")
        self._set_text(self.response_headers_text, "")
        self._set_text(self.response_raw_text, "")

        self.preset_notes.configure(state="normal")
        self._set_text(self.preset_notes, "")
        self.preset_notes.configure(state="disabled")

        self._update_response_ui("Waiting", "—", "—", "—", "", "", "", False)
        
    def pretty_json_response(self) -> None:
        body = self._get_text(self.response_body_text).strip()
        raw = self._get_text(self.response_raw_text).strip()

        if not body and not raw:
            messagebox.showinfo(
                "Pretty JSON",
                "There is no response body to format.",
                parent=self,
            )
            return

        try:
            # Prefer formatting the Body tab.
            if body:
                parsed = json.loads(body)
                pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
                self._set_text(self.response_body_text, pretty)

                # Also update Raw if it has an HTTP/header section followed by JSON body.
                if "\n\n" in raw:
                    head, raw_body = raw.split("\n\n", 1)
                    try:
                        json.loads(raw_body.strip())
                        self._set_text(self.response_raw_text, f"{head}\n\n{pretty}")
                    except Exception:
                        pass

                self.response_notebook.select(self.body_tab)
                self._refresh_response_analysis()

                messagebox.showinfo(
                    "Pretty JSON",
                    "Response body formatted as pretty JSON.",
                    parent=self,
                )
                return

            # Fallback: try formatting JSON from the Raw tab only.
            if "\n\n" in raw:
                head, raw_body = raw.split("\n\n", 1)
                parsed = json.loads(raw_body.strip())
                pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
                self._set_text(self.response_raw_text, f"{head}\n\n{pretty}")
                self.response_notebook.select(self.raw_tab)

                messagebox.showinfo(
                    "Pretty JSON",
                    "Raw response JSON body formatted.",
                    parent=self,
                )
                return

            parsed = json.loads(raw)
            pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
            self._set_text(self.response_raw_text, pretty)
            self.response_notebook.select(self.raw_tab)

            messagebox.showinfo(
                "Pretty JSON",
                "Raw response formatted as pretty JSON.",
                parent=self,
            )

        except Exception as exc:
            messagebox.showwarning(
                "Pretty JSON",
                f"Response body is not valid JSON:\n{exc}",
                parent=self,
            )

    def copy_response(self) -> None:
        current_tab = self.response_notebook.select()
        widget = {
            str(self.analysis_tab): self.response_analysis_text,
            str(self.body_tab): self.response_body_text,
            str(self.headers_tab): self.response_headers_text,
            str(self.raw_tab): self.response_raw_text,
        }.get(current_tab, self.response_body_text)

        text = self._get_text(widget)
        if not text:
            messagebox.showinfo(
                "Copy Response",
                "There is no response content to copy.",
                parent=self,
            )
            return
        self.clipboard_clear()
        self.clipboard_append(text)

    def send_request(self) -> None:
        if requests is None:
            messagebox.showerror(
                "Missing Dependency",
                "The 'requests' package is not installed in this environment.",
                parent=self,
            )
            return
        if self._request_thread and self._request_thread.is_alive():
            messagebox.showinfo(
                "Request In Progress",
                "A request is already running.",
                parent=self,
            )
            return

        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning(
                "Missing URL",
                "Please enter a URL.",
                parent=self,
            )
            return

        try:
            self._normalize_headers(self._safe_parse_json(self._get_text(self.headers_text), "Headers"))
        except ValueError as exc:
            messagebox.showerror(
                "Invalid Input",
                str(exc),
                parent=self,
            )
            return

        self._update_response_ui("Sending...", "—", "—", "—", "", "", "", False)
        self._request_thread = threading.Thread(target=self._request_worker, daemon=True)
        self._request_thread.start()

    def _request_worker(self) -> None:
        file_handle = None
        try:
            method = self.method_var.get().strip().upper()
            url = self.url_var.get().strip()
            timeout = int(self.timeout_var.get() or 60)
            verify_ssl = bool(self.verify_ssl_var.get())

            headers = self._normalize_headers(self._safe_parse_json(self._get_text(self.headers_text), "Headers"))
            body_text = self._get_text(self.body_text)

            json_payload = None
            data_payload = None
            files_payload = None

            if self.upload_file_var.get().strip():
                upload_path = self.upload_file_var.get().strip()
                field_name = self.file_field_var.get().strip() or "file"
                file_handle = open(upload_path, "rb")
                files_payload = {field_name: file_handle}

                if body_text.strip():
                    stripped = body_text.strip()
                    if stripped.startswith("{") or stripped.startswith("["):
                        parsed = self._safe_parse_json(body_text, "Body")
                        data_payload = {str(k): "" if v is None else str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else body_text
                    else:
                        data_payload = body_text
            elif body_text.strip():
                content_type = str(headers.get("Content-Type", "")).lower()
                if "application/json" in content_type:
                    json_payload = self._safe_parse_json(body_text, "Body")
                else:
                    stripped = body_text.strip()
                    if stripped.startswith("{") or stripped.startswith("["):
                        try:
                            json_payload = self._safe_parse_json(body_text, "Body")
                        except ValueError:
                            data_payload = body_text
                    else:
                        data_payload = body_text

            started = time.perf_counter()
            response = requests.request(
                method=method,
                url=url,
                headers=headers,
                json=json_payload if files_payload is None else None,
                data=data_payload,
                files=files_payload,
                timeout=timeout,
                verify=verify_ssl,
            )
            elapsed = time.perf_counter() - started

            response_headers = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
            response_body = "" if method == "HEAD" else response.text
            raw_response = f"HTTP {response.status_code} {response.reason}\n{response_headers}\n\n{response_body}"
            content_type = response.headers.get("Content-Type", "")
            size_text = self._format_bytes(len(response.content) if response.content is not None else 0)

            self.after(0, lambda: self._apply_response_success(
                response.status_code,
                elapsed,
                content_type,
                size_text,
                response_body,
                response_headers,
                raw_response,
            ))
        except Exception as exc:
            self.after(0, lambda: self._apply_response_error(str(exc)))
        finally:
            if file_handle is not None:
                try:
                    file_handle.close()
                except Exception:
                    pass

    def _apply_response_success(self, status_code: int, elapsed: float, content_type: str, size_text: str, body_text: str, headers_text: str, raw_text: str) -> None:
        self._update_response_ui(
            status=str(status_code),
            elapsed=f"{elapsed:.2f}s",
            content_type=content_type or "—",
            size=size_text,
            body=body_text,
            headers=headers_text,
            raw=raw_text,
            ok=True,
        )
        self._record_request_in_case()

    def _apply_response_error(self, message: str) -> None:
        self._update_response_ui(
            status="Error",
            elapsed="—",
            content_type="—",
            size="—",
            body=message,
            headers="",
            raw=message,
            ok=False,
        )
        self._record_request_in_case()

    def _record_request_in_case(self) -> None:
        """Every completed request into the case, redacted (agreed 1 Dec).

        The case was written only by Save HTML Report, so a test that was sent
        and read but never exported left nothing in it. A request that got no
        response is recorded too: it is a test that happened, and it bands
        "Insufficient Coverage" rather than vanishing.
        """
        status = self.status_value.cget("text")
        result = getattr(self, "last_result", None)
        if status in NOT_SENT or result is None:
            return
        try:
            record = request_record(
                method=self.method_var.get().strip().upper(),
                url=self.url_var.get().strip(),
                status=status,
                elapsed=self.time_value.cget("text"),
                content_type=self.type_value.cget("text"),
                size=self.size_value.cget("text"),
                request_headers=self._get_text(self.headers_text),
                request_body=self._get_text(self.body_text),
                response_headers=self._get_text(self.response_headers_text),
                response_body=self._get_text(self.response_body_text),
                result=result,
            )
            case_dir = self._get_active_case_dir()
            self.last_case_record = write_request_record(case_dir, record)
            self._refresh_active_case_display()
            # The case verdict, saved as the Static and Dynamic windows save
            # theirs (agreed 2 Dec): the launcher listed every API case as
            # "not combined yet" until it was opened in the Unified Report.
            self.case_verdict_var.set(save_case_verdict(case_dir))
        except Exception as e:
            self.last_case_record = None
            self.case_verdict_var.set("")
            current = self._get_text(self.response_analysis_text)
            self._set_text(self.response_analysis_text,
                           f"{current}\n\nCould not write this request to the case: {e}")

    def _update_response_ui(self, status: str, elapsed: str, content_type: str, size: str, body: str, headers: str, raw: str, ok: bool) -> None:
        self.status_value.configure(text=status)
        self.time_value.configure(text=elapsed)
        self.type_value.configure(text=content_type)
        self.size_value.configure(text=size)
        self._set_text(self.response_body_text, body)
        self._set_text(self.response_headers_text, headers)
        self._set_text(self.response_raw_text, raw)
        self.response_notebook.select(self.body_tab)
        try:
            self._refresh_response_analysis()
        except Exception as e:
            self._set_text(self.response_analysis_text, f"Analysis unavailable: {type(e).__name__}: {e}")

    def save_html_report(self) -> None:
        method = self.method_var.get().strip()
        url = self.url_var.get().strip()
        status = self.status_value.cget("text")
        elapsed = self.time_value.cget("text")
        content_type = self.type_value.cget("text")
        size = self.size_value.cget("text")
        redaction_status = "Enabled" if self.redact_report_var.get() else "Disabled / Full Evidence"

        request_headers = self._get_text(self.headers_text)
        request_body = self._get_text(self.body_text)

        headers = self._get_text(self.response_headers_text)
        body = self._get_text(self.response_body_text)
        raw = self._get_text(self.response_raw_text)
        analysis = self._get_text(self.response_analysis_text)

        # **Asked before anything is redacted, and before anything is
        # analysed** -- but after the "is there anything to save" check below
        # used to run, so an analyst could approve an unredacted export and
        # then be told there was no response.
        if not body and not raw:
            messagebox.showinfo(
                "Save HTML Report",
                "There is no response to save yet.",
                parent=self,
            )
            return

        # **The analysis runs on the response as it came back.** It used to run
        # on the redacted copy, because redaction overwrote these variables
        # first -- so ticking the redact box changed the findings. A cookie
        # with HttpOnly, Secure and SameSite became `Set-Cookie: [REDACTED]`
        # and was reported Medium for missing all three; a leaked
        # `access_token` in the body became `[REDACTED]` and its High finding
        # disappeared. Redaction is a presentation step and runs after this.
        try:
            analysis_result = analyze_response(
                method=method,
                url=url,
                status=status,
                response_headers=headers,
                body=body or raw,
            )
        except Exception:
            # A report that renders without findings is worth more than no
            # report. The section says "no findings" is a statement about the
            # checks that ran, so an empty result cannot read as a clearance.
            analysis_result = {"findings": [], "counts": {}}

        # The model's band and categories, from the same unredacted analysis,
        # for the case record: it used to hold the analysis only as text.
        verdict_block = api_verdict(analysis_result)

        redaction_count: int | None = None
        if self.redact_report_var.get():
            fields, redaction_count = redact_fields({
                "request_headers": request_headers,
                "request_body": request_body,
                "headers": headers,
                "body": body,
                "raw": raw,
                "analysis": analysis,
            })
            request_headers = fields["request_headers"]
            request_body = fields["request_body"]
            headers = fields["headers"]
            body = fields["body"]
            raw = fields["raw"]
            analysis = fields["analysis"]
            analysis_result = dict(analysis_result)
            analysis_result["findings"] = redact_findings(
                analysis_result.get("findings"))
            verdict_block = dict(verdict_block, categories=[
                dict(c, detail=redact(c.get("detail", "")), reason=redact(c.get("reason", "")))
                for c in verdict_block["categories"]])
        else:
            proceed = messagebox.askyesno(
                "Save Unredacted Report",
                "This report may contain API keys, tokens, cookies, IP addresses, or other sensitive values.\n\nSave unredacted report anyway?",
                parent=self,
            )
            if not proceed:
                return

        path = filedialog.asksaveasfilename(
            title="Save HTML Report",
            defaultextension=".html",
            initialfile=f"api_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")],
            parent=self,
        )
        if not path:
            return

        # The structured result, not the rendered text. The report used to
        # embed `_analyze_response`'s plain-text block in a <pre>, which threw
        # away the severities that `analyze_response` had already worked out --
        # so the one module whose purpose is scoring a response was the only
        # one that could not show a severity.
        html = build_api_report(
            method=method,
            url=url,
            status=status,
            elapsed=elapsed,
            content_type=content_type,
            size=size,
            request_headers=request_headers,
            request_body=request_body,
            response_headers=headers,
            response_body=body,
            response_raw=raw,
            analysis=analysis_result,
            redacted=bool(self.redact_report_var.get()),
            redactions=redaction_count,
        )
        out_path = Path(path)
        out_path.write_text(html, encoding="utf-8", errors="replace")
        self.latest_report_path = out_path

        try:
            self._save_latest_case_api_report(
                html_text=html,
                request_headers=request_headers,
                request_body=request_body,
                response_headers=headers,
                response_body=body,
                raw_output=raw,
                analysis=analysis,
                redaction_status=redaction_status,
                output_html_path=out_path,
                findings=analysis_result.get("findings") or [],
                counts=analysis_result.get("counts") or {},
                verdict=verdict_block,
            )
        except Exception as e:
            messagebox.showwarning(
                "Save Case API Report",
                f"HTML report was saved, but the latest case API report could not be written:\n{e}",
                parent=self,
            )

        self._refresh_active_case_display()
        case_api_dir = self._get_active_case_dir() / "api_analysis"

        messagebox.showinfo(
            "Save HTML Report",
            f"Saved export report to:\n{out_path}\n\n"
            f"Updated latest case API artifacts under:\n{case_api_dir}\n\n"
            f"Case files:\n"
            f"- manual_api_latest.html\n"
            f"- manual_api_latest.json",
            parent=self,
        )

    def open_html_report(self) -> None:
        if self.latest_report_path and self.latest_report_path.exists():
            webbrowser.open(self.latest_report_path.resolve().as_uri())
            return
        messagebox.showinfo(
            "Open HTML Report",
            "No saved HTML report is available yet.",
            parent=self,
        )

ApiWindow = APIAnalysisWindow

if __name__ == "__main__":
    root = tk.Tk()
    root.withdraw()
    window = APIAnalysisWindow(root)
    window.mainloop()
