"""Two pieces of the GUI that cut their own content off.

Both were found taking the README screenshots (27 Nov), and neither shows at
the size a developer usually runs the window, which is why they lasted:

* **The metric tiles cut a long value off at the edge.** The Static window's
  verdict tile read "Elevated Atte" and its confidence tile "Moderate co" at
  any width short of a maximised window, because a `tk.Label` neither shrinks
  nor wraps. A tile now steps its font down and wraps only as a last resort.
* **The Spec window's three result boxes showed one clipped line each.** They
  asked for 11-12 lines apiece, a column the default 1080-high window cannot
  hold, so grid squeezed every one of them to a sliver with no scrollbar. They
  are now tabs of one scrolling "Findings" card.

These build real widgets and measure them, because what broke was layout, and
layout is only visible after Tk has done it.
"""

import shutil
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import font as tkfont

from gui import theme as T
from gui.components import StatTile

REPO = Path(__file__).resolve().parents[2]
PETSTORE = REPO / "test_specs" / "petstore3_openapi.json"


#: A Tk start-up that could not read its own library, which is transient. On
#: 4 Dec, under pytest on the bench host, about one `tk.Tk()` in a dozen
#: failed with `couldn't read file ".../tk8.6/ttk/utils.tcl": no such file or
#: directory` -- a file that is there -- and the test skipped as "Tk is not
#: available", losing its coverage silently in three or four runs of six. Outside
#: pytest, 120 start-ups never failed; the mechanism is not pinned down. The
#: same failure shows as `invalid command name "tcl_findLibrary"` when it is
#: init.tcl's own helpers that did not load.
_TRANSIENT_TK = ("couldn't read file", "Can't find a usable", "tcl_findLibrary")


def _start_tk(test: unittest.TestCase, make):
    """`make()` -- a `tk.Tk` or a window built on one -- retried when Tk could
    not read its library, skipped when there is no display at all."""
    for attempt in range(5):
        try:
            return make()
        except tk.TclError as error:
            if attempt == 4 or not any(mark in str(error) for mark in _TRANSIENT_TK):
                test.skipTest(f"Tk is not available: {error}")


def _root_or_skip(test: unittest.TestCase) -> tk.Tk:
    root = _start_tk(test, tk.Tk)
    root.withdraw()
    test.addCleanup(root.destroy)
    return root


def _tile_in_box(root: tk.Tk, width: int, **tile_kwargs) -> StatTile:
    """A tile given exactly `width` pixels, as a uniform grid column gives it."""
    box = tk.Frame(root, width=width, height=300)
    box.pack_propagate(False)
    box.pack()
    tile = StatTile(box, "Verdict", **tile_kwargs)
    tile.pack(fill="x")
    root.deiconify()
    root.update()
    root.update()
    return tile


def _size(tile: StatTile) -> int:
    return tkfont.Font(font=tile.value.cget("font")).actual("size")


def _lines(tile: StatTile) -> int:
    linespace = tkfont.Font(font=tile.value.cget("font")).metrics("linespace")
    return round(tile.value.winfo_reqheight() / linespace)


class TheMetricTile(unittest.TestCase):
    def setUp(self) -> None:
        self.root = _root_or_skip(self)
        self.full = T.f_metric()[1]

    def test_a_value_that_fits_keeps_the_full_size(self) -> None:
        tile = _tile_in_box(self.root, 400, value="41")
        self.assertEqual(_size(tile), self.full)
        self.assertEqual(_lines(tile), 1)

    def test_a_long_value_shrinks_to_fit_on_one_line(self) -> None:
        text = "Elevated Attention"
        # The control: at full size this value is wider than the tile, which
        # is the case that used to be cut off.
        full_width = tkfont.Font(root=self.root, family=T.f_metric()[0], size=self.full,
                                 weight="bold").measure(text)
        width = 240
        self.assertGreater(full_width, width)

        tile = _tile_in_box(self.root, width, value=text)
        self.assertLess(_size(tile), self.full)
        self.assertGreaterEqual(_size(tile), StatTile.MIN_FIT_SIZE)
        self.assertEqual(_lines(tile), 1)
        self.assertLessEqual(tile.value.winfo_reqwidth(), tile.body.winfo_width())

    def test_a_value_too_long_even_at_the_floor_wraps_rather_than_clips(self) -> None:
        tile = _tile_in_box(self.root, 130, value="Moderate confidence")
        self.assertEqual(_size(tile), StatTile.MIN_FIT_SIZE)
        self.assertGreaterEqual(_lines(tile), 2)
        self.assertLessEqual(tile.value.winfo_reqwidth(), tile.body.winfo_width())

    def test_a_new_value_through_the_variable_is_refitted(self) -> None:
        var = tk.StringVar(self.root, value="41")
        tile = _tile_in_box(self.root, 240, textvariable=var)
        self.assertEqual(_size(tile), self.full)

        var.set("Elevated Attention")
        self.root.update()
        self.assertLess(_size(tile), self.full)
        self.assertEqual(_lines(tile), 1)

    def test_fit_false_keeps_the_callers_font_and_only_wraps(self) -> None:
        tile = _tile_in_box(self.root, 200, value=r"G:\cases\515d1070878b\unified_report\unified_report.html",
                            fit=False)
        tile.value.configure(font=T.f_body())  # what the Unified Report does
        self.root.update()
        self.assertEqual(_size(tile), T.f_body()[1])
        self.assertGreaterEqual(_lines(tile), 2)


class TheSpecWindowResults(unittest.TestCase):
    @unittest.skipUnless(PETSTORE.exists(), "the sample spec is not present")
    def test_each_result_box_shows_several_lines_at_the_default_size(self) -> None:
        root = _root_or_skip(self)
        cases = Path(tempfile.mkdtemp(prefix="ringforge-spec-layout-"))
        self.addCleanup(shutil.rmtree, cases, True)
        root.case_root_var = tk.StringVar(root, value=str(cases))
        root.case_var = tk.StringVar(root, value="")
        root.sample_var = tk.StringVar(root, value="")
        root.case_dir_detected = None

        from gui.spec_window import SpecAnalysisWindow

        root.deiconify()  # the window is transient to it, so it is hidden with it
        win = SpecAnalysisWindow(root)
        self.addCleanup(win.destroy)
        win.spec_path_var.set(str(PETSTORE))
        win._parse_spec()
        win.update()
        win.update()

        self.assertFalse(win.getting_started_card.winfo_ismapped())
        for index, name in enumerate(("notes_text", "top_risky_text", "recommended_tests_text")):
            win.findings_notebook.select(index)
            win.update()
            box = getattr(win, name)
            linespace = tkfont.Font(font=box.cget("font")).metrics("linespace")
            with self.subTest(box=name):
                # Not squeezed below what it asks for. The three separate
                # boxes each asked for 11-12 lines and got one. A fixed line
                # count would depend on the screen: Windows clips the 1080-high
                # default to a smaller one (a CI runner gave 7 lines; 25 here).
                self.assertGreaterEqual(box.winfo_height(), box.winfo_reqheight())
                self.assertGreaterEqual(box.winfo_height() // linespace, SpecAnalysisWindow.FINDINGS_LINES)
                self.assertTrue(box.get("1.0", "end").strip())

        # At the window's own minimum size, which the CI runner's screen holds
        # it to: the box got 83 px of 108 there before the page scrolled (2 Dec).
        width, height = win.minsize()
        win.geometry(f"{width}x{height}+0+0")
        for _ in range(4):
            win.update()
        for index, name in enumerate(("notes_text", "top_risky_text", "recommended_tests_text")):
            win.findings_notebook.select(index)
            win.update()
            box = getattr(win, name)
            with self.subTest(box=name, size="minimum"):
                self.assertGreaterEqual(box.winfo_height(), box.winfo_reqheight())


class ThePagesScrollInsteadOfSqueezing(unittest.TestCase):
    """Two windows that cut their content off at their minimum size (1 Dec).

    The Static window (1240x940) gave Console and Results 117 px, which hid
    every Results tile's value and the VirusTotal panel. The launcher
    (1180x820) gave its saved-cases table 1 px. Both pages scroll now
    (`components.ScrollPage`), and keep a floor.
    """

    def _at_minimum(self, win) -> None:
        win.state("normal")
        width, height = win.minsize()
        win.geometry(f"{width}x{height}+0+0")
        for _ in range(6):
            win.update()

    def test_the_static_windows_results_show_their_values(self) -> None:
        from gui.main_app import App
        app = _start_tk(self, App)
        self.addCleanup(app.destroy)
        app.score_var.set("1")
        app.verdict_var.set("No Indicators Found")
        app.confidence_var.set("Moderate confidence")
        self._at_minimum(app)

        for name in ("score_tile", "verdict_tile", "confidence_tile"):
            tile = getattr(app, name)
            with self.subTest(tile=name):
                self.assertGreaterEqual(tile.winfo_height(), tile.winfo_reqheight())
        self.assertTrue(app.page.overflows())
        self.assertTrue(app.page.vbar.winfo_ismapped())

    def test_the_launchers_table_is_there(self) -> None:
        from unittest import mock

        import gui.startup_app as S

        cases = Path(tempfile.mkdtemp(prefix="ringforge-launcher-layout-"))
        self.addCleanup(shutil.rmtree, cases, True)
        with mock.patch.object(S.StartupApp, "_show_splash", lambda self: None):
            app = _start_tk(self, S.StartupApp)
        self.addCleanup(app.destroy)
        app.case_root_var.set(str(cases))
        app._show_launcher()
        self._at_minimum(app)

        self.assertGreaterEqual(app.launcher_frame.test_tree.winfo_height(), 200)
        self.assertTrue(app.launcher_page.overflows())

    def test_content_built_into_a_window_already_at_its_size(self) -> None:
        # The CI runner's case (2 Dec): its screen holds the window at one
        # size, so no resize follows the content, and the page kept the height
        # it had before the launcher was built -- the table got 1 px.
        from unittest import mock

        import gui.startup_app as S

        cases = Path(tempfile.mkdtemp(prefix="ringforge-launcher-layout-"))
        self.addCleanup(shutil.rmtree, cases, True)
        with mock.patch.object(S.StartupApp, "_show_splash", lambda self: None):
            app = _start_tk(self, S.StartupApp)
        self.addCleanup(app.destroy)
        app.case_root_var.set(str(cases))
        self._at_minimum(app)
        app._show_launcher()
        for _ in range(6):
            app.update()

        self.assertGreaterEqual(app.launcher_frame.test_tree.winfo_height(), 200)
        self.assertTrue(app.launcher_page.overflows())

    def test_the_dynamic_windows_cards_keep_their_height(self) -> None:
        # At its minimum size (1120x720 on the bench) Output and Findings
        # Summary got 1 px each and the cards under the settings ran past the
        # window's bottom edge (2 Dec). Opened as the launcher's card opens it.
        from unittest import mock

        import gui.startup_app as S
        from gui.components import Card

        cases = Path(tempfile.mkdtemp(prefix="ringforge-dynamic-layout-"))
        self.addCleanup(shutil.rmtree, cases, True)
        with mock.patch.object(S.StartupApp, "_show_splash", lambda self: None):
            app = _start_tk(self, S.StartupApp)
        self.addCleanup(app.destroy)
        app.case_root_var.set(str(cases))
        app._show_launcher()
        app.open_dynamic_analysis()
        win = app.dynamic_window
        self._at_minimum(win)

        def cards(widget):
            for child in widget.winfo_children():
                if isinstance(child, Card):
                    yield child
                yield from cards(child)

        found = list(cards(win))
        self.assertGreaterEqual(len(found), 8)
        for card in found:
            with self.subTest(card=str(card)):
                self.assertGreaterEqual(card.winfo_height(), card.winfo_reqheight())
        self.assertTrue(win.page.overflows())

    def test_a_short_page_still_fills_the_window(self) -> None:
        from gui.components import ScrollPage

        root = _root_or_skip(self)
        root.deiconify()
        root.geometry("600x900+0+0")
        page = ScrollPage(root)
        page.pack(fill="both", expand=True)
        page.inner.rowconfigure(0, weight=1)
        page.inner.columnconfigure(0, weight=1)
        body = tk.Frame(page.inner, height=100)
        body.grid(row=0, column=0, sticky="nsew")
        for _ in range(6):
            root.update()

        self.assertFalse(page.overflows())
        self.assertFalse(page.vbar.winfo_ismapped())
        self.assertEqual(page.inner.winfo_height(), page.canvas.winfo_height())
        self.assertGreater(body.winfo_height(), 100)


class TheLaunchersVerdictColumn(unittest.TestCase):
    """Every verdict the model can give fits the column (2 Dec).

    Seen in the frozen build: "No Findings, Coverage Incomplete" -- what every
    file reads on a fresh install -- showed as "No Findings, Coverage Inco".
    """

    def test_the_longest_verdict_fits(self) -> None:
        import re

        from gui.launcher import TEST_COLUMNS
        from verdict.model import DOMAIN_VERDICTS
        from verdict.saved_cases import NOT_COMBINED

        root = _root_or_skip(self)
        model = (REPO / "verdict" / "model.py").read_text(encoding="utf-8")
        words = {w for table in DOMAIN_VERDICTS.values() for w in table.values()}
        words |= set(re.findall(r'\bverdict = "([^"]+)"', model)) | {NOT_COMBINED}
        self.assertIn("No Findings, Coverage Incomplete", words)

        font = tkfont.Font(root=root, font=T.f_body())
        width = dict((key, w) for key, _h, w, _a in TEST_COLUMNS)["verdict"]
        widest = max(words, key=font.measure)
        # The cell's own padding, either side.
        self.assertLessEqual(font.measure(widest) + 16, width, widest)


if __name__ == "__main__":
    unittest.main()
