"""One sample's static and dynamic halves land in one case folder.

Until 1 Dec the Static window named a case after the sample's first 64
characters and the Dynamic window after its first 24, under its own root, and
the Dynamic window overrode the case the main window -- or the launcher's
saved test -- had handed it. Over the 1,618 real sample names, 637 are longer
than 24 characters, and for every one of them the two halves of the analysis
went to two folders, so no combined verdict saw both.

The names below are real ones from the corpora.
"""

import tempfile
import types
import unittest
from pathlib import Path

from dynamic_analysis.run_progress import dynamic_case_home
from static_triage_engine.run_progress import (
    CASE_NAME_MAX,
    case_home_for,
    case_name_for,
    followed_case_name,
)

SHORT = "csharpexec-test_61e32e33"
LONG = "Armoury-Crate-Installer_f2e5c298"
SHA256 = "0312919f4b5787e0f2b8a9c4d1e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4"
CORSAIR = ("Corsair.Service.CpuIdRemote64_5b0636b7", "Corsair.Service.CpuIdRemote_d36bef80")


class TheRule(unittest.TestCase):

    def test_a_short_name_is_unchanged(self) -> None:
        self.assertEqual(case_name_for(SHORT), SHORT)

    def test_a_long_name_keeps_its_start_and_its_end(self) -> None:
        self.assertEqual(case_name_for(LONG), "Armoury-Crate-I_f2e5c298")
        self.assertEqual(case_name_for(SHA256), "0312919f4b5787e_b1c2d3e4")

    def test_no_name_is_longer_than_the_cap(self) -> None:
        for stem in (LONG, SHA256, *CORSAIR, "x" * 300, "a" * 14 + "." * 20 + "b" * 30):
            with self.subTest(stem=stem[:30]):
                self.assertLessEqual(len(case_name_for(stem)), CASE_NAME_MAX)

    def test_two_builds_that_share_a_prefix_do_not_share_a_folder(self) -> None:
        # The first-24 rule put these two in one folder; the only real
        # collision among the 1,618 names.
        old = {stem[:24] for stem in CORSAIR}
        new = {case_name_for(stem) for stem in CORSAIR}
        self.assertEqual(len(old), 1)
        self.assertEqual(len(new), 2)

    def test_unsafe_characters_are_replaced(self) -> None:
        self.assertEqual(case_name_for("My Setup (x64) v2.1"), "My_Setup_x64_v2.1")

    def test_a_typed_name_is_used_as_typed(self) -> None:
        root = Path(tempfile.mkdtemp())
        typed = "Incident 2026-12 ACME workstation triage"

        self.assertEqual(case_home_for(f"C:/s/{LONG}.exe", typed, root),
                         root / "Incident_2026-12_ACME_workstation_triage")
        self.assertEqual(case_home_for(f"C:/s/{LONG}.exe", "", root),
                         root / case_name_for(LONG))


class TheStaticWindowFollowsTheSample(unittest.TestCase):

    def test_a_name_derived_from_the_previous_sample_moves(self) -> None:
        # By the old 64 rule, as `config.json` holds it from earlier sessions,
        # and by the new one.
        for case in (LONG, case_name_for(LONG)):
            with self.subTest(case=case):
                self.assertEqual(
                    followed_case_name(case, f"C:/s/{LONG}.exe", f"C:/s/{SHA256}.exe"),
                    case_name_for(SHA256))

    def test_a_typed_name_stays(self) -> None:
        self.assertIsNone(followed_case_name("Incident 42", f"C:/s/{LONG}.exe", f"C:/s/{SHORT}.exe"))

    def test_an_empty_field_gets_the_rule(self) -> None:
        self.assertEqual(followed_case_name("", "", f"C:/s/{LONG}.exe"), case_name_for(LONG))


class TheDynamicWindowUsesTheStaticCase(unittest.TestCase):

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp()) / "cases"
        self.sample = f"C:/samples/{LONG}.exe"

    def test_the_case_the_main_window_just_used(self) -> None:
        # A static run on 30 Nov, under the old 64-character name.
        static = self.root / LONG
        home = dynamic_case_home(self.sample, case_root=self.root, main_sample=self.sample,
                                 main_case=LONG, detected=static / "static_analysis")

        self.assertEqual(home, static)

    def test_a_case_for_another_sample_is_not_used(self) -> None:
        home = dynamic_case_home(self.sample, case_root=self.root,
                                 detected=self.root / "notepad")

        self.assertEqual(home, self.root / case_name_for(LONG))

    def test_the_main_windows_typed_name_for_this_sample(self) -> None:
        home = dynamic_case_home(self.sample, case_root=self.root,
                                 main_sample=self.sample, main_case="Incident 42")

        self.assertEqual(home, self.root / "Incident_42")

    def test_a_typed_name_for_another_sample_is_not_borrowed(self) -> None:
        home = dynamic_case_home(self.sample, case_root=self.root,
                                 main_sample="C:/samples/other.exe", main_case="Incident 42")

        self.assertEqual(home, self.root / case_name_for(LONG))

    def test_the_main_windows_root_not_the_programs(self) -> None:
        elsewhere = Path(tempfile.mkdtemp()) / "evidence"
        home = dynamic_case_home(self.sample, case_root=elsewhere)

        self.assertEqual(home.parent, elsewhere)


class BothWindowsAgree(unittest.TestCase):
    """The real window methods, with no Tk root, on the same sample."""

    class _Var:
        def __init__(self, value=""):
            self.value = value

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    def _static_home(self, sample, case, root):
        """`App._on_sample_changed` then `_validate_inputs`, then the controller's layout."""
        from gui.main_app import App
        from static_triage_engine.run_progress import case_layout, safe_case_name

        app = types.SimpleNamespace(sample_var=self._Var(""), case_var=self._Var(case),
                                    case_root_var=self._Var(str(root)), _last_sample="")
        app._capa_rules = lambda: None
        app._on_sample_changed = types.MethodType(App._on_sample_changed, app)
        app.sample_var.set(sample)
        app._on_sample_changed()
        _sample, case, case_root, _capa = App._validate_inputs(app)
        return case_layout(case_root, safe_case_name(case))[0], app

    def _dynamic_home(self, app, sample):
        """`DynamicAnalysisWindow._sync_case_dir_to_sample`, as it runs on opening."""
        from gui.dynamic_window import DynamicAnalysisWindow as W

        w = types.SimpleNamespace(app=app, _case_dir_manual=False, sample_var=self._Var(sample),
                                  case_dir_var=self._Var(""), dynamic_output_dir_var=self._Var(""))
        w._refresh_summary_from_inputs = lambda: None
        for name in ("_sync_case_dir_to_sample", "_sync_dynamic_output_to_case", "_get_case_home_dir",
                     "_case_root", "_main_context", "_project_root"):
            setattr(w, name, types.MethodType(getattr(W, name), w))
        w._sync_case_dir_to_sample()
        return Path(w.case_dir_var.get())

    def test_for_short_long_and_hash_names(self) -> None:
        root = Path(tempfile.mkdtemp()) / "cases"
        for stem in (SHORT, LONG, SHA256, *CORSAIR):
            with self.subTest(stem=stem[:30]):
                sample = str(Path(tempfile.mkdtemp()) / f"{stem}.exe")
                Path(sample).write_bytes(b"MZ")
                static_home, app = self._static_home(sample, "", root)
                app.case_dir_detected = static_home
                self.assertEqual(self._dynamic_home(app, sample), static_home)

    def test_before_a_static_run_too(self) -> None:
        # No `case_dir_detected` yet: the derivation alone has to agree.
        root = Path(tempfile.mkdtemp()) / "cases"
        sample = str(Path(tempfile.mkdtemp()) / f"{LONG}.exe")
        Path(sample).write_bytes(b"MZ")
        static_home, app = self._static_home(sample, "", root)
        app.case_dir_detected = None

        self.assertEqual(self._dynamic_home(app, sample), static_home)


if __name__ == "__main__":
    unittest.main()
