"""The launcher, from its own methods, over case folders built here.

Driving the real launcher over 1,709 real cases on 1 Dec
(`G:\\ringforge-artifacts\\launcher-polish-20261201`) found the table missing
every spec, extension and API case and every CLI static half, showing no
verdict, naming rows after their files so 7 selections opened another case,
and handing the Dynamic window a guest's sample path -- or, where a case had
none on this machine, the previous case's sample. The Unified Report ignored
the selection the launcher's subtitle promised it.
"""

import json
import shutil
import tempfile
import types
import unittest
from pathlib import Path

from verdict.saved_cases import NOT_COMBINED


class _Var:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Tree:
    def __init__(self):
        self.items, self.children, self.sel, self.n = {}, {"": []}, None, 0

    def get_children(self, item=""):
        return list(self.children.get(item, []))

    def delete(self, iid):
        self._drop(iid)
        self.children[self.items.pop(iid)["parent"]].remove(iid)

    def _drop(self, iid):
        """A deleted row's children go with it, as Treeview's do."""
        for child in self.children.pop(iid, []):
            self._drop(child)
            self.items.pop(child)

    def tag_configure(self, *_a, **_k):
        pass

    def insert(self, parent, _index, values=(), tags=(), text="", **_k):
        self.n += 1
        iid = f"I{self.n:04d}"
        self.items[iid] = {"values": list(values), "tags": list(tags), "text": text, "parent": parent}
        self.children.setdefault(parent, []).append(iid)
        return iid

    def selection(self):
        return [self.sel] if self.sel else []

    def item(self, iid, option=None):
        return self.items[iid] if option is None else self.items[iid][option]


class _Badge:
    label = None

    def set(self, label, status=None):
        self.label = label


class _Empty:
    shown = False

    def place(self, **_k):
        self.shown = True

    def place_forget(self):
        self.shown = False

    def lift(self):
        pass


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


class TheLaunchersOwnMethods(unittest.TestCase):
    def setUp(self) -> None:
        import gui.launcher as L

        self.L = L
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.empty_project = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.empty_project, True)

        # A sample's case from the guest, a copy of it that kept the summary's
        # name, a spec case, and a GUI static case whose sample is on this machine.
        for name in ("c65486c9a6e7", "sample+api"):
            case = self.root / name
            _write(case / "summary.json", {"verdict": "Elevated Attention",
                                           "sample": {"path_original": r"\\VBoxSvr\ringforge\current\c.exe"}})
            _write(case / "dynamic_analysis" / "dynamic_runs" / "r1" / "metadata" / "dynamic_run_summary.json",
                   {"test_name": "c65486c9a6e7", "verdict": "Needs Review", "exit_code": 3221225781,
                    "ended_at_utc": "2026-11-12T03:50:59Z",
                    "sample": {"sample_path": r"\\VBOXSVR\ringforge\current\c.exe"}})
            _write(case / "combined_verdict.json", {"verdict": "Likely Malicious",
                                                    "generated_utc": "2026-11-12T03:51:17Z"})
        _write(self.root / "spec-000" / "spec_analysis" / "api_spec_analysis.json",
               {"title": "Events API", "endpoints": []})
        self.sample = self.root / "host-sample.exe"
        self.sample.write_bytes(b"MZ")
        _write(self.root / "gui-case" / "metadata" / "static_run_summary.json",
               {"verdict": "No Indicators Found", "sample_path": str(self.sample),
                "completed_at": "2026-12-01T10:48:39"})

    def _launcher(self):
        W = self.L.LauncherWindow
        app = types.SimpleNamespace(case_root_var=_Var(str(self.root)), project_root=self.empty_project)
        w = types.SimpleNamespace(app=app, test_tree=_Tree(), empty_state=_Empty(), count_badge=_Badge(),
                                  row_cases={})
        w.focus_set = w.after = lambda *a, **k: None
        w.winfo_exists = lambda: True
        builders = {"_build", "_build_header", "_module_card", "_build_footer", "_build_recent_tests_panel"}
        for name, attr in vars(W).items():
            if callable(attr) and not name.startswith("__") and name not in builders:
                setattr(w, name, types.MethodType(attr, w))
        w.refresh_saved_tests()
        return w

    def _row(self, w, name):
        return next(i for i in w.test_tree.get_children() if w.test_tree.item(i, "text") == name)

    def test_every_case_has_a_row_named_after_its_folder_with_its_verdict(self) -> None:
        w = self._launcher()
        names = sorted(w.test_tree.item(i, "text") for i in w.test_tree.get_children())
        self.assertEqual(names, ["c65486c9a6e7", "gui-case", "sample+api", "spec-000"])
        self.assertEqual(w.count_badge.label, "4 cases")
        self.assertEqual(w.test_tree.item(self._row(w, "sample+api"), "values")[0], "Likely Malicious")
        self.assertEqual(w.test_tree.item(self._row(w, "spec-000"), "values")[0], NOT_COMBINED)

    def test_each_modules_record_is_under_its_case_and_a_run_that_never_ran_is_red(self) -> None:
        w = self._launcher()
        parent = self._row(w, "c65486c9a6e7")
        labels = [w.test_tree.item(i, "text") for i in w.test_tree.get_children(parent)]
        self.assertEqual(labels, ["Static", "Dynamic run"])
        run = w.test_tree.get_children(parent)[1]
        self.assertIn("failed", w.test_tree.item(run, "tags"))
        self.assertTrue(w.test_tree.item(run, "values")[2].startswith("did not run"))

    def test_selecting_a_row_finds_its_own_case_even_where_names_collide(self) -> None:
        w = self._launcher()
        parent = self._row(w, "sample+api")
        for iid in [parent, *w.test_tree.get_children(parent)]:
            w.test_tree.sel = iid
            ctx = w.get_selected_saved_test_context()
            self.assertEqual(ctx["case_dir"], self.root / "sample+api")
            self.assertEqual(ctx["test_name"], "sample+api")

    def test_only_a_sample_on_this_machine_is_handed_on(self) -> None:
        w = self._launcher()
        w.test_tree.sel = self._row(w, "c65486c9a6e7")
        self.assertEqual(w.get_selected_saved_test_context()["sample_path"], "")
        w.test_tree.sel = self._row(w, "gui-case")
        self.assertEqual(w.get_selected_saved_test_context()["sample_path"], str(self.sample))

    def _startup(self, w):
        import gui.startup_app as S

        app = types.SimpleNamespace(launcher_frame=w, dynamic_window=None, unified_report_window=None,
                                    sample_var=_Var(str(self.sample)), case_var=_Var("gui-case"),
                                    case_dir_detected=self.root / "gui-case")
        for name in ("_selected_case", "open_dynamic_analysis", "open_unified_report"):
            setattr(app, name, types.MethodType(vars(S.StartupApp)[name], app))
        return S, app

    def test_dynamic_is_handed_the_whole_case_and_never_the_previous_sample(self) -> None:
        w = self._launcher()
        S, app = self._startup(w)
        handed = []
        saved = S.DynamicAnalysisWindow

        class Recorder:
            def __init__(self, a):
                handed.append((a.sample_var.get(), a.case_var.get(), a.case_dir_detected))

            def protocol(self, *_a):
                pass

        S.DynamicAnalysisWindow = Recorder
        try:
            w.test_tree.sel = self._row(w, "c65486c9a6e7")
            app.open_dynamic_analysis()
        finally:
            S.DynamicAnalysisWindow = saved
        self.assertEqual(handed, [("", "c65486c9a6e7", self.root / "c65486c9a6e7")])

    def test_the_unified_report_opens_on_the_selected_case(self) -> None:
        w = self._launcher()
        S, app = self._startup(w)
        scanned = []
        saved = S.UnifiedReportWindow

        class Recorder:
            def __init__(self, _a):
                self.case_path_var = _Var("")

            def protocol(self, *_a):
                pass

            def winfo_exists(self):
                return True

            def _scan_case_dir(self):
                scanned.append(self.case_path_var.get())

        S.UnifiedReportWindow = Recorder
        try:
            w.test_tree.sel = self._row(w, "spec-000")
            app.open_unified_report()
        finally:
            S.UnifiedReportWindow = saved
        self.assertEqual(scanned, [str(self.root / "spec-000")])


if __name__ == "__main__":
    unittest.main()
