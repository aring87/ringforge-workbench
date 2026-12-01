"""A detonation does not start on a physical machine, or with a path out.

Until 1 Dec both gates -- the orchestrator's and the Dynamic Analysis
window's -- refused `uncontained` only. The route test that decides that level
is written for the guest: only a VirtualBox NAT gateway counts as reaching the
internet. On the analyst's workstation, connected through an ordinary router,
it answered `warning` (an IPv6 route) and would have answered `ok` without one.
Driven there with execution replaced, the window's Run path handed a sample to
`run_dynamic_analysis` after two "Continue anyway?" dialogs.

The bench's own record is the other half: all 799 sweep runs read `ok`, one
route via the host-only `192.168.56.1`, no IPv6, on a VirtualBox guest. The
rule must keep allowing exactly that.
"""

import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from dynamic_analysis.containment import detonation_refusal

#: What all 799 bench runs recorded in `network_isolation`.
BENCH = {
    "level": "ok", "isolated": False, "contained": True, "egress_count": 1,
    "ipv6_default_route": False, "note": "Single egress path via Ethernet 2.",
    "egress": [{"interface_ip": "192.168.56.20", "gateway": "192.168.56.1",
                "adapter": "Ethernet 2", "reaches": "contained"}],
}
#: What this workstation's probe answered on 1 Dec.
WORKSTATION = {
    "level": "warning", "isolated": False, "contained": False, "egress_count": 1,
    "ipv6_default_route": True,
    "note": "One IPv4 default route plus an IPv6 default route. IPv6 traffic can "
            "bypass the IPv4 redirect; disable IPv6 on the adapter before detonating.",
}
#: The same workstation with IPv6 off: one route, through a home router.
WORKSTATION_NO_IPV6 = {
    "level": "ok", "isolated": False, "contained": True, "egress_count": 1,
    "ipv6_default_route": False, "note": "Single egress path via Ethernet.",
    "egress": [{"interface_ip": "192.168.1.50", "gateway": "192.168.1.1",
                "adapter": "Ethernet", "reaches": "contained"}],
}
ARMED = {"level": "uncontained", "note": "A default route reaches the internet through a NAT gateway."}

VM = {"looks_like_vm": True, "evidence": ["service: VBoxService"], "note": "looks like an analysis VM."}
PHYSICAL = {"looks_like_vm": False, "evidence": [],
            "note": "looks like physical hardware, not an analysis VM."}
UNKNOWN = {"looks_like_vm": None, "evidence": [], "note": "could not read the identity strings this uses."}


class TheRule(unittest.TestCase):

    def test_the_bench_is_allowed(self) -> None:
        self.assertIsNone(detonation_refusal(BENCH, VM))

    def test_an_armed_guest_is_refused_as_before(self) -> None:
        self.assertIn("NAT gateway", detonation_refusal(ARMED, VM))

    def test_a_physical_machine_is_refused_whatever_its_routes_say(self) -> None:
        for name, isolation in (("ipv6", WORKSTATION), ("one route", WORKSTATION_NO_IPV6)):
            with self.subTest(isolation=name):
                self.assertIn("physical hardware", detonation_refusal(isolation, PHYSICAL))

    def test_a_warning_is_refused_even_in_a_vm(self) -> None:
        refusal = detonation_refusal(WORKSTATION, VM)

        self.assertIn("IPv6", refusal)
        self.assertIn("is not containment", refusal)

    def test_two_adapters_are_refused(self) -> None:
        two = {"level": "warning", "egress_count": 2,
               "note": "2 adapters hold a default route."}

        self.assertIsNotNone(detonation_refusal(two, VM))

    def test_could_not_tell_is_left_to_the_route_test(self) -> None:
        # `None` is "the probe could not ask", not "physical".
        self.assertIsNone(detonation_refusal(BENCH, UNKNOWN))
        self.assertIsNotNone(detonation_refusal(WORKSTATION, UNKNOWN))


class TheOrchestratorRefuses(unittest.TestCase):
    """`run_dynamic_analysis` raises before anything starts. `run_sample` is
    replaced by an assertion, so a gate that let the run through fails the
    test instead of executing anything."""

    def _run(self, isolation, profile, **config):
        from dynamic_analysis import orchestrator

        work = Path(tempfile.mkdtemp())
        sample = work / "sample.exe"
        sample.write_bytes(b"MZ")
        base = {
            "sample_path": str(sample), "case_dir": str(work / "case" / "dynamic_analysis"),
            "procmon_enabled": False, "sysmon_enabled": False, "pcap_enabled": False,
            "fakenet_enabled": False, "memory_dump_enabled": False,
            "memory_yara_enabled": False, "crash_evidence_enabled": False,
        }
        base.update(config)

        def never(*_a, **_k):
            raise AssertionError("the sample was about to be launched")

        with mock.patch.object(orchestrator, "network_isolation_status", return_value=isolation), \
                mock.patch.object(orchestrator, "bench_profile", return_value=profile), \
                mock.patch.object(orchestrator, "run_sample", side_effect=never):
            return orchestrator.run_dynamic_analysis(base)

    def test_on_a_physical_machine(self) -> None:
        from dynamic_analysis.orchestrator import ContainmentError

        with self.assertRaises(ContainmentError) as caught:
            self._run(WORKSTATION_NO_IPV6, PHYSICAL)
        self.assertIn("physical hardware", str(caught.exception))
        self.assertIn("allow_uncontained", str(caught.exception))

    def test_on_a_warning(self) -> None:
        from dynamic_analysis.orchestrator import ContainmentError

        with self.assertRaises(ContainmentError):
            self._run(WORKSTATION, VM)

    def test_when_armed(self) -> None:
        from dynamic_analysis.orchestrator import ContainmentError

        with self.assertRaises(ContainmentError):
            self._run(ARMED, VM)


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------

class _Label:
    def __init__(self, text=""):
        self.text = text
        self.foreground = None

    def configure(self, **kw):
        self.text = kw.get("text", self.text)
        self.foreground = kw.get("foreground", self.foreground)

    def cget(self, _key):
        return self.text

    def pack(self, *a, **k):
        pass

    def pack_forget(self):
        pass


class _Var:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


def _window(isolation, profile):
    from dynamic_analysis import run_progress as rp
    from gui.dynamic_window import DynamicAnalysisWindow as W

    w = types.SimpleNamespace()
    w.worker_thread = None
    w._isolation = isolation
    w._bench_profile = profile
    w._refresh_isolation = lambda: None
    w.status_var, w.summary_status_var, w.progress_var = _Var(), _Var(), _Var(0)
    w.overall_text = _Label()
    w.step_vars = {s: {"var": _Var(0), "status": _Label("idle")} for s in rp.STEPS}
    w.isolation_label, w.armed_banner, w._main_frame = _Label(), _Label(), None

    def must_not_be_reached(*_a, **_k):
        raise AssertionError("the Run path went past the containment gate")

    w._ensure_case_layout = must_not_be_reached
    for name in ("_start_dynamic_analysis", "_set_step", "_recalc_progress",
                 "_machine_profile", "_render_isolation_label", "_render_armed_banner"):
        setattr(w, name, types.MethodType(getattr(W, name), w))
    return w


class TheWindowRefuses(unittest.TestCase):

    def _press_run(self, isolation, profile):
        w = _window(isolation, profile)
        errors = []
        box = types.SimpleNamespace(showerror=lambda title, message, **_k: errors.append((title, message)))
        with mock.patch("gui.dynamic_window.messagebox", box):
            w._start_dynamic_analysis()
        return w, errors

    def test_run_on_a_physical_machine_stops_at_the_gate(self) -> None:
        w, errors = self._press_run(WORKSTATION_NO_IPV6, PHYSICAL)

        self.assertEqual(len(errors), 1)
        self.assertIn("physical hardware", errors[0][1])
        self.assertNotIn("vm_net.ps1", errors[0][1])
        self.assertEqual(w.step_vars["Pre-checks"]["status"].cget("text"), "blocked")
        self.assertEqual(w.summary_status_var.get(), "Not contained")

    def test_run_on_a_warning_stops_at_the_gate(self) -> None:
        _w, errors = self._press_run(WORKSTATION, VM)

        self.assertEqual(len(errors), 1)
        self.assertIn("IPv6", errors[0][1])

    def test_an_armed_guest_is_still_told_how_to_disarm(self) -> None:
        _w, errors = self._press_run(ARMED, VM)

        self.assertIn("vm_net.ps1 -Disarm", errors[0][1])

    def test_the_containment_line_agrees_with_the_gate(self) -> None:
        for isolation, profile in ((WORKSTATION_NO_IPV6, PHYSICAL), (WORKSTATION, VM), (ARMED, VM)):
            w = _window(isolation, profile)
            w._render_isolation_label()
            self.assertIn("WILL NOT DETONATE", w.isolation_label.text)

        w = _window(BENCH, VM)
        w._render_isolation_label()
        self.assertNotIn("WILL NOT DETONATE", w.isolation_label.text)


if __name__ == "__main__":
    unittest.main()
