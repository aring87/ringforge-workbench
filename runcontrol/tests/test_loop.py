"""The order of the steps, which is the whole design.

Every assertion here is about sequence rather than about outcome, because the
constraints are ordering constraints:

* containment before boot, or the sample is live and online in the gap
* power off before collect, or the host parses paths a live guest can rewrite
* restore after as well as before, or a crash leaves the next run dirty

`FakeHypervisor` records what it was asked to do, in order. It is also the
second implementation of the `Hypervisor` protocol, which is what keeps that
seam honest -- an interface with one implementation is a class with extra
steps.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

WINDOWS = sys.platform.startswith("win")

from runcontrol.guest import Guest
from runcontrol.hypervisor import Snapshot
from runcontrol.loop import RUN_DIR, Outcome, RunReport, Signals, run_one


def max_path_enforced() -> bool:
    """Whether this host still holds unprefixed paths to 260 characters.

    `LongPathsEnabled=1` lifts it for python.exe, and GitHub's runner sets it:
    there a plain rmtree clears the deep tree, so a control that expects it to
    fail shows nothing. The bench reads 0. Absent or unreadable is the default.
    """
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
            value, _ = winreg.QueryValueEx(key, "LongPathsEnabled")
    except OSError:
        return True
    return not value


class FakeHypervisor:
    """Records calls; optionally fails one of them."""

    def __init__(self, fail_on: str = "", running: bool = False) -> None:
        self.calls: list[tuple] = []
        self.fail_on = fail_on
        self._running = running
        #: What the baseline carries. A real restore brings the snapshot's
        #: shared folders back wholesale, so the fake starts each run holding
        #: whatever the snapshot held rather than what the last run set.
        self._shares: dict[str, str] = {"ringforge": "C:/stale/from/baseline"}
        #: What the guest got to. 3 is a desktop session; 2 is the
        #: sign-in screen, which is what a broken autologon looks like.
        self.runlevel = 2
        #: (count, names). The authority on whether the logon
        #: happened -- the runlevel is not, see test_loop.
        self.logged_in = (1, ["adam"])

    def _record(self, name: str, *args) -> None:
        self.calls.append((name, *args))
        if self.fail_on == name:
            raise RuntimeError(f"{name} failed on purpose")

    # -- the protocol -------------------------------------------------------
    def vms(self):
        self._record("vms")
        return {"RingForge-Analysis": "uuid"}

    def state(self, vm):
        self._record("state", vm)
        return "running" if self._running else "poweroff"

    def snapshots(self, vm):
        self._record("snapshots", vm)
        return [Snapshot("corpus-baseline", "u1")]

    def restore(self, vm, snapshot):
        self._record("restore", vm, snapshot)
        self._running = False
        # Modelled from the real thing, measured 15 Sep: a restore brings the
        # snapshot's shared folders back and discards any the machine config
        # had gained since. The fake says so, or the loop's re-pointing step
        # would pass here while doing nothing on hardware.
        self._shares = {"ringforge": "C:/stale/from/baseline"}

    def start(self, vm, headless=True):
        self._record("start", vm, headless)
        self._running = True

    def power_off(self, vm):
        self._record("power_off", vm)
        self._running = False

    def screenshot(self, vm, path):
        self._record("screenshot", vm, str(path))
        Path(path).write_bytes(b"PNG fake")

    def set_link(self, vm, nic, connected):
        self._record("set_link", vm, nic, connected)

    def shared_folders(self, vm):
        self._record("shared_folders", vm)
        return dict(self._shares)

    def additions_runlevel(self, vm):
        self._record("additions_runlevel", vm)
        return self.runlevel

    def logged_in_users(self, vm):
        self._record("logged_in_users", vm)
        return self.logged_in

    def describe_runlevel(self, level):
        return {2: "at the sign-in screen, no desktop session",
                3: "a desktop session is up"}.get(level, f"runlevel {level}")

    def set_shared_folder(self, vm, name, host_path):
        self._record("set_shared_folder", vm, name, str(host_path))
        self._shares[name] = str(host_path)

    # -- helpers for the assertions -----------------------------------------
    @property
    def names(self) -> list[str]:
        return [c[0] for c in self.calls]

    def index(self, name: str) -> int:
        return self.names.index(name)


class LoopFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.exchange = self.tmp / "exchange"
        self.exchange.mkdir()
        self.cases = self.tmp / "cases"
        self.sample = self.tmp / "thing.exe"
        self.sample.write_bytes(b"MZ not really")
        # Short, because the negative cases wait out their deadline and the
        # injected `sleep` does not actually sleep. The real defaults are 600
        # and 1800 seconds; nothing here depends on the value.
        self.guest = Guest(vm="RingForge-Analysis", baseline="corpus-baseline",
                           readiness_timeout=0.15, run_timeout=0.15)
        # The controller works in `exchange/current`, not the exchange root,
        # so the signals the fake guest writes have to live there too.
        self.work = self.exchange / RUN_DIR
        self.signals = Signals(self.work)

    def guest_cooperates(self, ready: bool = True, done: bool = True,
                         write_case: bool = True):
        """A fake `sleep` that plays the guest's part when the host waits.

        The guest writes its signals while the host is asleep, which is what
        actually happens and keeps the test free of threads.
        """
        def sleep(_seconds: float) -> None:
            if ready and not self.signals.ready.exists():
                self.signals.ready.write_text("up", encoding="utf-8")
                return
            if done and not self.signals.done.exists():
                if write_case:
                    (self.work / "summary.json").write_text(
                        '{"band":"No Evidence"}', encoding="utf-8")
                self.signals.done.write_text("done", encoding="utf-8")
        return sleep

    # **Not `run`.** `TestCase.run` is what the framework calls to execute a
    # test, so naming a helper that made pytest invoke it as the runner --
    # before `setUp`, with `result=` as a keyword -- and every test in the file
    # failed on a missing attribute rather than on anything it asserted.
    def detonate(self, hypervisor=None, sleep=None, **kwargs) -> RunReport:
        return run_one(self.sample, self.guest, hypervisor or FakeHypervisor(),
                       self.exchange, self.cases,
                       sleep=sleep or self.guest_cooperates(), **kwargs)


class TheOrderOfOperations(LoopFixture):
    def test_the_happy_path_completes(self) -> None:
        report = self.detonate()
        self.assertIs(Outcome.COMPLETED, report.outcome, report.error)
        self.assertTrue(report.usable)

    def test_containment_is_armed_before_the_guest_boots(self) -> None:
        # The gap between boot and arming is a window where the sample is live
        # and online, and an adapter cut inside the guest can be re-enabled by
        # anything running there with administrator rights.
        hv = FakeHypervisor()
        self.detonate(hv)
        self.assertLess(hv.index("set_link"), hv.index("start"),
                        f"containment came after boot: {hv.names}")

    def test_the_link_is_cut_not_connected(self) -> None:
        hv = FakeHypervisor()
        self.detonate(hv)
        call = next(c for c in hv.calls if c[0] == "set_link")
        self.assertEqual(("set_link", "RingForge-Analysis", 1, False), call)

    def test_the_baseline_is_restored_before_anything_that_changes_it(self) -> None:
        # `state` may come first: the loop checks whether the guest is running
        # before restoring, because VirtualBox refuses to restore over a live
        # machine. What must not precede the restore is anything that *changes*
        # the guest.
        hv = FakeHypervisor()
        self.detonate(hv)
        restore_at = hv.index("restore")
        for name in hv.names[:restore_at]:
            with self.subTest(before_restore=name):
                self.assertIn(name, ("state", "power_off"),
                              f"{name} ran before the baseline was restored")
        self.assertEqual("corpus-baseline", hv.calls[restore_at][2])

    def test_a_running_guest_is_stopped_before_the_restore(self) -> None:
        # Only bites on the first run after somebody used the VM by hand -- in
        # a sweep the previous iteration's finally-block already left it off.
        # Which is exactly when a controller failing is least welcome. Found by
        # driving a real guest: "Cannot delete the current state of the running
        # machine".
        hv = FakeHypervisor(running=True)
        self.detonate(hv)
        self.assertLess(hv.index("power_off"), hv.index("restore"),
                        f"restored over a running guest: {hv.names}")

    def test_an_already_stopped_guest_is_not_powered_off_first(self) -> None:
        # A redundant poweroff is harmless but it is noise in the step record,
        # and the record is what explains a corpus entry.
        hv = FakeHypervisor(running=False)
        report = self.detonate(hv)
        before_restore = hv.names[:hv.index("restore")]
        self.assertNotIn("power_off", before_restore)
        self.assertIn("stop", [s[0] for s in report.steps])

    def test_the_share_is_repointed_after_the_restore_and_before_boot(self) -> None:
        # Measured on the real hypervisor, 15 Sep: a shared folder added to
        # the machine config is *gone* after `snapshot restore`. So the
        # exchange is snapshot state, exactly like the NIC cable, and setting
        # it once at bench setup would be undone by the loop's own first step
        # -- with the guest then looking for its delivery in whichever
        # directory the baseline happened to be taken with.
        hv = FakeHypervisor()
        self.detonate(hv)
        self.assertGreater(hv.index("set_shared_folder"), hv.index("restore"),
                           f"repointed before the restore wiped it: {hv.names}")
        self.assertLess(hv.index("set_shared_folder"), hv.index("start"),
                        f"repointed after boot: {hv.names}")

    def test_the_share_points_at_the_exchange_the_host_is_using(self) -> None:
        # The controller already knows where the exchange is; the guest should
        # see *that*, not whatever the snapshot remembers. This is what makes
        # a mismatch between the two impossible rather than merely unlikely.
        hv = FakeHypervisor()
        self.detonate(hv)
        call = next(c for c in hv.calls if c[0] == "set_shared_folder")
        self.assertEqual(("set_shared_folder", "RingForge-Analysis",
                          "ringforge", str(self.exchange)), call)
        # And by the end it has reverted, because step 10 restores the
        # baseline. That is not a defect to fix; it is the reason this is a
        # per-run step rather than a bench setup task, and asserting it here
        # keeps the next reader from "optimising" the call out of the loop.
        self.assertEqual("C:/stale/from/baseline", hv._shares["ringforge"])

    def test_an_empty_share_name_leaves_the_baseline_alone(self) -> None:
        # The opt-out, for a bench whose snapshot already carries the right
        # share and would rather the controller did not touch its config.
        guest = Guest(vm="RingForge-Analysis", baseline="corpus-baseline",
                      readiness_timeout=0.15, run_timeout=0.15, share_name="")
        hv = FakeHypervisor()
        run_one(self.sample, guest, hv, self.exchange, self.cases,
                sleep=self.guest_cooperates())
        self.assertNotIn("set_shared_folder", hv.names)

    def test_the_guest_is_powered_off_before_collection(self) -> None:
        # Reading artifacts from a live guest races an attacker who can rewrite
        # them between the stat and the open.
        hv = FakeHypervisor()
        report = self.detonate(hv)
        collect_step = [s[0] for s in report.steps].index("collect")
        power_off_step = [s[0] for s in report.steps].index("power_off")
        self.assertLess(power_off_step, collect_step)

    def test_the_baseline_is_restored_again_afterwards(self) -> None:
        # Only reverting on the way out leaves a dirty guest when the
        # controller crashes, and the next run inherits it.
        hv = FakeHypervisor()
        self.detonate(hv)
        restores = [i for i, n in enumerate(hv.names) if n == "restore"]
        self.assertEqual(2, len(restores), f"calls were {hv.names}")
        self.assertGreater(restores[1], hv.index("start"))

    def test_the_steps_are_recorded_in_order(self) -> None:
        report = self.detonate()
        self.assertEqual(
            ["stop", "restore", "contain", "share", "deliver", "start", "readiness",
             "run", "power_off", "collect", "restore_after"],
            [s[0] for s in report.steps])


class DeliveryAndSignals(LoopFixture):
    def test_the_sample_is_delivered_to_the_exchange(self) -> None:
        self.detonate()
        self.assertEqual(b"MZ not really",
                         (self.work / "thing.exe").read_bytes())

    def test_a_stale_done_signal_cannot_make_a_run_look_finished(self) -> None:
        # Left over from the previous sample, this would present as a fast,
        # quiet sample rather than as a controller bug.
        #
        # `prepare_work` deletes the whole working directory rather than
        # unlinking two files, which is the stronger guarantee: a stale
        # *artifact* is as misleading as a stale signal, and either imported
        # into the next case is indistinguishable from evidence.
        self.work.mkdir(parents=True, exist_ok=True)
        self.signals.done.write_text("stale", encoding="utf-8")
        (self.work / "leftover.json").write_text("{}", encoding="utf-8")
        hv = FakeHypervisor()

        report = self.detonate(hv)

        self.assertIs(Outcome.COMPLETED, report.outcome)
        self.assertEqual([], list((self.cases / "thing").glob("leftover.json")),
                         "an artifact from the previous run reached this case")
        # Cleared before delivery, so it was the guest's own signal that ended
        # the wait, not the stale one.
        self.assertLess([s[0] for s in report.steps].index("deliver"),
                        [s[0] for s in report.steps].index("readiness"))

    def test_the_case_is_imported_under_the_sample_stem(self) -> None:
        self.detonate()
        self.assertTrue((self.cases / "thing" / "summary.json").is_file())


class TheWorkingDirectory(LoopFixture):
    """Never the exchange root.

    On this bench the share the guest can see holds 4.8 GB across 12,172 files
    of accumulated history. Collecting the root would import all of it per
    sample, and the default caps are loose enough that it would do so silently.
    """

    def test_only_the_working_directory_is_collected(self) -> None:
        # Siblings in the exchange stand for that accumulated history.
        (self.exchange / "samples").mkdir()
        (self.exchange / "samples" / "other.exe").write_bytes(b"MZ")
        (self.exchange / "results").mkdir()
        (self.exchange / "results" / "old.json").write_text("{}", encoding="utf-8")

        self.detonate()

        imported = {p.name for p in (self.cases / "thing").rglob("*")}
        self.assertNotIn("other.exe", imported)
        self.assertNotIn("old.json", imported)
        self.assertIn("summary.json", imported)

    def test_the_siblings_are_left_alone(self) -> None:
        (self.exchange / "samples").mkdir()
        (self.exchange / "samples" / "other.exe").write_bytes(b"MZ")

        self.detonate()

        self.assertTrue((self.exchange / "samples" / "other.exe").is_file(),
                        "the controller deleted something outside its own dir")

    def test_the_exchange_root_is_refused(self) -> None:
        from runcontrol.loop import prepare_work
        with mock.patch("runcontrol.loop.RUN_DIR", "."):
            with self.assertRaises(ValueError) as caught:
                prepare_work(self.exchange)
        self.assertIn("exchange root", str(caught.exception))

    def test_a_junction_in_the_work_directory_is_not_followed(self) -> None:
        # Pins Python 3.12's `rmtree` behaviour, which is what `prepare_work`
        # relies on. Measured rather than assumed: a junction planted inside
        # the tree is removed as a link and its target survives. On a runtime
        # that recursed through it, clearing a guest-writable directory would
        # delete whatever the sample chose to point at.
        if not WINDOWS:
            self.skipTest("junctions are a Windows construct")
        import _winapi
        from runcontrol.loop import prepare_work

        precious = self.tmp / "precious"
        precious.mkdir()
        (precious / "keep.txt").write_text("keep", encoding="utf-8")
        self.work.mkdir(parents=True, exist_ok=True)
        _winapi.CreateJunction(str(precious), str(self.work / "trap"))

        prepare_work(self.exchange)

        self.assertTrue((precious / "keep.txt").is_file(),
                        "rmtree deleted through the junction")
        self.assertFalse((self.work / "trap").exists())

    def test_a_tree_past_max_path_is_cleared(self) -> None:
        """21 Nov: robocopy put DeepSeek's `node_modules` on the share past
        260 characters, and a plain rmtree failed on it with `[WinError 3]`,
        so the next two samples were never delivered. The control shows a
        plain rmtree still fails on this tree on this machine. It is skipped
        where long paths are enabled, which no plain rmtree can show; the
        clearing itself is checked anyway."""
        if not WINDOWS:
            self.skipTest("MAX_PATH is a Windows limit")
        import os
        from runcontrol.collect import _extended
        from runcontrol.loop import prepare_work

        def make_deep(root: Path) -> Path:
            deep = root / ("node_modules\\@scope\\package-with-a-long-name\\" * 8).rstrip("\\")
            os.makedirs(_extended(deep), exist_ok=True)
            with open(_extended(deep / "identifier.js"), "w", encoding="utf-8") as fh:
                fh.write("deep")
            return deep

        self.assertGreater(len(str(make_deep(self.work))), 300)
        with self.subTest("control: a plain rmtree fails on this tree"):
            if not max_path_enforced():
                self.skipTest("LongPathsEnabled=1: a plain rmtree passes here too")
            control = self.tmp / "control"
            make_deep(control)
            with self.assertRaises(OSError):
                shutil.rmtree(control)
            shutil.rmtree(_extended(control))

        prepare_work(self.exchange)

        self.assertTrue(self.work.is_dir())
        self.assertEqual([], list(self.work.iterdir()))

    def test_read_only_files_and_directories_are_cleared(self) -> None:
        """25 Nov: ACDSee's case held 661 read-only files (extracted MSI
        contents, kept read-only by robocopy). A plain rmtree failed on
        `dxupdate.inf` with `[WinError 5]`, so the next three samples were
        never delivered. The control shows a plain extended-path rmtree still
        fails on this tree."""
        if not WINDOWS:
            self.skipTest("the read-only attribute blocks deletion only on Windows")
        import os
        import stat
        from runcontrol.collect import _extended
        from runcontrol.loop import _clear_read_only_and_retry, prepare_work

        def make_read_only(root: Path) -> None:
            nested = root / "extracted" / "$TEMP" / "Data1.cab.d"
            nested.mkdir(parents=True)
            for name in ("dxupdate.inf", "dxupdate.cab"):
                (nested / name).write_text("x", encoding="utf-8")
                os.chmod(nested / name, stat.S_IREAD)
            os.chmod(nested, stat.S_IREAD)

        make_read_only(self.work)
        control = self.tmp / "control"
        make_read_only(control)
        with self.assertRaises(PermissionError):
            shutil.rmtree(_extended(control))
        shutil.rmtree(_extended(control), onexc=_clear_read_only_and_retry)

        prepare_work(self.exchange)

        self.assertTrue(self.work.is_dir())
        self.assertEqual([], list(self.work.iterdir()))

    def test_a_read_only_target_behind_a_junction_keeps_its_attribute(self) -> None:
        # The read-only handler must never reach through a link: the
        # junction goes, and the file it pointed at is unchanged.
        if not WINDOWS:
            self.skipTest("junctions are a Windows construct")
        import _winapi
        import os
        import stat
        from runcontrol.loop import prepare_work

        precious = self.tmp / "precious"
        precious.mkdir()
        keep = precious / "keep.txt"
        keep.write_text("keep", encoding="utf-8")
        os.chmod(keep, stat.S_IREAD)
        self.addCleanup(os.chmod, keep, stat.S_IWRITE)
        self.work.mkdir(parents=True, exist_ok=True)
        _winapi.CreateJunction(str(precious), str(self.work / "trap"))

        prepare_work(self.exchange)

        self.assertFalse((self.work / "trap").exists())
        self.assertTrue(keep.is_file())
        self.assertTrue(os.lstat(keep).st_file_attributes
                        & stat.FILE_ATTRIBUTE_READONLY,
                        "the handler cleared an attribute through the junction")


class AVoidRunIsNotAQuietSample(LoopFixture):
    def test_no_readiness_is_its_own_outcome(self) -> None:
        # `logon_capture` measured an ONSTART task starting 3m51s after the
        # sample's payload: Task Scheduler throttles boot-triggered tasks, so
        # booted is not started.
        report = self.detonate(sleep=self.guest_cooperates(ready=False))
        self.assertIs(Outcome.NO_READINESS, report.outcome)
        self.assertTrue(report.outcome.void)
        self.assertFalse(report.usable)

    def test_the_error_says_nothing_was_observed(self) -> None:
        report = self.detonate(sleep=self.guest_cooperates(ready=False))
        self.assertIn("void run", report.error)
        self.assertIn("quiet sample", report.error)

    def test_nothing_is_collected_when_collection_never_came_up(self) -> None:
        report = self.detonate(sleep=self.guest_cooperates(ready=False))
        self.assertIsNone(report.collected)
        self.assertFalse((self.cases / "thing").exists())

    def test_the_guest_is_still_reverted_after_a_void_run(self) -> None:
        hv = FakeHypervisor()
        self.detonate(hv, sleep=self.guest_cooperates(ready=False))
        self.assertEqual(2, hv.names.count("restore"))


class AVoidRunSaysWhichHalfFailed(LoopFixture):
    """Measured 15 Sep, and the first version of this got it wrong.

    The failure: autologon named an account that had been deleted, the guest
    sat at the sign-in screen, the agent never ran -- so nothing inside the
    guest could report it, and the closing restore discards the guest-local
    log written for exactly that case. The manifest said `void` and no more.

    **The first fix used `GuestAdditionsRunLevel` and was wrong.** It read 2
    at a sign-in screen and 3 in an interactive session, and generalised. An
    autologon desktop with the agent running then also read 2, so it would
    have reported "nobody logged on, check autologon" about a guest that had
    logged on perfectly well. `/VirtualBox/GuestInfo/OS/LoggedInUsers` is
    what the Additions maintain for this question, and it read 1/adam in the
    session the runlevel got wrong.
    """

    def void(self, hv):
        return self.detonate(hv, sleep=self.guest_cooperates(ready=False,
                                                             done=False))

    def test_nobody_logged_on_points_at_the_logon(self) -> None:
        hv = FakeHypervisor()
        hv.logged_in = (0, [])
        report = self.void(hv)
        self.assertIs(Outcome.NO_READINESS, report.outcome)
        self.assertIn("Nobody is logged on", report.error)
        self.assertIn("autologon", report.error)

    def test_a_logged_on_guest_points_at_the_agent_and_names_the_user(self) -> None:
        hv = FakeHypervisor()
        hv.logged_in = (1, ["adam"])
        report = self.void(hv)
        self.assertIn("logged on as adam", report.error)
        self.assertIn("scheduled task", report.error)
        # And it says to grab the log before the restore eats it, which is
        # the mistake this whole check exists because of.
        self.assertIn("agent.log", report.error)

    def test_the_runlevel_does_not_decide_it(self) -> None:
        # The regression that matters: runlevel 2 with somebody logged on is
        # the real autologon case, and it must not read as a failed logon.
        hv = FakeHypervisor()
        hv.runlevel = 2
        hv.logged_in = (1, ["adam"])
        report = self.void(hv)
        self.assertIn("logged on as adam", report.error)
        self.assertNotIn("Nobody is logged on", report.error)

    def test_additions_not_running_is_its_own_answer(self) -> None:
        # Runlevel 0 is the one thing the runlevel still tells us: no guest
        # fact is readable, so neither half can be blamed.
        hv = FakeHypervisor()
        hv.runlevel = 0
        hv.logged_in = (-1, [])
        report = self.void(hv)
        self.assertIn("Guest Additions are not running", report.error)

    def test_an_unreported_logon_state_is_not_guessed_at(self) -> None:
        hv = FakeHypervisor()
        hv.logged_in = (-1, [])
        report = self.void(hv)
        self.assertIn("did not report its logon state", report.error)
        self.assertIn("undiagnosed", report.error)

    def test_it_is_asked_before_the_guest_is_powered_off(self) -> None:
        # A powered-off guest reports nothing, so asking afterwards answers
        # nothing. The ordering is the whole value of the check.
        hv = FakeHypervisor()
        self.void(hv)
        self.assertLess(hv.index("logged_in_users"), hv.index("power_off"))

    def test_a_broken_diagnostic_does_not_break_the_report(self) -> None:
        # It runs inside the error path of a run that has already gone wrong.
        hv = FakeHypervisor()
        hv.logged_in_users = mock.Mock(side_effect=OSError("no vbox"))
        report = self.void(hv)
        self.assertIs(Outcome.NO_READINESS, report.outcome)
        self.assertIn("could not be read", report.error)


class ALaunchThatLostARace(LoopFixture):
    """`startvm` right after a power-off can fail, and did.

    Measured 15 Sep: `LaunchVMProcess` failed on a boot issued seconds after
    a power-off, and the identical command worked moments later -- the old
    session had not finished releasing the machine. The loop powers off,
    restores and starts inside about a second, so it lives in that window.
    Intermittent, which is why it needs handling rather than watching: across
    a hundred unattended samples it is a `failed` row nobody is present for.
    """

    def test_a_first_launch_failure_is_retried_not_recorded(self) -> None:
        hv = FakeHypervisor()
        real = hv.start
        calls = {"n": 0}

        def flaky(vm, headless=True):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("LaunchVMProcess failed")
            return real(vm, headless=headless)

        hv.start = flaky
        report = self.detonate(hv)
        self.assertIs(Outcome.COMPLETED, report.outcome, report.error)
        self.assertEqual(2, calls["n"])

    def test_the_retry_is_visible_in_the_step_record(self) -> None:
        # A bench that needs two launches every time is a bench with a
        # problem, and that should be readable rather than smoothed away.
        hv = FakeHypervisor()
        real = hv.start
        calls = {"n": 0}

        def flaky(vm, headless=True):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("LaunchVMProcess failed")
            return real(vm, headless=headless)

        hv.start = flaky
        report = self.detonate(hv)
        note = next(s[2] for s in report.steps if s[0] == "start")
        self.assertEqual("took 2 attempts", note)

    def test_a_clean_launch_says_nothing(self) -> None:
        report = self.detonate()
        self.assertEqual("", next(s[2] for s in report.steps
                                  if s[0] == "start"))

    def test_a_guest_that_never_starts_is_still_a_failure(self) -> None:
        # Retrying is for a race, not for a guest that cannot boot.
        hv = FakeHypervisor(fail_on="start")
        report = self.detonate(hv)
        self.assertIs(Outcome.FAILED, report.outcome)
        self.assertIn("would not start after 3 attempts", report.error)


class ARunTimeoutStillCollects(LoopFixture):
    def test_a_run_that_overran_is_not_void(self) -> None:
        # Collection was up, so what happened before the window closed is real
        # evidence. Only a readiness failure means nothing was watching.
        report = self.detonate(sleep=self.guest_cooperates(done=False))
        self.assertIs(Outcome.RUN_TIMEOUT, report.outcome)
        self.assertFalse(report.outcome.void)

    def test_it_still_imports_what_the_guest_wrote(self) -> None:
        def sleep(_seconds):
            if not self.signals.ready.exists():
                self.signals.ready.write_text("up", encoding="utf-8")
                (self.work / "partial.json").write_text("{}", encoding="utf-8")

        report = self.detonate(sleep=sleep)
        self.assertIs(Outcome.RUN_TIMEOUT, report.outcome)
        self.assertIsNotNone(report.collected)
        self.assertTrue((self.cases / "thing" / "partial.json").is_file())


class ATimeoutLeavesAScreenshot(LoopFixture):
    """10 Nov: one heartbeat 58 s into triage, then two silent hours, and
    nothing left to look at once the restore had run."""

    def test_a_run_timeout_saves_the_screen_into_the_case(self) -> None:
        hv = FakeHypervisor()
        report = self.detonate(hv, sleep=self.guest_cooperates(done=False))
        self.assertIs(Outcome.RUN_TIMEOUT, report.outcome)
        self.assertTrue((self.cases / "thing" / "host-screen-at-timeout.png").is_file())
        self.assertLess(hv.index("screenshot"), hv.index("power_off"))

    def test_no_readiness_saves_it_beside_the_cases_not_in_one(self) -> None:
        report = self.detonate(FakeHypervisor(),
                               sleep=self.guest_cooperates(ready=False))
        self.assertIs(Outcome.NO_READINESS, report.outcome)
        self.assertFalse((self.cases / "thing").exists())
        shots = list(self.cases.glob("thing.no-readiness-*.png"))
        self.assertEqual(1, len(shots))

    def test_a_finished_run_takes_none(self) -> None:
        hv = FakeHypervisor()
        self.detonate(hv)
        self.assertNotIn("screenshot", hv.names)

    def test_a_failing_screenshot_is_a_note_not_a_failure(self) -> None:
        hv = FakeHypervisor(fail_on="screenshot")
        report = self.detonate(hv, sleep=self.guest_cooperates(done=False))
        self.assertIs(Outcome.RUN_TIMEOUT, report.outcome)
        notes = [s for s in report.steps if s[0] == "screenshot"]
        self.assertTrue(notes[0][2].startswith("could not"))
        self.assertIsNotNone(report.collected)

    def test_a_hypervisor_without_one_still_runs(self) -> None:
        class NoScreens(FakeHypervisor):
            screenshot = None
        report = self.detonate(NoScreens(), sleep=self.guest_cooperates(done=False))
        self.assertIs(Outcome.RUN_TIMEOUT, report.outcome)
        notes = [s for s in report.steps if s[0] == "screenshot"]
        self.assertEqual("not supported", notes[0][2])


class FailuresDoNotEscape(LoopFixture):
    def test_a_hypervisor_failure_is_a_report_not_an_exception(self) -> None:
        # A sweep needs a report per sample; an exception loses the ones
        # already done.
        report = self.detonate(FakeHypervisor(fail_on="start"))
        self.assertIs(Outcome.FAILED, report.outcome)
        self.assertIn("start failed on purpose", report.error)
        self.assertTrue(report.outcome.void)

    def test_a_failure_before_containment_still_reverts(self) -> None:
        hv = FakeHypervisor(fail_on="set_link")
        self.detonate(hv)
        self.assertEqual(2, hv.names.count("restore"))

    def test_a_failing_revert_is_recorded_rather_than_swallowed(self) -> None:
        # The next run starts dirty, which the sweep has to be able to see.
        report = self.detonate(FakeHypervisor(fail_on="restore"))
        self.assertIs(Outcome.FAILED, report.outcome)
        after = [s for s in report.steps if s[0] == "restore_after"]
        self.assertTrue(after and "FAILED" in after[0][2], report.steps)


class AnAgentErrorEndsTheWait(LoopFixture):
    """21 Nov: HeyboxChat's agent failed its case copy at 12:18, wrote
    `ringforge-agent-error.txt`, and the host waited out the 8 h limit
    until 16:37 because it only ever looked for `done`.

    The windows here are an hour, and the fake `sleep` returns at once, so a
    wait that ignored the error would spin for an hour of wall time: the
    sleep count is the evidence that it stopped."""

    def setUp(self) -> None:
        super().setUp()
        self.guest = Guest(vm="RingForge-Analysis", baseline="corpus-baseline",
                           readiness_timeout=3600, run_timeout=3600)
        self.sleeps = 0

    def guest_that(self, ready: bool, error: str, done: bool = False):
        def sleep(_seconds: float) -> None:
            self.sleeps += 1
            if self.sleeps > 50:
                raise AssertionError("the host kept waiting after the agent failed")
            if ready and not self.signals.ready.exists():
                self.signals.ready.write_text("up", encoding="utf-8")
                return
            if error and not self.signals.agent_error.exists():
                (self.work / "combined_verdict.json").write_text("{}", encoding="utf-8")
                self.signals.agent_error.write_text(error, encoding="utf-8")
                if done:
                    self.signals.done.write_text("done", encoding="utf-8")
        return sleep

    def test_an_error_after_ready_is_agent_failed_and_not_void(self) -> None:
        report = self.detonate(sleep=self.guest_that(ready=True, error="agent failed: copy"))
        self.assertIs(Outcome.AGENT_FAILED, report.outcome, report.error)
        self.assertFalse(report.outcome.void)
        self.assertFalse(report.usable)
        self.assertIn("copy", report.error)
        self.assertIn(("run", "AGENT FAILED"), [(s[0], s[2]) for s in report.steps])

    def test_what_the_agent_wrote_before_failing_still_comes_home(self) -> None:
        self.detonate(sleep=self.guest_that(ready=True, error="agent failed"))
        self.assertTrue((self.cases / "thing" / "combined_verdict.json").is_file())

    def test_the_host_waits_a_grace_before_the_power_off(self) -> None:
        # Old agents copy their log after writing the error.
        waits = []

        def sleep(seconds):
            waits.append(seconds)
            self.guest_that(ready=True, error="agent failed")(seconds)
        self.detonate(sleep=sleep, error_grace=7.0)
        self.assertIn(7.0, waits)

    def test_an_error_before_ready_is_a_void_that_names_it(self) -> None:
        report = self.detonate(sleep=self.guest_that(ready=False, error="agent failed: no sample"))
        self.assertIs(Outcome.NO_READINESS, report.outcome)
        self.assertTrue(report.outcome.void)
        self.assertIn("no sample", report.error)
        self.assertIsNone(report.collected)

    def test_done_wins_when_both_are_there(self) -> None:
        report = self.detonate(sleep=self.guest_that(ready=True, error="late noise", done=True))
        self.assertIs(Outcome.COMPLETED, report.outcome, report.error)


class OneAgentLifeOneSample(LoopFixture):
    """19 Nov: ten held-out runs were a guest restart mid-run, then a second
    agent life that took its own `scan.stderr.txt` or `detonate.stderr.txt`
    for the sample and signalled done. The host recorded them `completed`
    and usable, because `done` was all it looked at."""

    def guest_writes(self, **files: str):
        def sleep(_seconds: float) -> None:
            if not self.signals.ready.exists():
                for name, text in files.items():
                    (self.work / name.replace("_", "-")
                     if name.startswith("ringforge") else self.work / name
                     ).write_text(text, encoding="utf-8")
                if not self.signals.ready.exists():
                    self.signals.ready.write_text("up", encoding="utf-8")
                return
            if not self.signals.done.exists():
                self.signals.done.write_text("done", encoding="utf-8")
        return sleep

    def test_two_agent_starts_void_the_run(self) -> None:
        report = self.detonate(sleep=self.guest_writes(
            ringforge_agent_starts="2026-11-20T13:37:25Z pid 1\n2026-11-20T14:02:10Z pid 2\n"))
        self.assertIs(Outcome.INVALID, report.outcome)
        self.assertTrue(report.outcome.void)
        self.assertFalse(report.usable)
        self.assertIn("started 2 times", report.error)
        # Kept: it is the evidence for why the run was voided.
        self.assertIsNotNone(report.collected)

    def test_one_agent_start_is_a_normal_run(self) -> None:
        report = self.detonate(sleep=self.guest_writes(
            ringforge_agent_starts="2026-11-20T13:37:25Z pid 1\n"))
        self.assertIs(Outcome.COMPLETED, report.outcome, report.error)

    def test_ready_naming_another_file_voids_the_run(self) -> None:
        report = self.detonate(sleep=self.guest_writes(
            ringforge_ready="collection up at 2026-11-20T14:03:00Z for scan.stderr.txt"))
        self.assertIs(Outcome.INVALID, report.outcome)
        self.assertIn("scan.stderr.txt", report.error)

    def test_ready_naming_the_sample_is_a_normal_run(self) -> None:
        report = self.detonate(sleep=self.guest_writes(
            ringforge_ready="collection up at 2026-11-20T14:03:00Z for thing.exe"))
        self.assertIs(Outcome.COMPLETED, report.outcome, report.error)

    def test_an_invalid_run_is_retried_by_policy(self) -> None:
        self.assertTrue(Outcome.INVALID.void)
        self.assertFalse(Outcome.AGENT_FAILED.void)


class CheckIntegrityFromAnOldAgentsLog(unittest.TestCase):
    """Agents before 21 Nov write neither the starts file nor a named
    `ready`, so the log is all there is. The guest's log is appended across
    the baseline's whole life, which is what these histories model."""

    HISTORY = (
        "[2026-11-13T00:40:06Z] === agent starting ===\n"
        "[2026-11-13T00:40:06Z] FAILED: '\\\\VBOXSVR\\ringforge\\current' does not exist.\n"
        "[2026-11-12T19:00:00Z] === agent starting ===\n"
        "[2026-11-12T19:00:01Z] sample  : thing.exe (12 bytes)\n"
        "[2026-11-12T19:30:00Z] signalled done\n"
    )

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

    def check(self, log: str) -> str:
        from runcontrol.loop import check_integrity
        (self.work / "agent.log").write_text(log, encoding="utf-8")
        return check_integrity(self.work, "thing.exe")

    def test_a_clean_run_after_any_history_passes(self) -> None:
        self.assertEqual("", self.check(self.HISTORY +
            "[2026-11-20T13:37:25Z] === agent starting ===\n"
            "[2026-11-20T13:37:26Z] sample  : thing.exe (12 bytes)\n"
            "[2026-11-20T14:00:00Z] signalled done\n"))

    def test_a_restart_that_took_its_own_log_is_caught(self) -> None:
        # The 19 Nov shape exactly.
        reason = self.check(self.HISTORY +
            "[2026-11-13T09:22:00Z] === agent starting ===\n"
            "[2026-11-13T09:22:01Z] sample  : thing.exe (12 bytes)\n"
            "[2026-11-13T09:48:00Z] === agent starting ===\n"
            "[2026-11-13T09:48:02Z] sample  : scan.stderr.txt (2210 bytes)\n"
            "[2026-11-13T09:49:00Z] signalled done\n")
        self.assertIn("starting again", reason)

    def test_another_sample_after_the_delivered_one_is_caught(self) -> None:
        reason = self.check(
            "[2026-11-13T09:22:01Z] sample  : thing.exe (12 bytes)\n"
            "[2026-11-13T09:48:02Z] sample  : detonate.stderr.txt (7776 bytes)\n")
        self.assertIn("detonate.stderr.txt", reason)

    def test_no_log_or_no_sample_line_passes(self) -> None:
        from runcontrol.loop import check_integrity
        self.assertEqual("", check_integrity(self.work, "thing.exe"))
        self.assertEqual("", self.check("[2026-11-13T00:40:06Z] === agent starting ===\n"))

    def test_the_starts_file_outranks_the_log(self) -> None:
        # A 21 Nov agent writes it, and its log's history is not consulted.
        (self.work / "ringforge-agent-starts").write_text("x pid 1\n", encoding="utf-8")
        self.assertEqual("", self.check(
            "[2026-11-13T09:22:01Z] sample  : thing.exe (12 bytes)\n"
            "[2026-11-13T09:48:00Z] === agent starting ===\n"))


class ARestartSaysWhoRestarted(unittest.TestCase):
    """11 Dec: a restarted agent keeps the guest's own record of the restart
    (`ringforge-restart-evidence.json`), and the void reason names the cause,
    because the closing restore discards the guest's event logs."""

    MESSAGE = ("The process C:\\WINDOWS\\uus\\AMD64\\MoUsoCoreWorker.exe (BENCH) has initiated "
               "the restart of computer BENCH on behalf of user NT AUTHORITY\\SYSTEM for the "
               "following reason: Operating System: Service pack (Planned) Reason Code: "
               "0x80020010 Shutdown Type: restart Comment:")

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        (self.work / "ringforge-agent-starts").write_text(
            "2026-12-11T09:42:40Z pid 5416 boot 2026-12-11T09:42:14Z\n"
            "2026-12-11T10:07:16Z pid 5380 boot 2026-12-11T10:06:54Z\n", encoding="utf-8")

    def evidence(self, events) -> None:
        import json
        # Written by Windows PowerShell 5.1 through Write-Utf8NoBom; a BOM is tolerated too.
        (self.work / "ringforge-restart-evidence.json").write_text(
            json.dumps({"written": "x", "events": events}), encoding="utf-8-sig")

    def reason(self) -> str:
        from runcontrol.loop import check_integrity
        return check_integrity(self.work, "thing.exe")

    def test_the_void_reason_names_the_process_and_its_reason(self) -> None:
        self.evidence([
            {"time": "2026-12-11T10:06:40Z", "id": 1074, "provider": "User32", "message": self.MESSAGE},
            {"time": "2026-12-11T10:06:41Z", "id": 6006, "provider": "EventLog", "message": "stopped"},
        ])
        reason = self.reason()
        self.assertIn("the agent started 2 times", reason)
        self.assertIn("restarted by MoUsoCoreWorker.exe (Operating System: Service pack (Planned))", reason)
        self.assertIn("2026-12-11T10:06:40Z", reason)

    def test_a_reset_nobody_asked_for_says_so(self) -> None:
        self.evidence([{"time": "2026-12-11T10:06:54Z", "id": 41, "provider": "Kernel-Power",
                        "message": "The system has rebooted without cleanly shutting down first."}])
        self.assertIn("reset with no restart requested (event 41", self.reason())

    def test_a_lone_event_written_bare_is_read(self) -> None:
        # ConvertTo-Json writes a one-element array as the element itself.
        import json
        (self.work / "ringforge-restart-evidence.json").write_text(json.dumps({"events": {
            "time": "t", "id": 1074, "message": self.MESSAGE}}), encoding="utf-8")
        self.assertIn("restarted by MoUsoCoreWorker.exe", self.reason())

    def test_no_evidence_or_bad_evidence_keeps_the_old_reason(self) -> None:
        from runcontrol.loop import restart_cause
        plain = self.reason()
        self.assertTrue(plain.endswith("one run of the sample"), plain)
        (self.work / "ringforge-restart-evidence.json").write_text("{not json", encoding="utf-8")
        self.assertEqual(plain, self.reason())
        self.assertEqual("", restart_cause(self.work))


if __name__ == "__main__":
    unittest.main()
