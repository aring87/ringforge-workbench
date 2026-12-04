"""The native memory dumper: ProcDump's `-ma` dump, written by the workbench.

ROADMAP Step 5 (3 Dec). Most of this runs anywhere, with the Windows calls
injected. Two tests dump real, benign processes on Windows and read them back
with the project's own minidump reader, because the property the whole backend
rests on is a fact about dbghelp, not about this code: **a 64-bit Python's dump
of a 32-bit process lists the 32-bit modules.** If a Windows ever stops doing
that, the carver would read every ordinary 32-bit DLL as an unlisted image,
and these fail first.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from dynamic_analysis import process_dump
from dynamic_analysis.memory_dump import (
    DEFAULT_MEMORY_DUMP_BACKEND,
    MemoryDumpSession,
    memory_dump_status,
)
from dynamic_analysis.process_dump import MINIDUMP_FLAGS, dump_command, write_dump


class FakeApi:
    """Records every call; `minidump` writes `payload` into the open file."""

    def __init__(self, *, open_ok=True, create_ok=True, dump_ok=True,
                 payload=b"MDMP" + b"\0" * 60, wow64=True, debug=True, raise_on=None):
        self.open_ok, self.create_ok, self.dump_ok = open_ok, create_ok, dump_ok
        self.payload, self.wow64, self.debug, self.raise_on = payload, wow64, debug, raise_on
        self.closed: list[int] = []
        self.flags = None
        self._path = None

    def enable_debug_privilege(self):
        return self.debug

    def open_process(self, pid):
        if self.raise_on == "open":
            raise OSError("boom")
        return (101, 0) if self.open_ok else (None, 5)

    def is_wow64(self, process):
        return self.wow64

    def create_file(self, path):
        if not self.create_ok:
            return None, 32
        self._path = Path(path)
        self._path.write_bytes(b"")
        return 202, 0

    def minidump(self, process, pid, file, flags):
        self.flags = flags
        # A failed call can still leave bytes behind, which is the case that
        # matters: the session reads any non-empty file as a dump.
        self._path.write_bytes(self.payload)
        return (True, 0) if self.dump_ok else (False, 0x8007012B)

    def close(self, handle):
        self.closed.append(handle)


class WriteDumpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "sample.exe_7024_t5.dmp"

    def test_a_dump_is_written_with_procdump_ma_flags(self):
        api = FakeApi()
        result = write_dump(7024, self.out, api=api)
        self.assertTrue(result["success"], result)
        self.assertEqual(api.flags, MINIDUMP_FLAGS)
        self.assertEqual(MINIDUMP_FLAGS, 0x2 | 0x4 | 0x20 | 0x800 | 0x1000)
        self.assertGreater(result["size"], 0)
        self.assertTrue(result["wow64"])
        self.assertTrue(result["debug_privilege"])
        self.assertEqual(result["backend"], "native")
        self.assertCountEqual(api.closed, [101, 202], "a handle was leaked")

    def test_a_process_that_cannot_be_opened_leaves_no_file(self):
        result = write_dump(7024, self.out, api=FakeApi(open_ok=False))
        self.assertFalse(result["success"])
        self.assertIn("OpenProcess failed", result["error"])
        self.assertEqual(result["win32_error"], 5)
        self.assertFalse(self.out.exists())

    def test_a_file_that_cannot_be_created_closes_the_process(self):
        api = FakeApi(create_ok=False)
        result = write_dump(7024, self.out, api=api)
        self.assertFalse(result["success"])
        self.assertIn("could not create the dump file", result["error"])
        self.assertEqual(api.closed, [101])

    def test_a_failed_dump_removes_what_it_half_wrote(self):
        api = FakeApi(dump_ok=False)
        result = write_dump(7024, self.out, api=api)
        self.assertFalse(result["success"])
        self.assertIn("MiniDumpWriteDump failed", result["error"])
        self.assertIn("0x8007012b", result["error"])
        self.assertFalse(self.out.exists(), "a partial dump survived and would read as a success")
        self.assertCountEqual(api.closed, [101, 202])

    def test_success_with_nothing_written_is_not_a_dump(self):
        result = write_dump(7024, self.out, api=FakeApi(payload=b""))
        self.assertFalse(result["success"])
        self.assertIn("wrote nothing", result["error"])

    def test_it_never_raises(self):
        result = write_dump(7024, self.out, api=FakeApi(raise_on="open"))
        self.assertFalse(result["success"])
        self.assertIn("OSError: boom", result["error"])


class CommandTests(unittest.TestCase):
    def test_from_a_checkout_it_is_this_file_isolated(self):
        # By path, not `-m`: `-m` runs whatever copy of the package is
        # installed, which need not be the code that is running.
        self.assertEqual(
            dump_command(42, "C:\\x\\a.dmp"),
            [sys.executable, "-I", str(Path(process_dump.__file__).resolve()), "42", "C:\\x\\a.dmp"])

    def test_the_child_runs_from_anywhere(self):
        # From a directory with no package in reach, as a GUI started from
        # Explorer or a guest agent may be: `--help` must still load it.
        done = subprocess.run(dump_command(42, "a.dmp")[:3] + ["--help"],
                              cwd=tempfile.mkdtemp(), capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))
        self.assertIn(b"as ProcDump -ma does", done.stdout + done.stderr)

    def test_frozen_it_is_the_cli_beside_the_running_executable(self):
        with mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch("ringforge.resources.app_root", return_value=Path("C:\\RingForge")):
            command = dump_command(42, "C:\\x\\a.dmp")
        self.assertEqual(command, [str(Path("C:\\RingForge") / "ringforge.exe"),
                                   "dump-process", "42", "C:\\x\\a.dmp"])

    def test_the_cli_answers_dump_process(self):
        from ringforge.cli import build_parser, cmd_dump_process
        args = build_parser().parse_args(["dump-process", "42", "C:\\x\\a.dmp"])
        self.assertIs(args.func, cmd_dump_process)
        self.assertEqual((args.pid, args.out), (42, "C:\\x\\a.dmp"))

    def test_main_prints_one_json_line_and_exits_by_the_outcome(self):
        for success, code in ((True, 0), (False, 1)):
            with mock.patch.object(process_dump, "write_dump",
                                   return_value={"success": success, "error": ""}), \
                    mock.patch("sys.stdout") as out:
                self.assertEqual(process_dump.main(["42", "a.dmp"]), code)
            printed = "".join(c.args[0] for c in out.write.call_args_list)
            self.assertEqual(json.loads(printed)["success"], success)

    def test_error_codes_read_as_win32_or_hresult(self):
        self.assertTrue(process_dump.describe_error(5).startswith("win32 error 5"))
        self.assertEqual(process_dump.describe_error(0x8007012B), "error 0x8007012b")


class SessionTests(unittest.TestCase):
    """The session runs the native dumper exactly where it ran ProcDump."""

    def _session(self, tmp):
        session = MemoryDumpSession(output_dir=tmp, dump_offsets=[5], backend="native")
        session._procs = {}
        return session

    def _target(self):
        return {"pid": 7024, "name": "sample.exe", "image": "C:\\s\\sample.exe"}

    def test_procdump_stays_the_default(self):
        self.assertEqual(DEFAULT_MEMORY_DUMP_BACKEND, "procdump")
        self.assertEqual(MemoryDumpSession(output_dir="x").backend, "procdump")

    def test_an_unknown_backend_is_refused(self):
        with self.assertRaises(ValueError):
            MemoryDumpSession(output_dir="x", backend="minidumpwriter")

    def test_a_native_dump_runs_the_child_and_keeps_what_it_says(self):
        tmp = Path(tempfile.mkdtemp())
        session = self._session(tmp)
        seen = {}

        def run(command, **kwargs):
            seen["command"] = command
            seen["timeout"] = kwargs.get("timeout")
            Path(command[-1]).write_bytes(b"MDMP" + b"\0" * 60)
            line = json.dumps({"success": True, "error": "", "wow64": True, "debug_privilege": True})
            return mock.Mock(returncode=0, stdout=line.encode(), stderr=b"")

        with mock.patch("subprocess.run", side_effect=run):
            record = session._dump_one(self._target(), 5, "scheduled")

        self.assertEqual(seen["command"][:2], [sys.executable, "-I"])
        self.assertTrue(seen["command"][2].endswith("process_dump.py"))
        self.assertEqual(seen["command"][3], "7024")
        self.assertEqual(seen["timeout"], 300)
        self.assertTrue(record["success"], record)
        self.assertEqual(record["backend"], "native")
        self.assertTrue(record["wow64"])
        self.assertTrue(record["sha256"])

    def test_a_failed_native_dump_reports_the_childs_reason(self):
        session = self._session(Path(tempfile.mkdtemp()))
        line = json.dumps({"success": False, "error": "OpenProcess failed: win32 error 5 (Access is denied.)"})
        with mock.patch("subprocess.run",
                        return_value=mock.Mock(returncode=1, stdout=line.encode(), stderr=b"")):
            record = session._dump_one(self._target(), 5, "scheduled")
        self.assertFalse(record["success"])
        self.assertEqual(record["error"], "OpenProcess failed: win32 error 5 (Access is denied.)")

    def test_a_hung_native_dump_says_so(self):
        session = self._session(Path(tempfile.mkdtemp()))
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("python", 300)):
            record = session._dump_one(self._target(), 5, "scheduled")
        self.assertIn("the native dumper timed out", record["error"])

    def test_the_shadow_dumps_inside_the_same_suspension(self):
        """Measurement only: the other dumper sees the same frozen memory."""
        tmp = Path(tempfile.mkdtemp())
        session = MemoryDumpSession(output_dir=tmp, dump_offsets=[5], backend="procdump", shadow_backend="native")
        session._procs = {}
        session.procdump = Path("procdump64.exe")
        order = []

        def run(command, **kwargs):
            order.append("procdump" if str(command[0]).endswith("procdump64.exe") else "native")
            Path(command[-1]).write_bytes(b"MDMP" + b"\0" * 60)
            line = json.dumps({"success": True, "error": ""}) if order[-1] == "native" else ""
            return mock.Mock(returncode=0, stdout=line.encode(), stderr=b"")

        with mock.patch("subprocess.run", side_effect=run), \
                mock.patch.object(session, "_suspend", side_effect=lambda pid: order.append("suspend") or True), \
                mock.patch.object(session, "_resume", side_effect=lambda pid: order.append("resume")):
            record = session._dump_one(self._target(), 5, "scheduled")
        self.assertEqual(order, ["suspend", "procdump", "native", "resume"])
        self.assertTrue(record["success"])
        self.assertEqual(Path(record["path"]).name, "sample.exe_7024_t5.dmp")
        shadow = record["shadow"]
        self.assertTrue(shadow["success"], shadow)
        self.assertEqual(Path(shadow["path"]).name, "sample.exe_7024_t5.native.dmp")
        self.assertEqual(shadow["backend"], "native")

    def test_a_shadow_of_the_primary_is_none(self):
        self.assertEqual(MemoryDumpSession(output_dir="x", backend="native", shadow_backend="native").shadow_backend,
                         "")
        with self.assertRaises(ValueError):
            MemoryDumpSession(output_dir="x", shadow_backend="minidumpwriter")

    def test_an_unavailable_shadow_dumper_costs_only_the_shadow(self):
        session = MemoryDumpSession(output_dir=Path(tempfile.mkdtemp()), backend="procdump", shadow_backend="native")
        with mock.patch("dynamic_analysis.memory_dump.find_procdump", return_value=Path("procdump64.exe")), \
                mock.patch("dynamic_analysis.process_dump.native_dump_status",
                           return_value={"available": False, "note": "no dbghelp"}), \
                mock.patch("dynamic_analysis.memory_dump.is_elevated", return_value=False):
            session.start()
        self.assertEqual((session.shadow_backend, session.shadow_error), ("", "no dbghelp"))
        self.assertEqual(session.backend, "procdump")

    def test_a_failed_primary_still_gets_its_shadow(self):
        session = MemoryDumpSession(output_dir=Path(tempfile.mkdtemp()), dump_offsets=[5], backend="native",
                                    shadow_backend="procdump")
        session._procs = {}
        session.procdump = Path("procdump64.exe")

        def run(command, **kwargs):
            if str(command[0]).endswith("procdump64.exe"):
                Path(command[-1]).write_bytes(b"MDMP" + b"\0" * 60)
                return mock.Mock(returncode=1, stdout=b"", stderr=b"")
            line = json.dumps({"success": False, "error": "OpenProcess failed: win32 error 5"})
            return mock.Mock(returncode=1, stdout=line.encode(), stderr=b"")

        with mock.patch("subprocess.run", side_effect=run):
            record = session._dump_one(self._target(), 5, "scheduled")
        self.assertFalse(record["success"])
        self.assertTrue(record["shadow"]["success"])

    def test_start_does_not_need_procdump(self):
        session = MemoryDumpSession(output_dir=Path(tempfile.mkdtemp()), backend="native")
        with mock.patch("dynamic_analysis.memory_dump.find_procdump", return_value=None), \
                mock.patch("dynamic_analysis.process_dump.native_dump_status",
                           return_value={"available": True, "note": ""}), \
                mock.patch("dynamic_analysis.memory_dump.is_elevated", return_value=True), \
                mock.patch("threading.Thread"):
            started = session.start()
        self.assertTrue(started["started"], started)
        self.assertEqual(started["backend"], "native")
        self.assertEqual(started["procdump_path"], "")


class StatusTests(unittest.TestCase):
    def _status(self, *, elevated, native_ok=True, procdump=None, backend="native"):
        with mock.patch("dynamic_analysis.memory_dump.is_elevated", return_value=elevated), \
                mock.patch("dynamic_analysis.memory_dump.find_procdump", return_value=procdump), \
                mock.patch("dynamic_analysis.process_dump.native_dump_status",
                           return_value={"available": native_ok, "note": "" if native_ok else "no dbghelp"}):
            return memory_dump_status(backend=backend)

    def test_native_needs_no_procdump_but_needs_elevation(self):
        self.assertTrue(self._status(elevated=True)["available"])
        status = self._status(elevated=False)
        self.assertFalse(status["available"])
        self.assertIn("Administrator", status["note"])

    def test_native_says_why_it_cannot_run(self):
        status = self._status(elevated=True, native_ok=False)
        self.assertFalse(status["available"])
        self.assertEqual(status["note"], "no dbghelp")

    def test_procdump_still_reads_as_before(self):
        status = self._status(elevated=True, backend="procdump")
        self.assertFalse(status["available"])
        self.assertIn("ProcDump not found", status["note"])
        self.assertEqual(status["backend"], "procdump")


class SettingTests(unittest.TestCase):
    def test_run_config_defaults_to_procdump_and_takes_native(self):
        from dynamic_analysis.run_config import build_config
        self.assertEqual(build_config(Path("s.exe"), Path("c"), {})["memory_dump_backend"], "procdump")
        chosen = build_config(Path("s.exe"), Path("c"), {"dynamic_memory_dump_backend": "native"})
        self.assertEqual(chosen["memory_dump_backend"], "native")

    def test_the_dumper_is_the_analyzers_own_in_the_findings(self):
        from dynamic_analysis.findings import ANALYZER_TOOL_PROCESS_NAMES, _is_analyzer_activity
        self.assertIn("python.exe", ANALYZER_TOOL_PROCESS_NAMES)
        self.assertIn("ringforge.exe", ANALYZER_TOOL_PROCESS_NAMES)
        self.assertTrue(_is_analyzer_activity("ringforge.exe", "C:\\RingForge\\ringforge.exe"))
        # ...but never when the sample is the one with that name.
        self.assertFalse(_is_analyzer_activity("ringforge.exe", "C:\\s\\ringforge.exe",
                                               sample_name="ringforge.exe"))


@unittest.skipUnless(os.name == "nt", "dumps a real process")
class RealDumpTests(unittest.TestCase):
    """Benign processes only: a Python that sleeps, and the 32-bit ping."""

    def _read(self, path):
        from dynamic_analysis import minidump
        dump = minidump.parse(path)
        return dump, [str(m.get("path") or "") for m in dump.modules()]

    def test_a_native_dump_reads_back_whole(self):
        tmp = Path(tempfile.mkdtemp())
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                 creationflags=0x08000000)
        try:
            time.sleep(1.0)
            result = write_dump(child.pid, tmp / "python.dmp")
        finally:
            child.kill()
        self.assertTrue(result["success"], result)
        self.assertFalse(result["wow64"])
        dump, names = self._read(tmp / "python.dmp")
        self.assertEqual(dump.process_id(), child.pid)
        lowered = [n.lower() for n in names]
        self.assertTrue(any(n.endswith("\\ntdll.dll") for n in lowered), names)
        self.assertTrue(any(n.endswith("python.exe") for n in lowered), names)
        self.assertTrue(dump.memory_ranges())
        self.assertTrue(dump.memory_info(), "no memory info: the carver needs every region's protection")
        self.assertFalse(dump.warnings)

    @unittest.skipUnless(Path(r"C:\Windows\SysWOW64\PING.EXE").exists(), "no WOW64 here")
    def test_a_32_bit_process_lists_its_32_bit_modules(self):
        tmp = Path(tempfile.mkdtemp())
        out = tmp / "ping32.dmp"
        child = subprocess.Popen([r"C:\Windows\SysWOW64\PING.EXE", "-n", "60", "127.0.0.1"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 creationflags=0x08000000)
        try:
            time.sleep(1.5)
            # Through the child process, as a run takes it.
            done = subprocess.run(dump_command(child.pid, out), capture_output=True, timeout=120)
        finally:
            child.kill()
        result = json.loads(done.stdout.decode().strip().splitlines()[-1])
        self.assertTrue(result["success"], result)
        self.assertTrue(result["wow64"])
        _, names = self._read(out)
        lowered = [n.lower() for n in names]
        self.assertIn(r"c:\windows\syswow64\ntdll.dll", lowered,
                      f"the 32-bit modules are missing from the module list: {names}")
        self.assertIn(r"c:\windows\syswow64\kernel32.dll", lowered)
        self.assertTrue(any(n.endswith(r"\syswow64\ping.exe") for n in lowered), names)


if __name__ == "__main__":
    unittest.main()
