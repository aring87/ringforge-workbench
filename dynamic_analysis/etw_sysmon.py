"""Sysmon's events from ETW: ROADMAP Step 5, Sysmon's partial replacement.

The pipeline reads Sysmon as a list of event dicts -- `event_id`,
`event_name`, `timestamp`, `process_id` and `data` keyed by Sysmon's own field
names -- through `summarize_sysmon_events`, `sample_descendant_pids` and
`payload_activity`. This module writes the same dicts from the run's kernel
trace (the one the ETW activity backend records) and the provider trace
(`etw_session.ProviderTrace`), so nothing after the list has to change.

What reached the findings across 856 runs, and where each comes from here
(measured 4 Dec; HANDOFF, *Pick up here — 4 Dec, Sysmon's partial
replacement*):

* **8 CreateRemoteThread** (8 runs, high): a kernel Thread Start logged in a
  process other than the thread's owner. Leaving out each new process's
  first thread (its creator makes it) and the System process, this fired 0
  times in 18 s of a busy PC, and caught the host run's remote thread with
  its exact thread id and start address.
* **25 ProcessTampering, "Image is replaced"** (20 runs, high): a process's
  main image unloaded before the process began to terminate. At an ordinary
  exit Windows logs the termination first and the unloads after; the host
  run's unmapped `cmd.exe` came the other way round, in the context of the
  process that did it -- which Sysmon's event does not name, so it is added
  as `TamperingProcessId`. 0 times in the busy 18 s.
  The other way to hollow leaves the main image mapped: the creator writes
  the payload elsewhere in a child it has made suspended and points the
  child's thread at it. So a SetThreadContext by a process with a child that
  has not begun to run is a 25 as well, with `CONTEXT_TYPE` as its Type. On
  the held-out malware (201 runs, 26 Dec) the call came 9 to 45 ms after a
  child's create 8 times, in the 5 runs whose unload never came, and Sysmon
  had 8 of its 25 there; the 3 other runs with the call had no child to go
  with it. That the child had not run could not be checked on those, whose
  traces were gone; it is asked because .NET sets its own threads' contexts.
* **22 DnsQuery** (156 runs): DNS-Client 3008, logged in the asking process
  with the status and the answers -- the event Sysmon's own 22 is made from.
* **1, 5, 3, 11, 12, 13** -- process creates and exits, connects, file
  creates, registry writes: the kernel events `etw_activity` already turns
  into Procmon's rows, re-labelled. Event 13 has no `Details`: the value data
  is not in any trace (`etw_session.SYSMON_PROVIDERS` says why).
* **6 DriverLoad**: an image loaded into the System process, signed when its
  signature level says so.
* **10 ProcessAccess**, which the bench's Sysmon config never collected: only
  an open of LSASS, from Kernel-Audit-API-Calls 5. Every other open is left
  out -- 2,100 in 10 s on the host, most of them the full-access opens every
  process creation makes -- and LSASS is the one target the summary scores.
* **21 WMI binding**: WMI-Activity 5861. WMI persistence is read by the native
  Autoruns reader as well.
* **SetThreadContext**, Kernel-Audit-API-Calls 4, under `ETW_ONLY_EVENTS`: it
  names no target, so on its own it is counted and never highlighted. With a
  child just started it is evidence, as 25 above.

Not here: 17/18 pipes (3 runs, low) -- the kernel trace logged no named-pipe
opens at all -- and Sysmon's hashes, which nothing reads.
"""
from __future__ import annotations

import bisect
import datetime
import functools
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from dynamic_analysis import etw_activity as ea
from dynamic_analysis import etw_reader

THREAD_GUID = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
DNS_GUID = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"
AUDIT_GUID = "e02a841c-75a3-4fa7-afc8-ae09cf9b7f23"
WMI_GUID = "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa"

#: Sysmon's names for the ids made here (`sysmon_collector.EVENT_NAMES`).
EVENT_NAMES = {1: "ProcessCreate", 3: "NetworkConnect", 5: "ProcessTerminate", 6: "DriverLoad",
               8: "CreateRemoteThread", 10: "ProcessAccess", 11: "FileCreate", 12: "RegistryCreateDelete",
               13: "RegistrySetValue", 21: "WmiEventConsumerToFilter", 22: "DnsQuery", 25: "ProcessTampering"}
#: Events Sysmon has no id for. Counted in the summary, never highlighted:
#: `summarize_sysmon_events` highlights only Sysmon's ids.
ETW_ONLY_EVENTS = {1001: "SetThreadContext"}

#: The Procmon operations whose rows become Sysmon events.
ACTIVITY_OPERATIONS = {"Process Create", "Process Start", "Process Exit", "CreateFile", "RegCreateKey",
                       "RegSetValue", "RegDeleteValue", "RegDeleteKey", "TCP Connect", "TCP Accept", "UDP Send"}

SYSTEM_PIDS = (0, 4, ea.NO_PID)
#: The System process's child that holds compressed memory. Windows makes its
#: worker threads in whatever process touches memory at that moment, so each
#: looked like a remote thread: 191 of 201 runs on 26 Dec.
COMPRESSION_PROCESS = "memcompression"
#: How long after starting a child its creator's SetThreadContext can be about
#: it, in 100 ns: 30 s, against 45 ms at most on 26 Dec, provided the child has
#: not begun to run. The create and the call come from two sessions, each with
#: its own reading of the clock, hence the slack of 0.1 s.
CONTEXT_WINDOW = 30 * 10_000_000
CONTEXT_SLACK = 10_000_000 // 10
CONTEXT_TYPE = "Thread context set by the creator"
#: DNS-Client 3008 with ERROR_INVALID_PARAMETER: an attempt the client makes
#: and abandons before the real query, seen before every lookup on 4 Dec.
DNS_ABANDONED = 87
_CREATED = re.compile(r"OpenResult: (Created|Overwritten|Superseded)\b")
_CHILD = re.compile(r"\bPID: (\d+)")
_PARENT = re.compile(r"\bParent PID: (\d+)")


def _base(path: object) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


@functools.lru_cache(maxsize=ea.CACHED)
def _iso_second(seconds: int) -> str:
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def iso_time(filetime: int) -> str:
    """Sysmon's System/TimeCreated: UTC, to the 100 ns, with a Z."""
    seconds, hundreds = divmod(filetime - ea.FILETIME_UNIX_EPOCH, 10_000_000)
    return f"{_iso_second(seconds)}.{hundreds:07d}Z"


def utc_time(filetime: int) -> str:
    """Sysmon's UtcTime field: to the millisecond, no zone letter."""
    text = iso_time(filetime)
    return text[:10] + " " + text[11:23]


class _Images:
    """Each PID's main image over time: who it was when an event came."""

    def __init__(self):
        self._times: dict[int, list[int]] = {}
        self._paths: dict[int, list[str]] = {}

    def add(self, pid: int, filetime: int, path: str) -> None:
        times = self._times.setdefault(pid, [])
        index = bisect.bisect_right(times, filetime)
        times.insert(index, filetime)
        self._paths.setdefault(pid, []).insert(index, path)

    def at(self, pid: int, filetime: int) -> str:
        times = self._times.get(pid)
        if not times:
            return ""
        index = bisect.bisect_right(times, filetime)
        return self._paths[pid][max(index - 1, 0)]


class SysmonConverter:
    """Feed it the kernel trace's events in order, then the provider trace's,
    then take the events."""

    def __init__(self, paths: ea.PathTranslator):
        self.paths = paths
        self.activity = ea.Converter(paths, ACTIVITY_OPERATIONS)
        self.names: dict[int, str] = {}
        self.images = _Images()
        self.started: set[int] = set()
        self.threads: Counter = Counter()
        self.terminating: set[int] = set()
        self.compression: set[int] = set()
        self.contexts: list[tuple[int, int]] = []
        # Started and not yet running, and when each PID's processes began to:
        # the kernel maps the executable and ntdll, the process loads the rest.
        self.waiting: set[int] = set()
        self.ran: dict[int, list[int]] = {}
        self.tampered: list[tuple[int, int]] = []
        self.made: list[tuple[int, dict[str, Any]]] = []
        self.counts: Counter = Counter()
        # Asked of every event fed, and the same for every event of a kind.
        self._activity_wants = functools.lru_cache(maxsize=None)(self.activity.want)
        self._dns_seen: set[tuple] = set()

    # -- the kernel trace ----------------------------------------------------

    def want_kernel(self, provider_id: str, number: int, version: int) -> bool:
        if self.activity.want(provider_id, number, version):
            return True
        if provider_id == ea.PROCESS_GUID:
            return True
        if provider_id == THREAD_GUID:
            return number == 1
        if provider_id == ea.IMAGE_GUID:
            return number in (2, 3, 10)
        return False

    def feed_kernel(self, event: etw_reader.EtwEvent) -> None:
        number = event.event_id or event.opcode
        if self._activity_wants(event.provider_id, number, event.version):
            self.activity.feed(event)
        if event.provider_id == ea.PROCESS_GUID:
            self._process(event)
        elif event.provider_id == THREAD_GUID and event.opcode == 1:
            self._thread(event)
        elif event.provider_id == ea.IMAGE_GUID:
            self._image(event)

    def _process(self, event) -> None:
        fields = event.fields
        pid = int(fields.get("ProcessId", 0) or 0)
        if event.opcode in (1, 3):                                # Start, DCStart
            self.names[pid] = str(fields.get("ImageFileName", "") or "")
            # Named so and System's own child: anything can carry the name.
            if self.names[pid].lower() == COMPRESSION_PROCESS and int(fields.get("ParentId", 0) or 0) == 4:
                self.compression.add(pid)
            else:
                self.compression.discard(pid)
            if event.opcode == 1:
                self.started.add(pid)
                self.waiting.add(pid)
                self.threads[pid] = 0
                self.terminating.discard(pid)
        elif event.opcode == 11:                                  # Terminate: teardown begins
            self.terminating.add(pid)

    def _thread(self, event) -> None:
        fields = event.fields
        owner = int(fields.get("ProcessId", 0) or 0)
        creator = event.process_id
        first = owner in self.started and self.threads[owner] == 0
        self.threads[owner] += 1
        if creator in SYSTEM_PIDS or owner in SYSTEM_PIDS or creator == owner or first:
            return
        if owner in self.compression:
            self.counts["compression_threads_left_out"] += 1
            return
        self.counts["remote_threads"] += 1
        self._make(8, event.timestamp, creator, {
            "SourceProcessId": str(creator),
            "SourceImage": self._image_of(creator, event.timestamp),
            "TargetProcessId": str(owner),
            "TargetImage": self._image_of(owner, event.timestamp),
            "NewThreadId": str(fields.get("TThreadId", "")),
            "StartAddress": f"0x{int(fields.get('Win32StartAddr', 0) or 0):016X}",
            "StartModule": "",
            "StartFunction": "",
        })

    def _image(self, event) -> None:
        fields = event.fields
        pid = int(fields.get("ProcessId", 0) or 0)
        path = self.paths.file(str(fields.get("FileName", "") or ""))
        name = self.names.get(pid, "").lower()
        if event.opcode == 10 and pid in (0, 4):
            level = int(fields.get("SignatureLevel", 0) or 0)
            self._make(6, event.timestamp, 4, {
                "ImageLoaded": path, "Hashes": "", "Signed": "true" if level > 1 else "false",
                "Signature": "", "SignatureStatus": "", "SignatureLevel": str(level),
            })
            return
        if event.opcode == 10 and pid in self.waiting and _base(path) not in (name, "ntdll.dll"):
            self.waiting.discard(pid)
            self.ran.setdefault(pid, []).append(event.timestamp)
        if event.opcode in (3, 10) and name and _base(path) == name:
            # DCStart: alive when the trace began, so this was its image from the start.
            self.images.add(pid, 0 if event.opcode == 3 else event.timestamp, path)
        elif event.opcode == 2 and name and _base(path) == name and pid not in SYSTEM_PIDS \
                and pid not in self.terminating:
            self.counts["images_replaced"] += 1
            self._tampering(event.timestamp, pid, path, "Image is replaced", event.process_id)

    def _tampering(self, at: int, pid: int, image: str, kind: str, by: int) -> None:
        self.tampered.append((pid, at))
        self._make(25, at, pid, {
            "ProcessId": str(pid), "Image": image, "Type": kind,
            "TamperingProcessId": str(by), "TamperingImage": self._image_of(by, at),
        })

    # -- the provider trace --------------------------------------------------

    @staticmethod
    def want_providers(provider_id: str, number: int, version: int) -> bool:
        if provider_id == DNS_GUID:
            return number == 3008
        if provider_id == AUDIT_GUID:
            return number in (4, 5)
        if provider_id == WMI_GUID:
            return number == 5861
        return False

    def feed_providers(self, event: etw_reader.EtwEvent) -> None:
        fields, pid, at = event.fields, event.process_id, event.timestamp
        if event.provider_id == DNS_GUID and event.event_id == 3008:
            status = int(fields.get("QueryStatus", 0) or 0)
            name = str(fields.get("QueryName", "") or "")
            results = str(fields.get("QueryResults", "") or "")
            key = (pid, name.lower(), status, results)
            if status == DNS_ABANDONED or key in self._dns_seen:
                return
            self._dns_seen.add(key)
            self._make(22, at, pid, {"ProcessId": str(pid), "QueryName": name, "QueryStatus": str(status),
                                     "QueryResults": results, "Image": self._image_of(pid, at), "User": ""})
        elif event.provider_id == AUDIT_GUID and event.event_id == 5:
            target = int(fields.get("TargetProcessId", 0) or 0)
            if int(fields.get("ReturnCode", 0) or 0) != 0:
                return
            target_image = self._image_of(target, at)
            if _base(target_image) != "lsass.exe":
                self.counts["process_opens_left_out"] += 1
                return
            self._make(10, at, pid, {
                "SourceProcessId": str(pid), "SourceThreadId": str(event.thread_id),
                "SourceImage": self._image_of(pid, at), "TargetProcessId": str(target),
                "TargetImage": target_image, "GrantedAccess": f"0x{int(fields.get('DesiredAccess', 0) or 0):x}",
                "CallTrace": "",
            })
        elif event.provider_id == AUDIT_GUID and event.event_id == 4:
            if int(fields.get("ReturnCode", 0) or 0) == 0:
                self.contexts.append((at, pid))
                self._make(1001, at, pid, {"ProcessId": str(pid), "Image": self._image_of(pid, at),
                                           "ThreadId": str(event.thread_id)})
        elif event.provider_id == WMI_GUID and event.event_id == 5861:
            consumer = str(fields.get("CONSUMER", "") or "")
            self._make(21, at, pid, {"EventType": "WmiBindingEvent", "Operation": "Created",
                                     "Consumer": consumer, "Filter": str(fields.get("ESS", "") or ""),
                                     "Namespace": str(fields.get("Namespace", "") or ""), "Name": consumer})

    # -- the events ----------------------------------------------------------

    def _image_of(self, pid: int, filetime: int) -> str:
        return self.images.at(pid, filetime) or self.names.get(pid, "")

    def _make(self, event_id: int, filetime: int, actor: int, data: dict[str, Any]) -> None:
        data = {"RuleName": "-", "UtcTime": utc_time(filetime), **data}
        self.made.append((filetime, {
            "event_id": event_id,
            "event_name": EVENT_NAMES.get(event_id) or ETW_ONLY_EVENTS.get(event_id) or f"Event{event_id}",
            "timestamp": iso_time(filetime),
            "process_id": str(data.get("ProcessId", "")),
            # The process the event was logged in, as Sysmon's System block
            # carries the service's: what `_actor_pid` falls back on.
            "execution_process_id": str(actor),
            "data_values": [str(v) for v in data.values()],
            "image": str(data.get("Image", "") or ""),
            "user": "",
            "data": data,
            "source": "etw",
        }))

    @staticmethod
    def _needed(row: dict[str, Any]) -> bool:
        """Is this row one an event is made from? Most are files opened."""
        op = row["Operation"]
        if op == "CreateFile":
            return row["Result"] == "SUCCESS" and _CREATED.search(row["Detail"]) is not None
        return not op.startswith("Reg") or row["Result"] == "SUCCESS"

    def _from_rows(self) -> None:
        rows = [row for row in self.activity.finished() if self._needed(row)]
        self.activity.close()
        # One record per process started, not per PID: a PID comes back within
        # seconds, and the later process must not take the earlier one's place
        # (`779401e8c1b4`, whose payload's PID went to ProcDump 22 s later).
        creates: list[dict[str, Any]] = []
        by_pid: dict[int, list[dict[str, Any]]] = {}

        def started(pid: int, at: int, image: str = "", creator: int = 0, command_line: str = "") -> dict[str, Any]:
            record = {"pid": pid, "at": at, "image": image, "creator": creator, "command_line": command_line}
            creates.append(record)
            by_pid.setdefault(pid, []).append(record)
            return record

        for row in rows:
            op, at, pid = row["Operation"], row["_filetime"], int(row["PID"] or 0)
            if op == "Process Create":
                child = _CHILD.search(row["Detail"])
                if child:
                    line = row["Detail"].split("Command line: ", 1)
                    started(int(child.group(1)), at, row["Path"], pid, line[1] if len(line) > 1 else "")
                    self.images.add(int(child.group(1)), at, row["Path"])
            elif op == "Process Start":
                parent = _PARENT.search(row["Detail"])
                record = by_pid[pid][-1] if pid in by_pid else None
                if record is None or record["at"] != at:
                    record = started(pid, at)
                record["parent"] = int(parent.group(1)) if parent else record["creator"]
        for record in creates:
            child, parent = record["pid"], record.get("parent") or record["creator"] or 0
            above = [other for other in by_pid.get(parent, ()) if other["at"] <= record["at"]]
            self._make(1, record["at"], record["creator"] or parent, {
                "ProcessGuid": "", "ProcessId": str(child), "Image": record["image"],
                "CommandLine": record["command_line"], "CurrentDirectory": "", "User": "", "Hashes": "",
                "ParentProcessGuid": "", "ParentProcessId": str(parent),
                "ParentImage": self._image_of(parent, record["at"]),
                "ParentCommandLine": above[-1]["command_line"] if above else "",
            })
        self._hollowed(creates, [(int(row["PID"] or 0), row["_filetime"]) for row in rows
                                 if row["Operation"] == "Process Exit"])
        udp_seen: set[tuple] = set()
        for row in rows:
            op, at, pid = row["Operation"], row["_filetime"], int(row["PID"] or 0)
            image = self._image_of(pid, at) or row["Process Name"]
            if op == "Process Exit":
                self._make(5, at, pid, {"ProcessId": str(pid), "Image": image, "User": ""})
            elif op == "CreateFile":
                self._make(11, at, pid, {"ProcessId": str(pid), "Image": image, "TargetFilename": row["Path"],
                                         "CreationUtcTime": utc_time(at), "User": ""})
            elif op.startswith("Reg"):
                kind = {"RegCreateKey": (12, "CreateKey"), "RegDeleteKey": (12, "DeleteKey"),
                        "RegDeleteValue": (12, "DeleteValue"), "RegSetValue": (13, "SetValue")}[op]
                data = {"EventType": kind[1], "ProcessId": str(pid), "Image": image, "TargetObject": row["Path"],
                        "User": ""}
                if kind[0] == 13:
                    data["Details"] = ""
                self._make(kind[0], at, pid, data)
            elif op in ("TCP Connect", "TCP Accept", "UDP Send"):
                source, _, destination = row["Path"].partition(" -> ")
                source_ip, _, source_port = source.rpartition(":")
                destination_ip, _, destination_port = destination.rpartition(":")
                if op == "UDP Send":
                    flow = (pid, destination_ip, destination_port)
                    if flow in udp_seen:
                        continue
                    udp_seen.add(flow)
                self._make(3, at, pid, {
                    "ProcessId": str(pid), "Image": image, "User": "",
                    "Protocol": "udp" if op.startswith("UDP") else "tcp",
                    "Initiated": "false" if op == "TCP Accept" else "true",
                    "SourceIsIpv6": "true" if ":" in source_ip else "false", "SourceIp": source_ip,
                    "SourceHostname": "", "SourcePort": source_port,
                    "DestinationIsIpv6": "true" if ":" in destination_ip else "false",
                    "DestinationIp": destination_ip, "DestinationHostname": "", "DestinationPort": destination_port,
                })

    def _hollowed(self, creates: list[dict[str, Any]], exits: list[tuple[int, int]]) -> None:
        """A SetThreadContext by a process whose newest child has not begun to
        run, as that child's tampering: once a child, and not where the
        child's image was already seen replaced."""
        children: dict[int, list[dict[str, Any]]] = {}
        for record in creates:
            children.setdefault(record["creator"], []).append(record)
        for at, pid in self.contexts:
            for child in reversed(children.get(pid, ())):
                if not -CONTEXT_SLACK <= at - child["at"] <= CONTEXT_WINDOW:
                    continue
                over = [when for when in self.ran.get(child["pid"], ()) if when >= child["at"]]
                over += [when for gone, when in exits if gone == child["pid"] and when >= child["at"]]
                if over and min(over) + CONTEXT_SLACK < at:
                    continue
                if not any(done == child["pid"] and when >= child["at"] for done, when in self.tampered):
                    self.counts["contexts_set_in_a_new_child"] += 1
                    self._tampering(max(at, child["at"]), child["pid"], child["image"], CONTEXT_TYPE, pid)
                break

    def finish(self) -> list[dict[str, Any]]:
        self._from_rows()
        self.made.sort(key=lambda item: item[0])
        return [event for _, event in self.made]


def convert(kernel_etl: str | Path, provider_etl: str | Path | None = None,
            paths: Optional[ea.PathTranslator] = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Sysmon-shaped events from the run's two traces."""
    if paths is None:
        here = ea.PathTranslator.for_this_machine()
        paths = ea.PathTranslator(dict(here.devices), "", here.control_set, classes_root=False)
    converter = SysmonConverter(paths)
    kernel = etw_reader.read_etl(kernel_etl, converter.feed_kernel, want=converter.want_kernel)
    stats: dict[str, Any] = {"kernel_events": kernel["events"], "kernel_events_lost": kernel["events_lost"],
                             "kernel_callback_errors": kernel["callback_errors"]}
    if provider_etl and Path(provider_etl).is_file():
        providers = etw_reader.read_etl(provider_etl, converter.feed_providers, want=converter.want_providers)
        stats.update({"provider_events": providers["events"], "provider_events_lost": providers["events_lost"],
                      "provider_callback_errors": providers["callback_errors"]})
    else:
        stats["provider_events"] = None
    events = converter.finish()
    stats["events"] = dict(Counter(event["event_name"] for event in events))
    stats.update(dict(converter.counts))
    stats.update({f"activity_{key}": value for key, value in converter.activity.counts.items()})
    return events, stats
