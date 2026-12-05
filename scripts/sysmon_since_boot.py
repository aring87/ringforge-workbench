"""Read what Sysmon recorded this boot, and attribute it to a persisted payload.

    .venv\\Scripts\\python.exe scripts\\sysmon_since_boot.py ^
        --out C:\\logon-capture --image PlatformRuntime.exe

**This starts nothing.** Sysmon's driver is boot-start and its service
auto-start, so it was already recording before the logon that launched the
payload -- on every run this project has ever done, including the two
`ce0d08be...` detonations. The events are in the channel; this reads them.

That is what makes it the one collector with no ordering problem. The Procmon
logon capture has to be armed before a boot and then win a race against an
`ONLOGON` task, and the first attempt at that lost by 3m51s. Nothing here can
be late, because nothing here has to start.

**What it cannot see is reads.** There is no registry-read or file-read event
in Sysmon, at any configuration. An absence in this output is not evidence that
the payload read nothing -- that is what the Procmon capture is still for, and
`reads_covered: false` is in every manifest so the two cannot be confused.

`--image` is required and is refused by default rather than defaulted, for the
same reason `--analyse` refuses it in `logon_capture.py`: an ordinary boot
starts dozens of processes and makes ~450 VM-artifact registry reads of its
own, so a window with nothing to attribute to reports Windows as the sample.
Pass `--no-image` deliberately to read the whole boot unattributed.

**`--from-trace`** (Step 5) reads a logon capture armed with `--backend etw`
instead of Sysmon's channel: its kernel and provider traces in `--out`, made
into Sysmon's events by the run's Sysmon stand-in, attributed the same way,
written to the same `sysmon_boot.json`. No Sysmon is needed. Its window is the
capture's, not the boot's, so it also checks the gate's claim -- the payload
started after the capture signalled ready -- and says what no trace carries:
named pipes and registry value data.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dynamic_analysis.logon_capture import LOGON_PROVIDER_ETL  # noqa: E402
from dynamic_analysis.sysmon_collector import (  # noqa: E402
    collect_from_traces,
    collect_since_boot,
    sysmon_status,
)


def _print_report(status: dict, summary: dict) -> None:
    boot = status.get("boot_time", {})
    uptime = f", uptime {boot['uptime_seconds']}s" if "uptime_seconds" in boot else ""
    print(f"boot        {boot.get('since_utc') or 'UNKNOWN'}"
          f"  (source {boot.get('source') or '-'}{uptime})")
    if boot.get("note"):
        print(f"  ! {boot['note']}")

    if not status.get("success"):
        print(f"\ncollection FAILED: {status.get('error') or 'unknown'}")
        if status.get("diagnosis"):
            print(f"  {status['diagnosis']}")
        return

    print(f"events      {status.get('event_count', 0):,}"
          f"  ({status.get('first_event', '')} .. {status.get('last_event', '')})")
    if status.get("truncated"):
        print(f"  ! {status['truncation_note']}")
    if status.get("diagnosis"):
        print(f"  ! {status['diagnosis']}")

    payload = status.get("payload", {})
    if payload.get("seen"):
        offset = payload.get("seconds_after_boot")
        print(f"payload     {payload['image']} started {payload['first_seen']}"
              f"  ({offset}s after boot)"
              f"  {payload['process_creates']} process create(s),"
              f" pids {payload['pids']}")
    else:
        print(f"payload     {payload.get('image') or '(none given)'}: NOT SEEN")
    ordering = status.get("ordering") or {}
    if ordering.get("holds") is not None:
        verdict = ("holds: the capture was ready first" if ordering["holds"] else
                   "DOES NOT HOLD: the payload started before the capture was ready")
        print(f"ordering    ready {ordering['ready_seconds_after_boot']}s, payload "
              f"{ordering['payload_seconds_after_boot']}s after boot -- {verdict}")
    if status.get("provider_note"):
        print(f"  ! {status['provider_note']}")
    if status.get("lineage_note"):
        print(f"  ! {status['lineage_note']}")

    coverage = status.get("coverage") or {}
    if coverage.get("note"):
        print(f"  ! {coverage['note']}")

    counts = summary.get("counts") or {}
    if counts:
        ordered = sorted(counts.items(), key=lambda item: -item[1])
        print("machine     " + "  ".join(f"{name}={count}" for name, count in ordered[:12]))
        print("            (the whole box, not the payload -- see below)")

    # The payload's own events, which is the question this script exists for.
    # Printed after the machine-wide line and labelled, because a reader
    # skimming `ProcessCreate=351` next to a payload that made one of them will
    # credit the machine's boot to the sample.
    activity = status.get("payload_activity") or {}
    if activity.get("attributed"):
        own = activity.get("counts") or {}
        if own:
            ordered = sorted(own.items(), key=lambda item: -item[1])
            print(f"payload's   {activity['event_total']} events -- "
                  + "  ".join(f"{name}={count}" for name, count in ordered[:12]))
        else:
            print("payload's   0 events beyond its own start")

        for label, key in (
            ("  spawned", "processes_created"),
            ("  wrote", "registry_values_set"),
            ("  keys", "registry_keys_touched"),
            ("  files", "files_created"),
            ("  dns", "dns_queries"),
            ("  network", "network_targets"),
            ("  pipes", "named_pipes"),
        ):
            values = activity.get(key) or []
            for value in values[:10]:
                print(f"{label:<11} {value}")
            if len(values) > 10:
                print(f"{label:<11} (+{len(values) - 10} more)")

    for label, key in (("dns", "dns_queries"), ("network", "network_targets"),
                       ("pipes", "named_pipes")):
        values = summary.get(key) or []
        if values:
            extra = f"  (+{len(values) - 12} more)" if len(values) > 12 else ""
            print(f"{label:<11} " + ", ".join(str(v) for v in values[:12]) + extra)

    highlights = summary.get("highlights") or []
    if highlights:
        print(f"highlights  {len(highlights)} attributed to the payload")
        for item in highlights[:20]:
            print(f"  [{item.get('severity', '?')}] {item.get('title', '')}"
                  f"  {item.get('detail', '')}".rstrip())
    else:
        print("highlights  none attributed to the payload")

    # Kept visible for the reason the summary keeps them: "nothing happened"
    # and "it happened and was somebody else's" are different results.
    other = summary.get("other_process_events_excluded", 0)
    if other:
        print(f"            ({other} high-signal events by processes outside "
              "the payload tree)")

    if status.get("source") == "etw":
        print("\nreads       not here -- the reads the trace saw are in logon_capture.csv")
        for name, why in (status.get("not_collected") or {}).items():
            print(f"not seen    {name.replace('_', ' ')}: {why}")
        return
    print("\nreads       NOT COVERED -- Sysmon has no read event. "
          "An absence here says nothing about what the payload read.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, help="directory for the evtx and json")
    parser.add_argument("--image", default="", help="the persisted payload's image name")
    parser.add_argument(
        "--no-image", action="store_true",
        help="read the whole boot with no attribution, deliberately",
    )
    parser.add_argument("--max-events", type=int, default=20000)
    parser.add_argument(
        "--from-trace", action="store_true",
        help="read an ETW logon capture's traces in --out instead of Sysmon's channel",
    )
    args = parser.parse_args(argv)

    if not args.image and not args.no_image:
        parser.error(
            "--image is required: an ordinary boot starts dozens of processes "
            "and a window with nothing to attribute to reports Windows as the "
            "sample. Pass --no-image to read it unattributed anyway."
        )

    out = Path(args.out)
    if args.from_trace:
        manifest_path = out / "logon_capture.json"
        try:
            capture = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"no readable logon capture manifest at {manifest_path}: {error}", file=sys.stderr)
            return 2
        if capture.get("backend") != "etw":
            print(f"{manifest_path} is not an ETW capture (backend "
                  f"{capture.get('backend') or 'procmon'}); read Sysmon's channel instead",
                  file=sys.stderr)
            return 2
        events, summary, status = collect_from_traces(
            capture.get("backing_file") or out / "logon_capture.etl",
            capture.get("provider_trace") or out / LOGON_PROVIDER_ETL,
            args.image,
            capture,
        )
    else:
        preflight = sysmon_status()
        if not preflight.get("available"):
            print(f"Sysmon is not collectable here: {preflight.get('note', '')}", file=sys.stderr)
            return 2

        out.mkdir(parents=True, exist_ok=True)
        events, summary, status = collect_since_boot(
            out / "sysmon_boot.evtx",
            image_name=args.image,
            max_events=args.max_events,
        )

    manifest = {"status": status, "summary": summary, "event_count": len(events)}
    manifest_path = out / "sysmon_boot.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, default=str), encoding="utf-8"
    )

    _print_report(status, summary)
    print(f"\nwrote {manifest_path}")
    return 0 if status.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
