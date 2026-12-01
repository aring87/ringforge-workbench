"""Whether a detonation may start on this machine. One rule, used by both gates.

The orchestrator and the Dynamic Analysis window each refused only
`uncontained` until 1 Dec. That level is decided by
`network_capture.network_isolation_status`, which was written for the guest:
a default route counts as reaching the internet only through a VirtualBox NAT
gateway (`10.0.x.2`), or when `contained_gateway` is set and the route goes
elsewhere -- and nothing sets `contained_gateway`. On a workstation, the one
route out goes through an ordinary router, and reads as contained.

So the Run path on the analyst's own machine, connected to the internet,
reached `run_dynamic_analysis` (shown on 1 Dec with execution replaced): the
probe answered `warning` there only because of an IPv6 route, and would have
answered `ok` without one.

**Refused now, in this order:**

* `uncontained` -- a route out through a NAT or an unexpected gateway, as
  before;
* physical hardware -- `bench_profile` says this machine is not an analysis
  VM, so the route test above does not describe it;
* `warning` -- a second adapter with a default route, or an IPv6 default
  route: a path out that the simulated internet does not cover.

All 799 bench runs the sweeps left read `ok` on the VirtualBox guest, one
route via the host-only `192.168.56.1` and no IPv6, so none of them would have
been refused.

**`looks_like_vm: None` is not refused.** It means the probe could not ask --
not a Windows host, or no identity strings readable -- and the route test
still applies. The gates say so rather than reading it as either answer.

`allow_uncontained` in the run config remains the one override, and remains
absent from the window on purpose.
"""

from __future__ import annotations

from typing import Any, Mapping

PHYSICAL_HARDWARE = (
    "This machine looks like physical hardware, not an analysis VM: no "
    "hypervisor vendor string and no guest-additions service was found. "
    "RingForge detonates samples only in an analysis VM: the containment check "
    "reads routes the way a VirtualBox guest has them, and on a workstation a "
    "route through an ordinary router reads as contained. Run the sample in the "
    "guest."
)

WARNING = (
    "{note} A path out that the simulated internet does not cover is not "
    "containment."
)


def detonation_refusal(isolation: Mapping[str, Any] | None,
                       profile: Mapping[str, Any] | None) -> str | None:
    """Why a detonation must not start here, or None when it may.

    `isolation` is `network_isolation_status()`; `profile` is `bench_profile()`.
    """
    isolation = isolation if isinstance(isolation, Mapping) else {}
    profile = profile if isinstance(profile, Mapping) else {}
    level = isolation.get("level")
    if level == "uncontained":
        return str(isolation.get("note") or "The guest is not contained.")
    if profile.get("looks_like_vm") is False:
        return PHYSICAL_HARDWARE
    if level == "warning":
        return WARNING.format(note=str(isolation.get("note") or "Traffic can leave this machine.").strip())
    return None
