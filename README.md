# RingForge Workbench

[![Release](https://img.shields.io/badge/release-v1.13.0-blue)](https://github.com/aring87/ringforge-workbench/releases)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6)](https://github.com/aring87/ringforge-workbench)
[![Python](https://img.shields.io/badge/python-3.12-yellow)](https://www.python.org/)
[![Analysis](https://img.shields.io/badge/analysis-static%20%7C%20dynamic%20%7C%20api%20%7C%20spec%20%7C%20browser%20extension-orange)](https://github.com/aring87/ringforge-workbench)
[![Status](https://img.shields.io/badge/status-active%20development-brightgreen)](https://github.com/aring87/ringforge-workbench)
[![Malware samples](https://img.shields.io/badge/malware%20samples-555%20distinct-red)](#by-the-numbers)
[![Active since](https://img.shields.io/badge/active%20since-March%202026-blueviolet)](#by-the-numbers)
[![Commits](https://img.shields.io/github/commit-activity/t/aring87/ringforge-workbench)](https://github.com/aring87/ringforge-workbench/commits/main)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Static insight. Dynamic visibility. API evidence. Structured review.**

RingForge Workbench is a Python/Tkinter software triage workbench for structured static analysis, dynamic behavior review, manual API testing, API specification review, browser extension analysis, and unified reporting from one analyst-facing interface.

It is designed for malware analysts, SOC analysts, detection engineers, and security practitioners who want a practical Windows-focused workflow for reviewing software behavior, organizing case artifacts, and producing consistent analyst-readable reports.

**See [Analysis Findings](#analysis-findings)** for what it has produced against seven live samples — a RAT whose C2 protocol was driven end to end, a four-stage FormBook chain, a clipboard hijacker that takes its C2 from a smart contract — with a consolidated [indicator table](#indicators) and, at the end, the five findings that were about the instrument rather than the sample.

---

## By the Numbers

RingForge has been run against live malware since July 2026. Samples are counted by SHA-256, so none is counted twice:

| Corpus | Malware | What was done with it |
|---|---:|---|
| MalwareBazaar, stratified by family | 127 | static analysis, every category measured |
| abuse.ch daily archives, drawn across six years | 100 | static analysis, every category measured |
| `mal-112b`, 12 families | 112 | detonated in the isolated analysis VM |
| `heldout-mal`, 17 families, none of them in `mal-112b` | 102 | detonated with the rules frozen, scored as a held-out test |
| `heldout2-mal`, 18 families, none in either corpus before it | 108 | detonated with the rules frozen again, scored as a second held-out test |
| Worked by hand ([Analysis Findings](#analysis-findings)) | 6 | taken apart stage by stage; a seventh, Raton, is one of the 127 |
| **Distinct malware samples** | **555** | |

- **47 malware families**, by MalwareBazaar's labels, across the three detonated corpora, with samples first seen between February 2021 and November 2026.
- **322 samples detonated.** A run on `mal-112b` took a median 44 minutes (23 to 74), and that corpus alone was 3 days 14 hours of continuous sweeping.
- **Every detection rate has a benign counterpart.** The same scorer runs on System32, Program Files and vendor installers, so a rate is never quoted without its false-positive rate (see [Measured against 819 samples](#measured-against-819-samples)).

| When | Milestone |
|---|---|
| Mar 2026 | First commit: the static triage pipeline |
| Jul 2026 | Dynamic analysis in an isolated VM; work starts on the FormBook loader chain |
| Aug 2026 | FormBook's fourth stage recovered, a credential stealer; the first two static corpora, 227 samples |
| Sep 2026 | Raton's C2 protocol driven end to end; `mal-112b` detonated, 112 samples in three and a half days |
| Nov 2026 | Two held-out corpora scored with the rules frozen, the second after the installer rule change |

---

## Screenshots

The results shown are real, not mock-ups, and taken from v1.13.0's code. The sample is njRAT `515d1070878b`, from the held-out malware sweep: analysed statically, then detonated in the analysis VM. The spec is the Swagger Petstore definition in [`test_specs/`](test_specs/). The extension is *Download table as CSV* from the Chrome Web Store. The API request went to `httpbin.org/json`, the public test service the tester's presets use, which answers with a wildcard CORS origin and credentials allowed.

| | |
|---|---|
| ![The launcher](docs/images/launcher.png)<br>**Launcher.** The six analysis modules, and saved cases with their verdicts. | ![Static Analysis](docs/images/static-analysis.png)<br>**Static Analysis.** The pipeline, its console, and the result for one sample. |
| ![Unified Report](docs/images/unified-report.png)<br>**Unified Report.** Every module's artifacts for a case, and one overall verdict. | ![Spec Analysis](docs/images/spec-analysis.png)<br>**Spec Analysis.** Endpoint inventory, auth, and findings for an OpenAPI spec. |
| ![Case Verdict report](docs/images/case-verdict-report.png)<br>**Case Verdict report.** The band, and each kind of evidence in plain words: what was seen, and how much of it. | ![Static report](docs/images/static-report.png)<br>**Static report.** Hashes, signing, YARA, capa, and the reasoning behind the static verdict. |
| ![Manual API Tester](docs/images/api-analysis.png)<br>**Manual API Tester.** Send a request and score the response; every request is recorded into the case. | ![Browser Extension Analysis](docs/images/extension-analysis.png)<br>**Browser Extension Analysis.** Manifest, permissions, files and a verdict for one store extension. |

---

## Current Release

| Field | Value |
|---|---|
| Version | `v1.13.0` |
| Release Name | Measured |
| Release Type | The v1 finish line: measured, polished, documented |
| Platform Focus | Windows analysis environment |
| Language | Python |
| License | MIT |

---

## Project Summary

RingForge Workbench provides a modular case-based workflow for analyzing software samples and related artifacts. It supports static triage, dynamic runtime collection, manual API review, OpenAPI/Swagger specification review, browser extension inspection, and unified reporting.

The workbench emphasizes practical analyst outcomes:

- repeatable case folders
- structured JSON artifacts
- readable HTML/Markdown reports
- one corroboration-based verdict model shared by every module
- baseline/noise reduction
- workflow-specific review screens
- API response review and evidence capture
- case-aware artifact saving
- unified reporting support

---

## Core Capabilities

### Static Analysis

Static Analysis supports Windows executable and package triage, including:

- File hashing
- PE metadata extraction
- LIEF-based enrichment
- Strings review
- capa capability analysis
- IOC extraction
- Signature validation
- VirusTotal enrichment when configured
- Static scoring and verdicting
- API import analysis
- API behavior chain scoring
- Markdown and HTML reporting
- PDF reporting when optional PDF dependencies are available
- Extracted subfile triage
- Subfile scoring and report visibility
- Deep triage warnings and progress visibility

### Dynamic Analysis

Dynamic Analysis supports controlled runtime behavior review inside a Windows analysis VM.

Current dynamic capabilities include:

- Procmon-backed event collection
- Sysmon telemetry: process injection, image loads, WMI persistence, DNS queries, named pipes
- Full packet capture with DNS, TLS SNI, HTTP and connection extraction
- Simulated internet (FakeNet-NG) with per-process connection attribution
- Process memory dumps of the sample's process tree during the run, each target frozen for the duration of its own dump
- Dumps triggered by a descendant appearing and by the root exiting, not only at fixed offsets
- Reconciliation against Sysmon's process tree, so a descendant too short-lived to dump is still reported
- YARA over those dumps, flagging rules that match memory but not the file on disk
- Network containment checking before every run: the window refuses to detonate on a network that is not contained, and on physical hardware
- DLL samples run under `rundll32`, at their entry export or DllMain only, chosen from the PE header
- Parsed runtime event review
- Interesting event filtering
- Process creation tracking
- Dropped-file summary
- Scheduled task before/after diffing
- Service before/after diffing
- Autostart before/after persistence diffing, read natively (Run keys, Startup folders, services, drivers, scheduled tasks, WMI subscriptions and more), with Autorunsc as an option
- Installer-aware observation settings
- Post-exit observation for installer handoff behavior
- Cancellation handling with partial summaries
- Dynamic scoring and verdicting
- HTML dynamic report generation
- Capture quality reporting
- Clean baseline checks
- Analyst notes
- Process creates, network connections and DNS lookups attributed to the sample by lineage or by requesting process, with everything else reported as context rather than counted
- Noise filtering for RingForge tools, Procmon, Autorunsc, Windows helper activity, and common clean-baseline behavior
- Windows baseline network traffic separated from sample-attributable indicators
- Explicit warnings when a collector fell back, a lookup went unserved, or the simulated internet could not be reached
- Telemetry coverage reporting, so a missing source is never mistaken for a clean result

### Manual API Tester

The Manual API Tester supports analyst-driven endpoint testing and response review.

Current API testing capabilities include:

- GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS support
- Built-in HTTPBin request presets
- VirusTotal file lookup preset placeholder
- JSON header editing
- JSON or raw body editing
- Multipart file upload testing
- SSL verification toggle
- Timeout configuration
- Response body, headers, and raw response review
- Pretty JSON response formatting
- Response Analysis tab
- Severity Summary counts
- Redacted report mode for safer sharing
- Unredacted full-evidence mode with warning confirmation
- Timestamped default HTML report names
- Active case display, named after the API's host unless you type a case name
- Open Case API Folder button
- Every completed request recorded into the case, redacted, and the case verdict pooled over all of them: a clean endpoint tested last does not undo a leak found earlier

Manual API Tester case artifacts include:

```text
cases/<case_name>/api_analysis/requests/<time>_<METHOD>_<path>.json   one per request
cases/<case_name>/api_analysis/manual_api_latest.html                 Save HTML Report
cases/<case_name>/api_analysis/manual_api_latest.json
```

### API Specification Analysis

Spec Analysis supports OpenAPI and Swagger-style definition review for local files and direct specification URLs.

Supported inputs include:

- Local `.json`, `.yaml`, and `.yml` OpenAPI/Swagger files
- Direct OpenAPI/Swagger URLs such as `https://petstore3.swagger.io/api/v3/openapi.json`

A spec gets a case of its own, named after the spec, unless you type a case name. When a URL is provided, RingForge downloads the specification into that case and analyzes the local copy, and the address is kept with the result.

Spec Analysis can help identify:

- Endpoint inventory
- HTTP methods
- Declared authentication schemes such as API key, bearer token, and OAuth2
- Endpoints that do not declare an explicit auth requirement in the spec
- Destructive or update-oriented methods such as `DELETE`, `PUT`, and `PATCH`
- File upload endpoints
- Sensitive-looking parameters
- PII-like schema fields
- Schema quality issues
- Unresolved references
- Notable endpoints for analyst review
- Recommended manual runtime validation tests
- HTML and JSON inventory reports

Spec Analysis findings are treated as review indicators, not confirmed runtime vulnerabilities. The generated recommendations use analyst-focused wording such as:

```text
Validate whether authorization is enforced at runtime, even if the spec does not declare auth.
```

Spec Analysis case artifacts include:

```text
cases/<case_name>/spec_analysis/api_spec_analysis.json
cases/<case_name>/spec_analysis/spec_inventory_latest.html
cases/<case_name>/spec_analysis/spec_inventory_latest.json
cases/<case_name>/spec_analysis/runs/<timestamp>_<spec_name>/
```

### Browser Extension Analysis

Browser Extension Analysis supports static review of Chrome, Edge, and Chromium-style browser extensions.

Supported inputs include:

- Unpacked extension folders
- ZIP extension packages
- CRX packages

Browser extension review includes:

- Manifest parsing
- Permission review
- Host permission review
- Background script and service worker review
- Content script review
- Web-accessible resource review
- File inventory
- File preview
- Risk notes
- Five evidence categories and a verdict on the shared model: broad host access, high-risk permissions, credential surface, dynamic code execution, external control
- A case named after the extension unless you type one; in a sample's case its verdict sits beside the sample's rather than in it
- HTML and JSON export

### Unified Report

The Unified Report module combines available case artifacts into one report.

Supported module summaries include:

- Static Analysis
- Dynamic Analysis
- Manual API Tester
- API Specification Analysis
- Browser Extension Analysis
- Case Verdict

The Unified Report leads with the case verdict, the corroboration behind it and the collection coverage, then the per-module summaries. It uses explicit labels such as `Not run` and `INCOMPLETE` when a module produced no artifacts or a collector did not run — a module that was never run and a module that ran and found nothing are different facts and are reported as such.

Scan and Generate Report combine the case as it stands and save its verdict, so the page, the tile and `combined_verdict.json` agree. A spec, API test or extension in a sample's case is shown beside the sample's verdict, banded on its own. "How the sample ran" says how the dynamic run launched it, how the run ended and how long it was watched.

### Launcher

The window RingForge opens into: the six modules, and **Saved Cases**, every case in the case root as one row with its saved verdict. Expand a row for each module's records. Selecting a case before opening Dynamic Analysis or the Unified Report opens that module on it.

---

## Analysis Findings

Seven live samples have been through this workbench end to end. This section is
what the tooling actually produced against each — measurements rather than
claims, with the negatives kept because a negative that was measured is worth
more than a positive that was assumed.

The full working record is in [`docs/HANDOFF.md`](docs/HANDOFF.md) and
[`docs/ROADMAP.md`](docs/ROADMAP.md), including the readings that were later
retracted and why.

---

### Raton — `ce0d08be…` · .NET RAT · **closed**

A commodity RAT whose C2 protocol was driven end to end, from first packet to
the last command in its dispatcher.

| | |
|---|---|
| Family | Raton / SillyRAT, open-source C# RAT (`codeberg.org/Raton/Raton`) |
| Build | **Post-v1.9.0** — the published source dates the sample rather than describing it |
| Persistence | `ONLOGON` scheduled task, self-healing, plus a second `…\CurrentVersion\Run` path |
| C2 | `127.0.0.1:7372`, client speaks first, TLS 1.3, **no certificate validation** |
| Wire format | `0xDEADBEEF` magic, lengths, compression flag, CRC-32, key/value body |
| Beacon | 17.034 s mean, stdev 0.014 — a retry loop, not a heartbeat |
| Capability | 151-case dispatcher; webcam, microphone, HVNC, keylogger, ransom, clipper |
| Detection | 3 YARA rules, benign rate **0 of 13,174** PE files |

**The command channel, driven.** 30 commands sent down one TLS session, 24
answered. An interactive shell, a live SOCKS5 proxy, and a `Compiler` command
that writes an executable to `%Temp%` and runs it — arbitrary code execution
from source text. `Clientinfo` reports the machine's VM identifiers to the
operator, which explains why registry-based VM detection never fired: with no
C2, that collection never runs.

**Three classes of "silent" command, none of them broken:** commands whose
handler switches on a field the dispatcher never reads; commands with a
precondition (`Shell` needs `StartShell`, `ChatMessage` needs `Chat`); and
commands with no reply path at all.

**Attribution.** The family is public source by an author using the aliases
`Silly` / `S-illy`. Three of the four strings originally filed as this
operator's fingerprint turned out to be the vendor's — an unpatched builder
placeholder, a Windows interface GUID, and the author's own Telegram channel
shipped as a config default. The detection rule was renamed accordingly: it
identifies *a build that changed nothing*, not a campaign.

---

### FormBook loader chain — `422e30ed…` · four stages · **open**

The longest-running subject here, and the one that has produced the most
method. Four stages recovered, each by a different technique.

| Stage | What it is | How it was recovered |
|---|---|---|
| 1 | .NET loader, SmartAssembly-protected, forged as a puzzle game | PE carve from process memory |
| 2 | .NET assembly forged as "MemCompress Pro" | Parent-at-spawn dump — present in no other dump |
| 3 | Native x86 loader, no imports, 272 KB encrypted body | Proxy-map call-graph rebuild; key recovered algebraically |
| 4 | **Credential stealer**, 273,408 bytes, no PE header | Emulation through a two-party handshake |

**Stage 4 is a credential stealer** — IE `IntelliForms\Storage2`, Chrome's
`Local State`, Firefox, cookies, autofill — with its strings built on the stack
at runtime, which is why nine detonations found none of them and the ruleset was
never at fault.

**It does not run its stealer, and four explanations for that are eliminated by
measurement:** export tables (bit-identical run with 10,316 names added),
`ApiSetMap` forwarders (never read), a granted host process (it reads the
target's base, sleeps, and returns), and an unreached rendezvous (its caller is
in code nothing branches to). Both routes into the unexecuted two-thirds are
closed: **0 declined branches**, and all **93 indirect calls resolve into
ntdll**.

**Its host-process walk cannot succeed on any machine.** The path builder
produces `C:C:\Windows\System32\<name>` for all twelve candidates, and the real
`CreateProcessW` returns `ERROR_INVALID_NAME` for every one — measured against
the live API, not modelled.

---

### Remcos — `aa4d6427…` · reference case

The first sample to produce a corroborated verdict, and the case the scoring
model is regression-tested against.

| | |
|---|---|
| Chain | Native PE32 → suspended process → remote write → `%APPDATA%\Config\smng.exe` |
| Injection | `CreateProcess` suspended + write + `Set`/`GetThreadContext` |
| Persistence | `HKCU` **and** `HKLM\WOW6432Node` Run keys, value `TRY150-6P1GV6` |
| C2 | `62.60.226.68:24042`, plus `pro.ip-api.com` for geolocation |
| Verdict | 105 · Likely Malicious, three categories present and two strong |

Its expectations were **written down before the run**. Four held, three failed,
and every failure was a pipeline bug rather than a property of the sample — a
run described only afterwards would have read as a clean success.

---

### AgentTesla — `31a762fd…` · fully-worked case

Dormancy, self-spawn, unpack, C2 resolution, FTP authentication and the upload
of its stolen-data report, all captured in a single run.

| | |
|---|---|
| C2 | `ftp.cyberflor.co`, credential `michi@cyberflor.co` |
| Exfil | FTP control `:21`, passive data `:60000-60010` |
| Report format | `Time:/User Name:/Computer Name:/OSFullName:/CPU:/RAM:` then per-credential blocks |
| Verdict | 85 · Likely Malicious |

The uploaded report's format is itself a durable signature — a rule can be
written against the captured upload rather than the binary.

---

### EtherHiding clipper — `af2d8300…` · **closed**

A clipboard hijacker that takes its C2 address from a smart contract.

    .ps1 loader → csc.exe ×2 → hollowed SecurityHealthHost.exe
      → eth_call to a BSC testnet contract, which returns a bare hostname
      → once per second: read the clipboard, report what the victim copied,
        write the C2's reply back into the clipboard

**The C2 controls the clipboard with no validation anywhere in the path.**
Serving a value no one would mistake for a wallet address put that value in the
clipboard 644 times out of 839 rounds, while 593 beacons simultaneously reported
what the victim had actually copied. Whoever controls the C2 controls what lands
in the victim's clipboard.

---

### Dridex — `e30b76f9…` · hollowing proof

Mapped a 102,400-byte image over its own 180,224-byte file at base `0x400000`.
The module-integrity check fired **10 times** across the dumps on identity
(`TimeDateStamp` + `SizeOfImage`) rather than on degree — `modules_compared:
314`, `identical: 314` — which is the exact case its false-negative fix was
made for, and the route that covers the carver's overwrite-in-place blind spot.

---

### `a6a86646…` · the negative that closed a gap

Chosen because it *provably* detects virtualisation — it announces
*"cannot run inside a virtual machine"* in a dialog box. It still reported
`artifacts_read: 0`, with registry, file, device-namespace and WMI routes each
ruled out from its own events.

Two samples for two that provably detect VMs and check by neither registry nor
any other collected route. That is what closed gap 4 by decision rather than
leaving a detector waiting forever for calibration.

---

### Indicators

Everything below was recovered by this workbench unless a row says otherwise.
**Read the notes column** — several of these are indicators of a *builder* or a
*vendor* rather than of a campaign, and two are deliberately not network
signatures.

#### Raton — `ce0d08be…`

| Type | Indicator | Note |
|---|---|---|
| SHA-256 | `ce0d08be516376f5decc3bf6d8970fa493c925bc013a088c2a4eb8ed9f9fc3f1` | the client |
| SHA-256 | `d8ee0fc96ce8de2e37bc8fdc051da7c1852b9a510270e663ba17281de23f049b` | `stuff.dll`, the transport library |
| Path | `%AppData%\PlatformRuntime\<sha256>.exe` | the persisted copy |
| Persistence | `schtasks` `ONLOGON`, `/rl HIGHEST`; second path under `…\CurrentVersion\Run` | self-healing |
| Defence evasion | `powershell -ExecutionPolicy Bypass "Add-MpPreference -ExclusionProcess …"` | whitelists itself |
| UID | `Raton_` + 8 random characters | **per run, not per host** |
| Constant | `123ratonpro` | hardcoded gate: `Hosts` returns the hosts file on this value and **overwrites it** on any other |
| Config | `bbch4f57swBUEpVWfwKEKxJ` | this build's password; the check-in sends `Pass` empty |
| Builder default | `silly21` | an unpatched config placeholder, **not** an operator tag |
| PDB | `C:\Users\Cristian\source\repos\Stuff\Stuff\obj\Debug\Stuff.pdb` | build-machine account |
| Mutex | 16-character uppercase alphanumeric under `\BaseNamedObjects` | **shape only** — the value is derived from the username, so a literal was retracted |
| Wire format | `0xDEADBEEF`, lengths, compression flag, CRC-32 | **not a network signature** — it is inside TLS. Useful against memory and files |
| C2 | `127.0.0.1:7372` | **this build only, and loopback.** Do not treat as a network indicator |
| Check-in | `IP Group Country UID Username Machine Os Executing AV Pass Version Clock Payload` | the `listinfo` schema |

**Vendor and author**, from the project's own public repository and channel —
recorded because they are pivots, not because anyone was identified:

| Type | Indicator |
|---|---|
| Source | `codeberg.org/Raton/Raton` (GitHub mirror and account both 404) |
| Channel | `t.me/sillyisafed` — "Silly", 356 subscribers, links a shop |
| Contact | `t.me/RatonTool`, `t.me/DUMBASSsilly` |
| Domain | `raton.fun` — `/shop` is a placeholder, *"Wait for our rats…"* |
| Aliases | `Silly`, `S-illy`, `SillyKuadro@gmail.com` |
| Donation | `bc1qd2088hs8ajg9qv3m2f3p285e7r7ntmutygtux6` |

Third-party, for correlation only — CYFIRMA's weekly of 20 Mar 2026, not
observed here: hashes `b15562c0…`, `25b442da…`, C2 `cloudpub[.]ru`.

#### FormBook loader chain — `422e30ed…`

| Type | Indicator | Note |
|---|---|---|
| SHA-256 | `422e30edd409936c649905ba4a8f58ed533287da77965268342ec38221d28231` | stage 1 |
| SHA-256 | `e139c422121c32d68424f57e55b410d6c4a40376f4316bd9f2d2b43b77b80a2b` | stage 2, forged "MemCompress Pro" |
| SHA-256 | `b454edc72887282752d53dd6712553cd41d69c5ff0a9c713129f4d2cd22ef78d` | stage 4, the stealer, decrypted |
| Key | `HREWPjFNAr` | stage 2's payload cipher — a byte recurrence, not AES |
| Injection | section-mapping into `RegSvcs.exe` | no `NtWriteVirtualMemory` on its path |
| Constant | `0x32dfd514` | the author's poison address, stored when the Sandboxie gate fires |
| Hash | `crc32("sbiedll.dll") == 0xe11da208` | the module that gates the crash |
| Anti-analysis | 20 CRC-32 process-name constants, 13 cracked | includes `python` and `perl` — Cuckoo's agent |
| Stealer targets | `Internet Explorer\IntelliForms\Storage2`, Chrome `Local State`, Firefox, cookies, autofill | stack-built at runtime |

#### Remcos — `aa4d6427…`

| Type | Indicator |
|---|---|
| SHA-256 | `aa4d642727be33ecd94acb8a24e546aeed325f08367333bb8974f5e54d99e715` |
| C2 | `62.60.226.68:24042` |
| Dropped | `%APPDATA%\Config\smng.exe` |
| Persistence | `HKCU` and `HKLM\SOFTWARE\WOW6432Node` Run keys, value `TRY150-6P1GV6` |
| Lookup | `pro.ip-api.com` |

#### AgentTesla — `31a762fd…`

| Type | Indicator |
|---|---|
| SHA-256 | `31a762fdce1008e635a5e6486d7bc50b4bce671c9232006216e70cd8f2a4a7fb` |
| C2 | `ftp.cyberflor.co` |
| Credential | `michi@cyberflor.co` |
| Exfil | FTP control `:21`, passive data `:60000-60010` |

#### EtherHiding clipper — `af2d8300…`

| Type | Indicator | Note |
|---|---|---|
| SHA-256 | `af2d83008fff89591cf33cdbadf50b3d9eaa68d3057eda9b4f04a771121d2abc` | |
| Contract | `0x4E31128a…` on BSC testnet, chain id `0x61` | abbreviated as the record has it |
| C2 | `klopasnarhia.cc` | returned by `getData()`, **not rotated** since first read |
| Campaign GUID | `4b817807-2731-459c-bc5d-4bd914c9eb55` | sent as the `Authorization` header |
| Hollowing target | `SecurityHealthHost.exe` | |

#### Others

| Sample | SHA-256 | Note |
|---|---|---|
| Dridex | `e30b76f9454a5fd3d11b5792ff93e56c52bf5dfba6ab375c3b96e17af562f5fc` | the hollowing proof |
| VM-detecting sample | `a6a86646b0066a630d7e6004ce08d52e70d81e77d98268b98a34b588cacded0a` | announces it in a dialog and still reads no VM artefact |

---

### What the findings changed in the workbench

Several of the most useful results were about the **instrument**, not the
sample. They are listed because a tool that only ever confirms itself is the
failure mode this project is built against:

- **An emulator that answered file opens by leaf name** silently repaired every
  malformed path a payload built, granting eleven process creations a real
  machine would refuse. Fixed to resolve the path; the walk now creates nothing,
  which is what a real machine does.
- **A hollowing detector lost its finding to a cache eviction**, so whichever
  module crossed the 96-entry limit was graded by degree instead of identity —
  which is how a payload sharing most of its bytes with the file it impersonates
  filed as `identical`.
- **A persistence detector read the wrong key name** and only appeared to work
  because a second collector happened to catch the same task. A false negative
  concealed by redundancy is the exact failure that detector exists to prevent.
- **Analyzer activity was scored as the sample's** four separate times — the
  pipeline's own ProcDump, WerFault, a browser's writes, and Windows Update all
  reached a verdict before lineage attribution was added.
- **A YARA rule's build-specific strings were the vendor's defaults**, so a hit
  meant "an unconfigured build" rather than "the same operator".

Each was found by measurement rather than review, and each is written up with
the reading it replaced.

---

## What's New in v1.13.0

`v1.13.0` is the v1 finish line in [`docs/ROADMAP.md`](docs/ROADMAP.md),
*The end, defined*. The full notes are
[`docs/releases/v1.13.0.md`](docs/releases/v1.13.0.md); in short:

- **Measured with the rules frozen, on corpora no rule was tuned on.** On the
  second held-out corpus, 88.9% of 108 executed malware samples and 24.2% of
  99 executed benign ones band Corroborated or stronger.
- **Every module used on real cases, and fixed where that showed a defect.**
  Spec, extension and API work each gets a case of its own and sits beside a
  sample's verdict rather than in it; every window saves the case verdict; the
  launcher lists every case with it.
- **Coverage is stricter.** A collector that did not run is reported as not
  collected, never as clean.
- **The documentation was checked against this build.** `docs/SCORING.md` now
  opens with the model as it ships, and a test holds its category table to the
  code.

---

## What's New in v1.12.0

`v1.12.0` is two pieces of work that turned out to be the same one.

The first was reports: **a data function inside a window is an untested
function**, and two real defects were living in exactly that space. The second
was distribution — a wheel, a command line, an OCSF exporter and finally a
standalone executable.

They met at a single question, which is the theme of the release: **where does
a thing live?** A report that builds its own page has no shared verdict. A data
file resolved from the repository root reaches no installed copy. A `tools/`
directory derived from `__file__` is not the one beside the operator's
executable. Each was invisible for the same reason — from a checkout, every
wrong answer happens to be the right one.

### Every report renders through one page builder

Four reports hand-rolled their own `<!DOCTYPE html>` around the shared
stylesheet instead of calling `report_page`, so they had no banner, verdict,
footer or generated-at stamp while the other three did. All four now share the
builder, which gained an **optional verdict** -- two of them have none, and the
right fix is to let a report say nothing rather than invent a band for it.

The dynamic module's *fallback* report was the one actually wrong rather than
merely inconsistent: it runs when a case has findings but no run summary, and it rendered a
bare stack of cards titled "Dynamic Analysis Report", identical in name to the
real one and nothing like it in shape. It announces itself now, and tells the
reader to treat an empty section as *not rendered* rather than *nothing found*.

### The Manual API Tester report shows its severities

`analyze_response` returns structured findings with severities and counts. The
report was embedding the plain-text rendering of them in a `<pre>` -- so the one
module whose purpose is scoring a response was the only one that could not show
a severity. Findings are now rows with severity badges, ordered worst first.

Headers render as tables, with a malformed line kept and marked rather than
dropped. Status families are coloured, because a 500 and a 200 are not the same
event. And the redaction notice is deliberately loud: this is the only report
that routinely holds bearer tokens, an unredacted save says so in an alert at
the top, and a redacted one reports **how many values were actually replaced**,
counted -- "redaction was on" and "redaction removed nothing" are different
facts.

### The Unified Report's verdict stops rendering grey

Every verdict this module could produce mapped to the neutral severity class --
13 of 13. A case reading "High API Spec Risk" wore the same grey chip as "No
Results". The label mapper knows those vocabularies now, retired wording
included so existing case folders still colour.

And its fallback derived a band by joining every finding's text and matching
substrings, so the word `persistence` appearing anywhere in any module's output
produced "Moderate Risk". That path is gone; where no module scored a case it
now says so in the canonical coverage wording, and distinguishes "nothing was
collected" from "things ran and found nothing".

The per-domain scoring moved unchanged. Whether an API-spec case should band on
the corroboration model is a product decision, not a refactor.

### The Browser Extension report stops rendering grey too, for the same reason

Its report moved out of the window to `static_triage_engine/extension_report.py`,
beside the analysis it draws -- the third module through this pass, and the
third to be carrying a defect that could only live where nothing could reach it.

The report coloured its verdict chip by uppercasing the verdict text and
matching `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`: **the additive vocabulary this
module stopped emitting at `v1.11.0`.** Under `corroboration-v1` the field holds
a sentence -- "Likely Malicious", "Elevated Attention", "Needs Review" -- so
every rung missed and every exported extension report showed its verdict in the
grey chip that also means "No Results". The chip reads the model's own severity
now, which the export carries; the wording is consulted only for case folders
written before that field existed.

The same dead comparison was in the Unified Report's `extension_score_and_verdict`,
which claimed to prefer the module's verdict and could never reach it -- so
**every extension-only case silently banded on `risk_score`**, the number the
model documents as descriptive with nothing banding on it. It reads the severity
now. The score arithmetic is unchanged and still the last resort; it is simply
reached far less often. This moves verdicts on existing extension-only cases,
in the direction of what the model actually decided.

And `analyze_extension` raised rather than answering when given a manifest with
no source tree: `external_control_surface` marked itself collected only if both
halves ran, while what makes it *present* is manifest-only, so any extension
with an off-store `update_url` or `externally_connectable` came out of the
analyser as a `CategoryError`. The GUI always scans sources, so this never
reached a window -- the documented `sources=None` path went through the floor.

### The API Spec report was showing the parser's opinion of itself

Its report moved to `static_triage_engine/spec_report.py`. The banner slot --
where the dynamic report writes "Likely Malicious" and the API tester writes
"High · 4 finding(s)" -- was carrying **parser confidence**: `analyze_api_spec`
sets it to say how much of the *document* it managed to read, starting at
`"high"` and dropping to `"medium"` at three parser warnings and `"low"` at
five. A reader holding the exported page saw **HIGH** on a document about API
risk. It was coloured backwards as well, a confident parse taking the chip that
elsewhere means nothing was found, and because the default is set before the
parse is attempted, **a file that was not JSON at all rendered a banner reading
HIGH**. Where confidence was blank it fell back to the spec type, putting
OPENAPI in the verdict slot.

Two real bands were available and it used neither. `combine_case` already runs
`spec_categories` over this exact result to feed the Combined Score. The banner
takes that now -- the corroboration model, posture wording, class from the
band rather than from the sentence. The additive display score the Unified
Report shows for spec-only cases is on the page too, labelled as not the
banner: the two disagree on the reference Petstore spec (*No Weaknesses Found*
against *Medium API Spec Risk · 47/100*), and two numbers that disagree are
better shown together than found one on each of two pages.

A spec that failed to parse now says so in an alert above its zeros, and bands
as *Insufficient Coverage* rather than as clean.

The window and the report had also drifted apart on the same result. The
window canonicalised auth scheme names and the report printed whatever the spec
author wrote, so the screen said `bearer` where the file said `bearerAuth`; and
the window's endpoint table was built with three flags where the report had
four, so `upload` appeared on the exported page and never on screen. Both call
one implementation now.

### The main window's Verdict tile was grey for every current case

The last module through this pass, and the only defect of the four that is on
the application's front page rather than in an exported file.

The Results panel's Verdict tile colours itself from `gui.theme.STATUS_COLORS`
and was handed the verdict **sentence**. That map knew the severities (`High`,
`Medium`, `Low`, `Unknown`) and the retired one-word verdicts (`MALICIOUS`,
`SUSPICIOUS`, `BENIGN`) — and not one of the twelve sentences
`corroboration-v1` writes. Measured: **12 of 12 fell through to the neutral
default.** A case folder written before the scoring rewrite coloured; every one
written after it did not. `summary.json` carries `severity` beside `verdict`
and nothing read it.

The tile takes the band now, falling back to the wording for a folder that
predates the field, and the colour map learned the sentences so anything
holding only one still reads as something. The reading that decides all of this
moved to `static_triage_engine/case_result.py` — about ninety lines that were
behind a display in `gui/controllers/result_controller.py`.

Two smaller things went with it. **A skipped VirusTotal lookup reported a
report found**: the panel derived `found` from the permalink being non-empty,
and the engine builds that URL out of the sha256 in the record it writes when
the lookup is *skipped*, so it is there whether or not VirusTotal was ever
asked. And the case-folder merge ran `dict.update` in the order `report.json`,
`summary.json`, `metadata/run_summary.json` — last wins — so two legacy names
nothing has written for several releases took precedence over the file the
engine writes every run. Canonical first now, and a legacy name can only fill a
gap.

### The dynamic report called a run with no coverage clean

`_severity_class_for_score` was a **second** severity mapper living beside
`report_theme.severity_class_for_label`, with its own vocabulary — and that
vocabulary was missing `Unknown`, the band the model writes when nothing was
collected or nothing could be weighed. It fell past every rung to the score
fallback, where a run that collected nothing scores 0 and comes out `sev-none`:
the chip a clean detonation gets. The two verdicts affected are exactly the two
that mean *do not read this as a result* — "Insufficient Coverage" and
"Findings Not Scored". A **cancelled** run was the same shape by a different
route: the orchestrator writes `severity: "Info"` when an analyst stops a
detonation, and `Info` mapped to the clean chip too.

It defers to the shared mapper now, and an unrecognised severity falls to the
score rather than being painted clean because it was not understood.

### The gates on starting a detonation are testable

About 150 lines in `gui/dynamic_window.py` decided whether a run may start —
what blocks, what warns, and the wording of each — behind a display, with no
tests. They are `dynamic_analysis/preflight.py` now, and the window shows what
they decided.

The defect they were hiding was in the Procmon config check, which warned only
when the config could be *read* and said it captures no registry reads. **A
config the parser could not read produced no warning at all** — and registry
reads are dropped at capture, so a run started against an unreadable filter,
found nothing, and the silence looked like a finding about the sample rather
than about the capture. Not knowing what a filter captures is the thing worth
saying, not the thing that excuses saying nothing. The config checks are also
gated on Procmon actually being enabled now, so a run with it switched off
stops warning about a filter that will never be loaded.

The fallback report moved to `dynamic_analysis/html_report.py`, deliberately
into the same file as the report it stands in for, so what it is *not*
producing is visible beside it.

### Redacting the API report changed its security findings

The worst of the set, because it is a correctness bug wearing a security
control's clothes. `save_html_report` redacted the response headers and body
**in place** and then handed those same variables to `analyze_response`, so the
findings were computed from text with the evidence already removed. Ticking the
redact box changed the result in both directions:

- `Set-Cookie: sid=x; HttpOnly; Secure; SameSite=Strict` became
  `Set-Cookie: [REDACTED]` — the flags went with the value, and a correctly
  configured cookie was reported **Medium, "one missing httponly, secure,
  samesite"**. A finding about nothing.
- `{"access_token": "…"}` became `{"access_token": "[REDACTED]"}`, so the
  **High** "credential-shaped values in the body" finding vanished — the real
  finding, suppressed by the act of preparing the report that exists to warn
  about it.

The page's headline band flipped from High to Medium, and the window's own
analysis pane — which reads the unredacted text — disagreed with the file it
had just written. Redaction is a presentation step and runs last now: analyse
the exchange, then redact what goes on the page, finding text included.

The patterns moved to `static_triage_engine/api_redaction.py` **unchanged**,
verified byte-for-byte against the original across a dozen inputs, and are
pinned by tests — including the parts that are arguably wrong, like
`Authorization: Bearer x` losing the scheme along with the token. Changing that
would be a change, not a fix.

### A request that never completed reported as a clean test

When a request produces no HTTP response — refused connection, DNS failure,
unfinished TLS handshake — the window sets the status to `Error` and puts the
client's exception where the body goes. The checks then ran over that exception
text, found nothing in it, and the exported page came out **`Info · 1
finding(s)` in the same neutral chip a clean `200` gets**, with the status badge
also neutral because `Error` starts with no digit.

Every count on that page was zero because nothing was received, not because
nothing was found. The page now leads with an alert saying so, bands as *No
response received*, and its findings section says **none were run** rather than
none were found.

### The case page never showed the case verdict

The last module, and the defect is the Unified Report's headline input being
silently absent. `_detect_artifacts` reported the module under the name
**`Case Verdict`**; `_build_detailed_findings` and the findings renderer both
looked it up as **`Combined Score`** — the name it had before
`combined_score.json` became `combined_verdict.json`. So the section for the
file the whole `corroboration-v1` model exists to produce was **permanently
empty**, on every case that had one, while the artifact list directly above it
said `[FOUND] Case Verdict` with the path. Nothing failed; a section was blank.

The same retired name was in `case_summary`'s peer lists, where it decides
whether a case is spec-only or extension-only. That one was masked —
`overall_verdict` returns the combined verdict before it reaches either list —
and stops being masked the moment a case has a `combined_verdict.json` that
cannot be parsed, which is exactly when getting it right matters.

**A stale legacy file could outrank the engine's own output.** Every candidate
list is written canonical-first, and the loader then sorted the whole list by
*modification time* and took the newest. A case holding both
`static_analysis/summary.json` and a legacy root `summary.json` reported
whichever had been touched last — and since the case verdict falls back to the
static module's when there is no combined one, a case the engine called *Likely
Malicious* could show the retired `LOW_RISK` off a stale file. The rule is one
line now: the first candidate that exists wins, and the caller orders its
candidates. Run history still resolves newest-first, because there the
question genuinely is which run happened last.

Two smaller things came out with it. The extension extractor was written twice,
once for a run directory and once for a file, and the copies had drifted — only
one reported risk notes when the summary block was missing. And the case page
printed API auth scheme names as the spec author wrote them, so it said
`bearerAuth` where the spec report, reading the same file, said `bearer`.

### The workbench is installable, and has a command line

`pip install` now works, and `pyproject.toml` declares the five things the
engine actually imports rather than the `pip freeze` in `requirements.txt`,
which pins PyInstaller and the scientific stack only `scripts/` touches. Both
files stay: one describes the package, the other reproduces a machine.
Collectors with a documented degradation path are extras, so "not installed"
keeps being a decision on record rather than an import error.

Packaging found a layering defect the suite structurally could not see. Five
pipeline modules — `ioc_extract`, `pe_meta`, `dotnet_summary`, `lief_meta` and
the 1,098-line `dotnet_meta` — lived in `scripts/`, which is bench tooling and
is not shipped. The engine imported them and it worked, because everything runs
from the repo root where the repo is on `sys.path`. The first install elsewhere
died on `ModuleNotFoundError: No module named 'scripts'`. They moved into
`static_triage_engine/`; `scripts/` keeps an alias for each that rebinds
`sys.modules`, so every importer is untouched.

CI runs the suite on push, **Windows only** — the engine shells out to Procmon
and reads `ctypes.windll`, so a green Linux job would test a configuration
nobody runs. A second job builds the wheel, installs it into a fresh
environment *somewhere else* and imports the engine from there, because no test
run from the repo root can catch the class of bug above.

There is a command line:

```powershell
ringforge combine <case> [--json] [--pretty] [--no-write] [--fail-on BAND]
ringforge scan    <sample> [--case NAME] [--json]
ringforge export  <case> [--spool DIR] [--json]
```

`--json` owns stdout and everything human goes to stderr, so `| jq` works.
`--no-write` matters: `cases/` is gitignored, so writing `combined_verdict.json`
is an unversioned overwrite, and reading a verdict should not require mutating
the case.

The CLI immediately found a defect. Pointed at an empty directory it reported
`No Indicators Found / Low` — the cleanest band the model can produce, for a
folder containing nothing. The guard read `if not present and categories and
not collected_any`, so it covered a run whose collectors all *failed* and
missed the run that never *happened*. The comment directly above it already
called this "the project's most expensive recurring mistake wearing a new hat".
It was, one line lower.

### A verdict says what it describes and what produced it

At `schema_version` 1.0: `generated_utc`, `case_id` (the sample sha256, so a
consumer updates rather than duplicates), `case_name`, a `sample` block, and
`provenance` carrying the analyzer version, the commit, library versions and
what the YARA scan actually compiled. `case_dir` is gone — an absolute Windows
path that identified the analyst's machine and was read by nothing.

The `provenance.collectors.yara` block earns its place. Against an archived
20 Aug artifact and one from today:

```text
20 Aug   compiled=None   files=1593   error=YARA scan failed: ...
today    compiled=1594   files=1594   error=None
```

`rule_file_count` counts files on disk and says nothing about whether any of
them compiled. That was the only number in the artifact, which is why a rule
set that never loaded read as a clean scan for a fortnight.

### The verdict as an OCSF Detection Finding

`ringforge export` maps a verdict to OCSF class `2004` and appends NDJSON for a
forwarder to ship. Nothing opens a socket — the forwarder is already
configured, monitored and permissioned for that, and a tool that opens its own
socket is one that fails silently when the SIEM is down.

The mapping exists to carry **coverage**. `Unknown` maps to OCSF severity `0`
(Unknown) and never to Informational, and `modules_run` / `modules_absent` /
`uncollected_categories` ride as an enrichment — so a detection rule can say
*alert on Corroborated, and separately on Unknown where coverage was
incomplete*. That distinction is what this whole model exists to draw, and it
now survives one system boundary further out.

### The workbench ships as an executable, and two roots had to be told apart

`pip install` produced a workbench with no logo, no Procmon filters and none of
this project's own YARA rules. Those nine files were tracked in git and
resolved relative to the repository root, which works for every run started
from a checkout and for nothing else: `package-data` applies only to files
inside a package, and neither `assets/` nor `tools/` is one. They live in
`ringforge/_data/` now, and `ringforge.resources` is the only thing that
resolves them. `scripts/check_installed_package.py` checks them alongside the
imports, because a test run from the repo root cannot see either failure.

Freezing then exposed the larger version of the same mistake. `get_app_root()`
had understood `sys.frozen` since the beginning and so had `gui_utils.app_root()`
— but twenty-odd other sites called neither and derived a root from `__file__`:
every `_tools_dir()`, the Autorunsc and Sysmon defaults, the YARA rules
directory, each window's `cases/` fallback. Under PyInstaller `__file__` points
into the *unpacked code*, so `find_procdump` would have searched a directory
that can never contain ProcDump, and `memory_dump_status` would have reported
"Place procdump64.exe under tools/" — accurate about the miss, naming a
`tools/` that is not the one beside the operator's executable.

So there are two roots and they are named. `app_root()` for what the
application does not ship — `tools/`, `cases/`, `logs/` — which follows the
*executable*. `data_root()` for what it does ship, through
`importlib.resources`, which answers identically for a checkout, a wheel and a
bundle and therefore needs no frozen branch at all. Both live in one module;
the two pre-existing helpers became delegates so their callers were untouched.

The split is asserted rather than the individual paths, in
`dynamic_analysis/tests/test_frozen_paths.py`: external state must land beside
the executable and never inside the unpacked code, and shipped data must not
follow the executable — which also catches anyone later "fixing" `data_root()`
into the wrong convention. The two answers are identical in a source checkout,
which is precisely why nothing caught this for as long as every run started
from one.

### A frozen verdict says which build produced it

A PyInstaller bundle has no git history and no distribution metadata, so
`provenance.analyzer` would have reported version and commit as `null` — an
untraceable verdict, out of the envelope added in `v1.12` to make verdicts
traceable. `ringforge.spec` stamps both in and `_baked()` reads them back.

The guard on it is the interesting part. That generated module is written into
the source tree, where it is gitignored but survives the build, so an
unguarded fallback answers for source runs too — a developer who had once built
an exe would get a stale commit reported against their working tree.
`test_a_missing_git_checkout_is_not_an_error` caught exactly that. The fallback
is frozen-only, and a real git answer still wins over the stamp.

`lief` shipped as an extension module without its metadata, so provenance
reported it absent while `_lief.pyd` sat in the bundle. That is
`rule_file_count` wearing another hat, so the spec keeps its metadata list
equal to `provenance._TRACKED` and the release workflow fails the build if any
tracked library reports null.

### Building it, and proving it works

`ringforge.spec` is one-dir, not one-file: one-file unpacks the bundle to a new
temporary directory on every launch, which moves `__file__` each run and puts a
visible pause in front of a 60 MB toolchain. Two entry points share it,
`ringforge.exe` and `ringforge-gui.exe`, named to match `[project.scripts]` so
the commands are the same installed or unzipped.

`.github/workflows/release.yml` builds on a `v*` tag and attaches the zip and
its SHA256 to a release. Its smoke tests are the ones worth keeping: it places
a YARA rule in `tools/yara/rules/` **beside the built executable** and fails
unless the scan matches it. Nothing but a correct `app_root()` can find that
file, and a source run cannot tell the difference.

### Housekeeping

- Test suite **1,383 -> 1,662**. All eight extractions are testable for the
  first time; none had a single test before.
- `*.spec` was gitignored twice from a stock Python template, so the
  hand-written build spec would never have been committed and CI would have had
  nothing to build from.
- `tools/procmon-configs/` and `tools/yara/local/` needed re-include stanzas in
  `.gitignore` to rescue them from under an excluded parent. Both are gone:
  `ringforge/_data/` sits under no exclusion.
- Every `report_page` caller now names its producing module in the footer.
- The "there is no response to save yet" check runs before the unredacted-save
  confirmation, so approving that dialog can no longer be followed by being
  told there was nothing to save.

---

## What's New in v1.11.1

`v1.11.1` adds one report card and corrects two things the tooling was getting
wrong. Both corrections were found by it **failing against real data** rather
than by review, and are written up that way -- a release note that reports only
the wins is the same omission this project builds its detectors against.

### Deferred stage — a run now names the gap it cannot close

A run that installs persistence with a future logon or boot trigger has a stage
it will never watch. `run_dynamic_analysis` lives inside one boot in the guest,
while a gated capture spans a reboot and needs the host to drive a logon — so
the orchestrator **detects the condition, writes it into the run summary, and
renders it as a report card** carrying the exact procedure, rather than staying
silent about something it cannot observe.

It deliberately does not run the capture. A function claiming to observe the
deferred stage while structurally unable to would be worse than one that
declines and hands over the steps.

The card is a `card-alert` under the crash warning: the entry, what it launches,
the six-step gated procedure, and its own statement that it is not scored and is
**not** a claim the deferred stage is malicious — only that nothing looked at it.

**The measured case it exists for:** a sample scored *Likely Malicious, 140* on
its installer while the resident RAT its `ONLOGON` task launches — beaconing
every 17 s, reporting the machine to an operator, carrying a ransom capability —
was in no run at all, and nothing in the report said so.

**And its first live run found a false negative in it.** The module read
`added_tasks`; the task differ writes `new_tasks`. On real data the
scheduled-task branch matched nothing — and it rendered anyway, because Autoruns
independently enumerates Task Scheduler and the other branch caught the same
task with a weaker record. *A false negative concealed by a second collector is
exactly the failure this module exists to prevent, occurring inside the module.*
Fixed to scan every key rather than stopping at the first that yields, and to
merge one persistence entry seen by two collectors into one.

### Emulator resolves the path it is given, not the leaf it can extract

`Emulator.backing` answered file opens by taking the last path component and
looking it up in `SysWOW64` then `System32`. That silently repaired every
malformed path a payload built.

A stage-4 host walk asks for `\??\C:C:\Windows\System32\compact.exe` — a name
that reaches nothing on any machine, measured against the real API — and the
leaf lookup answered all twelve candidates with real bytes. **The harness was
granting eleven process creations a real machine would refuse**, and the single
candidate it skipped was not the sample being selective but the bench having no
WordPad installed.

It now resolves through the same resolver the creation side uses, so both halves
of an open-then-create agree about what exists, and refusals are recorded rather
than vanishing as an uncounted empty read.

### C2 interaction

For driving a recovered command protocol rather than guessing at it:

- **Commands carry the fields their handler reads.** A command file line may
  name key/value pairs; a bare name still means a bare packet, so existing files
  parse unchanged.
- **Typed values.** `int:` encodes four raw little-endian bytes and `b64:`
  arbitrary bytes, because an `Integer` field on the wire is *not* decimal text —
  sending digits threw inside the client and ended a session with eleven
  commands unsent.
- **`FATAL_WITHOUT` refuses a shape, not a name.** A command can be safe to send
  and lethal to send bare. Withholding by name covers that badly in both
  directions: it hides a capability that is safe when asked properly and says
  nothing about the shape that actually kills.
- **`--allow NAME`** releases one withheld command for a run designed to measure
  it, and **`--start-after NAME`** resumes a sweep that ended early.
- **`build_command_sweep.py`** generates a sweep and refuses to emit a field name
  no source says the client reads, or a destructive sub-action wearing a
  read-only command's name.
- **`read_beacon_run.py`** reads a capture back by what each frame says about
  itself, separating a reply that names a *different command* from a status
  reply that names none.

### Detection

Three YARA rules for a .NET RAT family, benign rate **0 of 13,174** PE files
across System32, both .NET Framework trees, the dotnet install and this
repository.

One of them was renamed. `RingForge_Raton_Build_ce0d08be` claimed to identify an
operator; three of its four strings turned out to be things the *builder* ships —
an unpatched config placeholder, a Windows interface GUID, and the author's own
channel shipped as a default. It is now `RingForge_Raton_Default_Config`, and its
header says a hit means *an unconfigured build* and must not be used to link
campaigns.

### Housekeeping

- Test suite **1,311 → 1,383**.
- Three `SyntaxWarning`s fixed — invalid escapes in docstrings in
  `gui/api_window.py`, `gui/unified_report_window.py` and
  `scripts/benign_survey.py`. The tree compiles clean.

---

## What's New in v1.11.0

`v1.11.0` replaces five separate scoring systems with one, and the reason is
worth stating plainly: **rewriting them turned up twelve false positives, none
of which produced an error.** Every one produced a result.

### One verdict model

Every module now reports **evidence categories** rather than points, and the
verdict comes from how many independent kinds of evidence agree — not from a
total.

    band                     what it means
    ─────────────────────    ────────────────────────────────────────
    No Evidence              nothing fired
    Single Observation       one category, nothing corroborating it
    Corroborated             two categories, or one emphatic enough
                             to stand alone
    Strongly Corroborated    three categories, or two emphatic ones
    Nothing Collected        no collector ran; nothing can be concluded

The band is what the model computes and it never changes meaning. The **verdict**
is a sentence derived from it, worded for what was actually assessed — a sample
reads `Likely Malicious` where an API specification reads `Serious Exposure`, at
the same severity. Compare cases on the band; the verdict is prose.

The additive model this replaces summed a 0–40 static score, a 0–30 dynamic
score and a spec score, clamped the total to 100, then banded it with thresholds
derived for the 0–40 scale. `MALICIOUS` fired at 30 of 100.

### Absence is not silence

A collector that did not run reports **unknown**, never absent. `capa` with no
ruleset, YARA with no rules directory and a scan that timed out each used to
degrade into a quiet zero that read exactly like a clean sample.

A run whose packer detector was switched off can no longer report a clean
headline, and a case where nothing was collected reports `Insufficient Coverage`
rather than the cleanest verdict the model can express. `Benign / Clean
Baseline` is reserved for a sample that was actually watched running — static
analysis can establish that nothing was found, not that nothing happens.

### What the rewrite found

Each of these was live, silent, and produced results rather than errors:

- **A hash-like filename cost 6 points**, and the pipeline stores samples by
  hash — so every sample it had ever downloaded started six points up.
- **Being unsigned cost 8 points.** Most malware is unsigned and so is most
  small legitimate tooling; the absence of exculpatory evidence is not
  incriminating evidence.
- **An unparseable API specification scored 10 of 30** for having no
  authentication, because the test was `auth_scheme_count == 0` and an empty
  document satisfies it.
- **The browser-extension scorer was saturated.** It added source-pattern points
  once *per file*, so a bundled copy of jQuery reached the top band on `fetch(`
  and `https://` alone. Every non-trivial extension rated `Critical`.
- **The API response analyser's only High finding fired on every endpoint that
  sets a cookie** — every login endpoint an analyst would test.

### Measured against 819 samples

The model above claims a category should fire on malware and not on ordinary
software. That is testable, and none of it had been tested. Four corpora now
exist, each a random sample over the axis that matters, each with its seed
recorded:

    292   Windows System32 executables
    300   Program Files binaries, 55 vendors
    127   MalwareBazaar samples
    100   samples drawn across six years

How often each static category fires:

    category                      Sys32   ProgFiles     family      6-year
    ─────────────────────────    ──────   ─────────   ─────────   ─────────
    stripped_metadata              0.0%        6.0%       77.2%       60.0%
    high_entropy_sections          0.3%        0.0%       35.4%       28.0%
    dangerous_capability *         0.7%        2.4%       25.0%       15.4%
    known_malware_signature        0.7%        0.3%       16.5%       12.0%
    invalid_signature              0.0%        0.0%       15.7%        6.0%
    deceptive_file_identity        0.0%        0.0%        8.7%        7.0%
    obfuscated_managed_code        0.0%        0.0%        4.7%        4.0%
    embedded_network_indicators    8.6%       77.0%       71.7%       67.0%

    * thresholds re-fitted when .NET applications entered the benign
      corpus -- see below

**One of the eight does not work, and it is in the table for that reason.**

`embedded_network_indicators` fires on 77.0% of third-party software and 71.7%
of malware. Containing a URL is a property of software. It is held as context —
reported in full, never counted toward a band.

**`dangerous_capability` was re-fitted because a new corpus showed the old
thresholds were set against the wrong population.** Its benign rates came from
System32 and Program Files, which are overwhelmingly native and, where managed,
overwhelmingly libraries. Measured against 124 benign .NET *applications* it
fired on **17.7%** — four times the published figure, on software the fit had
never seen.

The decision rule did not change; only the corpus did. The original threshold
was argued as *the sensitivity cost is small and it more than halves the
false-positive rate*, and on this corpus that sentence now selects four rather
than three. Moving present from 3 to 4 and emphatic from 5 to 6 costs 4.4 points
of detection and takes the .NET false-positive rate from 17.7% to 8.9%. The row
above is the re-fitted measurement.

The same corpus confirms `obfuscated_managed_code` at 0.0% on all 124, which is
the population that category was built for.

`deceptive_file_identity` had never fired on 819 samples in either direction.
Its three filename predicates are correct and remain unreachable: samples are
acquired by hash, so the authored filename is destroyed before analysis begins.
What rebuilt it was the version block — the claim that *does* survive
acquisition. Thirteen unsigned binaries across the two malware corpora claim to
be Microsoft, three Oracle, one Windows Defender, one Adobe. It now fires on
7.1% and 8.0% of malware and on neither benign corpus.

### The row that was measuring something else

`stripped_metadata` was published at **100% on malware against 10.3% on
third-party software** — the most convincing row in the table. It was measuring
the signature check.

The category asks whether a binary's version-info block names its author. No
collector ever wrote that block. The field was read by the categoriser, produced
by nothing, and constructed by hand only in the tests — which is exactly why
they passed. With the block always empty, the category reduced to *is this
signed by a trusted publisher*: a second copy of `invalid_signature`, and the
double-counting the verdict model exists to prevent. Signing data alone
reproduces the published row to the decimal on all four corpora.

Corrected, it still separates, and better than the false version claimed. The
false-positive rate on third-party software nearly halved, and the reason
reverses the original reading: 7-Zip and GnuWin32 builds carry *complete*
version info and had been firing purely for being unsigned.

**The fix also cost coverage, which is the half worth publishing.** Samples with
no evidence at all went from 0.0% to 19.7% on one malware corpus and 3.0% to
31.0% on the other. 56 samples had been carried by a signal that did not exist.
The rate improved and the module got weaker on the same day, and only one of
those two facts is visible in the table above.

Those 56 were a coherent population rather than a residue: malware carrying
complete, plausible vendor metadata, unsigned. Three categories built against
what the band actually contained — `high_entropy_sections`, the rebuilt
`deceptive_file_identity`, and `obfuscated_managed_code` — recovered 37 of them,
taking the no-evidence share to **1.6% and 17.0%**. Their combined cost across
592 benign binaries is one System32 file moving from *No Evidence* to *Single
Observation*.

Nineteen samples still resist every static category, and that is the number to
compare against — not the 3 the module reported before any of this, which
counted samples covered by a signal that did not exist. Roughly half are .NET
assemblies with entirely readable identifiers: managed code is the module's
largest remaining blind spot, and reading one property of it does not close
that.

**Nothing here was tuned to these numbers.** Each corpus disagreed with the
intuition formed before it, and the corrections are recorded in
`docs/ROADMAP.md` alongside the three collector failures — `strings` never
installed, `capa` missing from a non-activated environment, FLOSS deadlocking —
that each produced a plausible result rather than an error.

### One palette, one stylesheet

The desktop application defined 40 colours and the HTML reports defined 17, and
they shared **none** — which is why the workbench and its own reports read as
different products. There were five report stylesheets in the repository; there
is now one, and both media derive from `design_tokens.py`.

### Supporting changes

- Analysis logic lifted out of two Tkinter windows that had no tests, because
  there was nothing importable to reach.
- `static_triage_engine/scoring.py` reduced from 1,150 lines to 274; what
  remains is the helpers that never had anything to do with scoring.
- The test suite went from 867 with a standing failure to **1081**.

---

## What's New in v1.10.0

`v1.10.0` makes a run say whose behaviour it is describing. Everything the
report attributes to the sample is now decided by process lineage or by the
requesting process, rather than by maintaining a list of everything else that
exists on Windows — and the simulated internet, which had never survived more
than a few seconds of any run, now stays up for the whole observation window.

Validated end to end against a live AgentTesla sample: dormancy, self-spawn,
unpack, C2 resolution, FTP authentication and the upload of its stolen-data
report were all captured in a single run.

### Suspend Before Dump

ProcDump reads hundreds of megabytes while the target keeps running, so a dump
of a live process is a smear rather than a snapshot of any instant. Worse, it
loses payloads: a second-generation process exited mid-read, ProcDump reported
`ERROR_PARTIAL_COPY`, and nothing usable was written.

The target is now frozen for the duration of its dump and resumed in a `finally`
whatever happens, because a leaked suspension would hold the sample frozen for
the rest of the run — a worse outcome than any dump failure it could prevent.

Whether the freeze succeeded is reported per dump as a **Capture** column
reading `Frozen` or `Live (smeared)`. A smeared image is not a failure and is
not filed as one, but a YARA miss against it is weaker evidence than a miss
against a frozen image, and the report now says so rather than leaving the two
looking identical.

### Attribution By Lineage

Filtering background activity by name does not converge. Two runs of the same
control reported entirely different sets — one caught a Group Policy service
host, the next an Intune check-in, OneDrive starting and three Defender console
hosts — because what Windows happens to do during a five-minute window is not a
fixed list.

| Signal | Judged by |
|---|---|
| Process creates | Descent from the sample, seeded on the launched PID *and* anything running the sample's own image, because a dropper relaunching itself is the common shape |
| Network connections | The same descendant set, computed once and shared |
| DNS lookups | The requesting image from Sysmon event 22, since resolution is performed by `svchost` on another process's behalf |

Non-descendants become **context**: reported, but not counted and not scored. A
sample can cause a process it does not parent — through injection, COM, a
service or WMI — so discarding them outright would destroy that evidence with
the same filter that removes the housekeeping. Anything suspicious in its own
right is never demoted, and when the sample cannot be identified at all nothing
is demoted, because "nothing descended from the sample" and "we never
established what the sample was" are the same empty list.

**The sample is no longer mistaken for the analyzer.** `ANALYZER_TOOL_COMMAND_MARKERS`
listed the workbench's own directory names next to precise tool invocations, and
samples live in `samples\` inside that tree exactly as this README prescribes —
so every event involving a sample carried `ringforge-workbench` in its path and
was attributed to us. An AgentTesla run reported zero spawned processes while
the memory dumper was recording the child the sample had just spawned. This had
been true of every run.

### The Simulated Internet Was Never Running

FakeNet answered for about four seconds of every run and then went silent — DNS
and TCP together, its log stopping mid-request, listeners configured and
unreachable. A sample's C2 lookup timed out against a FakeNet that passed every
check the workbench had, and the run reported a clean result.

Its `stderr` was a `subprocess.PIPE` read only in the branch that catches an
immediate exit. Once FakeNet survived the startup grace period nothing drained
it again, and FakeNet echoes every intercepted request including full HTTP
headers — so the OS buffer filled within seconds and the process blocked forever
on its next write. It worked when started by hand only because a console drains
`stderr` continuously, which is why it took five wrong hypotheses to find.

`stderr` now goes to `fakenet.stderr.log` in the run's network folder. A file
cannot fill, and it keeps the diagnostics that would have identified this in one
run instead of five.

| Change | Detail |
|---|---|
| **Listeners** | Reported from the config FakeNet actually loaded, not from log banners. FakeNet 3.5 tags modules by short name, so a healthy run with twelve listeners reported one — `DNS Server`, the only tag containing the word "Server" — while FTP was starting three lines below |
| **Exit code** | Carried, so FakeNet dying mid-run cannot read as success. `STATUS_CONTROL_C_EXIT` is excluded, because that is the shutdown the workbench itself asks for |
| **Served domains** | Split into the sample's and the host's own, so a run does not open with a warning about Windows checking whether it has internet |

### Reporting Honesty

New sections, each rendered only when it has something to say:

| Section | Fires when |
|---|---|
| **Simulated Internet Cannot Be Reached** | The guest holds no default route, so Windows rejects a send before a packet exists and FakeNet has nothing to divert |
| **Name Resolution Was Not Served** | Sysmon recorded the sample resolving a name FakeNet never answered — compared name by name, so Windows' own lookups cannot mask it |
| **Degraded Collection** | A snapshot succeeded only through its fallback. Both task and service collectors reported success while WMI was unreadable, and nothing in the report mentioned it |
| **Descended From The Sample But Never Dumped** | Sysmon recorded a descendant the watcher never saw. One sample created two copies of itself seven milliseconds apart; the second was dumped with three rules matching, the first was never observed |
| **Background Processes / Network** | Ran during the window but not from the sample |

### Supporting Changes

| Change | Detail |
|---|---|
| Path markers | The suppression and detection markers were written `r"\temp\\"` — regex escaping — but matched with a plain substring test, so they asked for two consecutive backslashes and matched no real path. 5/5 user-writable, 13/20 noise and 8/17 analyzer markers were dead, meaning "an executable running from a user-writable location" had never once fired. All fixed together, since enabling detection while leaving the matching suppression dead calibrates worse than either |
| `requirements.txt` | Declares `lief` and `PyYAML`. `step_lief_metadata` runs on every case and feeds `score_risk`, so without lief the score was computed on less evidence; `_load_spec` raises without PyYAML, which is half the accepted OpenAPI formats. lief is pinned at `1.0.0` after checking it against `0.17.4` on a real PE |
| Analyzer tooling | `dumpcap`, `tshark` and the Wireshark directory count as analyzer images. A `CreateRemoteThread` into the workbench's own capture backend was raising T1055 against the sample |
| Windows baseline | `dwm.exe → csrss.exe` injection, `services.exe → svchost.exe -k <group>`, `conhost.exe` as a child, and `MoUsoCoreWorker` from `%WINDIR%\uus\` are recognised. Each check keeps its path and command-line requirements, so a relocated LOLBin or an encoded command line is still reported |
| Baseline domains | `nelreports.net`, `microsoft365.com`, the `.microsoft` gTLD and `microsoftofficehub`. The match is anchored, so `microsoft.com.evil.ru` remains a finding |

---

## What's New in v1.9.0

`v1.9.0` adds process memory dumping and YARA scanning over the result, so a
packed payload can be identified once it is running rather than only guessed at
from the file on disk.

### Process Memory Dumps

Every tier-1 source observes a sample from the outside. None of them can see
what a packer decrypted into its own address space, which is exactly where a
loader that unpacks, runs and exits leaves nothing usable behind.

ProcDump captures the sample's process tree during the observation window.
Unlike the other collectors this cannot be a start-before / stop-after pair,
because a dump is only meaningful while the process is alive, so a watcher
thread runs alongside the detonation.

| Behaviour | Detail |
|---|---|
| **Dump offsets** | Every profile dumps early *and* late — quick `4s, 15s`, standard `5s, 25s`, deep `3s, 20s, 60s`. A loader that exits in a couple of seconds is unreadable by the time its exit is noticed, so a late-only schedule captured nothing at all |
| **Exit trigger** | A root process exiting takes an extra dump of whatever is still alive, in addition to the remaining scheduled offsets rather than instead of them |
| **Process tree** | The launched process plus descendants, tracked continuously so a tree that has already collapsed can still be reported |
| **Guard rails** | 5 processes, 1 GB working set, 4 GB total. Skipped processes are recorded with the reason, so a dump that never happened stays distinguishable from one that found nothing |

ProcDump is used rather than `MiniDumpWriteDump` through ctypes because a 64-bit
process dumping a 32-bit target through the raw API writes a truncated dump that
looks valid and scans badly.

### Memory YARA

The dumps and the sample on disk are scanned in one pass with one compiled
ruleset. The signal this exists for is narrow and specific: **rules that match a
process's memory but not the sample on disk.** That difference is a payload that
was packed, encrypted or downloaded, and it is the one thing static analysis
structurally cannot reach.

Scanning both sides with the same ruleset in the same pass is what makes the
comparison honest — diffing against a separate static run would compare results
produced by whatever rules happened to be installed at the time.

- A memory-only match is one of the evidence categories the verdict is built
  from, and on its own it sets a minimum severity of Medium. Three or more
  distinct memory-only rules make that category *strong*, which reaches High
  without needing anything to corroborate it. Matches present in both memory
  and on disk count as context only, because the static run already reported
  them.
- Match offsets are reported as `dump_file_offset`: byte offsets into the dump
  file, never virtual addresses.
- Rules built on the `pe` module cannot match a raw dump at all, so the report
  states plainly that their absence is not evidence.

### Memory Dump Self-Test

`test_specs/memory_canary/` contains a benign sample that assembles a marker
string at runtime, so the literal exists only in process memory and never in the
file. A correct pipeline reports exactly one memory-only rule and raises severity
to Medium on the strength of that alone.

This isolates the delta logic from ruleset coverage. A packed sample tests the
dumps, the rules and the comparison at once, and when such a run comes back
empty it does not say which of the three failed.

### Supporting Changes

| Change | Detail |
|---|---|
| `scripts/bootstrap_yara_rules.ps1` | New. Installs a YARA ruleset, and test-compiles each file individually so one rule needing an unavailable module is quarantined instead of failing the whole ruleset — `yara.compile` is all-or-nothing across the files it is handed |
| `tools/yara/local/` | Hand-maintained rules that survive a ruleset update, since the downloaded rules directory is rebuilt on every bootstrap |
| `scripts/vm_hygiene.ps1` | New. Disables the browser, Acrobat and OneDrive updaters, MDM enrolment, and Windows Update scanning in the guest, so a run's diffs describe the sample rather than what the machine was going to do anyway. A Chrome update that landed mid-detonation was previously reported as two suspicious autoruns entries, and MDM enrolment retries produced three persistence hits per run. Also reports Defender's posture and any EDR agent present, both of which have to be dealt with before real samples — `-DisableEDR` turns off Defender for Endpoint, which would otherwise upload samples to its tenant |
| Autoruns classification | Startup entries created by the analysis tooling — FakeNet-NG's WinDivert driver, the Procmon and Npcap drivers — are classified separately and excluded from findings and scoring, the same way Windows baseline network traffic already was. They stay listed in the report so the tooling registering correctly is still verifiable |
| `scripts/bootstrap_tools.ps1` | Also installs ProcDump; the preflight check now covers five sources. `-AddExclusions` now covers the temp download directory as well as `tools/`, and falls back to the Group Policy registry when the Defender WMI namespace is missing. `-DisableRealtimeProtection` is available when exclusions are not enough |
| `requirements.txt` | Pins `yara-python`, which was missing entirely — the static YARA path had been silently reporting "not installed" |
| Case folders | The Dynamic Analysis window points the case folder at the selected sample instead of leaving the previous run's folder in place behind a mismatch warning |
| Rounded surfaces | Cards, buttons and badges are drawn from corner arcs and straight edges. The previous smoothed polygon fitted a spline through its corner points, bulging outside its own bounding box and being clipped — which is why outlines had pieces missing |

---

## What's New in v1.8.0

`v1.8.0` added three telemetry sources that cover behaviour Procmon structurally
cannot observe, and rebuilt the interface on a single design system.

### Tier-1 Dynamic Telemetry

Procmon reports filesystem, registry and process IO. It cannot see process
injection, image-load provenance, WMI persistence, DNS resolution, or anything
that crossed the wire. Three sources close those gaps:

| Source | Adds |
|---|---|
| **Sysmon** | CreateRemoteThread injection, process tampering, LSASS credential access, WMI event subscriptions, DNS queries, named pipes, image loads |
| **Packet capture** | DNS answers, HTTP hosts and URIs, TLS SNI, outbound connections, unusual destination ports |
| **FakeNet-NG** | A simulated internet so samples proceed through their real logic, plus per-process connection attribution |

All three are optional. Each degrades to an explanatory status rather than an
exception, and a run proceeds with whatever is available.

Collection is read-only: the Sysmon channel is never cleared. Only events
inside the run window are queried, so a shared analysis VM keeps its history.

### Network Containment

A VM with both host-only and NAT adapters lets a sample bypass the simulated
internet and reach real infrastructure. Nothing in the resulting artifacts
would say so.

Egress paths are now enumerated before the sample is launched. The status log
names every adapter holding a default route, the Dynamic Analysis window shows
a red `NOT CONTAINED` line at rest, and the report carries a containment
warning that caveats the network indicators. IPv6 default routes are detected
separately, since they bypass an IPv4-only redirect.

A detonation is refused, not warned about, when the guest is armed, when a
second path out or an IPv6 route exists, and when the machine looks like
physical hardware rather than an analysis VM -- the route test is written for
the guest, and on a workstation an ordinary router's route reads as contained.

### Scoring and Reporting Honesty

- **The verdict comes from corroboration, not from the total.** A run produces
  up to seven independent kinds of evidence — a payload only readable in
  memory, process injection, credential access or tampering, persistence
  installed, a suspicious dropped file, contact with a non-baseline
  destination, suspicious PowerShell. One on its own is Medium / Needs Review.
  One that is emphatic in its own right, or two of any kind, is High. Three
  agreeing, or two emphatic, is Likely Malicious.
- **Volume is capped.** Activity counts contribute at most 15 points in total,
  because they are the part that moves between runs: background noise alone
  shifted a score by nine points between two runs of the same control on
  identical code. Noise can colour a verdict; it can never set one.
- A category fires once however many events back it, so one chatty behaviour
  cannot outvote several quiet ones.
- The report lists which categories fired and how each was judged, so the band
  can be checked rather than taken on trust.
- A capture records the whole host, so Windows certificate-revocation,
  telemetry and mDNS traffic is classified as baseline and excluded from
  findings and scoring. Both lists are kept, since C2 does hide behind CDNs.
- Under simulated internet every destination resolves locally, so the domain
  the sample asked for is what counts as contact — not the address it was
  given. Scoring external IPs alone reported a live AgentTesla run, which
  authenticated to its C2 and uploaded stolen data, as having contacted
  nothing.
- **Network evidence is attributed before it is scored.** FakeNet's log and the
  packet capture both record the whole machine, so neither can say what the
  sample did. Domains come from Sysmon's attributed lookups; connections come
  from FakeNet's diverter, which names the requesting process. What the host
  did on its own is counted separately and never scored.
- The diverter also sees connections the capture does not. On the AgentTesla
  run the pcap reported zero unusual ports while the diverter had the sample on
  `:21` and the passive data port `:60009`.
- Telemetry coverage is stated explicitly. If Sysmon was not running, the
  report says so rather than reading as though no injection occurred.
- Absence of a category is recorded as not observed, never as not happened.

### The Observation Window

The window follows the sample rather than a fixed number. One AgentTesla binary
sat dormant for 21, 37, 38, 41, 44 and 83 seconds across six runs of the same
file, so no fixed timeout is right twice.

When the base window expires while the sample is **still running and has not
been seen to spawn anything**, it is extended in steps up to a cap — the only
case where waiting longer can change the result. A sample that has exited, or
that has already acted, has given the run what it came for and is not extended.

Reaching the cap while the sample is still silent is reported as
**Observation May Be Incomplete**, because a sample that sleeps out the window
and a sample that ran and did nothing otherwise produce identical reports.

### Files Received By The Simulated Internet

FakeNet's listeners are real servers rooted at real directories, so a sample
that uploads gets its file written inside the FakeNet installation — outside
the case directory, and destroyed by the next revert. AgentTesla's
stolen-credential report landed on top of FakeNet's own default page and was
found by hand.

Listener roots are snapshotted before launch and anything new *or modified* is
copied into the case directory as a normal artifact, hashed and listed in the
report. Copied, never moved: the roots belong to FakeNet.

### Resilience

- Scheduled task and service snapshots fall back to `schtasks.exe` and
  `sc.exe` when the CIM namespaces are missing, which is common on debloated
  Windows images used as VM bases. A failed snapshot no longer aborts the run.
- Antivirus quarantine of FakeNet-NG is recognised and explained as the
  expected false positive it is.

### Supporting Scripts

| Script | Runs on | Purpose |
|---|---|---|
| `scripts/bootstrap_tools.ps1` | Analysis VM | Installs Sysmon, Wireshark/Npcap, FakeNet-NG, ProcDump and UPX, then verifies with the workbench's own preflight checks |
| `scripts/bootstrap_yara_rules.ps1` | Analysis VM | Installs a YARA ruleset for the memory-versus-disk scan, quarantining rules that fail to compile |
| `scripts/vm_hygiene.ps1` | Analysis VM | Quiets background churn — updaters, MDM tasks, telemetry — and reports what it cannot change |
| `scripts/vm_net.ps1` | Host | Arms and disarms the VM's internet adapter, without a shutdown |
| `scripts/vm_snapshot.ps1` | Host | Takes and restores snapshots, re-establishing containment before the VM boots |

They refuse to run in the wrong place: the guest-side scripts will not install
drivers outside a VM without `-Force`, and the host-side ones explain that
containment and reverting are only enforceable from outside the guest.

The two host-side scripts are the only part of RingForge tied to a specific
hypervisor — see [Hypervisor](#hypervisor).

### Interface Redesign

The six windows each carried their own ttk palette, leaving 183 hex literals
across 11 files and a different look per module. They now share one design
system:

- `gui/theme.py` — design tokens (black and Lexus Ultrasonic Blue Mica 2.0),
  the only file containing colour literals
- `gui/components.py` — canvas-drawn cards, buttons, checkboxes, badges and
  headers, giving Tk rounded corners, hover states and gradients
- `gui/styles.py` — every ttk style declared once

Fixed along the way: card labels rendering on the wrong background, clam
drawing an "✗" for a *checked* checkbox, near-white 3D frames around tables and
notebooks, light focus rings on dark text panes, and white scrollbars that
Windows draws natively regardless of configured colour.

---

## What's New in v1.7.2

`v1.7.2` focuses on API Spec Analysis workflow polish, cleaner spec case organization, direct OpenAPI/Swagger URL support, and better Unified Report integration.

### API Spec Analysis Updates

- Added direct OpenAPI/Swagger URL support.
- Added support for analyzing downloaded spec URLs from the active case folder.
- Standardized API spec outputs under:
  - `spec_analysis\api_spec_analysis.json`
  - `spec_analysis\spec_inventory_latest.html`
  - `spec_analysis\spec_inventory_latest.json`
- Added clean historical run folders under:
  - `spec_analysis\runs\<timestamp>_<spec_name>\`
- Added source-spec preservation under:
  - `spec_analysis\originals\`
  - each historical run folder
- Added downloaded URL source storage under:
  - `spec_analysis\downloaded_specs\`
- Kept compatibility copies for older readers and report paths.
- Improved report wording from **Top Risky Endpoints** to **Notable Endpoints**.
- Improved parser warning language so auth gaps are tied to the specification, not assumed runtime behavior.
- Improved recommended-test wording to emphasize runtime validation instead of declaring vulnerabilities from the spec alone.

### Unified Report Updates

- Added API Spec Analysis summary extraction to the Unified Report.
- Added Spec Score display in the Case Overview section.
- Added API-specific spec-only verdicts such as:
  - `High API Spec Risk`
  - `Medium API Spec Risk`
  - `Low API Spec Risk`
  - `Informational API Spec Review`
- Added API Analysis and Browser Extension Analysis rows to the Unified Report overview.
- Replaced blank score placeholders with clearer labels:
  - `Not generated`
  - `Not run`
- Improved spec-only case reporting so API spec results are not described with malware/dynamic-analysis language.

### Spec Output Layout

New API Spec Analysis output layout:

```text
cases/<case_name>/spec_analysis/
  api_spec_analysis.json
  spec_inventory_latest.html
  spec_inventory_latest.json

  downloaded_specs/
    <downloaded_spec_file>

  metadata/
    api_spec_analysis.json

  originals/
    original_<spec_name>.<ext>

  runs/
    <timestamp>_<spec_name>/
      api_spec_analysis.json
      spec_inventory.html
      spec_inventory.json
      original_<spec_name>.<ext>
```

The latest files stay at the root of `spec_analysis` for quick access and Unified Report integration. Historical runs are kept under `spec_analysis/runs/` to avoid cluttering the main case folder.

---

## What's New in v1.7.1

`v1.7.1` focuses on Manual API Tester improvements, API reporting workflow polish, Unified Report integration, and GUI behavior fixes.

### Manual API Tester Updates

- Added a dedicated **Response Analysis** tab.
- Added automatic API response findings for:
  - HTTP status review
  - HTTPS / cleartext HTTP review
  - JSON / HTML response detection
  - Server header disclosure
  - X-Powered-By disclosure
  - Wildcard CORS detection
  - Set-Cookie observation
  - Missing HSTS observation
  - Verbose error/debug response indicators
  - Token, cookie, credential, or secret-like content detection
- Added **Severity Summary** counts for API findings:
  - High
  - Medium
  - Low
  - Info
- Added **Pretty JSON** formatting for response bodies.
- Added timestamped default names for exported API HTML reports.
- Added **Redact report** mode for safer sharing.
- Added **Unredacted full-evidence report** mode with confirmation warning.
- Added redaction status to exported API reports.
- Added reflected origin/IP redaction for test APIs such as HTTPBin.
- Added active case display inside the Manual API Tester.
- Added **Open Case API Folder** button.
- Added latest Manual API Tester case artifacts:
  - `api_analysis\manual_api_latest.html`
  - `api_analysis\manual_api_latest.json`

### Manual API Tester Reporting Updates

- API HTML reports now include:
  - Method
  - URL
  - Status
  - Response time
  - Content type
  - Response size
  - Redaction status
  - Response analysis
  - Request headers
  - Request body
  - Response body
  - Response headers
  - Raw output
- Exported reports can be saved anywhere the analyst chooses.
- A latest case copy is also saved automatically under the active case folder for Unified Report integration.
- Success popups now explain both save locations:
  - user-selected export path
  - active case API artifact path

### Unified Report Updates

- Integrated Manual API Tester findings into the Unified Report.
- Added API method, URL, HTTP status, content type, response size, redaction status, and response analysis findings to the Unified Report.
- Added latest API HTML/JSON artifact detection.
- Hid empty module sections when no findings are present.
- Improved Unified Report preview formatting.
- Improved generated Manual API Tester Summary formatting.
- Added better formatting for:
  - Analysis findings
  - Severity Summary
  - Notes

### Static/API Scoring Updates

- Wired API import analysis into the static scoring flow.
- Ensured `api_analysis.json` can contribute to static scoring evidence.
- Added support for API analysis scoring in primary sample and subfile flows.
- API scoring remains context-aware so imports and API chains contribute evidence without overpowering the overall verdict.

### GUI Fixes

- Fixed API Tester dialog and messagebox parent behavior.
- Reduced main-window focus jumping when browsing or saving files.
- Improved Manual API Tester response area sizing.
- Stabilized API Tester tab styling so selected tabs highlight without shrinking.
- Added `parent=self` behavior to key browse/save/messagebox actions across relevant windows.

---

## What's New in v1.7

`v1.7` focused on polishing both the static and dynamic analysis workflows. This release improved analyst usability, report clarity, cancellation behavior, installer observation, scoring context, case/output handling, and report naming.

### Static Analysis Updates

- Improved static analysis stability.
- Fixed static cancellation behavior.
- Fixed false static cancellation behavior.
- Improved process-tree cleanup after static runs.
- Advanced settings are now greyed out unless override is enabled.
- Added clearer deep triage warning behavior.
- Added subfile progress visibility.
- Added subfile report section.
- Improved subfile triage presentation.
- Cleaned up VirusTotal status handling.
- Converted PKCS9/TSTInfo parsing noise into a friendlier warning.
- Added sample-specific static report filenames:
  - `<sample>_static_report.html`
  - `<sample>_static_report.md`
- Kept compatibility report copies:
  - `report.html`
  - `report.md`

### Dynamic Analysis Updates

- Added editable observation settings in the Dynamic Analysis window:
  - sample timeout
  - minimum observation seconds
  - post-exit observation seconds
  - installer observation mode
- Added installer-aware post-exit observation so Procmon does not stop too early when installer launchers hand off to child processes.
- Added warning for constrained observation settings.
- Improved dynamic cancellation handling.
- Cancelled runs now write clear partial summaries with:
  - `cancelled: true`
  - `exit_code: -2`
  - `verdict: Cancelled`
  - cancellation reason
- Added timeout explanation for GUI applications that remain open.
- Exit code `-1` is now explained as an observation timeout when appropriate.
- Improved Procmon disabled, missing, skipped, and cancelled states.
- Improved Autorunsc disabled, missing, skipped, and cancelled states.
- Improved dynamic preflight checks.
- Improved dynamic progress/status messages.
- Added case/output folder synchronization to reduce cross-case result mixups.
- Added sample-specific dynamic report filenames:
  - `<sample>_dynamic_report.html`
- Kept compatibility report copy:
  - `dynamic_report.html`

### Dynamic Reporting Improvements

- Improved Capture Configuration / Tool Status section.
- Added timeout, minimum observation, post-exit observation, installer mode, and capture quality to reports.
- Improved cancelled and partial dynamic run reporting.
- Improved Autoruns report readability.
- Improved Spawned Processes table readability.
- Improved Suspicious Path Hits and Persistence Hits table readability.
- Improved report layout and column sizing.
- Improved clean-baseline reporting for Notepad-style GUI applications.
- Improved installer context notes for installer/helper behavior.

### Scoring and Noise Reduction

- Improved installer-aware dynamic scoring.
- Reduced false positives from normal Windows service state changes.
- Reduced noise from RingForge-generated files and dynamic run metadata.
- Reduced Procmon/Autorunsc/RingForge tool noise.
- Reduced clean baseline noise from Windows helper behavior.
- Improved Wireshark/Npcap installer context handling.
- Improved interpretation of installer helper processes and LOLBin-like activity in context.

---

## Validation Summary

`v1.13.0` was validated three ways:

- **The verdict model, on samples no rule was tuned on.** Rules frozen at tag
  `heldout2-rules-92350f1`, a second held-out corpus scored 88.9% of 108
  executed malware samples and 24.2% of 99 executed benign ones at
  Corroborated or stronger. See [What's New in v1.13.0](#whats-new-in-v1130).
- **Every module, used on real cases before and after its second polish
  pass.** Each window's own code was driven over real inputs — 1,709 case
  folders for the launcher, 822 spec, extension and API inputs for the
  windows that save the case verdict — and the defects that found were fixed.
- **The documentation, against the build.** INSTALL was followed literally
  from a fresh clone, the zip it built was used, and every command in the
  guides was run. The published `v1.13.0` zip was then downloaded and checked
  the same way: its hash line, its contents, and a first scan that reads what
  INSTALL says it will.

`v1.9.0` was validated by repeated live detonations in a VirtualBox Windows 11
analysis VM with all six sources active, under confirmed containment
(`network_isolation` reporting no default route).

Verified end to end:

- ProcDump capture of the launched process and of surviving children, with both
  the scheduled and exit triggers firing in the same run
- YARA scanning of 230–320 MB dumps against 550 rule files, at roughly five
  seconds per dump
- The memory-versus-disk comparison, using the `memory_canary` self-test: no
  match against the file on disk, one memory-only rule, and severity raised from
  Low to Medium by that finding alone
- ProcDump returning a non-zero exit code on a *successful* dump, confirming that
  the written artifact rather than the exit code has to be the success signal
- Scheduled task and service CIM fallbacks reporting `fallback_used` on a
  debloated image

`v1.8.0` was validated by repeated live detonations with Procmon, Sysmon, packet
capture and FakeNet-NG active.

Verified end to end:

- Packet capture start, clean stop, and parsing of real DNS, HTTP and TLS
  traffic, across multiple interfaces
- FakeNet-NG lifecycle and log parsing against real FakeNet output, including
  per-process connection attribution
- Network containment detection on a two-adapter VM, and on a contained VM
  with no default route
- Scheduled task and service snapshot fallbacks against a VM whose
  `Root\Microsoft\Windows\TaskScheduler` CIM namespace is absent
- Graceful degradation for every tool when it is not installed
- Report rendering for populated, degraded and legacy summaries
- Scoring calibration: baseline-only network traffic scores lower, while an
  injected C2 domain, URL and IP still surface and score above it
- Sysmon collection against a live channel holding 53,000+ records spanning
  two weeks, confirming both the newest-first read and the parsing of
  `wevtutil`'s single-quoted XML

A final detonation reported all four sources as `Collected`, with Sysmon
returning process creation and registry events for the run window.

`v1.7.2` was validated with API Spec Analysis and Unified Report workflows.

Validated Spec Analysis checks:

- Risky local OpenAPI YAML test
- Lower-risk local OpenAPI YAML test
- Public Swagger Petstore OpenAPI JSON test
- Direct URL input test using `https://petstore3.swagger.io/api/v3/openapi.json`
- Downloaded spec storage under `spec_analysis\downloaded_specs\`
- Latest spec report opening from `spec_inventory_latest.html`
- Historical run folder creation under `spec_analysis\runs\`
- Source spec preservation under `spec_analysis\originals\`
- Unified Report Spec Analysis artifact detection
- Unified Report Spec Score display
- Unified Report API-specific verdict display
- Unified Report `Not run` and `Not generated` labels for missing modules

Expected API Spec Analysis artifact output:

```text
cases/<case_name>/spec_analysis/api_spec_analysis.json
cases/<case_name>/spec_analysis/spec_inventory_latest.html
cases/<case_name>/spec_analysis/spec_inventory_latest.json
cases/<case_name>/spec_analysis/runs/<timestamp>_<spec_name>/api_spec_analysis.json
cases/<case_name>/spec_analysis/runs/<timestamp>_<spec_name>/spec_inventory.html
cases/<case_name>/spec_analysis/runs/<timestamp>_<spec_name>/spec_inventory.json
```

Expected API Spec Analysis Summary fields in Unified Report:

```text
Spec title: <spec title>
Spec version: <version>
Spec type: openapi
Format: json or yaml
Parser confidence: high
Endpoints: <count>
Unauthenticated endpoints: <count>
Sensitive unauthenticated endpoints: <count>
High-risk endpoints: <count>
Medium-risk endpoints: <count>
Schema issue endpoints: <count>
File upload endpoints: <count>
Auth gap count: <count>
Auth schemes: <schemes>
Risk notes:
Notable endpoints:
```

`v1.7.1` was validated with Manual API Tester and Unified Report workflows.

Validated API workflow checks:

- HTTPBin GET request test
- HTTPBin reflected header test
- Redacted report export
- Unredacted full-evidence report export
- Redaction warning confirmation
- Reflected origin/IP redaction
- Response Analysis tab output
- Severity Summary output
- Pretty JSON response formatting
- Timestamped default report filename
- Latest API HTML/JSON artifact saving
- Active case display
- Open Case API Folder button
- Unified Report API artifact detection
- Unified Report Manual API Tester summary
- Empty Unified Report section hiding
- Unified Report preview formatting

Expected Manual API Tester artifact output:

```text
cases/<case_name>/api_analysis/manual_api_latest.html
cases/<case_name>/api_analysis/manual_api_latest.json
```

Expected Manual API Tester Summary fields in Unified Report:

```text
Tool: manual_api_tester
Saved at: <timestamp>
Redaction: Enabled or Disabled / Full Evidence
Method: GET
URL: <tested endpoint>
Verify SSL: True
Timeout: 60 seconds
HTTP status: 200
Content-Type: application/json
Elapsed: <seconds>
Response size: <size>
Analysis findings:
  [Info] Successful HTTP response received.
  [Info] HTTPS transport used.
  [Info] JSON response detected.
Severity Summary:
  High: <count>
  Medium: <count>
  Low: <count>
  Info: <count>
```

`v1.7` was validated with static and dynamic smoke tests.

Validated static/dynamic checks included:

- Notepad static smoke test
- Notepad dynamic smoke test
- Notepad dynamic timeout behavior
- Notepad dynamic cancellation during Autoruns before snapshot
- Notepad dynamic cancellation during sample observation
- Procmon disabled scenario
- Procmon missing scenario
- Autorunsc missing scenario
- Wireshark static smoke test
- Wireshark installer dynamic smoke test
- Static sample-specific report filename validation
- Dynamic sample-specific report filename validation
- Clean source package validation with old release folders removed from the archive

Expected clean Notepad dynamic indicators:

```text
Dynamic Score: Low / Clean Baseline
Spawned Processes: 0 non-noise attributed
Suspicious Paths: 0
Persistence Hits: 0
Autoruns Suspicious: 0
Scheduled Task Suspicious: 0
Service Diff Suspicious: 0
Dropped Files Suspicious: 0
```

Expected Wireshark installer dynamic behavior:

```text
Capture Quality: good
Verdict: Low Suspicion or Needs Review depending on observed activity
Npcap/Wireshark installer context visible
Autoruns suspicious new/modified entries: 0 for trusted clean install behavior
Service/task findings reviewed in installer context
```

---

## External Tools

> Installing them: **[docs/TOOL_SETUP.md](docs/TOOL_SETUP.md)**, with the exact filenames the engine looks for. Licence terms and what may be redistributed: **[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)**.

A release zip carries **capa** and **FLOSS**, both Apache-2.0; `tools\VENDORED.txt` records which upstream release each came from and its SHA256. Static analysis needs nothing else. Everything below is yours to install, because it may not be redistributed or is yours to choose, and each one missing is reported as a coverage gap rather than a clean result:

| Tool | Gives you | Without it |
|---|---|---|
| Procmon | Runtime process, file, registry and network events | No runtime event capture |
| Autorunsc (optional) | An alternative persistence baseline | Nothing: the workbench reads the autostart locations itself, by default |
| Sysmon | Injection, process tampering, image loads, WMI, DNS, named pipes | That telemetry is reported as not collected |
| Wireshark (dumpcap, tshark) and Npcap | Packet capture with DNS, TLS SNI and HTTP extraction | Capture falls back to Windows' own `pktmon` |
| FakeNet-NG | A simulated internet, so a sample proceeds through its real logic | Off by default; contacts go nowhere |
| ProcDump (64-bit) | Process memory dumps for memory YARA | No memory scan |
| YARA rule sets | Static and memory YARA | `known_malware_signature` is not checked |
| A VirusTotal API key | Enrichment, and the dissent floor | Enrichment reports `skipped` |
| WeasyPrint (`pdf` extra) | PDF reports | Print the HTML report from a browser |

Inside the analysis VM, `scripts\bootstrap_tools.ps1` installs Sysmon, Wireshark/Npcap, FakeNet-NG, ProcDump, UPX and capa, and `scripts\bootstrap_yara_rules.ps1` installs the YARA rule sets. Procmon is copied in by hand. `bootstrap_tools.ps1` refuses what looks like physical hardware, because three of those install kernel drivers.

---

## Workflow Launcher

RingForge opens into a launcher that provides access to:

- Static Analysis
- Dynamic Analysis
- Manual API Tester
- Spec Analysis
- Browser Extension Analysis
- Unified Report

The launcher is designed to keep workflows separated while allowing related analysis modules to contribute to the same case. Below the modules, **Saved Cases** lists every case in the case root with its saved verdict; see [Launcher](#launcher).

---

## Output Structure

RingForge uses case-based output folders.

A typical case may look like:

```text
cases/
  <case_name>/
    case_metadata.json
    combined_verdict.json          the case verdict, saved by every module's window,
                                   `ringforge combine` and the Unified Report

    metadata/
      static_run_summary.json
      combined_verdict.json

    static_analysis/                the Static window's run; `ringforge scan`
                                    writes these files at the case's top level
      <sample>_static_report.html
      <sample>_static_report.md
      report.html
      report.md
      summary.json
      runlog.json
      analysis.log
      api_analysis.json
      iocs.json
      iocs.csv
      strings.txt
      capa.json
      pe_metadata.json
      lief_metadata.json
      signing.json
      virustotal.json
      extracted/
      subfiles/
      metadata/

    dynamic_analysis/
      reports/
        <sample>_dynamic_report.html
        dynamic_report.html

      dynamic_runs/
        <sample>_<timestamp>_<run_id>/
          metadata/
            dynamic_run_summary.json
            run_config.json
            sample_info.json

          procmon/
            raw.pml
            export.csv
            parsed_events.json
            interesting_events.json

          persistence/
            tasks_before.json
            tasks_after.json
            task_diffs.json
            services_before.json
            services_after.json
            service_diffs.json

          autoruns/
            autoruns_before.csv
            autoruns_after.csv
            autoruns_diff.json

          files/
            dropped_files.json
            dropped_files_summary.json

          reports/
            dynamic_findings.json

    api_analysis/
      requests/
        <time>_<METHOD>_<path>.json   one redacted record per request
      manual_api_latest.html
      manual_api_latest.json

    spec_analysis/
      api_spec_analysis.json
      spec_inventory_latest.html
      spec_inventory_latest.json

      downloaded_specs/
        <downloaded_spec_file>

      metadata/
        api_spec_analysis.json

      originals/
        original_<spec_name>.<ext>

      runs/
        <timestamp>_<spec_name>/
          api_spec_analysis.json
          spec_inventory.html
          spec_inventory.json
          original_<spec_name>.<ext>

    browser_extension_analysis/
      browser_extension_analysis.json
      browser_extension_report.html
      metadata/
      runs/

    unified_report/
      unified_report.html
      unified_report.json
```

Note: some compatibility report names are intentionally retained so older GUI buttons and unified report paths continue to work. A case folder from before v1.11.0 may still hold a `combined_score.json`; nothing reads it.

---

## Repository Layout

```text
ringforge-workbench/
  docs/
  dynamic_analysis/
  gui/
  ringforge/
  scripts/
  static_triage_engine/
  test_specs/
  tools/
  verdict/
  ringforge.spec
  triage_inbox.py
  requirements.txt
  README.md
  LICENSE
```

Important folders:

| Folder | Purpose |
|---|---|
| `ringforge/` | The command line, and `_data/` — the branding, Procmon filter configs and authored YARA rules the package *ships*, resolved through `ringforge.resources` so a wheel and a frozen build find them too |
| `docs/` | `WORKFLOW.md`, the detonation procedure and why each step is ordered as it is. `HANDOFF.md`, the current state of the work: what is validated, what is known-broken, and what is worth doing next |
| `dynamic_analysis/` | Dynamic collection, parsing, scoring, and reporting. Includes `sysmon_collector.py`, `network_capture.py`, `fakenet_runner.py`, `memory_dump.py`, and `memory_yara.py` |
| `gui/` | Tkinter GUI windows, launcher, controllers, and styles. `theme.py` holds the design tokens; `components.py` the shared widgets |
| `scripts/` | Entry points and helper scripts, including `bootstrap_tools.ps1` (guest setup), `bootstrap_yara_rules.ps1` (YARA rules), `vm_hygiene.ps1` (guest noise reduction), and `vm_net.ps1` (host containment) |
| `test_specs/` | Test inputs, including the `memory_canary/` memory-dump self-test |
| `static_triage_engine/` | Static analysis engine, scoring, and reporting |
| `tools/` | Third-party binaries an operator bootstraps — Procmon, Sysmon, Autorunsc, the downloaded YARA ruleset. Nothing here is tracked or redistributed, and it is resolved from `app_root()` so a frozen build looks beside its executable |
| `verdict/` | The corroboration model, the case envelope and the OCSF exporter |
| `ringforge.spec` | The PyInstaller build: one-dir, two entry points, with the version and commit stamped in |
| `triage_inbox.py` | Helper entry point / inbox workflow |

The release archive is intended to contain the packaged application and documentation. Local folders such as `.venv/`, generated `cases/`, and temporary build artifacts should not be included in source archives.

---

## Requirements

### Hypervisor

**VirtualBox is not required.** The analysis engine is hypervisor-agnostic: it
runs inside whatever Windows machine you point it at, and nothing in
`static_triage_engine/`, `dynamic_analysis/` or `gui/` knows or cares what it is
running on. Sysmon, packet capture, FakeNet-NG, ProcDump and the memory YARA
scan are all ordinary Windows tooling.

Two host-side convenience scripts are VirtualBox-specific, because they drive
`VBoxManage`:

| Script | What you lose without VirtualBox |
|---|---|
| `vm_net.ps1` | Arming and disarming the guest's internet adapter from the host |
| `vm_snapshot.ps1` | Taking and restoring snapshots, and reverting between detonations |

On VMware, Hyper-V, Proxmox or anything else, do those two things through your
own hypervisor's tooling instead. Both are single operations there: disconnect
the network adapter, and revert to a snapshot.

Importantly, you do not lose the *verification*. Containment is checked inside
the guest by counting egress paths, which is an operating-system fact rather
than a hypervisor one, so `network_isolation` in the run summary still tells you
independently whether the machine was actually isolated. That check is what you
should trust regardless of how you disconnected the adapter.

What it guards against is a **second** adapter letting a sample bypass FakeNet's
redirect, not the existence of a route. A single egress path over a private
network reads as contained, and that matters, because:

> **The guest needs one default route for the simulated internet to work at
> all.** FakeNet diverts packets. With no default route Windows rejects a send
> to any off-link address before a packet exists, so there is nothing to
> intercept and the listeners sit configured and unreachable — a sample's C2
> lookup simply times out. Point a default route at the host-only gateway
> (`route -p add 0.0.0.0 mask 0.0.0.0 <host-only gateway>`). That segment is not
> forwarded or NATed, and the internet-facing adapter stays disconnected, so
> containment is preserved. Without it the report says **Simulated Internet
> Cannot Be Reached** rather than leaving you to infer it.

`bootstrap_tools.ps1` likewise recognises VMware, QEMU, Xen, Parallels and
Hyper-V guests, not just VirtualBox, when deciding whether it is safe to install
kernel drivers.

### Python

Python **3.12 or newer**, for running from source. The release zip needs no
Python at all.

### Python Packages

Declared in `pyproject.toml`: `requests`, `pefile`, `pyyaml`, `psutil` and
`yara-python`, with optional extras — `gui` (Pillow), `pdf` (WeasyPrint),
`fuzzy`, `progress`, `emulation` and `dev` (pytest). Each extra has a
fallback when left out; [docs/INSTALL.md](docs/INSTALL.md) has the table.
`requirements.txt` reproduces the full bench environment, `lief` and the
packaging toolchain included.

---

## Windows Setup

From PowerShell, following [docs/INSTALL.md](docs/INSTALL.md), *From source*:

```powershell
git clone https://github.com/aring87/ringforge-workbench.git
cd ringforge-workbench

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[gui,dev]"
```

Optional PDF support: `pip install -e ".[pdf]"`. Without it, open the HTML
report and use the browser's print-to-PDF option.

---

## Running the GUI

From the activated virtual environment:

```powershell
ringforge-gui                 # the workbench window
ringforge --help              # the command line
```

---

## Standalone Executable

A frozen build needs no Python, no virtual environment and no checkout. Take
`RingForge-<version>-win64.zip` from the
[releases page](https://github.com/aring87/ringforge-workbench/releases),
unzip it, and run either executable:

```powershell
.\ringforge-gui.exe                       # the workbench window
.\ringforge.exe combine <case> --json     # the command line
```

The names are the same as the installed package's, so a script written against
`pip install ringforge-workbench` runs unchanged against the zip.

### It expects `tools\` beside it

The bundle carries the engine, the GUI, the data this project authors, and two
third-party tools that may legally be redistributed: **capa** and **FLOSS**,
both Apache-2.0. `tools\VENDORED.txt` records which upstream release each came
from and its SHA256.

Static analysis works with nothing else installed.

A full detonation needs more, and the rest cannot be shipped: Procmon,
Autorunsc, Sysmon and ProcDump are under the Sysinternals EULA, which prohibits
redistribution, and Npcap is proprietary. They go in a `tools\` directory *next
to the executable*:

```text
RingForge\
    ringforge.exe
    ringforge-gui.exe
    _internal\              the frozen code, and the data it ships
    licenses\               third-party licence text for what is inside
    tools\                  capa and FLOSS, plus what you install
    cases\                  written here unless a case root is set
```

**See [docs/TOOL_SETUP.md](docs/TOOL_SETUP.md)** for what to install, the exact
filenames the engine looks for, and how to verify each one is actually seen.
Anything missing is reported as a coverage gap rather than a clean result.

### Building it yourself

```powershell
pip install -e ".[gui]" pyinstaller==6.15.0 lief==1.0.0
python -m PyInstaller ringforge.spec --noconfirm
```

Those are the versions a release is built with; without `lief` every scan's
LIEF step fails and the verdict reports it as `null`.

The output is `dist\RingForge\`. `ringforge.spec` stamps the version and the
commit into the build, because a frozen build has neither git history nor
distribution metadata, and every verdict carries the identity of the analyzer
that produced it. Pushing a `v*` tag runs the same build in CI and attaches the
zip and its SHA256 to a GitHub release.

The binary is **unsigned**. SmartScreen will warn on first run, and a tool that
bundles YARA and inspects malware trips some AV heuristics. Signing needs a
certificate this project does not carry.

---

## Basic Static Analysis Workflow

1. Launch RingForge.
2. Open **Static Analysis**.
3. Select a Windows sample such as an EXE or DLL.
4. Enter or confirm the case name.
5. Run static analysis.
6. Review score, verdict, confidence, VirusTotal context, API import context, subfile context, and report artifacts.
7. Open the static report from the Artifacts section.

Expected static report locations:

```text
cases/<case_name>/static_analysis/<sample>_static_report.html
cases/<case_name>/static_analysis/report.html
```

`report.html` is kept as a compatibility copy.

---

## Basic Dynamic Analysis Workflow

Dynamic analysis should be run inside an isolated Windows VM.

1. Launch RingForge.
2. Open **Dynamic Analysis**.
3. Select the sample.
4. Confirm the case directory and dynamic output directory.
5. Confirm Procmon and Autorunsc paths.
6. Configure timeout, minimum observation, post-exit observation, and installer mode.
7. Run Dynamic Analysis.
8. Allow the sample to execute under observation.
9. For installers, complete the installer normally and allow first-run behavior to occur.
10. Review the dynamic findings summary and HTML report.

Expected dynamic report locations:

```text
cases/<case_name>/dynamic_analysis/reports/<sample>_dynamic_report.html
cases/<case_name>/dynamic_analysis/reports/dynamic_report.html
```

`dynamic_report.html` is kept as a compatibility copy.

---

## Basic Manual API Tester Workflow

1. Launch RingForge.
2. Open **Manual API Tester**.
3. Select a preset or enter a custom method and URL.
4. Add request headers as JSON.
5. Add a request body if needed.
6. Optionally select a file for multipart upload testing.
7. Click **Send Request**.
8. Review:
   - Analysis
   - Body
   - Headers
   - Raw
9. Use **Pretty JSON** if the body is valid JSON and needs formatting.
10. Choose whether to keep **Redact report** enabled.
11. Save the HTML report, if you want the full exchange kept.

Every completed request is already in the case by step 8: a redacted record
under `requests/`, and the case verdict pooled over every request made to
that API. Saving writes:

- an analyst-selected export report
- a latest case copy

Expected API artifact locations:

```text
cases/<case_name>/api_analysis/requests/<time>_<METHOD>_<path>.json
cases/<case_name>/api_analysis/manual_api_latest.html
cases/<case_name>/api_analysis/manual_api_latest.json
```

---

## Basic API Spec Analysis Workflow

1. Launch RingForge.
2. Open **Spec Analysis**.
3. Select a local OpenAPI/Swagger file or paste a direct specification URL.
4. Click **Analyze Spec**.
5. Review:
   - Overview tiles
   - Authentication summary
   - Risk notes
   - Notable endpoints
   - Recommended manual tests
   - Endpoint inventory
6. Use **Open Latest Report** to open the latest HTML report.
7. Use **Open Case Files** to review generated JSON/HTML artifacts.
8. Open the Unified Report on the spec's case to see the case verdict, which the window has already saved.

Example test URL:

```text
https://petstore3.swagger.io/api/v3/openapi.json
```

Expected API Spec Analysis artifact locations:

```text
cases/<case_name>/spec_analysis/api_spec_analysis.json
cases/<case_name>/spec_analysis/spec_inventory_latest.html
cases/<case_name>/spec_analysis/spec_inventory_latest.json
cases/<case_name>/spec_analysis/runs/<timestamp>_<spec_name>/
```

---

## Dynamic Analysis Artifacts

A dynamic run may produce:

| Artifact | Description |
|---|---|
| `dynamic_run_summary.json` | Main structured dynamic summary |
| `run_config.json` | Resolved dynamic run configuration |
| `sample_info.json` | Sample hash and metadata information |
| `raw.pml` | Raw Procmon capture |
| `export.csv` | Exported Procmon CSV |
| `parsed_events.json` | Parsed Procmon events |
| `interesting_events.json` | Filtered interesting runtime events |
| `tasks_before.json` | Scheduled tasks before execution |
| `tasks_after.json` | Scheduled tasks after execution |
| `task_diffs.json` | Scheduled task diff |
| `services_before.json` | Services before execution |
| `services_after.json` | Services after execution |
| `service_diffs.json` | Service diff |
| `autoruns_before.csv` | Autoruns snapshot before execution |
| `autoruns_after.csv` | Autoruns snapshot after execution |
| `autoruns_diff.json` | Autoruns persistence diff |
| `dropped_files.json` | Dropped-file candidates |
| `dropped_files_summary.json` | Dropped-file summary |
| `memory/*.dmp` | Process memory dumps, named `<process>_<pid>_t<offset>[_exit].dmp` |
| `memory/memory_dumps.json` | Dump records: pid, image, offset, trigger, size, SHA-256 |
| `memory/memory_yara.json` | YARA results per dump, the on-disk baseline scan, and the memory-only rule list |
| `<sample>_dynamic_report.html` | Analyst-readable dynamic report |
| `dynamic_report.html` | Compatibility copy of the dynamic report |

---

## Manual API Tester Artifacts

The Manual API Tester may produce:

| Artifact | Description |
|---|---|
| `requests/<time>_<METHOD>_<path>.json` | One redacted record per completed request, with its categories; the case verdict pools them |
| `manual_api_latest.html` | Latest case-linked API HTML report |
| `manual_api_latest.json` | Latest case-linked structured API result |
| `api_test_report_<timestamp>.html` | User-selected exported API report |

The structured JSON artifact includes request metadata, response metadata, response analysis, redaction status, and report paths.

---

## API Spec Analysis Artifacts

The API Spec Analysis module may produce:

| Artifact | Description |
|---|---|
| `api_spec_analysis.json` | Latest canonical structured API spec result |
| `spec_inventory_latest.html` | Latest analyst-readable API spec HTML report |
| `spec_inventory_latest.json` | Latest structured API spec inventory |
| `metadata/api_spec_analysis.json` | Compatibility/latest metadata copy |
| `downloaded_specs/` | Downloaded OpenAPI/Swagger files when a URL is provided |
| `originals/` | Preserved latest source specifications |
| `runs/<timestamp>_<spec_name>/` | Historical spec run folder |
| `runs/<timestamp>_<spec_name>/spec_inventory.html` | Historical run HTML report |
| `runs/<timestamp>_<spec_name>/spec_inventory.json` | Historical run JSON report |

---

## Reporting

RingForge produces module-specific reports and supports a unified report workflow.

Current report types include:

- Static HTML report
- Static Markdown report
- Dynamic HTML report
- Manual API Tester HTML report
- API Spec report
- Browser Extension report
- Unified report

Reports are designed to be readable by analysts and suitable for review, documentation, and portfolio demonstration.

---

## Safety Notes

Dynamic analysis should only be performed inside an isolated, revertible analysis VM.

Do not run unknown or suspicious samples on a daily-use host.

Recommended safety practices:

- Use a dedicated Windows VM.
- Take a snapshot before testing.
- Disable shared clipboard and shared folders when testing unknown malware.
- Use a host-only or isolated network when appropriate.
- Revert the VM after risky testing.
- Treat all unknown binaries, installers, scripts, and extensions as potentially unsafe.

API testing can also expose sensitive information.

Recommended API testing practices:

- Avoid using production API keys unless required.
- Prefer test keys and controlled endpoints.
- Keep **Redact report** enabled for shareable reports.
- Use unredacted full-evidence reports only when intentionally preserving evidence.
- Treat exported reports as sensitive if they contain URLs, tokens, cookies, headers, IP addresses, or file paths.

RingForge is a triage and analyst workflow tool. It does not replace a full malware sandbox, EDR, SIEM, API security scanner, or reverse-engineering suite.

---

## Version History

The full notes for each release from v1.10.0 on are in the *What's New*
sections above, and from v1.12.0 in [`docs/releases/`](docs/releases/).

### v1.13.0 — Measured

- The v1 finish line: the verdict model measured with its rules frozen on two
  held-out corpora, every module used on real cases in a second polish pass,
  and the documentation checked against the build.

### v1.12.0 — Standalone

- The first release you can unzip and run: an installable package, a command
  line (`scan`, `combine`, `export`), verdicts that name the build that made
  them, and OCSF export.

### v1.11.x — One Verdict Model

- The additive scores retired for one corroboration-based model across every
  module, with *not collected* kept apart from *not found*.

### v1.10.0

- Suspend before dump, attribution by lineage, and a simulated internet that
  had never been running, found and fixed.

### v1.9.0 — Tier-2 Process Memory + YARA

- Added process memory dumping with ProcDump during the observation window,
  driven by a watcher thread alongside the detonation
- Every run profile dumps early as well as late, so a loader that exits within
  seconds is still captured
- A root process exiting triggers an extra dump of surviving processes, in
  addition to the remaining scheduled offsets
- Liveness is tracked through handles captured while processes were running, so
  a recycled Windows PID cannot be dumped in place of the sample
- Added YARA scanning over the dumps and the on-disk sample in a single compiled
  pass
- Rules matching memory but not disk are weighted like injection and set a
  minimum severity of Medium; matches present in both score 1 point
- Match offsets reported as dump-file offsets, never virtual addresses
- Added `scripts/bootstrap_yara_rules.ps1`, with per-file compile checking and
  quarantine of rules that cannot compile
- Added `tools/yara/local/` for hand-maintained rules that survive a ruleset
  update
- Added a benign memory-dump self-test under `test_specs/memory_canary/`
- Pinned `yara-python`, which was absent from requirements entirely
- Case folders now follow the selected sample rather than persisting from the
  previous run
- Fixed rounded card, button and badge outlines rendering with pieces missing

### v1.8.0 — Tier-1 Dynamic Telemetry + UI Redesign

- Added Sysmon collection: injection, process tampering, LSASS access, WMI
  persistence, DNS queries, named pipes
- Added full packet capture with DNS, TLS SNI, HTTP and connection extraction
- Added FakeNet-NG simulated internet with per-process connection attribution
- Added network containment checking before every run, including IPv6 egress
- Windows baseline traffic separated from sample-attributable indicators in
  both findings and scoring
- Severity floor: injection, credential access and WMI persistence never
  report as Low
- Telemetry coverage reported explicitly, so a missing source is not mistaken
  for a clean result
- Scheduled task and service snapshots fall back to `schtasks.exe` / `sc.exe`
  when CIM namespaces are unavailable
- Added `scripts/bootstrap_tools.ps1` (guest) and `scripts/vm_net.ps1` (host)
- Rebuilt the interface on a shared design system: `gui/theme.py`,
  `gui/components.py`, and a single central `gui/styles.py`

### v1.7.2 — API Spec Analysis Polish + Unified Report Integration

- Added direct URL support for OpenAPI/Swagger specifications.
- Added downloaded spec storage under the active case folder.
- Standardized API Spec Analysis output under `spec_analysis/`.
- Added `spec_inventory_latest.html`, `spec_inventory_latest.json`, and `api_spec_analysis.json` as latest/canonical artifacts.
- Added clean historical run folders under `spec_analysis/runs/`.
- Added source spec preservation under `spec_analysis/originals/`.
- Improved Spec Analysis wording from **Top Risky Endpoints** to **Notable Endpoints**.
- Improved auth-gap wording so findings are tied to declared spec behavior.
- Improved recommended-test language to emphasize runtime validation.
- Added Spec Score and API-specific verdict support to the Unified Report.
- Added API Analysis and Browser Extension Analysis rows to the Unified Report overview.
- Added clearer `Not run` and `Not generated` labels for missing modules.

### v1.7.1 — Manual API Tester Polish + Unified Report Integration

- Added Manual API Tester Response Analysis tab.
- Added API response severity summary counts.
- Added Pretty JSON response formatting.
- Added timestamped default API report names.
- Added redacted report mode and unredacted evidence mode.
- Added redaction status to API reports.
- Added reflected origin/IP redaction for test APIs such as HTTPBin.
- Added active case display and Open Case API Folder button.
- Saved latest Manual API Tester HTML/JSON artifacts into the active case folder.
- Integrated Manual API Tester findings into the Unified Report.
- Hid empty Unified Report sections.
- Improved Unified Report preview formatting.
- Improved Manual API Tester Summary formatting in generated reports.
- Fixed API Tester dialog/messagebox parent behavior.
- Improved Manual API Tester response area sizing.
- Stabilized API Tester tab styling.
- Wired API import analysis into static scoring.

### v1.7 — Static + Dynamic Analysis Polish

- Polished static analysis stability, cancellation handling, deep triage warning behavior, subfile progress, subfile reporting, VirusTotal status handling, and friendly PKCS9/TSTInfo warning behavior.
- Added sample-specific static report names while keeping `report.html` and `report.md` compatibility copies.
- Added editable dynamic observation settings.
- Improved installer-aware dynamic observation and post-exit capture.
- Improved dynamic cancellation and partial-summary behavior.
- Added timeout explanation for GUI applications that remain open.
- Improved Procmon/Autorunsc disabled, missing, skipped, and cancelled states.
- Improved dynamic report readability and table formatting.
- Reduced dynamic false positives from normal Windows service state changes and installer helper behavior.
- Added sample-specific dynamic report names while keeping `dynamic_report.html` compatibility copy.
- Cleaned release packaging so old release folders are not included.

### v1.6.2 — Dynamic Analysis Stabilization + Autoruns Baseline

- Added Autorunsc before/after persistence diffing.
- Added Autoruns section to the dynamic report.
- Fixed static report path handling for the newer folder structure.
- Improved dynamic report verdict alignment.
- Improved analyzer noise filtering.
- Improved Windows 11 Notepad baseline filtering.
- Improved Dynamic Analysis GUI auto-sizing.
- Improved unified report compatibility.

### v1.6 — Startup, Launcher, and Browser Extension Analysis

- Added branded splash screen.
- Added launcher/home workflow selector.
- Added Browser Extension Analysis.
- Added support for unpacked, ZIP, and CRX extension analysis.
- Added extension manifest parsing, file inventory, risk notes, and HTML/JSON export.

### v1.5 — GUI Modularization

- Split major GUI windows into dedicated modules.
- Moved styling into reusable GUI style logic.
- Improved maintainability and future workflow expansion.

### v1.4 — Analysis Quality and False Positive Reduction

- Improved dynamic scoring.
- Improved signature handling.
- Added capa timeout and large-file handling.
- Improved YARA/report visibility.
- Hardened API Spec Analysis context.

---

## Interview / Portfolio Summary

RingForge Workbench demonstrates practical Python development applied to security analysis workflows.

Key engineering areas represented:

- Python GUI development
- Static malware/software triage
- Dynamic behavior collection
- Procmon parsing and event filtering
- Autoruns persistence diffing
- Manual API testing workflow design
- API response evidence reporting
- API specification parsing and report generation
- OpenAPI/Swagger URL ingestion
- API import analysis and scoring
- JSON artifact generation
- HTML report generation
- A corroboration-based verdict model, measured with its rules frozen on held-out corpora
- Testing a GUI by driving its own code over real inputs, not only by reading it
- Analyst workflow design
- Case-based output organization
- False-positive reduction and baseline tuning
- Installer-aware runtime observation
- Report usability and workflow polish

---

## Roadmap

The plan is [`docs/ROADMAP.md`](docs/ROADMAP.md). v1 is done as of v1.13.0:
every item of its *The end, defined* holds.

**Next, Step 5: replace the tools that cannot be redistributed.** ETW in
place of Procmon, ASEP enumeration in place of Autorunsc, and `pktmon` in
place of Npcap, so a detonation needs nothing the user has to fetch
separately. It ends with a re-run of the held-out corpus, rules still frozen,
to show whether the new collectors see what the old ones saw.

Only if RingForge goes to other people: code signing for the released binary.

---

## License

This project is licensed under the MIT License.

See `LICENSE` for details.
