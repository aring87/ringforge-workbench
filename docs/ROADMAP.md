# Finishing dynamic analysis, and what came after

Written 13 Aug 2026, extended 24 Aug. The original scope was
`dynamic_analysis/` — the pipeline. The emulator in `scripts/` belongs to the
`422e30ed` investigation, not to this, and mixing the two is why "how much is
left" keeps feeling unanswerable.

**The current plan is the next section, *The roadmap from 10 Nov*.** It
replaces both *After dynamic — the roadmap from 24 Aug* at the end of this
file and *Roadmap, as of 30 Sep* in `docs/HANDOFF.md`'s NEXT. The sections
between are the dynamic plan and its outcomes, kept because the standard
below is quoted by `docs/SCORING.md` and because how each item closed is more
useful than the fact that it did.

---

## The roadmap from 10 Nov — and where it ends

**Where things stand (28 Nov).** Every detector is built, and every module
had a polish pass on 3 Sep.
* **In-sample**, on the corpora the rules were tuned on: 91.8% of executed
  malware, and 6.7% of executed benign, at Corroborated or stronger.
* **Held-out, with the rules frozen** (step 3, scored 21 Nov):
  * malware **79.4%** of 102;
  * benign **46.8%** of 94; the 22 Nov addendum, with all 96, is 47.9%.

  That is the record for the old rules.
* **Why benign rose:** the benign rate was installers' own temp extraction,
  read as `payload_dropped`.
* **Step 3b changed that rule** (22 Nov, tag `heldout2-rules-92350f1`):
  in-sample for the change, held-out benign 46.8% -> 25.5%, with no malware
  lost.
* **Measured on a second held-out corpus, rules frozen again** (step 3b,
  scored 28 Nov):
  * malware **88.9%** of 108;
  * benign **24.2%** of 99.

  The malware rise is the corpus, not the rules: it has 6 DLLs where the
  first had 23, and EXEs scored 93.7% and 91.2% on the two.

What remains is the polish pass and the docs, not new detectors.

### The end, defined

**RingForge v1 is done when all of these hold:**

1. **A headline measured with the rules frozen**, on a corpus no rule was
   tuned on (step 3 below). It gets reported whatever it shows.
2. **The installer rule change** (step 3b), measured the same way: rules
   frozen, on a second held-out corpus. Added 21 Nov by the user's
   decision, because the first held-out result showed installers reading
   as droppers.
3. **Every open measurement is closed.** It either has a result or is
   written down as a known limit with its reason (`f306`, the voids).
4. **Every module has had its second polish pass** (step 4). **Met 2 Dec.**
5. **The docs describe what is actually there**: `USER_GUIDE.md`,
   `SCORING.md` and `INSTALL.md` checked against the v1 build, and a
   tagged release. **Met 2 Dec: the docs checked and fixed, v1.13.0
   released, and the published zip checked against INSTALL** (HANDOFF,
   *Pick up here — 2 Dec, item 5*).

**All five hold as of 2 Dec: RingForge v1 is done.** Step 5 is next.

That is a finish line for **a research workbench you run yourself**.
**Replacing Procmon, Autorunsc and Npcap (step 5) is planned for after
v1**, the first thing after the finish line. It is the largest piece of
engineering left, so it is kept off the path to v1 deliberately.

Anything that comes up after this list is agreed goes under *Later* at the
bottom. It does not move the finish line.

### Step 1 — close the current measurement (days)

- [x] **`mal-112b-dll-r2` finished, 10 Nov.** 109 of 110 detonated,
      **91.7%** Corroborated or stronger. `bec14eeafcf1` is recorded as a
      known limit. Resume task unregistered.
- [x] **Heartbeat from `signalled ready`, not from detonation.** Done in `b3c4530`, on the guest. Right
      now, a hang during static triage sends nothing home (HANDOFF,
      *10 Nov*). Ships with the next guest drop.
- [x] **Fix the misleading reason text.** Done in `b3c4530`. An unmapped PE image in the
      bench's own `rundll32` host currently reads "a process loaders
      hollow". It should say the DLL unpacked an image into its host. The
      score does not change; only the wording does.
- [x] **The `no_readiness` voids: a known flake.** All three came on
      the `5c51020` baseline on 9-10 Nov. None came in 205 attempts on
      the two malware baselines before it, nor on `b3c4530` or
      `dc1507c`. Mitigations: the 30-minute readiness timeout, the retry,
      and a host screenshot that now shows a live frame. See HANDOFF
      *11 Nov, step 1 closed*.
- [x] **`f306` (GuLoader): name-match termination, then one re-run.**
      Done, 11 Nov. Termination was made in `b3c4530`.
      `mal-112b-f306-b3c4530-r3` completed in 5,052 s and gave `f306` its
      first verdict ever: **Strongly Corroborated**, Likely Malicious 130.
      It would have fit in the old 2-hour window. r2 overran because
      Windows maintenance was running on the USB disk. See HANDOFF
      *11 Nov, `f306` has a verdict*.
- [x] **Static triage crashed on samples with embedded files** (since
      24 Aug, 31 cases). Fixed in `ddaaf87`; the headline is unaffected.
      The guest gets it with the next drop.
- [x] **Next drop, done 11 Nov:** guest on `dc1507c`, malware baseline
      `corpus-agent-detonate-dc1507c-noselfupdate`. It carries:
      * `ddaaf87`;
      * progress through pruning and the copy;
      * display and sleep timeouts never;
      * Automatic Maintenance and the scheduled defrag off.

      Smoke run `smoke-dc1507c` passed: triage exit 0, the same band.
      See HANDOFF *11 Nov, step 1 closed*.

### Step 2 — sweep throughput (a day)

Moved ahead of the held-out corpus, because that corpus is the next big
sweep and every sample on it pays the cost.

- [x] **Move the VM off the USB drive.** Done 12 Nov.
      * **The new VM:** `RingForge-Bench`, a flattened clone on `H:` (a
        2 TB USB SSD). Pass `--vm RingForge-Bench`.
      * **Result:** six samples took 2.7 h, against 8.7 h on `G:`.
      * **Most of that gap was not the disk.** VirtualBox was running on
        Hyper-V under Memory Integrity, and the guest froze for minutes at a
        time: 5.0 of the 8.7 h. Memory Integrity is now off, and there have
        been no freezes since.
      * **The network:** a host firewall rule now blocks the bench network
        from reaching the host.

      See HANDOFF *Pick up here — 12 Nov, step 2: the VM on `H:`, and the freezes were Memory Integrity*.
- [x] **Update VirtualBox.** Done 12 Nov: 7.1.4 to 7.2.22. The smoke run
      `smoke-vbox722` gave the same verdict as before, Strongly
      Corroborated 95, with no freezes.
- [x] **Static triage on large binaries.** Found 12 Nov: capa ran a
      second full analysis only to print `capa.txt`, a third to two fifths
      of all triage time. Fixed in `80d75d0`: the text is rendered from
      `capa.json`, byte-identical. **In the guest since 12 Nov**
      (`806e88a`, baseline `corpus-agent-detonate-806e88a-noselfupdate`).
      The smoke run cut triage from 46.6 to 24.6 min, with the same verdict.
      What remains is capa's own single analysis (about 22 min on
      `elevated_tracing_service`). Cutting that changes the evidence, so it
      is a scoring decision. See HANDOFF *Pick up here — 12 Nov, static triage: capa analysed every sample twice*.
- [ ] ~~Make the agent's pruning cheaper.~~ **Measured, and not a
      bottleneck.** `fd30c8f25d9b` pruned 5,630 MB in 8 s on `dc1507c`.
      `f306`'s 25 minutes for 13,416 MB came with three un-terminated
      copies of the sample still running. Drop this item unless a sweep
      shows `pruned ... in Ns` running long on ordinary samples.
      **12 Nov:** it ran long once, 1,514 s for 10,497 MB (`f27b`, on `H:`,
      under Hyper-V). On AMD-V the worst was 4.7 min. Still not a
      bottleneck.

### Step 3 — the held-out corpus, rules frozen (1–2 weeks, mostly waiting)

This is the step that says whether the 91.8% is real.

- [x] Pin a commit. **No scoring change of any kind until the sweep is
      scored.** Done 13 Nov: tag `heldout-rules-806e88a`, baseline
      `corpus-agent-detonate-806e88a-noselfupdate`.
- [x] New malware: collected on different dates from `mal-112b`, with
      families it lacks where possible. **Include DLLs**, because DLL
      hosting has only been measured on these ten. **Fetched 13 Nov:**
      102 from 17 families `mal-112b` lacks, 23 of them DLLs by header,
      0 overlap. **Swept 13-14 Nov as `heldout-mal`** plus a one-sample
      top-up: 102 of 102 usable. Scored 21 Nov.
- [x] New benign from a source not used yet: the guest's own `System32`,
      or installers from vendors no corpus has. **Include benign DLLs**,
      because no benign DLL has ever been detonated. **Fetched 13 Nov**
      from winget, vendors no corpus has, on an approved list: 73
      installers and 23 DLLs from zips, all hash-verified. **Sweeping as
      `heldout-ben`** since 14 Nov, on an 8 h run timeout: installers get
      up to 25 subfiles triaged and take 37-114 min each. 94 of 96
      scored 21 Nov; DeepSeek and Joplin left no verdict.
- [x] Report the result whatever it shows. **Scored 21 Nov** (102 malware,
      94 benign, all executed): malware 79.4% Corroborated or stronger
      (in-sample 91.8%), benign 46.8% (in-sample 6.7%); installers' temp
      extraction reads as `payload_dropped`. HANDOFF, *Pick up here — 21 Nov*. If the number holds, it means
      something. If it drops, it shows where the scorer is overfit, and
      *that* is the next rule change, measured on the next corpus.
- [x] Open question to settle here: CPU-Z-style all-weak Strongly
      Corroborated. Variant B gets tested only if it shows up on benign
      software more than once (HANDOFF, *Open* item 3). **Settled 21 Nov: no
      change.** Once on held-out benign (Synology Chat Client, 4 weak),
      which B would not catch either.
- [x] Fix what the sweep exposed in the bench (21 Nov, `1c569b3`): robocopy
      case copy, restarted agents refuse the run and the host voids it,
      agent errors end the wait. Smoke run passed. **Same evening:** the
      "shared-folder stall" was the agent task's 4 h time limit (`18cfc2c`),
      and the restarts were Windows Update's orchestrator, stopped only by
      disabling its tasks and services (`ebd6e02`; no restart in a 04:05-05:55
      clock-shifted test). Baseline `corpus-agent-detonate-ebd6e02-noselfupdate`.
      DeepSeek, Joplin and Heybox reran on it (22 Nov): all usable, Joplin
      through 04:10-05:07 with no restart. **Addendum:** benign 96/96 at
      47.9% Corroborated or stronger; the 21 Nov 46.8% stays the record.

### Step 3b — the installer rule change, on a second held-out corpus (1–2 weeks, mostly waiting)

**Added 21 Nov, ahead of the polish pass, by the user's decision.** The
held-out benign rate was 46.8% Corroborated or stronger, against 6.7%
in-sample. It is installers' own temp extraction read as `payload_dropped`:
the signal is in 35 of the 44 benign Corroborated+ cases, and strong in 26 of
them (HANDOFF, *Pick up here — 21 Nov, held-out scored*). The alternative,
shipping v1 with the rate written down as a known limit, was declined.

- [x] **Characterise it, diagnostically, on the scored data only.** Done
      21 Nov: HANDOFF, *Pick up here — 21 Nov night, Step 3b*. For each
      benign case: which files were dropped, by which installer framework,
      and how they differ from what the droppers in `mal-112b` and
      `heldout-mal` drop. **NSIS is also a malware packer** (GuLoader is
      NSIS), so "the sample is an installer" cannot be the exemption.
- [x] **Propose the change in HANDOFF before making it**, with its effect on
      all four scored corpora (`mal-112b`, `benign-wide`/`pf-corpus`,
      `heldout-mal`, `heldout-ben`). Agree it first. Those numbers are
      in-sample for the change by construction, and are labelled so.
- [x] Make it, test it, and pin a new rules tag. **No further scoring change
      until the second held-out corpus is scored.** Done 22 Nov: option H
      with a run/persist safeguard, tag `heldout2-rules-92350f1`, baseline
      `corpus-agent-detonate-92350f1-noselfupdate`. In-sample effect: held-out
      benign 46.8% -> 25.5%, no malware lost on any corpus.
- [x] **The second held-out corpus, unseen by both rule sets.** Benign
      approved and fetched 22 Nov (75 installers, 24 DLLs). Malware fetched
      by the user 26 Nov: 108 samples, 6 each of 18 new families.
      * **Benign:** installers and DLLs from vendors no corpus has, on an
        approved list.
      * **Malware:** collected on different dates, from families that
        neither `mal-112b` nor `heldout-mal` has where possible.
- [x] **Sweep it on `corpus-agent-detonate-92350f1-noselfupdate`**, score it,
      and report the result whatever it shows. **The 21 Nov number stays the
      record for the old rules.**
      * **Benign: done and scored 26 Nov. 24.2% Corroborated or stronger
        (24 of 99 executed),** 6.1% Strongly, against 46.8% on the first
        held-out under the old rules and the 25.5% the change predicted.
        (A host cleanup bug aborted it at 85 of 99 on 25 Nov; fixed in
        `92f444f`, and the 3 lost samples reran.)
      * **Malware: done and scored 28 Nov. 88.9% Corroborated or stronger
        (96 of 108 executed),** 61.1% Strongly, against 79.4% on the first
        held-out. EXEs held: 93.7% then, 91.2% now. The first corpus had 23
        DLLs and this one 6. HANDOFF, *Pick up here — 28 Nov, Step 3b
        closed: malware 88.9%, benign 24.2% Corroborated or stronger*.
- [x] **Only if cheap and separable: the DLL-loader misses.** BumbleBee,
      HijackLoader, DarkGate, Latrodectus, PrivateLoader and ValleyRAT sit
      below Corroborated on `heldout-mal`. Check whether they share a cause.
      If a fix is not small and independent, it goes under *Later*.
      **28 Nov:** across both held-out corpora, DLLs are 10 of 29 at
      Corroborated or stronger, against 167 of 181 EXEs. `heldout2-mal`
      adds three DLL misses: ACRStealer `801eea56aa67`, PlugX
      `44cfba85aa27` and SystemBC `534912622718`.
      **28 Nov evening: a shared cause, and a launch fix being measured.**
      * **The cause:** 11 of the 19 misses crashed `rundll32` within about
        2 s, in the lowest-ordinal export it was told to call (a proxied
        API, or DarkGate's `hash`).
      * **The fix, `4297322`:** with no entry-point export, the DLL is
        launched DllMain only, and `xlAutoOpen` counts as an entry export.
      * **The measurement:** the guest is on it. `dll-rerun-4297322`
        re-runs the 28 malware and 46 benign DLLs whose launch changes.
      * HANDOFF, *Pick up here — 28 Nov evening, the DLL-loader item*.

      **1 Dec: closed.** `dll-rerun-4297322` is complete, 74 of 74 usable.
      * **Malware DLLs:** 8 -> 12 of 28 Corroborated or stronger, none lost.
        Three DarkGate and one Latrodectus rose. The four MpClient proxies
        went from Strongly Corroborated to Corroborated, and two BumbleBee
        lost their one observation.
      * **Benign DLLs:** 0 of 46 before and after, and no band moved.
      * **The held-out numbers stay as recorded** (79.4% and 88.9%). The
        launch is in-sample for both corpora.
      * HANDOFF, *Pick up here — 1 Dec, the DLL-loader item closed*.

### Step 4 — the second module polish pass (1–2 weeks)

Same method as 3 Sep: find widget-free logic still living in a window,
move it beside its data, and write the tests the move makes possible. Then
use each module end to end, by hand, on real cases from the corpora. The
first pass was done by reading code; this one is done by using the tool.
One module at a time, each closed in HANDOFF before the next starts:

- [x] Static Analysis. **1 Dec: closed.**
      * **Used, not read:** the real controller driven headless over six
        real samples, before (`7c076fe`) and after, beside the engine's
        own `runlog.json`. Screenshots of the real window, and the Results
        reader over all 926 static case folders from the sweeps.
      * **Fixed in the window:** skipped steps read "done"; three steps had
        no row; the window refused to start without `tools\capa-rules`,
        which the zip does not ship; "VirusTotal: disabled" while the
        environment's key looked hashes up; the saved run summary copied
        the screen. The logic is in `static_triage_engine/run_progress.py`
        now.
      * **Fixed in the verdict, agreed by the user:** a capa skipped for
        size, and an IOC extraction with nothing to read, count as not
        collected.
        * Re-scored over all 926 folders: no band, severity or category
          count moved, so the held-out numbers stand.
        * 53 benign installers over 100 MB now say coverage incomplete,
          34 of them instead of "No Indicators Found".
      * HANDOFF, *Pick up here — 1 Dec, Static Analysis closed*.
- [x] Dynamic Analysis. **1 Dec: closed.**
      * **Used, not read:** the real window's methods driven over all 799
        real dynamic runs, before (`954eb2e`) and after, beside each run's
        own record; its Run path on this workstation with execution
        replaced; screenshots.
      * **Fixed:** every step read "done" at the end of every run (134
        claims the record contradicts); "exited with code -1" for 328
        samples still running; no verdict on screen; uncollected counts read
        0; the window built its own run config, not `build_config`. The
        logic is in `dynamic_analysis/run_progress.py`.
      * **The pairing item is not a defect:** the two finders are never used
        together.
      * **Containment, agreed by the user:** both gates refused only
        `uncontained`, and a physical workstation reads `warning` or `ok`, so
        the Run path handed a sample over for execution here. One rule now,
        `containment.detonation_refusal`, refuses physical hardware and
        `warning` too. It refuses none of the 799 bench runs; used here, the
        window stops at the gate and `ringforge detonate` exits 4. The guest
        on `59768e3` reads `bench_profile.looks_like_vm: true`, and its
        smoke run passed.
      * **One case folder per sample, agreed by the user:** the two windows
        split 637 of 1,618 real samples' halves into two folders. One rule
        now, `case_name_for` (first 15 + last 8 over 24 characters: no
        collision among the 1,618, every real path under 260), and the
        Dynamic window uses the static half's folder.
      * **Fixed in the verdict, agreed by the user:** 38 samples that never
        ran, 19 runs whose Procmon never started and 39 whose Autoruns
        baseline failed counted as looked-at.
        * The scorer reads the run's own record now, live and in
          `runcontrol.rescore`.
        * Measured over all 799 runs: 62 dynamic verdicts change, all
          inside the gaps, and no case band moves. 35 case wordings go from
          "Low Suspicion" to "No Findings, Coverage Incomplete". The
          held-out numbers stand.
        * The stored sweeps are not rescored with it; that is the user's
          call.
      * **Left:** the window is taller than a 1440-px screen (the same on
        `954eb2e`). `crashhelper_e66cae5f` still reads Elevated Attention,
        from a task-snapshot artifact its record is too old to show.
      * HANDOFF, *Pick up here — 1 Dec, Dynamic Analysis closed*.
- [x] Spec Analysis, including its two views that disagree: a product
      decision to make, not a bug. **1 Dec: closed.**
      * **Used, not read:** the real window's methods driven over the 300
        APIs.guru specs and 11 awkward inputs, before (`db186a6`) and after,
        beside the engine's result, the page and the case's verdict; and
        through the main window's states. Screenshots.
      * **Fixed:** no verdict on screen (the "Confidence" tile was the
        parser's); a failed parse after a good one left the good one on
        screen; refused inputs, 404 URLs and the Open buttons created empty
        case folders; a downloaded spec lost its URL. The logic is in
        `static_triage_engine/spec_report.py`. No case verdict moved.
      * **Agreed by the user and made, each measured first:**
        * a spec's case is named after the spec, since by default it joined
          the last sample's malware case;
        * a document with no endpoints is "Insufficient Coverage" (4 of 300);
        * the two views: option B3, a weak
          `destructive_endpoint_without_declared_auth`, which moves 32 of 300.
        * "Needs Review" or above on the 300 went from 138 to 160. Petstore is
          "Needs Review".
      * **Asked by the user, measured, agreed:** a spec or API test in a
        sample's case is banded apart (`posture`) instead of pooled into the
        sample's malware verdict. Pooled, benign cases at Corroborated or
        stronger went from 14.4% to 38.8% over 799 real cases x 300 specs.
      * **Left:** the Unified Report bands a spec-only case with the additive
        display score; that is the Unified Report item.
      * HANDOFF, *Pick up here — 1 Dec night, Spec Analysis closed*.
- [x] Browser Extension. **1 Dec: closed.**
      * **Used, not read:** the real window's methods driven over the 394
        store extensions in `G:\ext-corpus` and 12 awkward inputs, before
        (`2453508`) and after, beside the engine's result, the saved file,
        the page and the case's verdict; screenshots.
      * **Fixed:** a failure left the previous extension on screen; the saved
        file copied the screen and carried no categories; the Open buttons
        made the case folder; a BOM or a comment in the manifest was refused;
        a folder of two extensions analysed the first; a CRX listed the
        window's own zip. The logic is in
        `static_triage_engine/extension_source.py`. No verdict moved.
      * **Agreed by the user and made, each measured first:**
        * `combine_case` reads the extension. The 394 extension cases read
          "Insufficient Coverage"; now each says what the window says.
        * An extension's case is named after it, not the main window's
          sample.
        * Beside a sample it is banded apart. Pooled, benign Corroborated or
          stronger had gone from 14.4% to 27.4%; now 0 of 799 x 394
          pairings move.
      * HANDOFF, *Pick up here — 1 Dec late night, Browser Extension closed*.
- [x] Manual API Tester. **1 Dec: closed.**
      * **Used, not read:** the real window's methods driven over the 108
        recorded responses in `G:\api-corpus`, replayed inside the window
        module so nothing left the machine, plus five awkward requests,
        before (`f6b2b15`) and after.
      * **Fixed:** a request that never completed read like a clean one; the
        case record held the analysis only as text; Open Case API Folder made
        the folder.
      * **Agreed by the user and made, after mock-ups:**
        * every completed request writes a redacted record into its case;
        * the case pools every request as posture, each weakness counted once;
        * the case is named after the API's host, and another window's case
          never overrides a typed one;
        * the window and export show the band, not the worst severity.
        * The 108 now read 76 / 22 / 5 / 5 in their cases, where all read
          "Insufficient Coverage".
      * HANDOFF, *Pick up here — 1 Dec, last, Manual API Tester closed*.
- [x] Unified Report, which now has to present DLL launches (host, export,
      exit code). **Closed 1 Dec.**
      * **Used, not read:** the real window's methods driven over 1,625 real
        cases (799 sweep, 309 spec, 400 extension, 113 API, 4 mixed), before
        (`58f0e9f`) and after, beside the stored and a fresh case verdict.
      * **Fixed:** the page never said how the sample ran (DLL host and
        export, or DllMain only, the exit, the window: shown now); a case with
        only per-request API records read the tester as not found; Open Report
        Folder made the folder. No tile or headline moved.
      * **Agreed and made:** the report combines the case on Scan and on
        Generate, and saves it when a module ran. It showed the saved
        `combined_verdict.json`, which the Spec, Extension and API windows
        never write: all 822 of those cases read "Insufficient Coverage" on
        the page.
      * HANDOFF, *Pick up here — 1 Dec, Unified Report closed*.
- [x] Launcher / main window, plus `logon_capture.py`'s default path in
      `scripts/`. **Closed 2 Dec.**
      * **Used, not read:** the real launcher's methods driven over 1,709
        real case folders, before (`02704f6`) and after: every row selected,
        and handed to the Dynamic window and the Unified Report. The real
        Static window and launcher were screenshotted at their minimum and
        screen sizes.
      * **Fixed:**
        * No spec, extension or API case, and no CLI static half, was listed.
        * No row showed a verdict; "Score" was retired numbers, and the case
          row read `combined_score.json`.
        * Rows were named after their files, so 7 selections opened another
          case.
        * The Dynamic window was handed guest sample paths, or the previous
          case's sample.
        * 570 rows were red, 333 of them samples still running.
        * Times mixed UTC and local; the badge counted rows.
        * The Unified Report ignored the selection.
        * At minimum size the table was 1 px, and the Static window's Results
          tiles were cut off: both pages scroll now.
        * `logon_capture.arm` registers nothing for a script that is not
          there.
      * **Agreed and made:** the Spec, Extension and API windows save the
        case verdict when they finish, as Static and Dynamic do. Run over
        the 822 real inputs, they leave 806 cases, all listed with their
        saved verdict and none "not combined yet".
      * **Found by that, agreed and made:** a posture case where nothing
        was found no longer reads "Low Suspicion", a malware word, when its
        context scores add past 10. 405 of 34,917 spec x API pairings and
        1 of 2,515 real cases moved to "No Weaknesses Found"; nothing else
        moved.
      * HANDOFF, *Pick up here — 2 Dec, Launcher closed*.

### Step 5 — after v1: replace the tools that cannot be redistributed

**Decided 10 Nov: this will happen, just not now.** It comes after v1,
not instead of any step before it. Expect the scores to shift. Replacing a
collector changes what gets observed, so this step ends with a re-run of
the held-out corpus from step 3. That shows whether the new collectors see
what the old ones saw.

- [ ] Replace the tools that cannot be redistributed: ETW instead of
      Procmon, ASEP enumeration instead of Autorunsc, `pktmon` instead of
      Npcap. Sized in HANDOFF's 14 Sep entry.
      * **Two more belong here (added 3 Dec):** Sysmon and ProcDump are under
        the same Sysinternals EULA.
        * **ProcDump:** `MiniDumpWriteDump`, the Windows API it uses
          itself. Close to a full replacement, and small.
        * **Sysmon:** only in part. ETW gives process, image-load, network
          and DNS events. Its injection and tampering signals (events 8 and
          25) come from its kernel driver, and the ETW equivalent needs a
          Microsoft-signed protected process. Sysmon stays an optional
          install, and its absence a stated coverage gap.
      * **The order agreed 3 Dec:** WMI in the native Autoruns reader, then
        the default switch with a held-out re-measurement, then ProcDump,
        `pktmon`, ETW for Procmon, and Sysmon's partial replacement last.
      * **WMI done, 3 Dec:** proved in the guest with a harmless test
        subscription, which reads new and suspicious, as it would under
        Autorunsc.
      * **Started 3 Dec, with Autorunsc**, the smallest piece:
        `dynamic_analysis/asep.py` reads the autostart locations itself and
        writes Autorunsc's CSV, so the diff and the scorer are unchanged. It
        reads 899 entries here in under a second; Autorunsc's timeouts cost
        39 runs.
      * **It covers every category real persistence used.** Across the 760
        sweep runs with both Autorunsc snapshots, every new entry was a
        scheduled task, a logon entry or a service.
      * **Compared with Autorunsc in the guest, 3 Dec:** after the fixes
        the first comparison asked for, it matches every scheduled task
        (251), service (305) and driver (421) Autorunsc lists, in 0.8 s.
      * **The default since 3 Dec (`85fcbf5`), on the user's word.**
        Autorunsc stays an option (`dynamic_autoruns_backend`), and a
        shadow (`dynamic_autoruns_shadow_backend`) records its diff beside
        the native one in each run, for measuring the switch.
      * **ProcDump next, started 3 Dec while the re-measurement runs:**
        `dynamic_analysis/process_dump.py` writes the `-ma` dump itself,
        through `MiniDumpWriteDump`, as a child process like ProcDump.
        Side by side with ProcDump on the same suspended benign processes,
        32- and 64-bit, here: the same modules and the same memory, byte for
        byte apart from the kernel's shared clock page. Selected by
        `dynamic_memory_dump_backend`; ProcDump stays the default until a
        guest comparison, which waits for the bench. HANDOFF, *Pick up here
        — 3 Dec late, ProcDump*.
      * **`pktmon` next, started 3 Dec:** capturing was never the whole
        dependency; tshark read every capture, and without Wireshark nothing
        in it reached the verdict. `dynamic_analysis/pcap_native.py` reads
        pcap and pcapng itself. Over all 856 captures the sweeps left, it
        gave the same DNS, SNI, HTTP and connections as tshark, field for
        field and in order. On real TLS and HTTP stacks over loopback it
        matched too. Selected by `dynamic_pcap_parser`;
        `dynamic_capture_backend` chooses pktmon where Wireshark exists. A
        real pktmon capture, taken elevated by the user, read the same as
        with tshark. Left: the guest comparison. HANDOFF, *Pick up here — 3
        Dec, last: pktmon*.
      * **ETW for Procmon, the plan agreed 4 Dec:** across 816 runs the
        findings used nine Procmon operations. A kernel trace is recorded to
        ETL during the run and decoded afterwards into Procmon's rows.
      * **Converted and matched against Procmon, 4 Dec:**
        `dynamic_analysis/etw_activity.py` writes Procmon's CSV from the
        kernel trace of one elevated side-by-side run. Process creates,
        image loads, registry writes and renames match row for row, and
        CreateFile 13,239 of 13,241. All 19 workload actions are found. The
        pipeline's interesting events are equal but for file_create, 266
        against 255: opens by file-system filters that Procmon never sees.
        HANDOFF, *Pick up here — 4 Dec, ETW for Procmon: the side-by-side
        run*.
      * **Wired into the run, 4 Dec, not the default:**
        `dynamic_activity_backend` "etw" records the kernel trace for the
        run (`dynamic_analysis/etw_session.py`) and converts it into the CSV
        Procmon's export would have written; Procmon stays the default. A
        guest comparison waits for the bench.
      * **Sysmon's partial replacement, scoped 4 Dec, plan proposed:**
        across 856 runs its findings came from DNS (156 runs), process
        tampering (20) and CreateRemoteThread (8). The last two are high
        and the only source of `credential_access_or_tampering`. Proposed:
        Sysmon-shaped events from the ETW backend's kernel trace plus three
        manifest providers, with the injection and tampering rules measured
        on the host and then beside Sysmon in the guest. HANDOFF, *Pick up
        here — 4 Dec, Sysmon's partial replacement*.
      * **Converter built and checked on a host run, 4 Dec:**
        `dynamic_analysis/etw_sysmon.py`. On a harmless elevated workload it
        found every action with its exact fields, including the remote
        thread and the hollowed child, and across the whole PC the high
        events were the workload's alone.
      * **Wired into the run, 4 Dec, not the default:**
        `dynamic_sysmon_backend` "etw" records the provider trace beside
        the kernel trace and writes `sysmon_events.json` from them; Sysmon
        stays the default. A guest comparison beside Sysmon waits for the
        bench.
      * **The guest comparisons prepared, 4 Dec:** shadows recorded in
        every run and never scored, as the Autoruns shadow was: ETW beside
        Procmon and Sysmon, pktmon beside dumpcap, the native reader on the
        same capture, and the other dumper inside the same suspension.
        `compare_backend_shadows.py` rescores each run with any shadow
        swapped in.
        Next: the guest with the shadows set, and a sweep of both held-out
        corpora when the bench is free. HANDOFF, *Pick up here — 4 Dec, the
        guest comparisons prepared*.
      * **The logon capture on ETW, 4 Dec, not the default:**
        `scripts\logon_capture.py --backend etw` records the gated logon
        with the kernel trace into the same `logon_capture.csv`. With that,
        nothing in RingForge has to run Procmon. It has no shadow, so its
        comparison is two gated logons of one snapshot, one per backend.
      * **The logon's Sysmon read too, 5 Dec:** the ETW logon capture
        records the provider trace as well, and `sysmon_since_boot.py
        --from-trace` writes the same `sysmon_boot.json` from the two
        traces. It checks the gate's ordering from the capture's own times,
        and says what no trace carries: named pipes and registry value data.
        With that, nothing in RingForge has to run Sysmon either.
- [ ] Re-measure on the step 3 corpus, rules still frozen, and compare.
      * **Ran 3-21 Dec** on the bench's `85fcbf5` baseline, Autorunsc
        shadowing every run: both held-out malware corpora, then both
        benign, 405 samples. HANDOFF, *Pick up here — 3 Dec night, the
        re-measurement is running*.
      * **Autorunsc against the native reader, scored 21 Dec:** all 405
        samples completed, the last in a daytime retry that afternoon.
        * **The same verdict in all 405 runs,** and the same band in 404.
        * **No run had a suspicious entry that only Autorunsc found.**
        * **In 2 malware runs the native reader flagged more,** and one of
          them moved from Corroborated to Strongly Corroborated.
        * **Benign:** the readers agreed on all 195 runs.
        * HANDOFF, *Pick up here — 21 Dec, the re-measurement scored*.
      * **Left for this item:** a sweep with the 4 Dec shadows set, to
        measure ETW, pktmon and the native dumper the same way. **Running
        since 21 Dec** on the restart-fixed `6bc3c50` baseline, five legs.
        HANDOFF, *Pick up here — 21 Dec evening, the early-morning restarts*.
      * **The malware half read, 26 Dec:** pktmon, the native parser and the
        native dumper moved no score. ETW for Procmon and for Sysmon moved 15
        runs' scores and 3 bands, and are fixed. The benign half waits for a
        guest with the fixes. HANDOFF, *Pick up here — 26 Dec, the
        replacements over 201 malware runs*.
      * **The trace reading made about three times as fast, 23 Dec,** with the
        same output byte for byte: most of what the shadows add to a run
        would have stayed once ETW is the default. On the host; the guest
        gets it with the next drop.

Only if RingForge goes to other people (not decided):
- [ ] Code signing for the released binary.
- [ ] The exchange's *read-only-in* half: results still come back over
      a writable share.

### Later — explicitly not on the path to v1

- `422e30ed` stage 4's unexecuted two-thirds. The bench has run out of
  route. It needs a guest measurement taken while the gate runs.
- Gap 4 (VM-check correlation) stays context-only by decision.
- A YARA scan of set-aside installer scratch on disk, as a third way for it
  to count again (offered 22 Nov, not requested; nothing scans dropped files
  on disk today).
- The DLL launch fallback: call the export, and relaunch DllMain only if
  the host dies within seconds. It would get back the MpClient proxies'
  strong evidence and two BumbleBee observations, and moves no headline
  number. It needs the orchestrator to run a second root (HANDOFF, *Pick up
  here — 1 Dec, the DLL-loader item closed*).
- The `0bw` deployer, the FakeNet shim for `beacon_responder.py`, and the
  stale CA in the guest's Root store (see *Standing items* at the end).

---

## What "done" means here

Not "every feature built". The build queue is nearly empty already. Done is:

> **Every detector has fired at least once on real data, or is explicitly
> recorded as never having fired and why.** Nothing scores that has not been
> measured. Nothing silently reads as clean when it was never collected.

That is the project's own standard, applied to itself. The proven/unproven
ledger in `docs/HANDOFF.md` is the checklist; this is the plan for emptying it.

**The shape of the remaining work is validation, not construction.** One
detector is unbuilt. Fourteen things are built and unproven. That ratio is the
whole roadmap.

---

## The build queue — empty

**Gap 4's active detector was built, and this heading was stale.** Checked on
28 Aug: `correlate_vm_check_with_silence` in
`dynamic_analysis/vm_artifact_reads.py` answers four ways --
`not_collected`, `no_vm_check`, `checked_then_active`, `checked_then_quiet` --
is wired into `orchestrator.run`, renders as a `card-alert` in the HTML report,
and carries 14 passing tests. The section below described it as the one thing
that did not exist.

**What is missing is calibration, not code.** `QUIET_EVENT_THRESHOLD = 10` is
labelled a placeholder in its own comment: *the right value is whatever a live
run shows separates a bail from a pause, and no live run has shown it.* The
detector has never fired because no run has yet produced a `vm_specific`
registry read -- only `identity_surface` ones, which it deliberately refuses to
count, because `SystemBiosVersion` is where a VM check looks *and* where an
inventory agent looks.

So it needs a sample that actually checks for a hypervisor, detonated with the
registry filter that captures reads. That is a detonation, not a build.

---

## The proof queue

Grouped by what unblocks each, because that determines the order.

### A. Unblocked by one detonation — **run `d7cc5044` happened, 13 Aug**

| Thing | Outcome |
|---|---|
| WER image-timestamp check | **Proven on real malware.** Prediction exact, and it fired on a run where no usable dump existed at all |
| ntdll-unhooking pass | **Proven.** `RegSvcs.exe` opened `ntdll` twice; two contamination bugs found and fixed, baseline now 2 |
| Module-integrity report section | **Rendered live** |
| `header_mismatch` on the payload | **Proven** — from the WER crash dump, offline, after the run |
| Module integrity `replaced` verdict | Still never seen in the wild |
| Windows-response suppression | **Proven on a fresh run**, by being the fix this one needed |
| Registry-read finding path | **Still unexercised** — wrong Procmon config, third attempt |
| Dropped-file lineage / long-path carve / crash-dump `hollowing_target` | Untouched: this run dropped no files and carved nothing from a long path |

The run cost one detonation and settled five rows, exposed four attribution
bugs, and left one item needing only a checkbox next time.

### B. Needs a different sample or scenario — **mostly already done, 13 Aug**

**I overstated this queue and the correction matters, because it shrinks what
is left.** The ledger's "unproven" means *live-unexercised*, not *untested*, and
I read it as the second. Checked one by one:

| Thing | Actual state |
|---|---|
| Multi-region carve | **Already unit-proven.** `test_an_image_split_across_regions_is_reassembled` builds a payload cut across two adjacent ranges and asserts the carve produces all 0x4000 bytes, plus a gap case that refuses to bridge. My "drive it with a fixture" was work that already existed |
| Received-file collection | **Already unit-proven**, 10 tests including a new upload being collected and FakeNet's own shipped files not being reported as uploads |
| Adaptive window | **Already unit-proven**, 11 tests covering the cap, the silent-at-cap record, and a probe that throws |
| Split-API YARA rule | **Was the real gap, now closed.** See below |
| Sysmon Event 25 | Enabled and silent by measurement. Nothing to build |

So queue B reduces to one item that genuinely needed work, and it is done.

**The split-API rule had only ever been proven not to *misfire*.** Zero matches
across 13 live dumps and 120 genuine .NET assemblies says nothing about whether
it detects, and its subject had never been in memory on a run that scanned. That
is answerable offline: stage 2 is on the artifact drive.

    negative control, 3 unrelated processes  -> no match
    the same 3 dumps with stage 2 resident   -> 3 of 3 matched

with each split fragment asserted individually, so a change in the loader's
splitting names the fragment that went. `test_split_api_rule.py`, marked `slow`.

*A trap recorded there because it looked like a false positive and was not:* the
first control was a dump of the scanning process, and it matched before the
payload was added. Stage 2 has to be unwrapped into the scanner's heap to be
scanned, and the compiled rules hold `"kernel "` and `"Virtual "` as literals —
**a scanner scanning itself always matches**.

Everything remaining here is *unit-proven, live-unexercised*, which is a
legitimate end state under exit criterion 1 and does not block "done".

### C. Needs a corpus, not a sample — **harness built, first numbers in, 13 Aug**

**No false-positive rate for ordinary software** was the single largest gap
between "works on three samples" and "trustworthy pipeline". It turns out not to
need the VM at all: the carver and module integrity consume minidumps, and this
host has a couple of hundred ordinary processes.

`scripts/benign_baseline.py` dumps them and runs the same passes. **Measured
13 Aug: 12 distinct programs, 491 MB of dumps, 300 modules compared.**

| metric | benign |
|---|---|
| modules compared | **300, all `identical`** |
| unmapped PE images | **0** |
| unmapped in a hollowing target | **0** — with an `svchost.exe` in the corpus |
| `replaced` / `header_mismatch` | **0 / 0** |
| `resource_only` set aside | 5 — the known MUI class, handled not reported |
| `no_reference` | 2, both in a Canon printer utility, counted not skipped |

The corpus is a browser, a browser host process, a music client, a shell, a
printer utility, a toast-notification host, a Windows background task host, a
crash handler, Python, and `svchost.exe` — which matters because it is in
`HOLLOWING_TARGETS`, so the **emphatic branch was exercised and did not fire**.
Two processes refused `OpenProcess` (a game anti-cheat and an NVIDIA helper) and
are counted as `dump_failures` rather than passed over.

**Set against the malware, the discrimination is clean.** The same two passes on
run `d7cc5044`'s crash dump reported `header_mismatch` on `regsvcs.exe @
0x400000` at 99.10% differing, plus two unmapped `ntdll` copies in private
memory. Benign: nothing, 300 times.

**State it as what it is.** This is *0 in 300 module comparisons across 12
programs on one machine at one moment* — not a percentage with a confidence
interval. It is enough to say the dump-based passes do not fire on ordinary
desktop software, and not enough to characterise a rate.

**The gate fix is verified on the guest — 21 Aug.** The benign `Add-Type`
compile that produced `unmapped 4, both in a hollowing target` on 20 Aug now
produces **`unmapped 0, framework_assembly 4`** at the same 36-module depth
(118.8 MB dump against 116.0 MB). The four were identified and suppressed rather
than absent — `framework_assembly 4` is the positive control, and `0, 0` would
have meant the compile never loaded them. Module integrity clean alongside: 36
identical, 0 patched, 0 replaced, 0 `header_mismatch`.

**Two caveats stay on the record.** The benign rate behind `strong` on any
unmapped image is **16 processes on one host**, not the 870 module comparisons
it was cited as — that number belongs to the module-integrity pass. And
`_FRAMEWORK_PREFIXES` accepts `system.*`/`microsoft.*`, so a payload naming
itself `System.Foo.dll` is suppressed by name.

**Managed processes measured 20 Aug — 570 comparisons, still 0.** The 13 Aug
corpus contained no .NET process at all, which mattered once run `c14cb5b6`
graded **strong** on five .NET images inside a legitimately spawned `csc.exe`.
`--pid` was added to reach processes the size-ranked corpus will not pick.

| metric | benign .NET |
|---|---|
| applications | 4 — Aura, ArmouryCrate ×2, CrossDeviceService |
| modules compared | **570, all `identical`** |
| unmapped PE images | **0** |
| `replaced` / `header_mismatch` | **0 / 0** |
| `no_reference` | 8, counted not skipped |
| oversize skipped | 2 — Overwolf 985 MB, PhoneExperienceHost 699 MB |

**So the CLR does not inherently produce unmapped images**, and "exclude .NET"
was never the right shape of fix. The remaining suspect is *compilation* —
assemblies loaded dynamically rather than mapped — which is narrower and would
leave `422e30ed` detectable. See the decisions section of `HANDOFF.md`.

**A benign `csc.exe` cannot be dumped on this host.** `MiniDumpWriteDump`
returns `0x80070005` on a compiler spawned by our own PowerShell, while sixteen
other processes dump fine; Bitdefender is the near-certain cause. The identical
code dumps it in the guest, so **any measurement involving a spawned child
belongs there**.

**Run in the guest, 20 Aug — the gate does not fire on a benign compile.**
`csc.exe` dumped three times during a real `Add-Type`, keeping the last at
+1.75 s, 48.2 MB, **33 modules** — against 36 in the malware run's dump of the
same binary, so loaded compiler against loaded compiler.

| | modules | unmapped |
|---|---|---|
| benign `csc.exe` | 33 | **0** |
| `c14cb5b6` `csc.exe` | 36 | **4** |

**But the five images were then read, and decision 1's premise stands.**
`dotnet_meta.py` identifies them as `mscorlib` (3356 typedefs, 29257 methods)
and `System.Management.Automation` (3692 typedefs, 33669 methods) among others
— framework assemblies, not payloads. So the gate did grade **strong** on the
CLR's own code.

**And a benign compile then reproduced it.** `--only-managed --no-refs`, 2,500
trivial classes, nothing malicious: **`unmapped 2`, both in a hollowing target**.

| run | refs | dump MB | modules | unmapped |
|---|---|---|---|---|
| guest 1st | no | 31.2 | 9 | 0 |
| guest2 | no | 48.2 | 33 | 0 |
| refs | **yes** | 39.8 | 33 | 0 |
| **norefs** | no | 62.6 | 35 | **2** |
| **norefs2** | no | **116.0** | **36** | **4** |
| `c14cb5b6` | — | — | **36** | **4** |

**Benign and malicious are indistinguishable** — same module count, same
unmapped count, and the four benign images byte-identical in size to the
sample's. The variable is dump completeness, monotonic in module count every
time; references and the sample itself are irrelevant.

**Reproducing needs the compile to reach ~36 modules.** A freshly reverted
guest compiles 2,500 classes too fast — a single dump at 9 modules.
`--probe-classes 12000` reaches it. Below the mid-30s the test has not run, so
check the module count before reading a 0.

**No attribution bug.** `host_image` reads `csc.exe` on the benign dumps. The
PowerShell engine appears inside a C# compiler because `csc.exe` memory-maps
its reference assemblies to read metadata, and `Add-Type` passes the calling
session's loaded assemblies — which is also why the `-ReferencedAssemblies` arm
changed nothing.

**The fix**: exclude images whose metadata identifies them as known framework
assemblies. Both sets are the same four framework assemblies, so metadata
discriminates where an address heuristic would not, and `422e30ed` stays
detectable because its payload is a custom assembly in `RegSvcs`.

**And an unresolved anomaly:** `System.Management.Automation` cannot be in
`csc.exe`. Either an image is attributed to the wrong dump or a dump is named
for the wrong process — and if `powershell.exe` images are landing under a
`csc.exe` label, `hollowing_target` is computed from the wrong name. The source
dumps died with the revert, so confirming it needs a fresh run that keeps them.

**Dumping a just-spawned process fails benignly.** `csc.exe` and `cvtres.exe`
both returned `0x8007012B` `ERROR_PARTIAL_COPY` on first attempt and dumped
fine moments later, with no malware present. **That error alone is not evidence
of an image being rewritten** — which is what decision 2 currently rests on.

**Still owed here:** the same treatment for the two detectors this harness
cannot reach. The WER timestamp check needs an event log and the ntdll pass
needs a Procmon capture, so their benign rates come from a benign *detonation*
— Run 2 — not from dumping local processes. Note the ntdll pass already has a
partial answer from the malware run: 2 background opens after the analyzer and
WerFault were excluded, against 3 by the sample's own tree.

---

## The plan

### Run 1 — the loader, current build — **RAN 13 Aug as `bb51babb`, all rows passed**

Queue A is clear and the registry-read question is answered: the sample makes
73,825 registry reads and **none name a VM artifact**, verified against a
positive control in the same stream. Gap 4b's finding path and gap 4's
threshold both need a *different* sample now — re-running this one produces the
same zero. The pre-flight below is kept because it applies to any future
detonation, not because this run is still owed. See *Run `bb51babb`* in
`docs/HANDOFF.md`.

The one that clears queue A. Pre-flight, because three of these have bitten
before:

1. **`git pull` on the guest.** It is many commits behind; every 13 Aug detector
   is host-side only until it does.
2. **Confirm the Procmon config reads `dynamic_registry_reads.pmc`.** It is now
   the default and the launch pre-flight warns if the chosen config captures no
   registry reads, so this should take a glance — but a saved
   `dynamic_procmon_config_path` in `config.json` still wins over the default.
   Three runs were set up for exactly this and tested none of it because the
   field was left alone.
3. **Decide about `procmon.exe` before launching, not after.** It is on this
   sample's blocklist — measured, not suspected: serving a hit diverts it 233M
   blocks earlier and it never creates its mutex. If the chain ever gets past
   the crash, Procmon's presence aborts the payload.
4. **Write the expected results down first.** That is what made gap 1 findable.

Then read, in this order: `crash_summary.image_timestamps`,
`memory\module_integrity.json`, `procmon\ntdll_unhooking.json`.

**Pre-registered prediction**, so the run can disagree: the WER timestamp check
fires (Windows recorded `5ff2b99b` for a `RegSvcs.exe` whose file is
`68531ee1`), module integrity reports `header_mismatch` on `regsvcs.exe @
0x400000`, and the ntdll pass shows the sample opening `ntdll.dll` — because the
emulator watched it do exactly that at `0x202f457`. If the ntdll pass shows
*nothing*, the interesting question is whether the read happens before Procmon
attaches.

### Run 2 — the same build, benign

A handful of ordinary installers and signed applications through the same
pipeline. Purpose is queue C: what do these detectors say about software that is
not malware. Cheap, and it is the number that decides whether any of the three
new detectors may score.

### Then — decide scoring

With A and C measured, each new detector gets one of three outcomes, recorded
either way:

- scores, with a band and a reason
- stays context-only, with the false-positive rate that made that the right call
- is removed

Right now all three are context-only *by default* rather than by decision, which
is the correct temporary state and a bad permanent one.

### Then — build gap 4's detector

Last, with the data to aim it.

**Built 13 Aug, and the data to aim it did not arrive — by measurement, not by
omission.** Two samples that provably detect virtualisation both produced
`artifacts_read: 0`: FormBook checks by module hash, and `a6a86646…` — chosen
*because* a sandbox flagged it as reading VirtualBox ACPI keys — announced
*"cannot run inside a virtual machine"* on screen while touching no registry VM
key, no VM-named file, no device namespace and no WMI. The registry is one
narrow surface of VM detection and the field does not favour it, so the
threshold's input is rarer than this plan assumed. **Take the second outcome
above: context-only, with the reason recorded.** Aiming it later needs a sample
confirmed by reading its code, not by a sandbox signature.

---

## Exit criteria

Dynamic is finished when all five hold:

1. The proven/unproven ledger has no row reading "built, unproven" without a
   named reason it cannot be exercised.
2. Every detector that fires on the loader has a recorded false-positive count
   from the benign corpus.
3. Every detector is either scored or explicitly context-only *by decision*.
4. Gap 4's active detector exists, or is recorded as declined with a reason.
5. `pytest` is green including `slow`, and the `slow` fixture staleness guard
   has survived at least one Windows Update. *(It was added 13 Aug after a
   patched host silently rotted the reference dump for two days.)*

None of that requires new features. It requires runs, and writing down what they
showed.

---

## Pick up here — 28 Aug

### Start here — the whole of 28 Aug in one screen

**One correction ran through everything below.** `stripped_metadata` was
published at 100% on malware and was measuring the signature check: no collector
ever wrote the version-info block it reads, so it had silently become a second
copy of `invalid_signature`. Fixing the collector exposed 56 malware samples
that nothing could see, and the rest of the day was spent characterising them
and building against what they actually were.

    category                      Sys32   ProgFiles     family      6-year
    ─────────────────────────    ──────   ─────────   ─────────   ─────────
    stripped_metadata              0.0%        6.0%       77.2%       60.0%
    high_entropy_sections          0.3%        0.0%       35.4%       28.0%
    dangerous_capability           0.7%        2.4%       25.0%       15.4%
    known_malware_signature        0.7%        0.3%       16.5%       12.0%
    invalid_signature              0.0%        0.0%       15.7%        6.0%
    deceptive_file_identity        0.0%        0.0%        8.7%        7.0%
    obfuscated_managed_code        0.0%        0.0%        4.7%        4.0%
    embedded_network_indicators    8.6%       77.0%       71.7%       67.0%

    bands, No Evidence            98.3%       91.7%        1.6%       17.0%

Three categories shipped, each measured before it shipped. `dangerous_capability`
re-fitted from 3/5 to 4/6 once benign .NET applications entered the corpus.
**No Evidence on malware went 56 to 19.**

**One item is open. Gap 4 closed on 31 Aug, by measurement.**

1. **True positives for `extension`, `spec`, `api`.** OWASP crAPI and VAmPI are
   downloadable; delisted malicious extensions are not.

**Gap 4's detector is declined with a reason, and exit criterion 4 is
satisfied.** Two detonations of `ce0d08be...` -- the only 1 of 226 malware
samples naming a VM-only registry key in its own bytes -- watched the installer
stage and then, across an `ONLOGON` task, the payload stage. The payload ran
resident and elevated for an hour and made **967 registry reads, none of them a
VM artifact**, on a capture that demonstrably saw it. Against that, Windows
itself makes ~450 `vm_specific` reads per ordinary boot. The surface is rare in
the field and swamped by the OS where it appears. See *Item 1 - the logon run*;
the collection path is proven, and the one untested gate -- a completed C2
handshake -- cannot be tested with this sample, whose C2 is hardcoded
`127.0.0.1`.

**Answered — do not reopen without new data.** Each of these was measured and
the answer written next to the code:

    entropy to `strong`?          no -- 0.95% of installers fire, 0.00% installed
    lower the entropy cut to 7.2? no -- installer rate doubles; band unchanged
    signature-subject matching?   no -- 15% FP; bundled software is signed by
                                  its distributor
    rarity of .NET API refs?      no -- 60% of benign refs appear in one assembly
    capa namespaces within .NET?  no -- a library-vs-application confound
    add the candidate namespaces? no -- lift falls 4.7x to 3.2x
    narrow `embedded_network_…`?  no -- 2.7x on clean data, bar is 4.2x
    add Windows Defender?         cannot -- real Defender binaries say
                                  `Microsoft Corporation`

**19 samples resist every category**, and `CALC.EXE` is their shape: 56
VirusTotal detections, a signature that verifies, zero capa rules, zero YARA.
No static category reaches it. That is the argument for the dynamic side, not
for a ninth category.

**The habit that paid, six times.** Read the existing state before writing
anything. capa was already running on .NET; the version-info field was read but
never written; `benign_rates` silently measured System32 under a `--cases` it
could not honour; capa was on the host PATH after I reported it absent; Gap 4's
detector was already built; Windows Defender was never behind a missing root.
Every one of those looked like work to do and was a thing to check.

**Where the data is.** `G:\static-corpus-full\cases` (292 System32),
`G:\pf-corpus\cases` (300 Program Files), `G:\benign-managed-cases\cases` (124
managed applications), `G:\benign-survey.json` + `G:\benign-survey-vm.json`
(1,593 binaries for threshold calibration), `G:\installer-survey*.json` (210
installers). Malware is on the guest at `C:\mal-bazaar-cases\cases` and
`C:\mal-datalake-cases\cases`; the host copies carry analysis output only and
report `unknown` for anything needing the binary.

**Everything below this line is the working detail**, in the order it was found.

**`stripped_metadata` was never measuring metadata.** No collector ever wrote a
version-info block, so `_pe_string_table` returned `{}` on all 819 samples and
the category collapsed into `not trusted_signed` — a relabelling of the
signature check, which is already its own category. The collector now extracts
the block and **all four corpora are re-measured**. The 27 Aug section this
replaces is preserved in the git history.

    category                      Sys32   ProgFiles     family      6-year
    ─────────────────────────    ──────   ─────────   ─────────   ─────────
    stripped_metadata  §           0.0%        6.0%       77.2%       60.0%
    dangerous_capability ★         0.7%        2.4%       25.0%       15.4%
    invalid_signature              0.0%        0.0%       15.7%        6.0%
    known_malware_signature        0.7%        0.3%       16.5%       12.0%
    embedded_network_indicators †  8.6%       77.0%       71.7%       67.0%
    deceptive_file_identity ‡      0.0%        0.0%        8.7%        7.0%
    high_entropy_sections ¶        0.3%        0.0%       35.4%       28.0%
    obfuscated_managed_code ‖      0.0%        0.0%        4.7%        4.0%

    bands, No Evidence            98.3%       91.7%        1.6%       17.0%
    at 13 vendors, before Oracle  98.3%       91.7%        1.6%       16.0%
    at the old 3/5 thresholds     97.9%       90.3%        1.6%       15.0%
    before obfuscated_managed     97.9%       90.3%        3.9%       17.0%
    before entropy and identity   98.3%       90.3%       19.7%       31.0%
    before the collector fix      98.3%       86.0%        0.0%        3.0%

    § re-measured 28 Aug with the collector fixed; was 0.0/10.3/100.0/95.0,
      every one of which was `not trusted_signed` reproduced to the decimal
    † held in `verdict.CONTEXT_ONLY_CATEGORIES` -- fires *less* on malware
    ‡ rebuilt 28 Aug on the version block. Had never fired on 819 samples in
      either direction; the three filename predicates remain correct and
      remain unreachable, because acquisition destroys the authored name
    ¶ shipped 28 Aug: entropy >= 7.5 in an *executable* section
    ‖ shipped 28 Aug: >= 20% of a managed assembly's identifiers renamed. One
      window into managed code, not a fix for it -- 8 of the band's managed
      samples have perfectly readable names and are still unseen
    ★ thresholds re-fitted 28 Aug from 3/5 to 4/6, because the benign corpus
      gained 124 .NET applications and the category fired on 17.7% of them at
      the old present threshold. Was 1.1/4.0/30.4/18.7. The trade is visible in
      the two band rows: benign No Evidence rises 0.4 and 1.4 points, malware by
      1.0 on one corpus and not at all on the other

**Read the three band rows together, because they are the actual result.**
Corrected, `stripped_metadata` discriminates better than the broken figure
claimed -- 77.2% and 60.0% against 0.0% and 6.0%. But it had been carrying
samples nothing else fires on, and removing the phantom exposed 56 of them:
**No Evidence on malware went 0.0% -> 19.7% and 3.0% -> 31.0%.**

Three categories, every one measured before it shipped, then recovered 39 of
the 56: **1.6% and 15.0%.** `high_entropy_sections` takes the packed ones,
`deceptive_file_identity` the ones claiming a vendor they cannot be, and
`obfuscated_managed_code` the .NET assemblies whose identifiers were renamed.
They barely overlap -- six samples between the first two, none with the third.
Their combined cost on benign is one System32 binary moving from No Evidence to
Single Observation; Program Files bands did not move at all.

**18 samples remain, and they are the honest number.** The pre-fix baseline of
3 was a phantom -- it counted samples covered by a signal that did not exist.
Against it the module still looks worse and is in fact better, which is the
whole lesson of this section in one row: a coverage figure is only as good as
the category producing it.

### What the collector fix changed

`scripts/pe_meta.py` now walks the resource directory and writes `version_info`
alongside `version_info_collected` and `version_info_present`. The categoriser
gates on `version_info_collected`, so a `pe_metadata.json` written before this
change reports `unknown` rather than clean — the collector contract applied to
our own past output.

**The two benign corpora were backfilled on 28 Aug** — 592 `pe_metadata.json`
files gained the version-info keys, read from each sample binary, no other field
touched. Scoring them straight off disk reproduces the table above exactly
(0.0% and 6.0%, no `unknown`), which is the check that the backfill and the
live collector agree. Cases that never completed were skipped, as were any whose
binary or resource directory would not parse: those keep reporting `unknown`
rather than acquiring a `collected: True` they did not earn.

**The 227 malware cases were refreshed on the guest**, where the samples still
are, using `scripts/refresh_version_info.py` — 227 of 227, no failures, twelve
seconds rather than the two hours a full re-run costs. The predicted rate was
published before the scorer ran (77.2% for bazaar, a 57–62% band for datalake,
the band being the uncertainty from five trusted-signed samples) and both
landed: 77.2% and 60.0%. Predicting first is cheap and it is the only thing
that distinguishes a measurement from a number that arrived.

The 10.3% → 6.0% drop reverses the reading in the old item 4. The false
positives did *not* cluster in GNU/MinGW builds: Igor Pavlov (7-Zip) 6/6 and
GnuWin32 5/5 carry **complete** version info and were firing purely for being
unsigned. What survives is 18 cases of a different kind — unnamed native
libraries (`libffi`, `libfontconfig`, `libhwy`, `libLerc`, `psl`), COM interop
stubs with two of four fields (`stdole`, `adodb`, `msdatasrc`), and an Inno
Setup uninstaller. A wider open-source corpus would now be answering a question
about *those*, not about the GNU toolchain.

### Where the data is

    G:\static-corpus-full\cases     292 System32 cases, full engine
    G:\pf-corpus\cases              300 Program Files cases, 55 vendors
    C:\Users\aring\Downloads\ringforge\cases\bazaar2     127 malware cases
    C:\Users\aring\Downloads\ringforge\cases\datalake2   100 malware cases

The benign corpora keep their sample binaries. **The host copies of the malware
corpora hold analysis output only** — copied under an extension allowlist,
verified no `MZ` header — so anything needing the bytes has to run on the
guest, where both corpora and their samples live:

    C:\mal-bazaar-cases\cases      127 cases   samples C:\mal-bazaar\samples
    C:\mal-datalake-cases\cases    100 cases   samples C:\mal-datalake\samples

203 of 227 still have capa.json on the host, so capability work continues not
to need the guest. Anything reading the binary — version info, entropy,
sections — does.

### Next, in value order

**The 56 are characterised — `scripts/no_evidence.py`.** They are not a residue.
Every one carries complete version info, 55 of 56 name a company, and only 3 are
signed. **The band is malware that presents as legitimate software**, which is
coherent: it is exactly the population `stripped_metadata` is defined to
exclude, so it was never covering them on merit -- it was covering them for
being unsigned. Only 1 of 25 and 1 of 31 have a collection gap, so the band is a
property of the samples and not of the pipeline. That was worth ruling out.

    of the No Evidence band          family(25)   6-year(31)   both(56)
    ─────────────────────────       ──────────   ──────────   ────────
    exec section >= 7.5                     14            7         21
    claims a major vendor, unsigned         12            8         20
    both                                     5            1          6
    NEITHER                                  4           17         21

**Both categories shipped on 28 Aug, and the band closed as predicted.** The
prediction was published before either ran -- about 4 remaining in bazaar and
about 17 in datalake -- and the result was 5 and 17.

    of the No Evidence band          family        6-year        both
    ─────────────────────────       ────────      ────────      ──────
    was                                   25            31          56
    now                                    5            17          22

`high_entropy_sections` takes the packed ones and `deceptive_file_identity` the
ones claiming a vendor they cannot be; across both corpora they overlap on only
six samples, which is why shipping both was worth more than shipping either.
Neither is `strong`. Their combined benign cost is one System32 binary moving
from No Evidence to Single Observation, and Program Files bands did not move.

`deceptive_file_identity` had never fired on 819 samples in either direction. It
now fires on 7.1% and 8.0% of the malware corpora and 0.0% of both benign ones.

Two things learned in the building, both recorded because they changed the
design:

**The signature-subject comparison does not work, and it was the construction
this section recommended.** *Claims vendor X, signed by not-X* fires on 15.0% of
Program Files and 1.0% of System32, because bundled software is signed by its
distributor rather than its author -- curl and NVIDIA signed by Microsoft,
FFmpeg by OBS Project, `@react-native-community` by Microsoft. Measuring it
before writing it cost ten minutes. The rule that survives is the derived list,
`scripts/derive_signers.py`, at 0.0% and 1.3%.

**The vendor claim has to be *complete* or the two categories double-count.**
Four Program Files binaries honestly say `Microsoft Corporation` across two of
four fields while shipping unsigned inside someone else's installer. Firing here
as well as in `stripped_metadata` carried all four to Corroborated on the single
observation of being unsigned -- Program Files Corroborated went 1 to 5 before
this was caught. Requiring the whole block splits them cleanly: a partial
identity is `stripped_metadata`, a complete and false one is this. It costs
nothing, because all 56 target samples carried four or more fields.

**The 22 are characterised, and the answer is not a seventh category.**

    of the remaining band            bazaar(5)   datalake(17)   both(22)
    ─────────────────────────       ─────────   ────────────   ────────
    managed (.NET) binaries                 4              9         13
    five or fewer imported symbols          4             10         14
    exec entropy 7.0 to 7.5                 2              6          8
    signature verifies                      0              3          3
    a collector did not run                 0              1          1

**59% of what static cannot see is managed code**, and the reason is
structural rather than a threshold anyone can move. A .NET assembly imports
`mscoree.dll` and nothing else; its real call graph is in CLR metadata. Every
category the module has reads the import table, the section table or the
version block, and a managed binary is thin or uninformative in all three. The
`five or fewer imported symbols` row is the same 13 samples plus one native
outlier, not an independent finding.

**The .NET collector and `obfuscated_managed_code` both shipped on 28 Aug.**
`scripts/dotnet_summary.py` reads the CLR metadata, `scripts/refresh_dotnet.py`
applies it to a corpus already on disk, and both are wired into
`engine.run_case`. It is explicitly *not* another PE category -- a seventh thing
reading the import table, the section table or the version block cannot see a
population defined by having nothing in them.

**1. The eight managed samples with readable identifiers. Two framings tried,
both rejected, and the second is rejected for a reason worth keeping.**

`dotnet_summary.py` now collects the `MemberRef` table -- every external method
an assembly references -- raw and unjudged, and `dotnet_api_baseline.py`
measured how common each is across 228 benign managed assemblies. No list of
suspicious .NET APIs exists anywhere in either file, deliberately.

**Rejected: rarity of API references.** 60.2% of benign references appear in
exactly one assembly, so "uses rare APIs" fires on nearly everything. Scored as
a *proportion* -- what share of an assembly's references no other benign
assembly makes, leave-one-out so the comparison is not circular -- benign runs
at a median of 0.146 with 44% above 0.20 and one legitimate assembly at
**0.819**. `SQLitePCLRaw` references `SQLitePCL.*` and nobody else does. That is
a bundled library, not a behaviour, and malware would have to clear 0.819 to
stand out. `scripts/dotnet_api_compare.py` reproduces it.

**capa is not the gap.** Worth checking before building anything: capa runs its
`dotnet` backend on all 103 managed malware samples and every one produces
rules. It is not falling back to a native view, so `dangerous_capability` not
firing on them is a real answer rather than a silent collector failure -- the
version-info hypothesis, tested and negative.

**Rejected, and this is the one to remember: capa namespaces measured within
managed code only.** `HIGH_SIGNAL_CAPABILITIES` was fitted over pooled corpora
where benign is ~11% managed, so a namespace that discriminates inside .NET
could plausibly have been diluted. Restricting to managed samples produced
sixteen namespaces at **infinite lift** -- 10-26% of malware, 0.0% of benign --
including `collection/keylog`, `host-interaction/registry/create` and
`data-manipulation/encryption/aes`.

It is an artifact. The 51 benign managed samples carrying capa are almost
entirely *libraries and satellite resource assemblies* --
`Microsoft.Bcl.AsyncInterfaces`, `Mapster.DependencyInjection`, six `*.resources`
-- and only three are applications. The 103 malware samples are all
applications. **The comparison measures library-against-application, not
benign-against-malicious**, and a library does not take screenshots or list
processes whatever its intent. Sixteen namespaces at infinite lift is what a
confound looks like when it is flattering.

**The confound was real, and removing it changed the answer.** 124 benign
managed *applications* -- every managed assembly on the host with an entry point
and no `IMAGE_FILE_DLL` flag, 124 of 3,067 executables -- were run through the
whole engine (`G:\benign-managed-cases`, built by `scripts/stage_managed_apps.py`
and `static_corpus.py`). capa analysed all 124 with its `dotnet` backend and
none produced zero rules.

    namespace                              libraries(51)   applications(124)
    ─────────────────────────────────     ─────────────   ─────────────────
    collection/keylog                        inf  (0.0%)      5.2x  (2.4%)
    data-manipulation/encryption/aes         inf  (0.0%)     19.3x  (0.8%)
    host-interaction/gui/window/get-text     inf  (0.0%)     10.8x  (2.4%)
    namespaces at infinite lift                       16                  1

Sixteen namespaces at infinite lift became one. Everything else landed between
4x and 19x against a benign rate that is small but *not zero*, which is what a
real signal looks like and what the library comparison could not show.

**A genuine finding survives it, and it is not yet a change.** Six of the top
twenty-two are already in `HIGH_SIGNAL_CAPABILITIES`. Several are not and
discriminate anyway: `data-manipulation/encryption/aes` 19.3x,
`data-manipulation/prng` 11.0x, `host-interaction/gui/window/get-text` 10.8x,
`collection/keylog` 5.2x -- the last one notable because the set holds
`host-interaction/hardware/keyboard`, its near-twin, and not it.

**Do not extend the set from this table.** Two reasons, both of which have
burned this project already. `HIGH_SIGNAL_CAPABILITIES` was fitted over *pooled*
corpora; adding members chosen on a managed-only measurement mixes
methodologies and is tuning to .NET. And the 124 benign applications are one
machine's, heavily weighted to installers, uninstallers and updaters -- a
specific population that may itself be the next confound.

The measurable version: add the candidates, re-measure `dangerous_capability`
across **all four** corpora, and keep them only if malware detection rises
without the benign rate moving. That is the same test the original set passed,
run again rather than a different test run once.

**Two results from scoring the new corpus, and the second is a caution about a
shipped category.**

`obfuscated_managed_code` reads **0.0% on 124 managed applications**. It was
calibrated on 39 measurable assemblies that were mostly libraries; this is the
population it was actually built for, and it holds.

`dangerous_capability` reads **17.7% on the same 124**, 5 of them `strong`,
against the 1.1% and 4.0% published for System32 and Program Files. Its benign
rate was established on corpora that are overwhelmingly native and, where
managed, overwhelmingly libraries. **On .NET applications it is roughly four
times worse than the table says**, and the bands agree: 26 of 124 benign
managed applications carry evidence, against 2% of System32 and 10% of Program
Files. That is not a reason to change the category today, but the published
figure should not be read as covering managed applications, and the roadmap
table should carry the caveat.

**The candidates were tested on all five corpora and rejected --
`scripts/capability_sweep.py`.** Their managed-only lifts did not survive
contact with the rest: `collection/keylog` 5.2x becomes 2.8x, `aes` 19.3x
becomes 6.5x, `prng` 11.0x becomes 4.3x. Adding all ten makes the category
strictly worse at every threshold.

    dangerous_capability      benign   malware     lift
    shipped set, at 3           5.3%     25.2%     4.7x
    set + candidates, at 3     11.3%     36.6%     3.2x
    shipped set, at 5           1.2%     18.8%    15.4x
    set + candidates, at 5      3.7%     20.3%     5.5x

Detection rises and the benign rate rises faster. That is the test the original
set passed, run again, and the candidates fail it. **The one that looked
strongest -- `communication/tcp` at 14.9x -- is a near-duplicate of
`communication/tcp/client`, which is already a member.**

**The threshold is a different matter and the same sweep says 3 is now too
low.** With managed applications in the benign side:

    at    Sys32   ProgFiles   managed apps   benign   malware    lift
     3     1.1%        4.0%          17.7%     5.3%     25.2%    4.7x   <- present
     4     0.7%        2.4%           8.9%     2.9%     20.8%    7.2x
     5     0.7%        0.4%           4.0%     1.2%     18.8%   15.4x   <- strong

The original choice of 3 was argued as *the sensitivity cost from two is small
and it more than halves the false-positive rate*. Applied to this corpus the
same sentence selects 4, and 5 no longer reaches the rate at which a category
may stand alone.

**Changed on 28 Aug to 4 and 6**, and every published rate re-measured with it.
`dangerous_capability` moves from 1.1/4.0/30.4/18.7 to **0.7/2.4/25.0/15.4**,
and on managed applications from 17.7% to 8.9%. The cost is 4.4 points of
detection; the decision rule is the one the original fit used, applied to a
corpus that now contains the population it was worst on.

**Re-measured on the guest: 1.6% and 16.0%.** A stricter category fires on
fewer samples, and one datalake sample lost its only evidence -- bazaar lost
none. Against that, benign No Evidence rose 0.4 and 1.4 points. One malware
sample for two corpora of benign accuracy is the trade, and it is a good one.

**Meanwhile the module still cannot see 8 of these samples.** Three framings
have been tried -- API rarity, capa-within-managed, and this -- and none has
produced a category. That is a legitimate end state under the project's own
standard, and better recorded than papered over.

The metric is the fraction of the `#Strings` heap that no compiler and no
developer would emit: a character outside the identifier set, or four letters
without a vowel. Obfuscators rename every type, method and field; benign
assemblies do not.

**The benign floor is measured, on 592 binaries.** 67 are managed, 58 IL-only,
39 measurable at 50 identifiers or more. Highest benign fraction is 0.099 on
`protobuf-net.Core.dll`, and **nothing fires at any cut from 0.10 upward**. No
protector markers appear in benign at all.

Two separations that had to be made rather than thresholded around. Mixed-mode
C++/CLI carries mangled native symbols in `#Strings` -- `mfcm140u.dll` reads
0.201 unreadable and is entirely legitimate -- so IL-only is a precondition, not
a penalty. And a satellite resource assembly with five identifiers reads 0.200
on a single generic name, so a 50-identifier floor separates a measurement from
arithmetic on too few names.

**Measured on the guest, then shipped as `obfuscated_managed_code`.** 47.6% of
the malware corpora is managed against 11.3% of benign, but only 6.2% has
renamed identifiers -- so managed malware here is not mostly obfuscated, it is
invisible because nothing read CLR metadata at all. Where renaming does occur it
separates completely:

    unreadable-identifier fraction     benign(592)   malware(227)
    ─────────────────────────────     ───────────   ────────────
    measurable managed assemblies              39            99
    >= 0.20                                     0            10
    highest observed                        0.099         0.776
    names a protector outright                  0             4

**The threshold is not load-bearing.** Benign tops out at 0.099 and the five No
Evidence samples this recovers sit at 0.298, 0.267, 0.255, 0.239 and 0.228, with
nothing in either band between. Any cut from 0.10 to 0.22 gives identical
coverage; 0.20 is twice the benign ceiling and clears the lowest true positive
by 0.028. It costs four corpus-wide detections against 0.10, all on samples YARA
or capa already catch.

Two preconditions rather than thresholds: IL-only, because mixed-mode C++/CLI
carries mangled native symbols (`mfcm140u.dll` reads 0.201 and is legitimate),
and a 50-identifier floor, because a satellite resource assembly reads 0.200 on
one generic name.

**A named protector does not fire it alone.** Dotfuscator and SmartAssembly are
products people buy; 0 of 39 benign managed assemblies is not a false-positive
rate for protected commercial software, it is the absence of that software from
the corpus. The marker explains a finding rather than making one, and the same
reasoning keeps the category out of `strong`.

Benign cost: **0.0% on both corpora**, bands unchanged at 286/4/2 and 271/28/1.

**Do not lower the entropy threshold, and the reason matters more than the
decision.** 8 of the 22 sit at executable entropy between 7.0 and 7.5, just
under the cut, and the benign curve is nearly flat -- 0.7% / 0.3% at 7.0
against 0.3% / 0.0% at 7.5 -- so moving it would be cheap. It is still tuning:
the justification would come from *these 22 samples*, not from the separation,
and the curve gives no independent reason to prefer 7.0. The benign corpora
also under-represent the installers where legitimate packing lives, so the
conservative cut is the one whose blind spot is known. Revisit it from a corpus
of installers, never from the band.

**3 samples in the band carry a signature that verifies, and the reason may be
that they are not malware.** Across both corpora five samples verify, all in
datalake, none in bazaar. The signers are real companies: `NetSupport Ltd`,
`AVG Technologies USA, LLC`, `Sahlmen Software AB`, `A-LINE PIPE TOOLS INC.`,
and one in Wuhan. None matches a YARA rule, and the A-LINE one produces **zero**
capa rules -- signed, inert, and unremarkable, which is the profile of a clean
file rather than a quiet one.

**Both corpora are `datalake.abuse.ch/malware-bazaar/daily/`** -- the same
MalwareBazaar, by daily archive rather than API. That is a *submission* feed:
what people uploaded believing it malicious. It legitimately contains dual-use
tooling (NetSupport Manager is a commercial remote-control product abused in
intrusions) and occasionally files that are simply not malware.

**The reports say "presumed benign, not verified" of the benign corpora and say
nothing of the kind about the malware ones.** That asymmetry is wrong and it
matters here: some of the 18 the module cannot see may be samples with nothing
to see. Every malware rate in this file is a rate over *presumed* malware, and
should be read that way.

**The lookup ran on 28 Aug -- `scripts/refresh_virustotal.py` -- and the answer
is three-two against the comfortable reading.**

    VT name               signer                     detections
    ──────────────────    ───────────────────────    ──────────
    CALC.EXE              A-LINE PIPE TOOLS INC.             56
    (hash-named)          a company in Wuhan                 40
    SecureViewXLS.exe     Sahlmen Software AB                33
    AVG Secure Browser    AVG Technologies USA                3
    pcichek.dll           NetSupport Ltd                      1

**Three are signed malware with abused certificates, not contamination.** The
prediction offered before the run was that `A-LINE PIPE TOOLS` -- signed, zero
capa rules, zero YARA -- would come back clean. It is the *most detected of the
five* at 56 engines, named `CALC.EXE`, and the static module sees literally
nothing in it. That is the clearest single example in the project of a sample
static analysis cannot reach: no packing to measure, no metadata to doubt, a
signature that verifies, and no capability capa recognises.

**Two are effectively clean**, at 1 and 3 detections against 70-odd engines,
which is false-positive noise: `pcichek.dll` from NetSupport and AVG's own
browser. So the corpus does carry a little of what a submission feed carries --
roughly 0.9% of 227 -- and the "presumed malicious" caveat above stands. But it
explains two samples, not the band.

**The reframe was half right and the half that failed is the important one.**
Some of the band is files with nothing to detect; most of it is malware with
nothing *statically* detectable, which is a different and harder fact. It is
also the strongest argument in this file for the dynamic side: three of these
would need to run before anything could be said about them.

VirusTotal remains outside the verdict model -- `virustotal.json` is updated and
no rate in this file moves, because letting a third-party opinion raise or
suppress a local observation is the error the category set was rebuilt to avoid.

**One sample is a collection gap** -- capa did not run on it. That is one
re-run, not a category.

**A false lead, recorded because it looked good.** Three of bazaar's five claim
a `CompanyName` of random characters (`2I?F=JC22>;A8;C9D;>HAE4` and two like
it), which reads like a cheap high-precision signal: benign software does not
ship unpronounceable vendor names. Datalake has **none** -- its seventeen claim
`Opera Software`, `Avira GmbH`, `NetSupport Ltd`, `Purity`, `China`. Three
samples in one corpus is a quirk of one family, and building a category on it
would be fitting the test set with a straight face.

**Worth an eyeball:** one datalake sample claims `Microsoft Corporation` and its
signature *verifies*. Either a clean file that arrived in a malware corpus, or
something signed with a certificate that should not have signed it.

**The benign corpus was widened on 28 Aug, 592 -> 1,492**, and the result is
worth reading carefully because the headline is not the point.
`scripts/benign_survey.py` adds 900 binaries across 105 vendors, collecting only
signing, PE metadata and CLR -- fourteen minutes rather than most of a day,
because none of the three questions it answers touches capa, YARA or IOCs.

**What it found was a false-accusation class, not more vendors.** The wider
corpus qualified `ffmpeg` on the two existing rules at 7 of 7 signed -- and 0 of
the 7 signed by FFmpeg. OBS Project, Chengdu Yiwo Tech and Microsoft 3rd Party
had signed them, because FFmpeg is redistributed far more than it is shipped;
listing it would have accused every unsigned FFmpeg build, the ordinary case, of
impersonation. `patriot`, `insecure` and `epic` failed the same way. So there is
now a third qualifying rule -- **the vendor must sign its own releases** -- and
the narrow corpus could not have shown it, because it contained none of them.

`_ALWAYS_SIGNS` goes 8 -> 13 over 1,219 samples. Benign cost unchanged at 0.0%
on both corpora; malware unchanged at 9 and 8. `nvidia` is a deliberate
conservative loss, out at 91.7% self-signed once WHQL co-signing is counted.

**A second machine closed three of the four misses -- 28 Aug.** The bound was
never the method, it was one machine's installed software. A throwaway VM with
Adobe Reader, Opera and Avira installed
(`scripts/bootstrap_vendor_survey.ps1`), surveyed and merged with
`derive_signers.py --survey`, takes `_ALWAYS_SIGNS` from 13 vendors to 17 over
1,593 samples:

    added     adobe, avira, mcafee, opera, python
    removed   oracle

`mcafee` arrived uninvited, bundled with Adobe Reader, and qualified on its own
measurement. `python` qualifies at exactly 4 of 4, which is the thinnest
possible pass and worth knowing.

**Adding data removed a vendor, which is the derivation working.** `oracle` was
12 of 12 signed on the narrow corpus and is **21 of 23** on the wide one --
91.3%, under the bar. It comes out, and three datalake samples that claim
`Oracle Corporation` stop being caught. A list that only ever grows is a list
being curated rather than derived.

**Measured on all five corpora, the change is close to a wash, and the
accounting is worth stating in full.**

    deceptive_file_identity      family   6-year   total
    at 13 vendors                     9        8      17
    at 17 vendors                    11        7      18

    bands, No Evidence           family   6-year   total
    at 13 vendors                     2       16      18
    at 17 vendors                     2       17      19

Four vendors added catches two more in bazaar; one vendor removed loses one in
datalake, and that sample had `deceptive_file_identity` as its only evidence, so
the band grows by one. One more detection, one more sample nobody can see.

**That is not a reason to keep Oracle.** It ships unsigned 2 times in 23 -- the
rule exists so that an unsigned copy of ordinary software is not accused, and
Oracle's own releases are ordinary software. Keeping it because removing it
costs a detection is how a derived list becomes a curated one, and the benign
cost of the whole change is **0.0% on all three benign corpora**, unchanged.

**Windows Defender cannot be added, and the reason is not a missing root.**
This section said it was one, twice. Checked on 28 Aug: `C:\Program FilesWindows Defender` holds 40 binaries and *is already a survey root*, and every
one of them carries `CompanyName: Microsoft Corporation`. Nothing legitimate on
this machine claims `Windows Defender` as a company -- `windows` appears as a
vendor key on **0 of 1,079** surveyed binaries, against 755 for `microsoft`.

So the malware claiming `CompanyName: Windows Defender` is claiming a *product*
name as a company, and `_ALWAYS_SIGNS` can never hold it: the list is derived
from what benign software claims, and no benign software claims that. Adding the
`ProgramData` root would have changed nothing, and the two earlier notes here
predicting otherwise were wrong.

**It is a different rule, not a longer list.** `_ALWAYS_SIGNS` asks *does this
vendor always sign*; catching this needs *is this a vendor at all*. That is
derivable in principle -- a company name absent from every benign corpus -- but
so are the names of every small legitimate vendor nobody here has installed, and
the false-positive population is unbounded. Not attempted.

**The installer blind spot was closed on 28 Aug, and it said no.**
`high_entropy_sections` was withheld from `strong` on the stated grounds that
both case corpora are *installed* software and contain none of the installers
where legitimate packing lives. A 210-binary installer corpus now measures that
population:

    population              n     >=7.0     >=7.2     >=7.5
    ─────────────────    ────    ──────    ──────    ──────
    installed software    900     0.11%     0.00%     0.00%
    installers            210     1.90%     1.90%     0.95%

Two signed, entirely legitimate installers cross the shipped cut:
`uninstall.exe` from Indigo Rose Corporation at 7.93 and `Docker Desktop
Installer.exe` at 7.74. **`strong` stays off**, now for a measured reason rather
than an assumed one -- it would carry both to Corroborated alone, where
non-strong leaves them at Single Observation. The 7.5 cut is re-confirmed at the
same time: at 7.2 the installer rate doubles to 1.90% as two Armoury Crate
binaries (7.49, 7.46) join.

    G:\installer-survey.json      75 from the package caches and Windows\Installer
    G:\installer-survey-pf.json  135 installer-named under Program Files

**Read it as directional, not as a rate.** `--name-glob` selects on what a
publisher called the file, which is a claim: an installer named `app.exe` is
missed and a library named `installer.dll` is drawn. 210 samples from one
machine settles whether the population exists -- it does -- and not what its
rate is. `Downloads` would roughly quadruple it and is deliberately excluded,
because on this bench it holds the malware corpora.

The other two calibration questions came out clean. The managed baseline more
than tripled, 39 measurable assemblies to 129, with nothing at or above the 0.20
cut and no named protector in any of 161 managed binaries. Executable entropy:
one sample of 900 above 7.0, none above 7.2.

**3. The filename half of `deceptive_file_identity` is still unreachable**, and
that is worth keeping written down even though the category now fires. The
vendor claim was folded in here rather than made a seventh category because it
is the same question -- *what is this file claiming to be, and did someone
author the claim?* -- and one claim should be charged once.

Not dead code — all three predicates work. All 227 malware samples are named
`<sha256>.exe` (100%, both corpora), and `_sample.json` shows they were already
hash-named on disk, so the authored name was destroyed at download time,
upstream of the corpus builder. Both recovery paths are closed:
`OriginalFilename` appears in none of the 819 cases, and VirusTotal
`meaningful_name` is empty everywhere (`VT_API_KEY not set`). Measuring it at
all requires acquisition to preserve the delivered filename. One note for the
rebuild: System32's own `AppHostRegistrationVerifier.exe` declares
`OriginalFilename` `AppHostNameRegistrationVerifier.exe`, so a naive
name-mismatch rule false-positives on Microsoft.

**4. `embedded_network_indicators`: the narrower question was measured, and it
needs a better parser after all.** The heading here said the opposite for a
week.

Excluding hosts by benign prevalence -- the derive-don't-choose method that
built `_ALWAYS_SIGNS` -- takes the category from **1.0x to 2.5x**:

    host seen by >= N other benign      benign   malware    lift
    ──────────────────────────────     ───────   ───────   ─────
    (no exclusion, as shipped)           76.7%     75.3%    1.0x
    1, hosts only                        14.2%     35.7%    2.5x
    1, hosts and IP literals             18.9%     41.0%    2.2x
    2, hosts and IP literals             24.7%     42.3%    1.7x

Scored leave-one-out, because the benign corpora built the prevalence table and
crediting each sample for its own hosts reads 5.6x. **2.5x is a real
improvement and still below this project's own bar** -- `persistence` was
rejected at 4.2x and `host-interaction/process/inject` at 1.4x. The category
stays in `CONTEXT_ONLY_CATEGORIES`.

**What the measurement actually found is that the extractor emits things that
were never network destinations.** The most common "domains" in every corpus:

    benign    schemas.microsoft.com, crl.microsoft.com, ocsp.digicert.com,
              cacerts.digicert.com, and `ocsp.digicert.com0a` -- ASN.1
              trailing bytes read as part of the hostname
    malware    myapplication.app in 50 of 127 bazaar samples, tempuri.org,
               nsis.sf.net, www.w3.org

XML namespace declarations, certificate-chain fragments, installer boilerplate
and a framework placeholder. One Program Files sample yields
`cn.cs.da.de.el.en.es.fi.fr.he.hu.is.it.ja.ko.nl.no` -- a language-code list
with seventeen labels. **A category cannot be narrowed onto data this noisy**,
and the honest order is: fix `step_iocs` to reject what is not a hostname, then
re-ask the question against what survives.

**The parser was fixed on 28 Aug and it was a smaller bug than this said.**
`ocsp.digicert.com0a` is already rejected by the current code -- that junk is
stale corpus output, not a live defect. And `schemas.microsoft.com`,
`www.w3.org` and `tempuri.org` are *correctly extracted hostnames*: the
extractor is right that they are hosts, and the category is wrong to read an XML
namespace declaration as a network destination. That is not a parser question.

What was a real defect: a .NET namespace has the same shape as a hostname and
the extractor folded the case away before anything could tell them apart.

    au-v20.events.endpoint.security.microsoft.com       a real Defender host
    microsoft.codeanalysis.csharp.symbols.metadata.pe   a C# namespace

Six labels each, both with a real suffix -- `.pe` is Peru -- so nothing
structural separates them. `_looks_like_namespace` handled the two-label case
and its docstring claimed to check "an internal capital in the original", which
it could not: the call site lowercased the match first. Now it gets the unfolded
string, and a name with three or more labels and two or more capitalised ones is
code. Two rather than one, so `Discord.com` in a message is still a host.

It drops 18 distinct strings across the corpora and moves the firing rate on
System32 from 9.9% to 8.6%, and not at all elsewhere. Correct, and small.

**All five corpora were re-extracted against it and the question was re-asked
on clean data. The answer did not change.** Prevalence exclusion goes from 2.5x
to **2.7x** -- still far below the 4.2x at which `persistence` was rejected --
so `embedded_network_indicators` stays in `CONTEXT_ONLY_CATEGORIES`, now for a
measured reason rather than a suspected one.

That is the honest end of this item. The noise the category drowns in is not
mostly malformed extraction: it is `schemas.microsoft.com` and
`ocsp.digicert.com`, real hosts named in XML namespaces and certificate chains,
which a parser has no business rejecting. **Containing a hostname is a property
of software**, and no amount of cleaning changes that.

`scripts/refresh_iocs.py --skip-strings` re-extracts from the dump already in
each case, which is what a change to `ioc_extract.py` needs and what let this run
on a host with no `strings` binary at all.

**A correction to what this section said an hour earlier.** Two of the four
"real signal" hosts named below were Go runtime symbols: `reflect.Value.Int`
appears in every Go binary, and it survived prevalence exclusion only because
benign Go binaries are rare in these corpora. `ip-api.com` and `discord.com`
stand. A host surviving an exclusion built from *this* benign population is
evidence about the population as much as about the host.

**5. The README section is published and current.** Eight categories with the
closing numbers, both halves of the `stripped_metadata` correction, and the 19
that still resist everything stated as the number to compare against -- not the
3 the module reported before any of this, which counted samples covered by a
signal that did not exist. Revisit it when item 1 or 2 moves a figure.

**6. Other modules have false-positive rates only.** `extension`, `spec`, `api`.
For `spec` and `api` a "true positive" means a real exposure found in the wild,
which is a different sourcing problem; `extension` malicious samples are
delisted.

### Item 1 — the sample for gap 4, chosen by measurement — 31 Aug

**The question was wrong, and that is why two detonations failed.** Both samples
were picked for *detecting virtualisation* — FormBook by module hash, and
`a6a86646…` because a sandbox had flagged it as reading VirtualBox ACPI keys —
and both produced `artifacts_read: 0`. The detector counts only `vm_specific`
*registry* reads, so the question it needs answered is not "does this sample
detect a VM" but **"does it detect a VM through the registry"**. Those are very
different populations, and `scripts/vm_check_candidates.py` measures how
different over all 227 malware cases:

    of 227 malware cases (226 with strings, 202 with capa)
    ─────────────────────────────────────────────────────────
    capa anti-VM rule fires                            49
      ...with no VM check visible in its own bytes     38
    names a VM-only registry key                        1   <- can exercise gap 4
    identity keys only                                  1
    checks by other means only (WMI, device, CPUID)    15

**capa's anti-VM namespace is not a proxy for this, and reaching for it is how
the last two samples were chosen.** 38 of the 49 show no VM check of any kind in
their own strings — no registry key, no WMI class, no device path, no CPUID
literal. `reference anti-VM strings targeting Xen` accounts for 22 of the 49 and
20 of the 38: it is matching the substring. That is the same shape as the two
"real signal" malware hosts that turned out to be Go runtime symbols — a rule
that fires on a token every large binary happens to contain.

**One sample qualifies, and it qualifies on its own code.**
`ce0d08be516376f5decc3bf6d8970fa493c925bc013a088c2a4eb8ed9f9fc3f1` (bazaar,
case `b526eab6`). A 2.9 MB .NET RAT, Costura-packed, importing nothing but
`mscoree!_CorExeMain`, `.text` at 7.808 entropy, 0 of 1,545 YARA rules. Its
strings carry the check end to end:

    method names      CheckVirtualBox, CheckVMWare, CheckRegistryKeys,
                      OpenRegistryKey, IsSandboxie
    VM-only keys      SOFTWARE\Oracle\VirtualBox Guest Additions
                      SOFTWARE\VMware, Inc.\VMware Tools
    identity keys     HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\...\Logical Unit Id 0
                      SYSTEM\ControlSet001\Services\Disk\Enum, SystemBiosVersion
    compared against  VIRTUALBOX, VMWARE, vmware, virtual, innotek
    and by WMI        SELECT * FROM Win32_ComputerSystem
                      SELECT Description FROM Win32_VideoController
    and it reports    "Client … was a virtual machine!"

That last string is the reason to expect a *usable* run rather than a bail: the
sample tells its operator it is virtualised. **This is the confirmation the plan
asked for — "a sample confirmed by reading its code, not by a sandbox
signature" — and it is also the sample being managed code**, which is where 59%
of what static cannot see already lives.

**Pre-flight, and the first item is the one that can waste the detonation.**

1. **Run Procmon under a different filename.** `procmon` is in this sample's
   own process-name list, alongside `taskmgr`, `procexp`, `processhacker` and
   `perfmon`; a second list holds `x64dbg`, `windbg`, `dnSpy`, `wireshark`,
   `fiddler` and `sbiedll.dll`. `start_procmon_capture` takes the executable
   path as an argument, so a renamed copy costs no code change, and
   `/Terminate` and `/OpenLog` work the same from it. Concretely: copy
   `tools\Procmon64.exe` to something else on the guest and point
   `dynamic_procmon_path` -- the GUI's Procmon field, saved in `config.json` --
   at the copy. Do not run the network tools under their own names either.
2. **Confirm the config in force is `dynamic_registry_reads.pmc`.** It is the
   default and `describe_procmon_filter` reports `captures_registry_reads`, but
   a saved `dynamic_procmon_config_path` still wins. Checked on the host today:
   `dynamic_default.pmc` includes 16 operations and captures no registry read;
   `dynamic_registry_reads.pmc` includes 18, adding `RegQueryValue` and
   `RegOpenKey`.
3. **The guest additions are installed, and nothing in this project removes
   them.** `vm_hygiene.ps1` only *detects* a VM so it can refuse to run on a
   real workstation; it disables updaters and telemetry and touches no
   guest-additions key or service. `vm_artifact_reads.py` said the opposite in
   a docstring and a test comment, both corrected today. So the VirtualBox read
   is expected to return `SUCCESS` and the sample is expected to learn where it
   is — which is the run we want, because it exercises `artifact_found: True`.
4. **`git pull` on the guest**, as ever.

**Pre-registered prediction, written before the run.**

`collect_vm_artifact_reads` reports `collection_available: true` and at least
two `vm_specific` hits attributed to the sample's own tree — the VirtualBox
Guest Additions install key at `SUCCESS`, the VMware Tools install key at
`NAME NOT FOUND` — plus `identity_surface` hits on `SystemBiosVersion` and the
SCSI device map. `correlate_vm_check_with_silence` returns
**`checked_then_active`**, with `sample_events_after_check` in the hundreds or
thousands rather than near 10.

If it comes back `checked_then_quiet` with a small count, **the first thing to
rule out is our own Procmon**, not the sample's judgement: a blocklisted process
name produces a bail that looks exactly like a decision about the hypervisor.

**What this run can and cannot settle, said now rather than after it.** It can
prove the collection path end to end — a `vm_specific` read reaching the
detector for the first time — and it can rule `QUIET_EVENT_THRESHOLD = 10` out
as too high if the active count lands where predicted. It **cannot calibrate
the threshold**, because the threshold separates a bail from a pause and a
`checked_then_active` run only bounds the active side. Calibration needs a
sample that bails, and this corpus does not obviously hold one. Recording that
in advance, because the temptation after a run that works is to call the
placeholder settled.

### Item 1 — the run, and what it actually measured — 31 Aug

**The prediction was wrong.** Published before the run: `checked_then_active`,
at least two `vm_specific` hits, `sample_events_after_check` in the hundreds or
thousands. Returned: `no_vm_check`, `artifacts_read: 0`. Writing it down first
is what makes the rest of this section a result rather than a story.

**What worked, and three runs had failed at it.** The collection path is proven
end to end for the first time in this project:

    collection_available            true
    lineage_resolved                true
    reads_in_stream               171,728
    sample_reads                    2,664
    background_artifact_reads           3

`dynamic_registry_reads.pmc` captured the reads, and `rf_trace64.exe` was not
spotted — the sample ran to completion with Procmon resident. **The markers also
matched real data**: three VM-artifact reads were classified correctly out of a
live stream, which rules out the failure mode this package fears most, where 46
markers were once written regex-style and matched nothing for the life of the
project.

**Three explanations were raised and all three were killed by measurement.**
Recorded because the ruling-out is most of this session's value.

*It died on startup* — no. `exit_code: 0`, no crash, 7 process creates, 82
high-signal file writes, 23 dropped files, a persistence hit, a new autoruns
entry, 7 memory YARA matches across 7 dumps including one memory-only rule.
The run scored **Likely Malicious, 140, High**.

*The relaunched copy fell outside the resolved lineage* — no. `708 -> cmd.exe
9476 -> copy 10208` is an unbroken parent chain. Re-running
`collect_vm_artifact_reads` with `descendant_pids=None`, which counts every
process on the machine, returned the same answer: the only VM-artifact reads in
the entire stream were three `identity_surface` reads by `svchost.exe` 3408 --
`SystemManufacturer`, `SystemProductName`, `BIOSVersion`. Windows reading its
own machine identity.

*It short-circuited on WMI* — no. Only `wmiprvse.exe` loaded `fastprox.dll`,
`wbemcomn.dll`, `wbemprox.dll` and `wmiutils.dll`; neither sample process loaded
a WMI client library. And the sample's tree made **zero network events**, so it
never reached a check-in either.

**The answer was in the `schtasks` command line.**

    11:16:59.3  python.exe  ->  sample (708)
    11:17:00.7  708         ->  cmd /c "...\AppData\Roaming\Temp\cleanup_...bat"
    11:17:07.7  cmd (9476)  ->  timeout /t 2 /nobreak
    11:17:09.8  cmd         ->  "...\AppData\Roaming\PlatformRuntime\ce0d08be....exe" (10208)
    11:17:09.8  cmd         ->  timeout /t 1 /nobreak      then deletes the original
    11:17:21.8  10208       ->  schtasks /create /tn "ce0d08be..." /sc ONLOGON
                                  /tr "...\PlatformRuntime\ce0d08be....exe" /rl HIGHEST /f

`/sc ONLOGON`. The copy installed the task, went quiet, and made no network
attempt for the remaining 880 seconds — it had finished its job. **This run
observed the installer. The payload runs at next logon.** The stage that would
check for a VM, and report `"Client ... was a virtual machine!"` to its operator,
is sitting in a scheduled task waiting for a trigger a single-boot detonation
never produces. The 900-second window was irrelevant; no amount of waiting fires
an `ONLOGON` task.

**Gap 4 is therefore not declined, and this section previously read as though it
would be.** The sample selection was sound -- the check is in the code, and the
sample ran -- but *names a registry key in its bytes* predicts capability, not
execution, and that is the correction to carry forward. What is left is a cheap,
specific, unattempted experiment that this run defined exactly:

> Detonate, let it persist, then **log off and back on with a fresh capture
> running** under `dynamic_registry_reads.pmc`. The `ONLOGON` task launches the
> copy and the payload stage is finally observed. The sample is already
> installed on the guest, so the expensive half is done.

Two things to expect there. The orchestrator starts and stops Procmon around the
run, so this needs a **second capture after the logon** rather than one
continuous one -- simpler than Procmon boot logging and needs no code. And
`/rl HIGHEST` means the task runs **elevated**, which our run was not; a
different privilege context can change what a sample does.

**The limitation this exposes is bigger than gap 4, and no report currently
states it.** The pipeline detects persistence -- the autoruns diff and the task
diff both caught this one -- but it cannot observe **what the persisted thing
does**. Every detector in the dynamic side watches one boot, and a payload
behind `ONLOGON`, a logon script, or a scheduled trigger is outside all of them.
This run scored 140 on the installer alone, which is the good news; the payload
was never watched, which nothing in the output says. Exit criterion 1 asks for a
named reason wherever something is built and unproven, and for this class of
sample the reason is the observation model rather than any individual detector.

**`background_hits` is now returned from `collect_vm_artifact_reads`**, beside
`windows_response_hits` and `routine_subpath_hits`. It was built for hypothesis
2, which was wrong -- but a count that cannot say *which process* is a gap
whatever the hypothesis, and returning the rows is what let this run be settled
from disk instead of by a second detonation.

### Item 1 — the logon run, and gap 4 declined with a reason — 31 Aug

**The payload stage was observed in full, and it does not check the registry.**
The ONLOGON task fired at 16:22:07, the copy ran resident for over an hour
elevated, and Procmon boot logging captured all of it. The sample's own process
made **967 registry reads and none named a VM artifact**:

    PID 3760, C:\Users\adam\AppData\Roaming\PlatformRuntime\ce0d08be....exe
    ─────────────────────────────────────────────────────────────────────
    RegOpenKey        509        Load Image         62
    RegQueryValue     458        CreateFile        396
    RegSetValue         8        Process Create      1
    VM artifacts        0

The last row is the result and the rows above it are what make it one. A zero
from a process that produced 1,438 events, loaded 62 images and started under
the capture is a statement about the sample; a zero from a process the capture
never saw would have been a statement about the pipeline. That control is the
only reason this section can be written.

**Four hypotheses, all killed by measurement, across two runs.** The sample has
`CheckVirtualBox`, `CheckVMWare` and both guest-tools install keys in its bytes,
and never executes them. It did not die on startup; the copy did not fall
outside the lineage; it did not short-circuit on WMI; and it is not simply the
installer stage — that was the ONLOGON finding, and this run watched the stage
that finding predicted.

**What the logon run cost and what it produced.** Boot logging captures with no
capture-time filter: 4.2 GB of `.pmb` in 65 minutes, a 1.67 GB `.pml`, and a
703 MB CSV *with the registry-read filter applied at export*. That is 65 MB per
minute, and `parse_procmon_csv` cannot hold it -- `scripts/vm_reads_from_csv.py`
streams instead. **Boot logging is how you prove a payload stage exists; it is
not the instrument for watching one.**

**So the instrument was built: `dynamic_analysis/logon_capture.py` and
`scripts/logon_capture.py`, 11 tests.** A filtered Procmon capture that is
already running when the user logs on.

The task triggers on **`ONSTART`, not `ONLOGON`**, and that is the decision the
whole thing turns on. Racing the sample's own `ONLOGON` task is a coin toss, and
losing it means missing the first seconds -- which is exactly where
`ce0d08be...` did its work both times: payload up 2 seconds after the logon,
persistence installed 12 seconds later. `ONSTART` runs as SYSTEM at boot, before
any user session exists, so there is no ordering to get right. It takes the run's
own filter, so a logon capture sees registry reads by default the way a
detonation does, and the Procmon binary is a parameter because a payload stage
that survives a logon has every opportunity to read the process list -- the CLI
warns if the name contains `procmon`.

`logon_capture.json` is written before the CSV is read: `completed: false` with a
reason when the capture did not run, and `captures_registry_reads` from the
*file* rather than the filename. A capture that never happened and a boot where
nothing happened are different results, which is the failure this whole document
keeps returning to.

**Arm it outside a run's snapshot window.** Nothing excludes analyzer-owned
tasks from `diff_tasks`, so arming between a run's before and after snapshots
reports our own collector as persistence. Before a detonation or after one
completes; never in the middle.

**A second result, and it may matter more than the first: 448 VM-artifact reads
on one ordinary boot, every one of them background.**

    services.exe                enumerates every VBoxGuest, VBoxSF, VBoxService,
                                vmbus and vmicvss key -- Start, Type, ImagePath,
                                Tag, DependOnGroup, dozens each
    MpDefenderCoreService.exe   probes \Performance under every VM service
    WMIADAP.EXE                 the same
    Explorer, winlogon,         VBoxSF\NetworkProvider
    powershell x3
    VBoxService, VBoxTray       the Guest Additions install key, naturally

`ROUTINE_SUBPATH_MARKERS` already sets aside `\vboxsf\networkprovider` after a
run where PowerShell produced four such hits. This measures how far short of the
real background that goes. **`vm_specific` is not self-sufficient: it carries a
background of roughly 450 reads per boot, and lineage is doing all of the
work** -- which is exactly the thing a logon-triggered payload takes away.

The widening this justifies is specific and is **recorded, not shipped**:
service-config values (`\Start`, `\Type`, `\Tag`, `\Security`, `\DeleteFlag`,
`\DependOn*`, `\ObjectName`) and `\Performance` subkeys are SCM and WMI
housekeeping and are never a VM check, which reads key *existence* or
`Version`/`InstallDir`. Widening an exclusion list can only ever hide a hit, and
there is no run with a known positive to measure the cost against. It waits for
one.

**Gap 4's active detector is declined, and exit criterion 4 is satisfied.** Not
unbuilt: `correlate_vm_check_with_silence` exists, carries 14 passing tests, is
wired into `orchestrator.run`, renders as a `card-alert`, and its collection
path is now proven end to end -- 171,728 reads on the first run, 3.39 million on
the second. It is declined because the input does not occur, and both halves of
that are measured:

    of 226 malware samples with strings, naming a VM-only registry key      1
    of 3 samples detonated for this, making a vm_specific read              0
    background vm_specific reads by Windows itself, per ordinary boot     ~450

The surface is rare in the field, and where it does appear it is swamped by the
operating system unless lineage holds -- and the payload class most likely to
use it is the class lineage cannot attribute.

**One thread stays open, and this sample cannot close it.** The check may sit
behind a *completed* C2 handshake: `"Client ... was a virtual machine!"` is
operator-facing panel text, so it plausibly runs while building a check-in. Two
things about that were measured after the run and the second corrects a claim
made an hour earlier in this session.

The protocol is **server-speaks-first**. A hand-run listener on **port 7372**
accepted the connection; the client connected, sent nothing, waited and timed
out. Getting past that needs enough of the protocol reversed to send a plausible
server hello, which is a project and is out of proportion to one context-only
detector.

And **the C2 is hardcoded `127.0.0.1`, so this build has no infrastructure at
all.** FakeNet was started to resolve the beacon's hostname and logged five DNS
requests, all `svchost.exe` fetching digicert, bing and Microsoft telemetry --
**the sample made none**, because it never had a name to look up. `127.0.0.1` is
in its strings, and the only other IP-shaped strings in the file are .NET
assembly versions. The ~200 sockets left in `Bound` were a beacon loop retrying
loopback, and it connected the instant something listened there.

So this is an unconfigured builder-default build, and it was reported here as
having "given up its infrastructure", which it never had. Any C2-gated
experiment on this family needs a *configured* sample; `ce0d08be...` is a dead
end for it, and the port is the only part worth carrying forward.

### Item 1 — the collector's proving run failed, and what it falsified — 31 Aug

**The run was set up correctly and produced nothing, which is the outcome the
manifest exists for.** `ce0d08be-installed-onlogon-armed` restored, the three
files copied in over the shared folder, boot logging disabled, the capture
armed, rebooted. The task fired. `logon_capture.json` was written. There was no
`.pml`, no `.csv`, and `reason: Backing file not found`.

**Two failures, and the second one falsifies a design claim made confidently in
this document and in the module's own docstring.**

**1. Procmon asks questions nobody in session 0 can answer, and `/Quiet`
suppresses neither.** A leftover `%WINDIR%\Procmon.pmb` from the throwaway boot
raised *"A log of boot-time activity was created by a previous instance. Do you
wish to save the collected data now?"*, and an existing backing file raises
*"Okay to overwrite event log?"*. Launched as SYSTEM by a scheduled task, with
no window station, Procmon sat on the dialog. Interactively, under the same
command, it captures fine -- 256 MB of preallocated backing file within seconds.
**The command was never wrong.**

**2. `ONSTART` is earlier than `ONLOGON`. It is not early.**

    21:32:55   the sample's ONLOGON payload started
    21:36:46   the ONSTART capture started

Nearly four minutes late, against a payload that is up 2 seconds after the logon
and finished persisting 12 seconds later. The claim was *"`ONSTART` runs as
SYSTEM at boot, before any user session exists, so there is no ordering to get
right"* -- written into the module, the commit and this document as though it
were settled, when it was an assumption nobody had measured. Task Scheduler
delays and throttles boot-triggered tasks. **The distinction between a
reasonable assumption and a measured fact is the thing this whole document is
about, and it was lost in the space of one commit.**

**And a third, found while diagnosing: the manifest could lie.** It opened with
`reason: "capture did not start"` and overwrote that only on success or on a
caught `Exception`. A killed process -- `KeyboardInterrupt` is not an
`Exception` -- ran the `finally`, wrote the placeholder out as though it were a
finding, and left Procmon running. The observed manifest said the capture never
started while a 256 MB backing file grew beside it.

**What is fixed, with tests.**

    check_blocking_prompts     removes our own backing file; refuses on a boot
                               log, with the remedy, rather than deleting
                               something that may be the only copy of a boot
                               nobody can repeat
    _wait_for_backing_file     Procmon preallocates 256 MB, so a real start
                               shows a file in a second or two. No file means it
                               is not capturing whatever the process table says.
                               Turns 300 seconds of silence into an accurate
                               failure in fifteen
    stage tracking             `finally` reports where it actually got to, so a
                               killed run says `interrupted while capturing`
                               rather than repeating its opening placeholder
    seconds_after_boot         in every manifest, so the ONSTART margin is
                               measured on each run instead of assumed

**What is not fixed is the trigger, and it needs a different mechanism rather
than a better flag.** A scheduled task cannot be relied on to run before a
logon-triggered payload. The candidates are a boot-start service, or Procmon's
own boot logging if it can be made to honour a filter -- and unfiltered boot
logging is already measured at 65 MB/min, which is why it was rejected as a
collector in the first place. Until one of those is built and *measured*, the
collector can watch a persisted payload but cannot promise to see its first
seconds, and its first seconds are the point.

**The honest summary of the increment: the collector is built, tested, and
demonstrated not to work yet.** The parts that behaved correctly are the ones
that reported failure -- every one of these was found because something wrote
down what it could not do, rather than producing an empty capture that read like
a quiet boot.

### Item 1 — the race removed rather than won, and a collector that never had one — 01 Sep

**This is a build increment and nothing in it has run against a guest yet.**
Two commits, 955 tests, no detonation. The section above ends with "until one
of those is built and *measured*", and only the first half of that is done.
Read the rest of this with that in front.

**The trigger was the wrong thing to fix.** The two candidates the failure
suggested -- a boot-start service, or a filtered boot log -- are both attempts
to *win* the race against an `ONLOGON` payload, and either one leaves a margin
that has to be re-proven on every sample. The margin is the problem, so the
race is gone instead:

    AutoAdminLogon -> 0     the guest boots to the sign-in screen and stops
    no logon session        so no ONLOGON task fires, the sample's included
    capture starts late     and it no longer matters
    capture verifies        256 MB backing file seen growing, not "launched"
    guest -> host           /RingForge/CaptureReady, TRANSIENT
    host types credentials  vm_gated_logon.ps1
    payload starts          inside a capture already known to be running

`ONSTART` stays as the trigger. It is no longer load-bearing.

**The claim that replaces "ONSTART runs early" can be checked after every run**,
which is the whole difference between this and what it replaces:

    logon_capture.json   ready_seconds_after_boot
    sysmon_boot.json     payload.seconds_after_boot

The second must be the larger. If it is not, the run says nothing about the
payload's first seconds whatever it recorded, and it is void rather than
negative.

**Two traps closed on the way, both of the "produces a plausible number" kind.**
Guest properties survive a reboot, so a readiness left by a previous boot would
be read as this boot's and the host would type the credentials into a machine
with no capture running -- a run that looks perfect and proves nothing. The
host deletes the property before starting the VM and the guest sets it
`TRANSIENT`. And the signal fires on a *growing backing file*, never on
"Procmon was launched": launching was true during the failed run while nothing
was being captured, and signalling on it would have moved that same lie into a
new place.

**Sysmon needed none of this, and that is the more useful half.** Its driver is
boot-start and its service auto-start, so it was already recording before the
logon on every run this project has ever done -- including both `ce0d08be...`
detonations, whose persisted stage may still be sitting in the guest's channel.
`collect_since_boot` bounds the window at boot and runs the same export, query
and summary as a detonation, so the two are judged by the same code.

    resolve_boot_time        GetTickCount64 excludes suspended time, so a guest
                             restored from a saved state reports the boot too
                             LATE and crops the payload's first seconds. Both
                             sources are read and the earlier wins
    truncation               wevtutil is read newest-first, so a capped query
                             drops the OLDEST events -- boot, logon, and the
                             payload's first seconds. A round event count was
                             the only symptom
    descendants_from_sysmon  no launched PID exists, so lineage seeds on the
                             image name and walks ParentProcessId. An absent
                             image returns None -- "never appeared", not "ran
                             and did nothing"

`reads_covered: false` is in every manifest it writes. Sysmon has no
registry-read or file-read event at any configuration, so an absence there is
not evidence about reads, and that is still exactly what the Procmon capture is
for.

**What was unproven, and what the proving run answered — 01 Sep.**

1. **Procmon captures from session 0. PROVEN.** The task fired at 146 s, the
   backing file was confirmed growing at 152 s, the 120 s window ran out, and
   60.4 MB of backing file exported to a 26 MB CSV -- driver, capture and
   export, all as SYSTEM with no window station. "The modals were the only
   problem" was right. The filtered capture costs **~29 MB/min** against the
   65 MB/min that disqualified unfiltered boot logging: a 10-minute window is
   ~290 MB.
2. **VBoxControl reaches the host from session 0. PROVEN.** The property
   arrived; the host saw it 166 s after issuing the start.
3. **`keyboardputstring` at a Windows 11 sign-in screen. STILL UNTESTED** --
   `-ProveChannel` deliberately types nothing. Layout, the lock-screen curtain
   and awkward characters could each defeat it, and a failure is visible in the
   VM window rather than silent. It is the last unknown in the gated path.

**And the run measured the trigger against itself.** `ONSTART` fired at 146 s
on this boot and at 231 s on 31 Aug: **85 seconds of spread between two boots
of the same machine, with no change in between**. That is the whole argument
for the gate in one number. A boot-start service would have moved the mean and
left the variance, and the variance is what loses a race.

If session 0 turns out to be a wall, the gate still holds. A second local
account puts Procmon in an interactive operator session with a desktop, while
the target user's logon -- and only that logon -- starts the payload. That
costs an account in the baseline and answers the modal problem outright.

### Item 1 — the persisted stage, watched at last, and Sysmon saw almost none of it — 01 Sep

**The boot window ran against a live resident payload and it worked.** Guest
restored to `ce0d08be-installed-onlogon-armed`, contained, booted; the `ONLOGON`
payload started 292 s after boot as PID 1976, and the collector resolved it off
its image name with no launched PID to seed from. Three reads over 105 minutes.

**Its entire Sysmon footprint is two events.**

    ProcessCreate   ...\AppData\Roaming\PlatformRuntime\ce0d08be....exe
    ProcessCreate   schtasks /create /tn "ce0d08be..." /sc ONLOGON
                             /tr "...\PlatformRuntime\ce0d08be....exe"

**The payload re-creates its own persistence every time it runs.** The task is
not merely installed once by the installer stage -- the resident copy re-asserts
it at each logon, so deleting the task removes it until the next boot and no
longer. That is self-healing persistence and it is new information; the 31 Aug
runs saw the installer create the task and could not see this.

No registry writes, no file creates, no DNS, no network, no pipes, no injection.
Machine-wide over the same window: 361 process creates, 171 registry set-values,
46 DNS queries -- **none of it the sample's**, which is the distinction the
`payload_activity` split now makes and the first read did not.

**And the two-event footprint is not what the payload was doing.** The socket
table, which Sysmon's configuration never sees:

    127 sockets owned by PID 1976, every one Bound, no remote endpoint
    first     2026-09-01T15:58:10Z      (88 min after the payload started)
    then      one gap of 2,623 s
    then      17 s, 17, 17, 17, 18, 17, ... to the end of the series
    CPU       1.875 s over 105 minutes

**The beacon interval is 17 seconds**, uniform, with an 18 every twenty-odd
intervals -- an aliasing pattern that puts the true period near 17.5 s. Each
attempt leaves a bound socket that is never closed: **one leaked socket per
beacon**, monotonic, and at that rate the default dynamic port range lasts about
77 hours.

**Sysmon recorded none of it for two compounding reasons**, and both are
properties of the instrument rather than the sample: SwiftOnSecurity's
configuration excludes loopback from Event 3, and a connect that never completes
would produce no Event 3 in any case. **This is the demonstration that an
absence in a Sysmon boot window is not evidence of inactivity** -- the payload
was making an attempt every 17 seconds throughout the window in which the
collector reported it had done nothing since starting.

**What is not proven: the destination.** A bound socket carries no remote
endpoint, so nothing here shows where it was connecting. The static finding of a
hardcoded `127.0.0.1:7372` is *consistent* with this and is not evidenced by it.
Procmon's TCP events or a loopback capture would settle it, and neither has been
run.

**The coverage gap fired as designed.** Boot 14:25:07, first Sysmon event
14:27:58, first event being Sysmon's own service-state change: **171 seconds in
which nothing was recorded**. The payload at 292 s cleared it by two minutes, so
this read stands -- on margin supplied by a slow boot rather than by coverage.
The claim that Sysmon's boot-start driver makes the logon stage free is
therefore weaker than three documents stated it, and the margin is now measured
on every run.

**Two things this hands the next increment.** The gated Procmon capture has a
concrete target -- 17-second connection attempts that no current collector
records -- and a detection idea that needs no traffic at all: a single process
accumulating bound sockets monotonically is visible without seeing one packet.

### Item 1 — the gated capture ran, and the RAT has a webcam and a microphone — 01 Sep

**The persisted stage was captured by a collector that was already recording
when it started.** Not inferred from its installer, not reconstructed from a
boot log: watched. That is the thing this whole increment was for.

    17:31:02   boot
    17:34:03   capture ready, backing file confirmed, host signalled   (181 s)
    17:37:28   ONLOGON payload started, PID 5432                       (+205 s)
    17:39:31   payload's last recorded event
    17:44:03   window closed -- 790 MB pml, 336 MB csv

**The margin is measured rather than hoped for**, because the logon could not
happen until it was allowed to. `AutoAdminLogon` at 0 meant no logon session
existed; the sample's `ONLOGON` task had nothing to trigger on until a human
signed in, three minutes after the capture confirmed itself.

**`ONSTART` has now fired at 146, 181, 231 and 313 seconds after boot on one
machine.** 167 seconds of spread, with nothing changed between runs. No trigger
survives that against a payload up 2 seconds after a logon, and no boot-start
service would have -- it moves the mean and leaves the variance.

**1,341 payload events, against 1,438 from the 31 Aug boot log for the same
stage.** Two unrelated instruments, close agreement: 459 `RegOpenKey`, 418
`RegQueryValue`, 393 `CreateFile`, 60 `Load Image`, 8 `RegSetValue`, 1 process
create.

**Costura.Fody, and it names the capabilities.** The payload unpacks an embedded
dependency set to `%TEMP%\Costura\43C0B7C2D694D39E487F61CFD3964734\`:

    aforge.video.directshow.dll   webcam capture
    naudio.* (eight assemblies)   audio capture, WASAPI and WinMM
    newtonsoft.json.dll           a JSON-framed protocol, most likely the C2's
    stuff.dll                     12 KB, the payload's own, unanalysed

**None of this is in the executable's imports.** Costura carries dependencies as
compressed resources and unpacks them at runtime, so static analysis of the
sample could not have shown it and neither earlier detonation watched the stage
that does it. All 21 files are on `G:\ringforge-artifacts\ce0d08be-costura-01sep`
in a password-protected zip, with SHA-256s.

**Self-healing persistence, confirmed with a command line.** At 17:39:28 the
resident copy ran `schtasks /create /tn "ce0d08be..." /sc ONLOGON` -- re-creating
the task that had just launched it. Deleting that task buys one boot.

**Nine registry writes, every one `Internet Settings\ZoneMap`** -- `ProxyBypass`,
`IntranetName`, `UNCAsIntranet` to 1 and `AutoDetect` to 0, written twice at
17:39:20. That is WinINET proxy resolution initialising, which .NET does on its
first HTTP request, and it points at HTTP rather than only the raw `7372` socket
static analysis found.

### `stuff.dll` is the protocol core, and the magic is `0xDEADBEEF` — 01 Sep

12,288 bytes, .NET Framework 4.7.2, IL-only, recovered from the Costura unpack
directory during the gated capture. **Unobfuscated and built in Debug**, so
`scripts/dotnet_meta.py` read it end to end and no decompiler was needed.

    SHA-256   D8EE0FC96CE8DE2E37BC8FDC051DA7C1852B9A510270E663BA17281DE23F049B
    MVID      cee53f6d-bc5f-4d2c-837a-a6b40a8ca6d5
    PDB path  C:\Users\Cristian\source\repos\Stuff\Stuff\obj\Debug\Stuff.pdb

**The build machine names its developer account.** `Cristian`, project `Stuff`.
That and the MVID are pivotable in a way the sample's own hash is not: both are
stable across every copy of this build.

**The wire format, read from `PacketFrame.Encode`/`Decode`:**

    uint32   magic           0xDEADBEEF   -- "Invalid magic" on mismatch
    int32    payloadLength                -- compressed
    int32    originalSize                 -- uncompressed
    uint8    flagCompressed               -- 0 raw, 1 Deflate
    bytes[]  payload
    uint32   crc32                        -- "CRC mismatch" on failure

Deflate applies only above `MinSizeToCompress` = 256 bytes, at
`CompressionLevel.Fastest`. `Crc32` is a table implementation, not a framework
call.

**This is a network signature derived without any captured traffic**:
`EF BE AD DE`, two little-endian lengths, a flag byte, a trailing CRC-32. The
17-second beacons carry it, and it is testable the moment either instrument can
see loopback.

**The config schema, and one entry changes gap 4's reading:**

    UID  Tag  Password  Website  OpenWebsite  BoxMsg
    UAC  VM   HidProc   HideFile ProcessCritical

**`VM` is an operator setting, not a hardcoded check.** So a sample that reads
no VM artefact has not necessarily had its detection defeated -- it may have
been built with the option off. That is consistent with everything measured
here: 967 registry reads, zero VM artefacts, on a build whose C2 is the
unconfigured default `127.0.0.1:7372`, and with the operator-facing panel text
`"Client ... was a virtual machine!"` recovered earlier. **It does not reopen
gap 4** -- the decision to decline it rested on the surface being rare and
swamped by the OS, which this does not touch -- but it does explain why this
particular sample was silent, which was previously an open thread.

`ProcessCritical` is `RtlSetProcessIsCritical`: killing the process bugchecks
the host. Worth knowing before anyone terminates it by hand.

Full notes beside the artifact:
`G:\ringforge-artifacts\ce0d08be-costura-01sep\stuff-dll-analysis.md`.

### Item 1 — the command channel, driven, and why gap 4 could never have seen the VM check — 02 Sep

**Seven commands sent down one TLS session and answered.** The first time
anything has instructed this sample.

    Ping        Packet Ping, "From client adam"
    Connect     Error, "Unknown packet type: Connect"
    Clientinfo  23 fields
    Task        Error, "Unknown packet type: Task"
    Request     Error, "You are already an admin"      -- a UAC elevation request
    Report      PluginMessage, "Starting the report window..."
    Survival    PluginMessage, "Creating folders..."
    Notify      no answer; session closed; THE PROCESS WAS GONE

**`Clientinfo` reports virtual-machine identifiers to the operator:**
`Bios Manufacturer: innotek GmbH`, `Mainboard Name: Oracle Corporation
VirtualBox`, `GPU: VirtualBox Graphics Adapter (WDDM)`, and a MAC beginning
`080027`, VirtualBox's OUI.

**This resolves a thread open since gap 4 without reopening it.** Two
detonations measured 967 registry reads by this payload with not one VM
artefact among them. Both facts stand: the sample does not look for a VM *in
the registry*, and it does not look *at all* unless a C2 asks -- these are WMI
queries inside a command handler. Every prior run had no C2, so the collection
never ran. The operator-facing `"Client ... was a virtual machine!"` text now
has its client-side source, and it is **reporting rather than an evasion gate**:
nothing observed shows the sample changing behaviour on the strength of it.

Gap 4 was declined because the registry surface is rare in the field and
swamped by the OS. That argument is untouched. What changes is the *explanation
of this sample's silence*, which was previously an open thread.

**The dispatcher is a discovery oracle.** `Connect` and `Task` returned
**"Unknown packet type: <name>"**, so the client distinguishes names it
dispatches from names it does not and says which. The 165 strings recovered
from the heap can therefore be *verified* rather than assumed -- every name
classifies as known, unknown, or acted upon, without understanding any of them.

**`Report` terminates the client** -- not `Notify`, which was the first
attribution and was wrong. The decompiled dispatcher settles it:

    case "Report":
        string asString10 = unpack.GetAsString("Name");
        pm = new ProcessMonitor();
        pm.Start(asString10);        // null -> NullReferenceException

Unhandled, out of `HandlePacket+<Run>d__62.MoveNext()`, exit `0xe0434352`,
matching the logged trace exactly. The exception surfaces on a background
thread about a second later, which is why `Survival` and `Notify` were still
processed before the process died -- and why the command *in flight* looked
like the culprit. `Notify` reads `title` and `content` and builds a balloon
tip.
**That is a free denial of service against this family**, and it is also the
constraint on enumerating the rest: the client does not reconnect after a
session ends, and its `ONLOGON` task only re-launches it at the next logon, so
a sweep gets one session per payload lifetime.

**And two commands did work we caused:** a report window, and `Survival`
answering "Creating folders...". Those folders are this run's doing, not the
sample's, and the artifact README says so.

Artifact: `G:\ringforge-artifacts\ce0d08be-command-channel-02sep\`.

### Item 1 — the family names itself, and 165 commands come out of its strings — 02 Sep

**`.BotKillerRaton`, `Raton_`, and "your raton client message box".** The payload
calls itself Raton, which matches the `Raton_Fcm7JziU` UID seen on the wire and
sits alongside the `Cristian` PDB path in `stuff.dll`. **Attribution against
public reporting has not been attempted** -- this is what the sample says about
itself, which is a different claim.

**Read without writing the file to disk.** Bitdefender quarantined the extracted
copy within seconds, and this bench's policy is a password-protected archive
rather than an AV exclusion. `DotNetImage` already accepts `data=`, so the bytes
went from 7-Zip's stdout into memory. 1,626 user strings, 3,697 identifiers.

**The config, as literals, in config order:** `Free`,
`bbch4f57swBUEpVWfwKEKxJ`, `7372`, `127.0.0.1`, the two MsgBox defaults,
`https://t.me/sillyisafed`, `Started`. Every one matches a field the check-in
reported -- **except the password, which the check-in sent empty while the
string sits in the image.** A password the client holds and does not send is a
plausible authentication step on the *reply* path, which is the next thing the
responder tests.

**A Telegram handle, `https://t.me/sillyisafed`, plus `silly21`**, and the
string *"This client was shared to you from someone"* beside `Version: Free`:
a leaked or cracked builder rather than a purchased one. The handle is the
strongest pivot recovered from this sample.

**Defence evasion nobody had seen it do:**

    powershell.exe -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass
      "Add-MpPreference -ExclusionProcess '<self>'"

It whitelists itself in Defender. The gated capture watched two minutes of a
resident payload and this did not fire in that window. Also a second persistence
path, `...CurrentVersion\Run`, beside the `schtasks` one that was observed.

**Watchlists:** `taskmgr`, `procexp`, `processhacker`, `perfmon`, `procmon`;
`ida*`, `dnspy`, `fiddler`, `charles`, `httpdebug`, `gdb`, `dbgclr`; and
`innotek`, a VirtualBox vendor string. **Whether any of it executes in this
build is not established** -- these are strings, and `get_VM` is an operator
setting.

**What it targets:** the Minecraft ecosystem in depth (`.minecraft`,
`TlauncherProfiles.json`, `accounts.nbt`, Lunar, Feather, Meteor, Impact),
Discord, Roblox, Steam, Epic, Riot, Xbox, Signal, Telegram, Anydesk, Mullvad,
browser cookies with Clone handlers for Chrome, Edge, Brave, Opera and OperaGX,
and a `Clipper` with `isBTC`/`isLTC`/`isSolana`/`isXMR` helpers -- the same
capability class as `0bw`, in a different family.

**165 `Packet` values**, including `HVNC`, `RemoteDesktop`, `Shell`, `Webcam`,
`Microphone`, `Keylogger`, `StartSystemRecording`, `ProcessSpy`, `DDOS`,
`BSOD`, `Melt`, `BotKiller`, `Defender`, and a **real ransom capability**:
decompiled, `Encrypt` sets `ransompass`, runs `Cryptor.Encrypt(pass)` and opens
a `Ransomware` form carrying the operator's note, taking `Password` and
`Content`. **`Jigsaw` is a separate feature** -- a forced game with a score
requirement, named after the ransomware's gimmick but encrypting nothing --
which an earlier entry conflated with it. `Plugin`, `PluginChunk` and
`RunPlugin` mean the surface is a floor rather than a ceiling.

**The distinction that matters here.** All of the above is *strings in an
image*. What this sample has been *observed* doing is far narrower: the
`schtasks` persistence and its re-creation, 967 registry reads with no VM
artefact, a 17.03-second beacon, one TLS check-in, and the Costura unpack. The
list says what the build can be told to do; nothing here shows it being told.

Artifact: `G:\ringforge-artifacts\ce0d08be-payload\` -- the archive, both string
heaps, `commands.txt`, and full notes.

### Item 1 — the C2 protocol, end to end, and the first message it ever sent — 02 Sep

**306 bytes answered everything.** A listener bound to 7372 inside the guest --
the C2 is loopback, so FakeNet structurally cannot reach it -- accepted one
connection and the whole stack fell out:

    TCP        127.0.0.1:7372
    TLS        client-initiated, TLSv1.3, TLS_AES_256_GCM_SHA384
    frame      0xDEADBEEF, lengths, compression flag, payload, CRC-32
    body       [count] then count x [len][key][len][value], UTF-8

**Two documented claims were wrong, and both were ours.**

*"Server speaks first"* is retracted. The client opens with a TLS ClientHello --
`16 03 01 01 9d`, `supported_versions` offering TLS 1.3 down to 1.0, x25519 and
secp256r1, no SNI. The claim came from reading the sample; nothing had ever
accepted its connection, so nobody had watched it.

*`0xDEADBEEF` on the wire* is retracted as a description of the transport. It is
the **inner** protocol, invisible under TLS -- which is why the silent run
recorded five ClientHellos that the frame parser flagged as "Invalid magic".
**That parser reporting instead of raising is what preserved them**; the sample's
own `Decode` throws there, and a parser that copied it would have discarded the
first observation of this protocol for disagreeing with a model built from IL.

**It does not validate the certificate.** The handshake completed against a
self-signed leaf minted minutes earlier for `win11` and `127.0.0.1`, from a CA
the guest has never trusted. No CA was installed; the trust store is unmodified.
**Anything that can bind 7372 is its C2.**

**The frame model is confirmed**, having been IL-derived the day before:
`21 01 00 00` payload 289, `84 01 00 00` original 388, flag 1, Deflate, and
13 + 289 + 4 = 306. The CRC polynomial was an explicit assumption and **standard
IEEE CRC-32 matched first try**.

**The message is `Packet: listinfo`** -- an operator-panel check-in. 14 declared
pairs, 14 decoded, 388 of 388 bytes consumed:

    IP 192.168.56.20   Group Started        Country Unknown
    UID Raton_Fcm7JziU Username adam        Machine WIN11
    Os Windows 11 Pro 64bit                 Executing Administrator
    AV Windows Defender                     Pass (empty)
    Version Free       Clock 21:15:51 01/09/2026
    Payload ce0d08be...exe

**`Version: Free`** says the family sells tiers and this is the unpaid one.
**`UID: Raton_Fcm7JziU`** is a prefix plus eight random characters, generated by
exactly the routine `stuff.dll` carries (`lengthRandom`, `charsRandom`). `Raton`
is Spanish for mouse, and `stuff.dll`'s PDB path names the developer account
`Cristian`: two independent signals of Spanish-language authorship, and a strong
lead for attribution, **which has not been attempted**.

The fields match the config schema recovered from `stuff.dll` a day earlier --
`UID`, `Group`/`Tag`, `Pass` -- so the builder's options and the check-in are
the same set seen from both ends.

**And the beacon stops once it lands.**

    refused                    every 17.03 s   (212 in an hour, stdev 0.014)
    accepted but unanswered    every 35 s
    accepted and delivered     once, then silence for 3.5 minutes

The loop is "retry until the check-in is delivered", not a heartbeat. What it
does after a *reply* is unknown -- nothing has ever answered it, and the panel
would normally send commands. `beacon_frame.py` can now build a frame and
`decode_dictionary` can read one, so a responder is a small step.

Artifact and full notes:
`G:\ringforge-artifacts\ce0d08be-c2-checkin-01sep\`.

### Item 1 — nothing stage 4 executes reaches the dead pages, by any mechanism — 03 Sep

**The declined-branch hope from the previous entry is dead, and the bench route
with it.** Two probes close the last two ways in.

**Direct control flow — `stage4_declined.py`, 4-billion-instruction budget:**

    729 blocks executed, 25 of 67 pages
    0 branches/calls whose untaken side is in a page that never ran

Not one executed branch declines into the dead region. That reproduces `0j`
exactly rather than contradicting it, and it means the plaintext page
`0x03eab000` -- three links of the requester's caller chain, entropy 6.03 -- is
**not** guarded by a condition anyone can find. Nothing branches at it at all.

**Indirect dispatch — `stage4_indirect_targets.py`**, which resolves every
indirect call by reading the register or memory operand at the moment it
executes rather than from a disassembly:

    12 indirect call sites located in executed blocks, 9 of them fired
    93 indirect calls taken, 9 distinct targets
    every target: 0x7703ed00 .. 0x770ec990 -- inside ntdll, outside the payload

**Every computed pointer stage 4 takes leads into ntdll.** Not one targets the
payload image, let alone a dead page. The mechanism `0ai` found the rendezvous
*server* reached by is, on this path, used for nothing but API calls.

## What that establishes

**No path from executed code into the unexecuted two-thirds exists in this run,
by any mechanism** -- not a branch, not a pointer. Whatever stops the harvesting
is upstream of every branch and every pointer stage 4 takes here.

So the entry into the stealer is not reachable from the code stage 4 runs. Three
readings survive that, and the bench cannot separate them:

    the stealer is entered from outside stage 4 -- the loader, or a second
      injection this run never performs
    stage 4 as executed is not the whole payload, and something was meant to
      call into it that does not exist on this path
    the run diverges earlier than any of this, in a way none of the twelve
      measured harness behaviours covers

**This is where the bench runs out of route on `422e30ed`.** Said as a result
rather than as fatigue: four candidate explanations eliminated by measurement
(export tables, `ApiSetMap`, a granted host, an unreached rendezvous), the
direct and indirect routes into the dead region both closed, and no instrument
left that does not need either a guest measurement taken while the gate runs or
a different sample.

## Two small honesty notes

`stage4_declined.py` reports **10** indirect sites and this probe locates
**12**, of which **9** fired. Neither number is obviously the right one -- they
count different things (sites in executed blocks against sites actually taken)
and the gap is one. Not chased, and recorded so nobody reads either as
authoritative.

One site, `call dword ptr [ebp+0x1f]` at `+0x117d9`, resolved to `0x00000000`
once. An unaligned displacement and a null target both suggest this probe
located a site mid-instruction, so it is probably a decode artefact rather than
a real call to zero.

### Item 1 — "dead" is not "packed", and the requester's chain is plaintext — 03 Sep

**This corrects `a5930d9`, committed an hour earlier.** That entry said the
requester's callers sit "in the packed two-thirds", inferred from a page in
which nothing executed. **A page where nothing ran is not the same as a page
that is still encrypted**, and the difference decides whether there is a gate to
find or a decryption to wait for.

## Entropy does not separate live from dead

    live pages   n=25  min 6.24  mean 7.20  max 7.93
    dead pages   n=43  min 6.03  mean 7.55  max 7.96

The distributions **overlap heavily**. Live pages reach 7.93, which a naive
threshold would call packed; dead pages reach down to 6.03, which is below every
live page's minimum. So "the unexecuted two-thirds is still packed" is not
something entropy supports as a blanket statement, and `0j`'s framing is too
strong.

**Five dead pages sit at code-like entropy:**

    0x03ea0000  +0x0c38c  6.10
    0x03ea1000  +0x0d38c  6.25
    0x03eab000  +0x1738c  6.03   <-- the lowest in the whole image
    0x03eaf000  +0x1b38c  6.06
    0x03ebc000  +0x2838c  6.28

## And the requester's call chain runs straight through one of them

Cross-referencing the backward walk from `a5930d9`:

    +0x17e17  0x03eaba8b  page 0x03eab000  level 6 caller   CODE-LIKE DEAD PAGE
    +0x17e8e  0x03eabb02  page 0x03eab000  level 6 caller   CODE-LIKE DEAD PAGE
    +0x17f91  0x03eabc05  page 0x03eab000  level 5 caller   CODE-LIKE DEAD PAGE

**Three links of the requester's caller chain are in `0x03eab000`, the
lowest-entropy page in the image at 6.03** -- below the minimum of every page
that actually executed.

That is plaintext code which never ran. **So the requester is not unreachable
because it is encrypted; it is decrypted and simply not entered.** Which puts a
declined branch back on the table as something findable without decrypting
anything at all.

## The instrument that failed, and why it failed

The experiment was designed to map FLOSS's stealer strings onto the page split.
It found **nothing** -- no 4-byte chunk of any of the eleven strings anywhere in
the image -- and the artifact README says why: FLOSS recovered them with its
**decoded** pass, which emulates decoder functions and captures their *output*.
The plaintext never exists statically, so searching for it tested nothing.

The script says exactly that rather than reading zero hits as "they must be
packed", which is the reading that would have confirmed `0j` by accident.

## What to do next, and it is cheap

`stage4_declined.py` already finds branches whose taken side ran and whose
untaken side never did. **Restricted to these five pages**, it is looking for a
gate in decrypted code rather than in a wall of ciphertext -- which is a search
that can actually succeed.

Caveat kept in view: 6.6 is a judgement, and the two distributions overlap. The
case for `0x03eab000` is strong because it is below every live page, not because
it clears an arbitrary line.

### Item 1 — the rendezvous is unpacked, its caller is not — 02 Sep

**"What calls the requester" is not a separate thread from "what unpacks stage
4". It is the same question, and that is worth knowing before someone spends a
day on it as though it were a way around.**

`scripts/stage4_requester.py` walks backwards from the requester's two call
sites to the nearest code that actually executed. The split it found is the
finding:

    +0x1654c  requester call site 1     never executed, DEAD PAGE
    +0x16900  requester call site 2     never executed, DEAD PAGE
    +0x03e70  requester, first half     never executed, live page
    +0x03ee0  requester, second half    never executed, live page
    +0x03f40  server, first half        never executed, live page
    +0x04090  server, second half       never executed, live page

**The protocol's implementation sits in unpacked, executing pages. The code that
invokes it sits in the packed two-thirds.** Stage 4 is carrying working
rendezvous machinery that nothing on this path can reach, because the caller has
not been decrypted.

**Six levels back, not one executed caller.** From site 1:

    +0x1654c <- func +0x163b0 <- +0x26be2 <- +0x2c475 <- +0x2ddc6
             <- +0x2ddb0 <- +0x17f91 <- three callers of +0x17e17 / +0x17e8e / +0x1840f

Every link never executed. This is **not a declined branch near the surface** --
there is no point where live code evaluated a condition and chose not to enter.
The whole subtree is dark.

**And no indirect route either.** Zero literal dword references to the requester
or to either call site anywhere in the image, so nothing dispatches to them
through a computed pointer. That matters because it is exactly how the *server*
side is reached (`0ai`: called from nowhere, no direct call, no jmp, not present
as a literal), and the asymmetry is real rather than an artefact of the search.

## Method, and why not a disassembly sweep

Direct edges come from an **encoding search**: a `call rel32` at `A` targeting
`T` is `E8` followed by `T - (A+5)`, so testing every offset for that exact
encoding finds every such call without disassembling anything. A linear capstone
pass silently drops every site after a desynchronisation -- measured, not feared:
it is what made `hash_call_sites.py` report 45 sites where there were 65.

The trade is stated in the script: an `E8` inside data whose following dword
happens to encode a live target is a false edge. A false edge can only *add* a
candidate path, never hide the real one, which is the direction that matters
when the result is "no path exists". One such artefact is visible in the output
-- `call at +0x2ddb0 -> +0x2ddb5`, a call to the next instruction, which is
either the get-EIP idiom or exactly the false positive the docstring predicts.

## A correction to `0ai`

`0ai` recorded *"stage 4 ran the server side of both and never the requester
side"*, and that was measured before `CreateProcessInternalW` validated its
path. **Neither side runs now** -- the server entries are as unexecuted as the
requester's -- which is consistent with `e686848` finding the polls unreached.
The server functions being in *live* pages is why they were reachable then.

## Where this leaves THE QUESTION

Three candidate explanations for stage 4's silence are now eliminated by
measurement rather than argument:

    export tables / ApiSetMap    0c, 0d -- bit-identical run, never read
    a granted host               0af, 0ah and c9f3918 -- it returns anyway
    an unreached rendezvous      this -- the caller is packed, not declined

What remains is the original question with nothing standing in front of it:
**what would decrypt the other 42 pages?** Nothing in the executed stub
decrypts, allocates a payload region, or transfers control into them (`0k`), and
the body is not decrypted in place under any run tried -- 4 pages written
faithfully, 5 with hosts served.

### Item 1 — obtaining a host is not what unpacks stage 4 — 02 Sep

**The candidate answer from earlier today is wrong, and the record already had
the disproof.**

The reading was: stage 4 never unpacks because it never obtains a host -- every
path it builds is malformed, every open fails, no create is attempted.
`stage4_with_hosts.py --serve` answers the twelve candidates with real bytes and
measures what changes:

    mode        creates attempted   creates GRANTED   pages executed
    faithful                    0                 0   25 of 67
    --serve                    12                 0   25 of 67

**Serving the files moved creates from 0 to 12**, which is experiment B's
mechanism confirmed a third way: the read gates the create. **And it changed
nothing about the unpacking**, because all twelve creates *failed* -- the path
is still malformed, so the payload had no more of a host than before.

**So this run does not test the hypothesis**, and saying otherwise was the first
thing this probe printed. Its original conclusion read *"'No host' is NOT what
stops it"* off twelve failed creates, which is the fourth summary line on this
chain written for the expected case. It now discriminates on a **granted**
create rather than an attempted one.

## The hypothesis was already tested, in `0af` and `0ah`

That world has been measured. With creates granted and the target's PEB
readable, stage 4:

    made ONE create, not eleven
    read ImageBaseAddress once, four bytes at PebBaseAddress + 8
    slept twelve times
    returned -- and `0ah` counted the tail: NO APIs at all after the last sleep

**A granted host did not unpack it.** `0ah` had the right words for it already:
*"a hollowing routine that reads a target's base and then neither unmaps nor
writes is not being blocked; it is doing something else."*

So the answer to *what would make stage 4 unpack itself* is **not "give it a
host"**. One candidate explanation is eliminated and THE QUESTION stands.

## What survives as the lead

`0ai` mapped a two-party rendezvous inside the payload, and stage 4 runs the
**server** side of both halves:

    requester  +0x03e70, +0x03ee0   called directly from +0x1654c and +0x16900
    server     +0x03f40, +0x04090   called from nowhere -- no direct call, no
                                    jmp, not present as a literal dword; it is
                                    dispatched through a computed pointer

All twelve sleeps come from the two server sites; the requester's own sleep
sites never fire. **Stage 4 is waiting to be asked to inject, and nothing on
this path asks.** `e686848` then found that once the create was faithful the
server's polls are not even reached.

That is the coherent shape of the silence: not a gate declining the stealer, not
a missing host, but **one half of a protocol whose other half never runs**. The
next question is what calls the requester at `+0x1654c` / `+0x16900`, and it is
a static question this bench can ask.

## One number to correct in passing

The baseline is **25 of 67 pages**, not the 23 `0j` recorded. Small, and worth
saying rather than letting the next reader treat 23 as canonical -- the harness
has changed several times since. Writes into the payload region: 4 pages
faithful, 5 served, so nothing decrypts its body in place under either.

### Item 2 — the create counts re-derived: they were never the sample's — 02 Sep

**`0ad` through `0as` carried five different create counts and every one of them
was a property of the harness generation that produced it.** Laid out in order,
because the sequence is the finding:

    creates  harness state                                   why that number
    -------  ---------------------------------------------  ------------------
       9     0ad, first probe                                truncated run
      11     0ad, complete walk                              the walk retried
                                                             every candidate
                                                             because our failing
                                                             PEB read made each
                                                             one look unusable
       1     0af, NtReadVirtualMemory + per-process images   retry cause removed;
                                                             it accepted the
                                                             first host
      11     0at, CreateProcessInternalW validates the path  creates fail, so the
                                                             retry loop resumes
       0     bdbca38, backing resolves the path              opens fail, so it
                                                             declines each
                                                             candidate before any
                                                             create is attempted

One sample, one checkpoint, five answers. **The number was measuring us.**

## The current census, measured

`stage4_asks.py` under the fixed harness, against `0ae`'s table:

    call                             0ae    now    change
    -------------------------------  -----  -----  --------------------------
    NtCreateFile                        13     13  unchanged
    NtQueryInformationFile              13     13  unchanged
    NtReadFile                          12     12  unchanged
    NtClose                             13     13  unchanged
    RtlDosPathNameToNtPathName_U        13     13  unchanged
    RtlGetProcessHeaps                   1      1  unchanged
    RtlAllocateHeap                     24     13  no per-process allocation
    RtlFreeHeap                         36     14  the same
    CreateProcessInternalW              11      0  GONE
    NtQueryInformationProcess           11      0  GONE

**The loop lost its second half and kept its first, exactly.** `0ae` mapped it
as: build path -> `NtCreateFile` -> `NtQueryInformationFile` -> **`NtReadFile`**
-> `NtClose` -> `CreateProcessInternalW` suspended -> `NtQueryInformationProcess`
class 0 -> next candidate. It now stops after `NtClose`.

Twelve reads for twelve candidates is the same fact `stage4_write_exe.py`
established by intervention, arriving independently through the call census: it
reads each one before deciding.

## Section by section

**`0ad` — the list survives, the counts do not.** The twelve names come from the
*opens*, which still happen, so the host-candidate list is intact and remains the
IOC it was. Its counts (nine, then eleven, then "expect twelve") are all zero.
Its mechanism sentence -- *"the walk opens each candidate's file before creating
it, and skips on a failed open"* -- is **confirmed**, and is now the whole story
rather than a footnote about one name.

**But `0ad`'s closing expectation is wrong and should not be inherited.** *"Expect
twelve on a machine that carries `write.exe`"* assumes file presence decides. It
does not: the doubled path fails every open on any machine, whatever it carries.
Expect **zero**, everywhere.

**`0ae` — "it does not inject" stands, and stands harder.** No
`NtCreateSection`, no `NtMapViewOfSection`, no `NtWriteVirtualMemory`, no
`NtOpenProcess`, no thread APIs -- and now no `CreateProcessInternalW` either.
The `CREATE_SUSPENDED | DETACHED_PROCESS | CREATE_NO_WINDOW` flags and the
`ProcessBasicInformation` class-0 asks are **no longer observable in a faithful
run**. They were only ever visible because the harness answered opens it should
have refused. They remain valid as a *counterfactual* -- what the sample does
when handed a readable candidate -- and `stage4_write_exe.py --serve` reproduces
it deliberately, which is the honest way to keep them.

**`0af` — doubly confirmed, and its own number joins the list.** "The eleven-host
walk was our artifact" was right about the mechanism and its replacement figure,
one create, is another harness-generation number rather than a property of the
sample.

**`0ai`/`0aj` — untouched.** Already superseded by `e686848`: once the create was
faithful the rendezvous polls stopped being reached at all, and they are no more
reachable now.

**`0aq`/`0ar`/`0as` — unaffected.** They are about the *strings* the builder
produces, measured against the real API by `real_createprocess_paths.py`, and
none of them counts a create. `0as`'s "the buffer reaches
`CreateProcessInternalW` exactly as built" is unobservable in a faithful run but
was measured when it was written and holds as a counterfactual.

## What is left of the host walk

    the twelve names            IOC, intact
    the loop's file half        intact, twelve opens and twelve reads
    reads before it decides     confirmed twice, independently
    the loop's process half     unreachable on any machine
    creates                     zero, everywhere

### Item 2 — `backing` resolves the path now, and the walk creates nothing — 02 Sep

**The prediction was recorded first and every part of it held.**

    predicted                       measured
    creates drop from 11 to 0       0 creates
    file opens stay at 12           12 candidate opens
    the polls stay unreached        unchanged
    stage 4 still returns           same terminal EIP, 0x7700a007

`Emulator.backing` took the last path component and looked it up in `SysWOW64`
then `System32`. It now calls `winenv.resolve_dos_path` -- the same resolver the
creation side uses, measured against the real API by `fbdf40b` -- so both halves
of an open-then-create agree about what exists. Refusals go into
`emu.refused_opens` rather than vanishing as an uncounted `b""`.

**The whole walk now reads as a real machine would answer it:**

    12 candidate opens, all \??\C:C:\Windows\System32\<name>, all refused
    14 of 15 opens resolved to nothing
    0 creates
    \??\C:\Windows\System32\ntdll.dll still resolves  <-- load-bearing, intact

That last row is the one that had to hold: stage 3 reads a pristine `ntdll` off
disk to recover clean syscall stubs, and answering it with end-of-file would
make the run a study of the harness.

**So stage 4's host walk produces no process at all**, which is now measured
rather than reasoned. It is the cleanest account of stage 4's silence the chain
has: not a gate, not a missing export, not an unresolvable forwarder -- it never
obtains a host, because every name it builds is malformed.

## Two guards that reported the correct result as a fault

Fixing the harness made the census fail in two places, both the same shape this
chain keeps hitting -- a check written for the expected case.

**The RUN CHECK called zero creates VOID.** It was written when the harness
answered every open by leaf, so a walk that ran always produced creates and
their absence could only mean truncation. Zero creates is now the faithful
outcome. It discriminates on the walk's own opens: no creates *and* no candidate
opens is a truncated run, no creates *with* twelve opens is a result.

**The construction summary called it "contradicts `0as`".** `0as` saw doubled
creates because the harness then answered opens by leaf; it no longer does, so
zero doubled creates is consistent with `0as` rather than a contradiction of it.

Six tests pin `backing`, including that a well-formed path still gets its bytes
and that a refusal is counted rather than silent. Suite 1,377 -> 1,383.

## What this qualifies

**Every stage-4 finding that counted creates.** `0ad` through `0as` were made
while the harness granted eleven creates a real machine would refuse. The
conclusions about *path construction* stand -- they were about the strings, and
`real_createprocess_paths.py` measured those against the real API -- but any
count of creates, hosts or targets in those sections is harness-shaped and
should be re-derived before it is built on.

### Item 2 — `write.exe` is skipped because this bench has no WordPad — 02 Sep

**The anomaly is ours, and finding that out is worth more than the anomaly.**

`fbdf40b` left this open and ruled out the obvious cause: the open path is
`C:C:\Windows\System32\write.exe`, which names nothing on any machine, so file
presence could not be what sets it apart. **Right about a real machine, wrong
about this harness.** `Emulator.backing` resolves by **leaf name** against the
host's `SysWOW64` and then `System32`, ignoring the doubled prefix entirely, so
inside the emulator every candidate is answered with the bench's real bytes.

Measured on this host:

    eleven candidates    present in SysWOW64, 15 KB - 452 KB, all x86
    write.exe            ABSENT from both directories

WordPad was removed from Windows 11, so `write.exe` is the one leaf `backing`
cannot answer and it returns `b""`.

**Proven by intervention, not by mechanism.** `scripts/stage4_write_exe.py
--serve` answers `write.exe` with `label.exe`'s 15,872 bytes:

    baseline   11 creates, write.exe skipped
    --serve    12 creates, including 'C:C:\Windows\System32\write.exe'

## What that establishes about the sample, and what about us

**About the sample, newly measured:** stage 4 **vets each candidate by reading
its file and declines an empty one**. It does not blindly create. That is real
behaviour and nothing in the record had it.

**About us, and it is the larger half:** `backing` answers opens that a real
machine refuses. On a real machine `\??\C:C:\Windows\System32\<name>` fails for
**all twelve** -- the same defect `real_createprocess_paths.py` measured against
`CreateProcessW`. So a faithful run would hand stage 4 nothing for every
candidate, and a payload that declines an empty file would then create
**nothing at all**.

**The census's eleven creates are therefore partly harness-shaped.** They are
the same class of artifact as the eleven-host walk of `0af`: an invented answer
that reads convincingly as the sample's behaviour. Every stage-4 finding that
counted creates is qualified by it.

**And it strengthens `0aq` reading 1 rather than weakening it.** The host walk
does not merely produce unusable names -- on a machine that answers opens
honestly it produces **no process at all**, which is a cleaner explanation of
stage 4's silence than anything else on the table.

## The fix, and the prediction to record before making it

`backing` should resolve the path it is given rather than the leaf it can
extract. `winenv.resolve_dos_path` already exists, already models WOW64
redirection, and `fbdf40b` measured it against the real API on every input
tried, so the instrument is in hand.

**Pre-registered, because a run that confirms an expectation is worth less when
the expectation is written afterwards:**

    creates drop from 11 to 0
    file opens stay at 12 -- the walk still tries, it is the answers that change
    the rendezvous polls stay unreached, as in e686848
    nothing about stage 4's decision to return changes, because it never had a
      host in the first place

If creates do **not** drop to zero, then something answers those opens that this
reading has not accounted for, and the fidelity model is wrong somewhere else.

### Item 2 — the doubled path is not the gate's doing — 02 Sep

**Hypothesis A, eliminated by measurement.** Stage 4 builds its strings off
`[esi+0x6d8]` (`0k`), and `[ctx+0x6d8]` is the cookie the Sandboxie gate poisons
with `0x32dfd514` (`0ax`, `0bd`). If the builder took the path from a poisoned
cookie, the `C:C:\` doubling would be a *symptom* of the gate and the two open
threads on this chain would be one thread. They are not.

`scripts/stage4_path_sources.py`, at the builder's call boundary:

    cookie at build time   0x03e93c74   the payload base -- a clean
                                        self-address, NOT the poison
    path built             'C:C:\Windows\System32\'          <-- doubled

**The gate did not fire on this path and the path is doubled anyway.** That is
the whole disproof: it needs no argument about what the routine reads.

**And `0aq` had already excluded it, in a table nobody read that way.** Both
halves of the output follow the *input*: feeding `D:\Foo\Bar\ntdll.dll` returns
`D:D:\Foo\Bar\` with the cookie untouched. Neither half can be coming from a
value that did not change.

## The trap this probe walked into first, and it is the seventh

The obvious test is "does the builder read the cookie?", and the answer is
**yes -- 15 times**, from `0x3e95314`, `0x3ebf67d` and `0x3ebf6a4`. On that
basis the first version of this probe printed *"the doubled path may be
downstream of the gate"*.

It is worthless as evidence. The builder's call tree makes **3,038,245 reads
across 171,816 distinct addresses**; a value can be read without reaching the
output, and 15 reads in three million is not a signal. **A read is not a
contribution.**

That is the same shape as the `0aa` RUN CHECK, `stage3_tail`'s "no writes" and
`stage4_gate`'s "six seconds are not a stall" -- a summary written for the
expected case. The probe now discriminates on the cookie's **value** against the
path's **shape**, which is a fact about this run rather than a fact about the
hypothesis.

**The direct test is unavailable, which is worth recording so it is not
retried.** `--cookie` overwrites `[ctx+0x6d8]` at the call to see whether the
output changes -- the method `0aq` used on the input. It does not work here: the
cookie is a live pointer, and writing any other value derails the run before the
builder returns, so no output exists to compare. The flag is kept and says so.

## What that leaves

**Reading 1 of `0aq` stands, now with nothing beside it.** The path builder's
rule -- the input's first segment, then the input's own directory -- can only
produce a well-formed path when `FullDllName` has no volume, and every real
WOW64 loader entry carries one. `real_createprocess_paths.py` measured the
consequence on the real API: `ERROR_INVALID_NAME`, all twelve.

So the honest reading of stage 4's silence is that **this build's host walk
cannot succeed on any machine**: it never obtains a host, so it never proceeds,
so it never unpacks. That is consistent with the gate result too -- once
`CreateProcessInternalW` was made faithful the rendezvous polls stopped being
reached at all (120,090,809 blocks, zero checks, `--force-all` byte-identical).

It is not yet proof. The one anomaly left in an otherwise uniform walk is the
place to press: **`write.exe` alone is opened and not created** (`fbdf40b`), and
a single exception to a rule is usually where the rule is written down.

### Item 1 — `deferred_stage` against a live run — 02 Sep

**Built in the morning with 14 tests, met real data in the evening, and had a
false negative in it.** The run:

    verdict            105 · High · Likely Malicious
    network_isolation  ok
    observation        146 s, ended_because post_exit_observation_complete
    exit_code          0, installer mode
    run                ce0d08be516376f5decc3bf6_20260902_224500_96f6ee01

**The card renders.** `deferred_stage.present: true`, `observed: false`, one
entry, and the HTML carries *Deferred Stage — Installed, Not Observed* with the
note, the entry naming `%AppData%\PlatformRuntime\ce0d08be....exe`, and the
six-step procedure down to `vm_gated_logon.ps1 -ProveChannel`. A correct verdict
about the installer, and a report that says the resident stage was never
watched. That is the argument the module was written on, now demonstrated
rather than asserted.

## The bug, and why a run found what fixtures could not

`diff_tasks` writes its entries under **`new_tasks`**. `deferred_stage` looked
for `added_tasks`, `suspicious_added_tasks`, `added`, `suspicious_tasks` -- key
names assumed when it was written, with `added_tasks` used in its own tests. On
real data **the scheduled-task branch matched nothing.**

It rendered anyway. **Autoruns independently enumerates Task Scheduler**, so the
autorun branch caught the same task and produced the weaker record: `kind:
autorun`, `location: Task Scheduler`, no trigger named.

**A false negative concealed by a second collector is exactly the failure this
module exists to prevent, occurring inside the module.** On a sample whose
persistence Autoruns does not enumerate, or a run with autoruns disabled, it
would have reported `present: false` -- clean, and wrong, on the one question it
was built to answer.

Two fixes:

    DEFERRED_TASK_KEYS      gains new_tasks and modified_tasks, and EVERY key
                            is scanned rather than stopping at the first that
                            yields. Stopping early is how new_tasks went unread
                            while added_tasks sat in the tests
    _merge_duplicate_stages one persistence seen by two collectors is one
                            deferred stage. Keyed on the image path, keeping
                            the scheduled-task record because it names the
                            trigger. A count that overstates the gap is as
                            wrong as one that hides it

Re-run against this capture's own `task_diffs.json` and `autoruns_diff.json`:
one entry, `kind: scheduled_task`, `triggers: ["logon_trigger"]`. Seven
regression tests pin the live shape in
`TheShapeTheOrchestratorActuallyWrites`. Suite 1,370 -> 1,377.

## Two structural traps the preflight caught

**The guest's YARA rules are frozen at its baseline.** `tools/yara/rules/` is
gitignored, so nothing a `git` operation does to the guest touches them;
`ringforge_raton.yar`, written that morning, was absent -- the rule for the
exact sample being detonated. The strip said `Mem YARA: ready -- 1 local
rule(s) MISSING` and that is the only reason it was noticed. Without it the
memory-YARA category returns empty, which reads as "nothing matched" rather
than "nothing was loaded".

**Post-exit longer than the timeout truncates the window silently.** Timeout 60
against post-exit 120 would have stopped at 60 s. The GUI warns; the timeout
went to 180 and the run ended on `post_exit_observation_complete`.

## Staging a contained guest, which is worth reusing

The guest has no network path out, so it cannot `git pull` -- and the workflow
already notes a pull does not survive a revert. What worked cleanly: a **git
bundle over the shared folder**.

    host   git bundle create <share>\ringforge.bundle main
    guest  git fetch <share>\ringforge.bundle main
           git reset --hard FETCH_HEAD

Complete history, one file, and the commit hash is verifiable at both ends --
better than copying directories and hoping the set was right.

**And a detail that cost twenty minutes:** the archived sample carries
**Hidden+System** attributes, which 7-Zip preserves. It was in `samples\` the
whole time, invisible to the file picker and to `Get-ChildItem` without
`-Force`. The search went to Defender first, which had nothing to do with it --
real-time off, tamper off, no detections. `7z l` showed `..HS.` in the Attr
column and settled it.

Artifact: `G:\ringforge-artifacts\ce0d08be-deferredstage-02sep\`.

### Item 1 — `sillyisafed` is the author's channel, and the build rule was mostly defaults — 02 Sep

**The last open thread on this sample, closed, and it took a rule with it.**
The question was whether `https://t.me/sillyisafed` belonged to this operator
or to the author. It is the author's, on three independent grounds.

**1. It is hardcoded in the client, not read from config.**

    case "Telegram":
        val40.SetString("Message", "(From " + Environment.UserName +
                        "): Sending messages to sillyisafed...");
        Client.Send(val40.Pacc());
        TdataFinder.CheckAndSend();

A builder patches config fields. It does not patch status messages, and this
one names the handle in the middle of a sentence.

**2. The channel is named `Silly`** -- the author's alias everywhere else:
`Silly <SillyKuadro@gmail.com>` on the commits, `S-illy` on Codeberg,
`DUMBASSsilly` in the README.

**3. It is a broadcast channel with 356 subscribers advertising a shop** at
`raton.fun`. That is a vendor's channel, not a customer's contact.

## It is not a backdoor, and that was worth checking

The obvious hypothesis for a hardcoded handle in a stealer path is the Cobian
shape: the author collecting from their own customers' victims. **It is wrong
here.** `TdataFinder` finds `Telegram Desktop\tdata` (Windows, Linux and macOS
paths), zips it, and sends

    Packet   tdata
    Path     <the zip>
    UID      Raton_...

down the **ordinary C2 socket**, to whoever the operator is. The status string
is flavour. The victim's Telegram session goes to the customer, not the author.

## What the channel says about the model

`raton.fun/shop` is a placeholder -- *"Wait for our rats..."* -- so the
storefront is announced rather than live. But a vendor channel with a shop link
supports ThreatMon's *MaaS* reading over the Codeberg README's *"free as
always"*, and it gives the check-in's **`Version: Free`** an obvious meaning: a
tier. Also corrected: the README calls `t.me/RatonTool` a channel; it is a user
contact card.

The published v1.9.0 source contains **no** `Telegram` case, no `tdata`, and no
`silly` string anywhere in its dispatcher -- one more measurement of the gap
between it and this build.

## The consequence: a rule that meant something other than it said

If the handle is the author's, then this sample's `Website` config field
carrying it is **the builder's default**, exactly like `silly21`. That is the
third string to leave `RingForge_Raton_Build_ce0d08be` for that reason in one
day:

    silly21           an unpatched config placeholder
    5CDF2C82-...      the IID of IAudioEndpointVolume
    t.me/sillyisafed  the author's channel, shipped as a default

What remained was `$box`, and it is placeholder prose too -- the image carries
*"Hello, i'm the description of your raton client message box"*. Nobody writes
that for a victim on purpose.

**So the rule never identified an operator.** It identified a build whose
operator changed nothing. Renamed **`RingForge_Raton_Build_ce0d08be` ->
`RingForge_Raton_Default_Config`**, with `$boxtitle` added, honest meta, and a
header that says a hit must not be used to link campaigns. `$pass` stays as the
only string that might be the operator's, labelled as unresolved: a builder
generating a random password per build would produce exactly it.

Benign rate re-measured after the change: **0 of 13,174 PE files**. Both rules
still fire on the sample -- family 11 strings, defaults 4.

**The pattern is the finding.** Every string in that rule that looked like an
operator's fingerprint was the vendor's, and each was caught the same way: by
reading what produced it instead of where it sat.

### Item 2 — the sweep completed: 30 of 30, and `Report` with a `Name` is safe — 02 Sep

**The corrected sweep ran end to end.** 30 sent, 24 answered, the session
survived every one of them. `Raton_R4qRZ1k3`, the third distinct per-run UID.

## The question this was built for is answered

`Report` was released with `--allow Report`, sent last, and **did not crash the
client**:

    PluginMessage  "Starting the report window..."
    Alert          "(Report window from adam): detected explorer"

It starts a process monitor against the named process and alerts when that
process is seen. The 02 Sep crash was a bare packet handing
`ProcessMonitor.Start` a null, and nothing more. **`Report` comes out of the
withheld set** -- it is not destructive, it was dangerous only in the one shape
that is now impossible to send by accident.

**The encoding fix proved out on the same command that broke.**
`Volume=int:50` was parsed, `SetVolume` ran, nothing replied -- that case has
no reply path -- and the sweep carried on for twelve more commands. Four raw
bytes is the whole difference between this run and the last.

## What answered, and what it means

**`StartShell` then `Shell` is an interactive shell.** Three frames then two:

    Success  "Shell session started"
    Shell    Output "Microsoft Windows [Version 10.0.26200.8875]"
    Shell    Output "(c) Microsoft Corporation. All rights reserved."
    Shell    Output "C:\Windows\System32>ver"
    Shell    Output "Microsoft Windows [Version 10.0.26200.8875]"

The precondition read out of `CmdShell`'s first two instructions, confirmed on
the wire. `CommandPrompt` is a different path and still answers nothing.

**`Compiler` compiles *and executes*.** `Type=cs, Code=class R { }` returned

    Compilation Error: Line 0: Program 'c:\Users\adam\AppData\Local\Temp\
    CompiledCSBmeqzgH7DHOJ7i0L4yZ5550Z1Vhl9U.exe' does not contain a static
    'Main' method suitable for an entry point

It wrote an executable and tried to run it. That is arbitrary code execution
from source text, not merely compilation, and it leaves a binary in `%Temp%`.

**A third precondition class.** `ChatMessage` answered
`Error: "The chat is closed, nice try..."` -- it needs `Chat` opened first.
After the sub-dispatchers and the shell, that is three separate reasons a
command answers nothing that have nothing to do with the command being broken.

**`PlayAudio` wants an MP3**, and its ByteArray path works: `Success "Playing
audio"` then `Error "Invalid MP3 file - no MP3 Frames Detected"`. The bytes
arrived as bytes.

**`StartProxy` really does open SOCKS5** -- *"SOCKS5 proxy started on port
18080"*, a live proxy inside the guest. `ClosePort` answered *"Port 65533
closed"*, `Website` *"URL Opened"*, `Draw` and `Clipboard` and `CustomGDI` all
acknowledged.

**Six answered nothing:** `CommandPrompt`, `Notepad`, `Notify`, `Volume`,
`Webcam`, `Clipper`. Four of those have no reply path in their case at all, so
silence is the correct result rather than a finding.

## The ordering earned itself

`CustomGDI` painted the desktop into an unusable cascade and kept painting.
Because the sweep was complete when it fired, **there was no in-band stop**:
the client does not accept commands outside a session and does not reconnect
after one ends. The payload had to be killed, which also took down the SOCKS5
proxy.

It was placed second-to-last for exactly that reason, and `Report` -- the one
command the run existed to measure -- was placed after it and still answered.
Had the two been the other way round the run would have cost a logon and
answered nothing.

## What this leaves

Nothing on the `ce0d08be...` command channel. The 32 field-taking commands
have been sent properly formed, the withheld set is down to the genuinely
destructive, and every silence is explained or is a handler with no reply path.

The guest carries a compiled executable in `%Temp%`, a report window, a drawing
window, an Edge window and the GDI overlay, so it is a revert rather than a
reuse.

Artifact: `\\VBOXSVR\ringforge\gated-run\beacon-fields-2` -- **not yet copied to
the artifact drive**, see the handoff.

### Item 2 — the field sweep ran: six sub-dispatchers answered, and an integer ended it — 02 Sep

**18 of 29 sent, 13 answered, and the session ended at the first integer
field.** One TLS session, `Raton_2y0gdlJF`, 19:06 UTC.

## Item 3 is confirmed, not inferred

Every one of the six answered when given the field its handler reads:

    ProcessSpy       Command=List      28 KB, 174,627 chars of process list,
                                       and a CurrentRaton field naming itself
    Programs         Command=List      16 KB, 23,785 chars
    Services         Command=List      5 KB, 18,438 chars
    RegistryRequest  Action=GetRoots   Packet: RegistryResponse, Type Roots
    RegistryRequest  Action=GetSubKeys Type SubKeys, for HKCU\Software
    DeviceRequest    Action=GetDevices Packet: DeviceResponse, 4,845 chars
    Preview          (no fields)       73 KB: Image, Uptime, Window, Time,
                                       Architecture, Battery, Camera, Microphone

**`Preview` answered**, which settles the last of it: its 02 Sep silence was
the artefact of being last in a sweep running a frame behind, exactly as
predicted. Note what it returns beyond the screenshot -- `Window =
"Administrator: Windows PowerShell"`, the operator's own foreground window
title.

**`Hosts` returned the hosts file**, so `123ratonpro` is confirmed on the wire
rather than only in the IL.

**Two commands rename their reply.** `RegistryRequest` is answered by
`RegistryResponse` and `DeviceRequest` by `DeviceResponse`. `read_beacon_run`
now treats `XRequest` -> `XResponse` as correct; flagging a correct reply is
how a reader learns to ignore the flag.

**`FileSearch` answers with two frames** -- an ack and then `Progress`. The
second command of that shape after `GetClipboard`, and the reason the drain fix
was worth making.

## The integer encoding, learned the expensive way

`Volume` ended the session. The guest's event log names it exactly:

    System.ArgumentException
       at System.BitConverter.ToInt32(Byte[], Int32)
       at Stuff.Unpack.GetAsInteger(System.String)
       at HandlePacket+<Run>d__62.MoveNext()

**`GetAsInteger` is `BitConverter.ToInt32` over the value's raw bytes.** An
Integer field is four little-endian bytes, not decimal text. `Volume=50` went
out as the two characters "50" and `ToInt32` threw on a two-byte array.

The client had already said so in the other direction and nobody read it:
`FileSearch` answers with `Progress = "\x00\x00\x00\x00"`.

**A missing integer key is safe; a present one of the wrong length is fatal.**
`HandleProcessManager.Run` reads `ProcessId` unconditionally and answered fine
without it. So the dangerous value is not the absent one, it is the plausible
one -- which is the worst possible shape for a field to have.

**The type was on disk the whole time.** `command_table.tsv` has carried
`Volume:Integer`, `Port:Integer`, `Audio:ByteArray` since the day it was
parsed, in column two, and the generator dropped the type and kept the name.
`load_table` now keeps it and `check` enforces it: an Integer field must be
written `int:50` and a ByteArray `b64:...`, or the generator refuses to emit
the file. `parse_command_lines` encodes those tags, `encode_dictionary` takes
bytes beside text, and `str:` escapes a literal that would read as a tag.

## A misattribution of mine, and how it happened

Before the event log came back this file was told the cause was `SetVolume`
throwing on a missing audio endpoint -- it calls
`Marshal::ThrowExceptionForHR` on `GetDefaultAudioEndpoint`, unguarded, which
is a real hazard and was not this one. The guest has an audio device
(`High Definition Audio Device, OK`) and the throw happened one call earlier,
in `GetAsInteger`, before `SetVolume` ran at all.

The method was right and stopped one level short: the case reads
`GetAsInteger("Volume")` *and then* calls `SetVolume`, and only the second was
read. **This is the fifth instance of the same shape in two days** -- the first
plausible cause on the path is not the cause -- and the only reason it was
caught within the hour is that the event log was asked for before the fix was
written.

`Volume` is not destructive and is not withheld. It is safe with four bytes.

## Two more silences, both preconditions

    Shell           CmdShell returns immediately when there is no live shell
    CommandPrompt   same path
    Notepad         no reply on the success path at all
    Notify          same

`StartShell` now precedes `Shell` in the sweep. `Notepad` and `Notify` send
nothing by design, so their silence is the correct result and not a finding.

**`Compiler` does not fall through.** A `Type` that is neither `vb` nor `cs`
compiles as C# anyway: `Type=probe, Code=rem ...` returned *"Compilation
Error: Line 1: A namespace cannot directly contain members such as fields or
methods"*. The sweep now sends the smallest valid C# instead.

## A correction to our own detection

`5CDF2C82-841E-4546-9722-0CF74078229A` was `$guid` in
`RingForge_Raton_Build_ce0d08be`, filed as operator config. It is the **IID of
`IAudioEndpointVolume`**, loaded by the payload's own `SetVolume`. A Windows
interface id in a rule whose entire meaning is "the same build, or the same
operator" made that meaning false. Removed; the rule still fires on the sample
with 3 of its remaining 4 strings. Found while reading `SetVolume` for the
wrong reason, which is the only reason it was ever questioned.

## What is still unmeasured

`Report` with a `Name` was released with `--allow Report` and **never
reached** -- it is last in the sweep and the session died at 18. The question
it was released to answer is exactly as open as it was.

Eleven commands remain unsent: `Volume` onwards. `--start-after NAME` now
exists for resuming a sweep that ends early, though the next run should send
the whole corrected file: it is one session either way and a complete record
beats a stitched one.

Artifact: `G:\ringforge-artifacts\ce0d08be-payload\tls-commands-fields.txt`,
capture in `\\VBOXSVR\ringforge\gated-run\beacon-fields`.

Suite 1,337 -> 1,364.

### Item 3 — the five silent commands were asked nothing, and item 2's sweep is built — 02 Sep

**No detonation was needed for either half of this, and one was nearly spent
finding that out.** The plan was a fresh logon and a second sweep. What
answered it was the recorded frames from the first one and the payload's own
IL, both already in hand.

## The four that were silent, and the one that was not

Re-reading `beacon_listener.jsonl` from the 02 Sep recon run by what each
frame says about itself rather than by position:

    ProcessSpy       0 bytes, read timeout
    Programs         0 bytes, read timeout
    RegistryRequest  0 bytes, read timeout
    DeviceRequest    0 bytes, read timeout
    Preview          100 bytes -- and they are Wifi's

Those four are unambiguous: they came **before** `GetClipboard`, which is where
the two-frames-for-one-command shift began, so no backlog could have hidden a
reply. `Preview` is a different case. It was the **last** command of a sweep
running one frame behind, its window held the frame `Wifi` had produced, and
when the list ended the loop closed the connection. Nothing was left to read a
`Preview` frame if one came.

**So `Preview` is unmeasured, not silent**, and the 02 Sep entry calling it one
of five is retracted. The list is four measured silences and one command whose
answer nobody was listening for.

## Why the four are silent, from their own IL

Each delegates to a handler class, and only `HandlePacket` had been
decompiled. Disassembling the handlers (`dotnet_meta.py`, bytes from 7-Zip's
stdout, no loose copy on disk) shows all four are **sub-dispatchers keyed on a
field the dispatcher never reads**:

    HandleProcessManager.Run      GetAsString("Command")  List Kill Pause
                                                          Resume Info
    HandlePrograms.Run            GetAsString("Command")  List Uninstall
    HandleServices.Run            GetAsString("Command")  List Start Stop
                                                          Restart
    RegistryClientHandler         GetAsString("Action")   GetRoots GetSubKeys
                                  GetAsString("Path")     GetValues + 6 writes
    DeviceManagerHandler          GetAsString("Action")   GetDevices Refresh
                                  GetAsString("DeviceId") Enable Disable Update

Sent bare, `Command` and `Action` are null, no string comparison matches, and
control falls off the end of the switch to a `ret`. **No reply, no error, no
crash. They were asked nothing and answered accordingly.**

`HandleServices` is a sixth of the same shape and was never in a sweep at all.

**The general form is worth keeping: `command_table.tsv` sees one level.** It
records what `HandlePacket` reads, which is the right thing for it to record
and is not the whole answer. The table now says so in its own header, and the
handler-level fields live in `build_command_sweep.py:HANDLER_FIELDS`, read from
the IL.

**One row of the table was also wrong.** `Services` carried
`Packet/Plugin/Args/Index/Total/Data` and a call list ending in
`Assembly.Load` -- those are `PluginHandler`'s, from the neighbouring cases.
The dispatcher's `Services` case reads nothing. Corrected in place, with the
correction noted rather than made quietly.

## What the sweep now sends

`{"Packet": name}` and nothing else was the right shape for discovering
*whether* a name is a real case. It is the wrong shape for finding out what one
does, and 32 of the 151 cases read a field.

    CommandSpec              a name plus the fields to send with it
    parse_command_lines      tab-separated: ProcessSpy<TAB>Command=List.
                             A bare name still means a bare packet, so every
                             file written before this parses unchanged
    ReplyPlan.from_specs     the plan over those, withholding by name as before
    --allow NAME             release one withheld command without the other 33
    scripts/build_command_sweep.py    generates the file and checks it

**The generator refuses rather than trusts.** Every field name it emits is
checked against the table and against `HANDLER_FIELDS`; a name neither source
knows is an error instead of a null on the wire. That check exists because the
alternative was measured: `Report` read `Name` from a bare packet, handed null
to `ProcessMonitor.Start`, and the session died eight commands in.

**Withholding by name cannot see a sub-action, so a second refusal was needed.**
`RegistryRequest` is a read command with `Action=GetRoots` and a destructive one
with `Action=DeleteKey`, and the name is identical in both. `REFUSED_SUB_ACTIONS`
covers the 15 that write: `Kill`, `Uninstall`, service start/stop/restart, six
registry writes, and device enable/disable/update.

**`Share` joined the withheld set**, on reading the case rather than the name:

    case "Share":
        ShareClient.Clone(GetAsString("Host"), GetAsString("Port"));

It clones the running client to another address. That is propagation and a
configuration change at once, and it is the mechanism behind the payload's own
string *"This client was shared to you from someone"*.

**29 commands, 28 carrying fields, in three groups.** The six sub-dispatchers
and the `Preview` re-ask first, since they are the cheapest and answer a live
question. Then the dispatcher-level field takers with inert values. Then byte
arrays. Then `Report` last of all -- it is the one command known to have ended
a session, whether a real `Name` fixes that is the question the tail exists
for, and putting it at the end means a wrong answer costs nothing after it.
It is withheld by default and released with `--allow Report`.

Each value carries its reason in the file. Two are worth repeating here:

    ClosePort  Port=65533. It kills the process owning the port, and 7372
               is this session
    Hosts      Content=123ratonpro, which is the ONLY safe value

## `123ratonpro` is a gate constant, and it is a family IOC

    case "Hosts":
        if (GetAsString("Content") == "123ratonpro")   -> read the hosts file
        else  File.WriteAllText(path, base64decode(Content))

One literal decides whether the same command reads the hosts file or
**overwrites it**. It is hardcoded, not builder config, wide-only, once in the
image, and not a word anything else uses -- so it is now an anchor in
`RingForge_Raton_Client`. Benign rate re-measured over the same roots rather
than carried over, because a new anchor is a new way to fire: **0 of 13,174 PE
files**.

## A version detail, incidentally

`UID.cs` in the published v1.9.0 source is `"Raton_" + Helpers.Random(7)`. Both
UIDs this bench has seen -- `Raton_Fcm7JziU`, `Raton_x4Ah3S71` -- are eight
characters. One more small confirmation that this build post-dates the source.

## The run that has not happened

Everything above is host-side. The sweep has not been sent: that needs a fresh
payload, which needs a logon, and the client gets one session per lifetime.
Staged in `\\VBOXSVR\ringforge\gated-run` and on the artifact drive.

    Restore ce0d08be-armed-gated-tooled, boot, log on as adam.
    In the guest:

    python scripts\beacon_listener.py --out C:\beacon-fields --minutes 10 ^
        --tls-cert C:\tls\server.pem --tls-key C:\tls\privkey.pem ^
        --respond --commands \\VBOXSVR\ringforge\gated-run\tls-commands-fields.txt ^
        --allow Report

The readout: whether the six sub-dispatchers answer when asked properly, what
`Preview` does when something is listening for it, and whether `Report` with a
`Name` is safe -- which would release it from the withheld set.

Suite 1,311 -> 1,337.

### Item 1 — attribution: Raton is public source, and this build is not it — 02 Sep

**The family is public, named, and open.** `codeberg.org/Raton/Raton`, "Raton
Access Tool", C#, `SillyRAT.sln`, created 11 Apr 2025 and last touched 12 Apr
2025. Three commits, two identities, one person: `Silly
<SillyKuadro@gmail.com>` and `S-illy <s-illy@noreply.codeberg.org>`. The GitHub
mirror the search engines still index, `github.com/S-illy/Raton-Access-Tool`,
is **404 along with the account** -- Codeberg is what survives.

**`Stuff` is a folder in that repository.** The PDB path this project has been
carrying since 01 Sep --
`C:\Users\Cristian\source\repos\Stuff\Stuff\obj\Debug\Stuff.pdb` -- names the
same project, built out of its own solution on a machine whose account is
`Cristian`. Not a commit author there: the repository's authors are `Silly` and
`S-illy`. `Cristian` is whoever compiled the library.

**Spanish authorship is now three independent signals, not two.** `Raton`,
`Cristian`, and the repository's own commit message: *"Actualizar README.md"*.

**Public reporting exists, and it is thin.** ThreatMon's *Raton/Silly Remote
Access Trojan* names it "Raton Access Tool (SillyRAT)" and describes a MaaS
model; the technical body is a gated download. CYFIRMA's weekly of 20 Mar 2026
carries two hashes and the C2 domain `cloudpub[.]ru`. FemtoSec, 14 Jun 2026,
adds a date and a forum source and no indicators. Cracked 2026 builder packages
circulate on crimeware sites; those were **not** visited.

**Our sample's hash is in none of it.** MalwareBazaar sits behind a bot check,
so no sample-level corroboration was obtained either way.

## What the source confirms, and it is not nothing

Four of this project's own readings can now be checked against the code that
produced the behaviour rather than against the behaviour alone:

    cert validation   Client/Connection/Client.cs returns true from the
                      RemoteCertificateValidationCallback. "It does not
                      validate the certificate" was right, and is now
                      structural rather than measured once
    who speaks first  the client does. The 02 Sep retraction was correct
    the UID           Client/Things/UID.cs is "Raton_" + Helpers.Random(7),
                      generated once per process, derived from nothing. The
                      retraction of "per-host" is confirmed at the source, and
                      Raton_Fcm7JziU is exactly that shape
    anti-VM           Client/Configuration/antivm.cs is WMI Manufacturer
                      against "vmware" and "innotek", Model against "virtual
                      machine", and six directory tests under Program Files.
                      IT NEVER READS THE REGISTRY

**That last row is gap 4's decision, arriving from the other side.** 967
registry reads with no VM artefact was a measurement; this is the reason for
it. Raton's VM check is WMI and the filesystem, and a registry collector could
not have seen it however long it ran. `VM` is also a builder toggle
(`Config.cs`), and on detection the client calls `Environment.Exit(0)` -- so
this build had it **off**, which is why it ran here at all, and which is
consistent with the same build happily reporting `innotek GmbH` to an operator
through `Clientinfo`.

## What the source does not match, which is the more useful half

The published v1.9.0 is **older and smaller than the sample**:

    framing       published: a bare 4-byte length prefix, nothing else.
                  Ours: 0xDEADBEEF, lengths, a compression flag, CRC-32, in
                  PacketFrame / PacketCompressor / PacketSerializer -- none of
                  which exist in the published Stuff/, whose PacketStuff.cs is
                  a bare Dictionary<string, object> DTO
    dispatcher    published: ~55 cases and NO default case, so no
                  "Unknown packet type: " string exists. Ours: 151 cases and a
                  default that names the packet back. The discovery oracle
                  that let 165 strings be verified is a later addition
    commands      Report, Programs, RegistryRequest and DeviceRequest are not
                  in the published dispatcher at all
    check-in      published: the hardware inventory rides in the check-in --
                  Bios Manufacturer, Mainboard, CPU, GPU, Mac Address,
                  Lat/Long, License Key. Ours is slimmer, and the WMI
                  inventory has MOVED INTO the Clientinfo command
    fields        published: no Version and no Pass field anywhere in the
                  check-in. Both are later

**The design change measured on 02 Sep is visible as a diff.** "WMI queries
inside a command handler, so they run only when a C2 asks" is not a quirk of
this build: it is a deliberate move away from a check-in that used to carry the
inventory unasked.

**So the sample is a post-1.9.0 Raton, and the public source is a lower bound
rather than a copy.** Reading it does not substitute for the work done on this
build -- it dates it, and it says which parts were the author's later thinking.

**One theory it kills.** The five recon commands that answered nothing in 20s
were worth explaining by a second connection -- AsyncRAT, whose packet layer
this project credits, opens one per subsystem. In the published source
`processHandler.cs` replies on the existing session through
`SillyClient.Send(...)`, so that explanation has no support and the silence is
still unexplained.

## A correction: `silly21` is not a tag

`Client/Things/Config.cs` ships every configurable field with a placeholder
literal that the builder patches: `Mutex = "silly1"`, `ht = "silly2"`,
`pt = "silly3"`, through `Password = "silly20"` and `Raw = "silly21"`.

The image contains exactly one `sillyNN` string, `silly21`, and it sits inside
the contiguous config block in the `#US` heap. It is **an unpatched builder
default** -- a field this operator left unset -- and not a tag, a handle, or
anything of the operator's own. This file and `docs/HANDOFF.md` both listed it
beside `https://t.me/sillyisafed` as though it were the second half of an
operator contact.

*Which* field was left unset is not settled: our config order differs from
v1.9.0's numbering, so `Raw` is the v1.9.0 answer and not necessarily this
build's. That it is a placeholder does not depend on the numbering.

**It is the shape of the four corrections already recorded for today**: a
string that arrived next to real indicators was read as one of them. The fix is
the same one -- go one level deeper into evidence already in hand.

**Consequence for detection.** `silly21` moves out of
`RingForge_Raton_Build_ce0d08be`, where it claimed to identify this operator,
and into the family rule, where an unpatched default belongs and where it is
worth more: it fires on any Raton build that left that field alone.

## The handle, and what it is not

`https://t.me/sillyisafed` is the `Website` config value, already read that way
from the literal block. It is **neither contact the author publishes** -- the
README gives `https://t.me/RatonTool` as the channel and
`https://t.me/DUMBASSsilly` as direct contact, beside a BTC address
`bc1qd2088hs8ajg9qv3m2f3p285e7r7ntmutygtux6`. So `sillyisafed` is the
operator's, or a newer channel of the author's, and which is not resolved here.
It stays an IOC either way, and the two the README publishes are new IOCs at
the family level.

**The build reads as a test or an unconfigured one.** Loopback C2 where
CYFIRMA's Raton operators use a tunnelling service, `Version: Free`, *"This
client was shared to you from someone"*, and a config field still holding its
placeholder. Four weak signals agreeing, none of them proof.

## What was deliberately not done

No attempt to identify the people behind `Silly`, `S-illy`, `SillyKuadro` or
`Cristian` beyond the aliases their own public repository publishes. No visit
to the sites distributing cracked 2026 builders. Both are scope decisions
rather than dead ends.

Sources: `codeberg.org/Raton/Raton` and its API, `threatmon.io`, `cyfirma.com`,
`femtosec.io`.

### Item 1 — the beacon goes to 127.0.0.1:7372, every 17.03 seconds, without jitter — 01 Sep

**Answered.** 212 connection attempts in an hour, **all to `win11:7372`**, the
destination never varying. The hardcoded `127.0.0.1:7372` that static analysis
found is now confirmed dynamically, which no instrument had managed: a bound
socket carries no remote address, Sysmon's config excludes loopback, and the
gated capture watched six minutes of a payload that had not started.

    attempts      212 in 59m54s     19:39:31 .. 20:39:25
    interval      mean 17.034s  median 17.033s
                  min 17.008s   max 17.069s   stdev 0.014s
                  intervals >0.5s off the median: 0
    per attempt   4 x TCP Reconnect, 1 x TCP Disconnect
    cost          8.8 MB backing, 2.0 MB CSV, for the whole hour

**The timer has no jitter, and that is a correction in the useful direction.**
The earlier reading -- "17 s with an occasional 18, so a true period near
17.5" -- was an artefact of `Get-NetTCPConnection`'s `CreationTime` resolving
only to the second. Against Procmon's sub-millisecond stamps it is 17.03 s with
14 ms of variance over an hour and not one outlier. A fixed-period beacon with
no randomisation is materially easier to detect than a jittered one.

**There is no `TCP Connect` event in the entire capture.** Procmon logs that
operation only for a connection that completes; a SYN into a closed port
produces `TCP Reconnect` retransmissions and a `TCP Disconnect`. **A filter
watching `TCP Connect` alone would have recorded nothing while the sample
beaconed 212 times** -- which is worth remembering, because that is exactly the
shape of absence this project keeps mistaking for a finding.

**And the socket leak was not a leak.** Four sockets existed at 20:51 against
212 attempts in the preceding hour, so they are released. "One leaked socket per
attempt, monotonic, ~77 hours to port exhaustion" is withdrawn. The
127-and-climbing series seen that morning is unexplained and was accumulation
under some condition that does not hold generally.

The socket table was the right instrument for **noticing** the beacon -- it is
how the behaviour was found when both event collectors were silent -- and the
wrong one for **measuring** it. Both errors came from reading precision into it
that it does not have.

**Unexplained, and worth a note before it is forgotten:** the payload was
already beaconing minutes after logon on this boot (50 sockets by ~18:50),
against 88 minutes on the earlier one. Either that gap was a phase in which
sockets were closed rather than retained, or the schedule depends on disk state;
this boot came from a snapshot on which the payload had already run twice.

**What is still not known is the content.** Nothing listens on 7372, so every
attempt dies at the SYN and no application data is ever sent. `stuff.dll` gives
the frame it *would* send -- `0xDEADBEEF`, compressed length, original size, a
compression flag, payload, CRC-32 -- and confirming that on the wire needs a
listener, which is a FakeNet or `beacon_responder.py` job and the first chance
to see the server-speaks-first protocol answered.

Artifact and full notes:
`G:\ringforge-artifacts\ce0d08be-beacon-capture-01sep\`.

### RETRACTED — the network class was never off, and the window was too short — 01 Sep

**The section that stood here blamed the instrument and was wrong.** It said the
gated capture recorded no TCP event because the network event class was toggled
off in the `.pmc`, and that `describe_procmon_filter` had therefore asserted a
capability the capture never had. Neither claim survives the file.

**Network capture worked throughout.** The same CSV holds **2,481 `UDP Send`**
and 165 `UDP Receive` events, from `svchost.exe`, `msedgewebview2.exe` and
`msedge.exe`. The clean-baseline proving run has them too. Procmon records
network activity perfectly well as SYSTEM in session 0, and the only event class
excluded in that config is `Profiling` -- visible as an exclude rule on column
40082, which is where Procmon's toolbar toggles live.

**The payload made zero network operations because it had not started
beaconing.** This was already measured the same morning and not connected: the
first leaked socket appeared **88 minutes** after the payload started, and the
steady 17-second loop only from about 2.7 hours in. The gated capture watched
**six and a half minutes**. It was never going to see one.

So the run is not evidence about the beacon in either direction, and the
sentence to keep is the general one: **a window shorter than the behaviour it
is looking for produces an absence that means nothing**, and the absence looked
exactly like a finding.

**What was genuinely missing, and is now fixed.** `describe_procmon_filter`
reported operation includes and never mentioned event classes. A class excluded
on column 40082 is not captured however the includes read, so a config *could*
list `TCP Connect` and capture nothing while being described identically. It now
reports `excluded_classes` and says in the note that an excluded class overrides
the operation list. Seven tests, including one pinning that the shipped config
excludes only `Profiling`.

**The correction matters more than the fix.** Two instruments had, on the same
day, produced the same silence for what looked like two instrument faults.
Sysmon's was real -- its configuration excludes loopback, and an incomplete
connect raises no Event 3. Procmon's was not: it would have recorded the
beacons and there were none to record. Reaching for a second instrument fault
because the first was real is the error worth remembering.

### Traps this cost a day to find

Each of these produced a plausible number rather than an error, which is why
they survived:

- **A collector that fails must report `unknown`, not clean.** Four instances
  now: `strings` was never installed (821 cases, `strings.txt` 0 bytes), capa
  was missing from a non-activated venv (194 of 229 malware samples), FLOSS
  deadlocked, and the version-info block was **never written by anything** —
  read by the categoriser, produced by no collector, and constructed by hand
  only in the tests, which is exactly why they passed throughout.
- **A consumer reading a field no producer writes fails silently and
  plausibly.** `stripped_metadata` did not error and did not report `unknown`.
  It degraded into a second copy of `invalid_signature` and looked like the
  strongest signal in the table. Grep for the writer, not only the reader.
- **`subprocess.run(timeout=)` kills the launcher, not the tree.** capa.exe and
  floss.exe spawn a grandchild that inherits the pipes; the drain then blocks
  forever. `static_triage_engine/proc.py` kills the tree first. A FLOSS process
  was found alive for 74 minutes against a 180-second limit.
- **`static_corpus.py --workers 4` needs 12 GB.** Four concurrent LIEF or FLOSS
  instances on packed malware exhausted 8 GB and froze the guest.
- **A run that finishes suspiciously fast is a symptom.** The malware corpus took
  20 minutes when capa was silently absent and 2 hours when it worked.
- **`preflight` in `static_corpus.py` now blocks all of the above.** Do not
  `--force` past it without writing down why.
- **Sample over the axis that matters.** Uniform draws gave 40% Microsoft in
  Program Files, a quarter azure.com in APIs.guru, and `a`-through-`M` in
  System32. Every corpus script now stratifies, and says so.
- **The baseline snapshot carried the wrong Procmon config, so the trap came
  back on every revert.** Checked 31 Aug after the logon run:
  `tooling-baseline` held `dynamic_procmon_config_path` pointing at
  `dynamic_default.pmc`, which captures no registry reads -- and a saved path in
  `config.json` beats `DEFAULT_PROCMON_CONFIG_NAME`. That is the same field that
  cost three runs, restored fresh before every detonation. **A fix applied to
  the guest is undone by the next revert; only a fix inside the baseline
  persists.** The field is now *cleared* rather than re-pointed, so the code
  default applies and stays correct if it ever changes, and the baseline was
  re-taken with it (the old one kept as `tooling-baseline-preprocmonfix`).
  Anything else configured on a guest -- a `git pull`, a renamed Procmon -- has
  the same lifetime, which is one revert.
- **Clearing that field to get the default back silently disabled the
  collection, which is the same failure through the opposite door.** The GUI
  read it as `cfg.get("dynamic_procmon_config_path", <default>)`, and a
  *cleared* key exists holding `""`, so the default is never reached. An empty
  config makes the orchestrator pass `None`, and Procmon then runs on whatever
  filter it had saved -- the state `describe_procmon_filter` reports as *"What
  was captured cannot be read from this run."* The fix for the field that cost
  three runs reintroduced the same class of bug within the hour. Both paths are
  now read with `or`, so a missing key and an empty one fall back alike.
  **"Clear it to get the default" is the obvious operator move and it was
  wrong** -- a default only reachable through an absent key is not a default.

### The correction worth remembering

`dangerous_capability` was published as "inverted, 3x", then corrected to
"inverted, 12x", and was finally neither — it separated nothing at 1.1x. Both
earlier figures were artifacts of capa being absent. The second was the worse
error: it repaired a broken measurement using a subset of the same broken data
and came out **more** confident. A claim that strengthens under correction is a
warning, not a reassurance.

`stripped_metadata` is the same lesson from the other side. Its 100%-against-0%
split was the most convincing number in the table, and it was measuring the
signature check. **A category that separates suspiciously well deserves the same
audit as one that separates suspiciously badly** — and the audit is to find the
code that *writes* the field, not the code that reads it.

**What the fix cost is the part to keep.** Corrected, the category still
separates — 77.2% and 60.0% against 0.0% and 6.0%, a better ratio than the
false one. It would be easy to record that and stop. But the same correction
took 56 malware samples from *some evidence* to *none*, because a signal that
did not exist had been the only thing covering them. The rate improved and the
module got weaker, and only one of those two facts is visible in the category
table. **A correction that makes every headline number look better has not
been fully read yet** — check what it removed, not only what it fixed.

## After dynamic — the roadmap from 24 Aug

The 13 Aug note below this heading read, in full:

> `static_triage_engine/` is 6,419 lines with two tests, and until 13 Aug
> `pytest` did not collect them at all. `gui/` is 13,667 lines with none. The
> first static task is a harness, not a feature: pin what `score_static`
> currently does, then apply the `collection_available` pattern to capa / FLOSS
> / YARA / VirusTotal, all of which can be silently absent.

It was right about the shape and wrong about one thing: `score_static` was not
worth pinning. Pinning it would have preserved three false positives. See
*Phase 2* below.

### Why this happened at all

The repo held **two independent scoring systems** that did not share a scale or
a vocabulary:

- `static_triage_engine/scoring.py` — additive points, static capped at 40,
  dynamic at 30, summed and clamped to 100, banded with thresholds derived for
  the 0–40 scale. `MALICIOUS` fired at 30 of 100, while the VirusTotal branches
  in the same function tested 50 and 75.
- `dynamic_analysis/orchestrator.py` — category agreement. *Three agreeing
  categories, or two strong ones, is Likely Malicious.*

The combined score re-scored the dynamic module's corroboration output back into
additive points on the way in, and the unified report displayed both
vocabularies at once with no stated relationship between them. `docs/SCORING.md`
is the design note; this is the schedule.

### Done — 24 Aug

**Phase 0 — the contract** (`168302c`). `verdict/` holds the `Category` shape,
the band function and the invariants, consumed by nothing. 28 tests.

**Phase 1 — dynamic on the shared model** (`49f628c`).
`test_score_discrimination.py` passed **unchanged**, which is the record that
the bands survived the move rather than being renegotiated during it. The lift
forced the coverage question the dynamic side had never had to answer, and
answering it found a live bug: a run with memory YARA disabled reported
*Benign / Clean Baseline*.

**Phase 2 — static authors categories** (`c5b26e3`). Six categories, everything
injected, no case-directory reads. Static went from 2 tests against 6,518 lines
to 36 — and writing them found three false positives in the additive scorer,
each of which the 13 Aug plan would have preserved by pinning:

1. A hash-like filename charged 6 points, and this pipeline acquires samples by
   hash and stores them under it. Every sample it ever downloaded started six
   points up.
2. An empty version-info block would have stood alone at Elevated Attention,
   sweeping up Go and Rust binaries and anything built without a resource
   script.
3. Being unsigned was worth 8 points. Absence of exculpatory evidence is not
   incriminating evidence.

Each time the additive model priced something it could not justify, and the
price hid that it could not.

### Phase 3a — spec — **DONE, 24 Aug**

Four categories, 21 tests against a scorer that had none. It found three more
defects of the same shape as Phase 2's, and the full account is in
`docs/SCORING.md`; the headline is that **an unparseable spec scored 10 of 30
for having no authentication**, because the test was `auth_scheme_count == 0`
and an empty dict satisfies it.

The prediction in the line below this heading — *this one has no tests at all,
so read it with Phase 2's question* — was worth writing down, because it paid
out three times.

### Phase 3b — extension and api — **DONE, 24 Aug**

Not the rename the design note assumed. Both analyses lived inside Tkinter
windows importing nothing but the theme, which is why neither had a test:
there was nothing importable to reach. 385 lines lifted out into
`static_triage_engine/extension_analysis.py` and
`static_triage_engine/api_response_analysis.py`, 41 tests between them.

Both scorers were **saturated** rather than merely wrong. The extension one
added source-pattern points *per file*, so a jQuery bundle reached the top band
on `fetch(` and `https://` alone — nine ordinary files scored 67 before the
manifest terms added 43 more, and every non-trivial extension rated `Critical`.
The api one had exactly one High finding and it fired on every endpoint that
sets a cookie, which is every login endpoint an analyst would test.

### Phase 4a — the combiner — **DONE, 24 Aug**

### Phase 4b — the report and the theme — **DONE, 24 Aug**

Two commits. `design_tokens.py` holds one palette both media derive from — the
"37 hardcoded colours" turned out to be **five report stylesheets**, and four of
them are gone. Then `engine.py`, `report.py` and the GUI moved onto
`combined_verdict.json`, and `scoring.py` went from 1,150 lines to 274.

### The band names — **RESOLVED, 24 Aug**

Left open at the end of 3b and closed the same day. Neither option written up
was taken: the model emits a **neutral band** and the **verdict is a sentence
derived from it** plus a domain read off which modules ran. `band` is the stable
field to compare cases on; `verdict` is prose and may be reworded without
touching anything else. See `docs/SCORING.md`.

---

## Where this leaves the project — 24 Aug

**Both build queues are empty and the bench is clean.** The dynamic pipeline was
already there; the scoring rewrite finished today; the baseline is replaced,
restored, verified and recorded. 867 tests and a standing failure this morning,
1081 now.

**Twelve silent false positives were found across five scorers**, every one of
which produced results rather than errors. The pattern never varied: an additive
model priced something it could not justify, and the pricing hid that it could
not. Asking *what claim is this, and does it stand alone* is a harder question
to answer and a much harder one to get wrong quietly.

### 1. The new model has never produced a verdict on a real sample

**This is the gap that matters, and it is the project's own standard turned on
today's work.** Every discrimination test written today is a *contract* test
against synthetic inputs — deliberately, because the sample binaries are not on
this host and a fixture suite could not have been written. That was the right
call and it leaves something unproven: 1081 tests and **zero real cases** scored
under `corroboration-v1`.

**This is blocked, and finding out how was worth the run.** Arm A was described
here as doing double duty -- answering the `bait6` question *and* being the
first real case through the unified model. It could not be the second: the
baseline is frozen at `40e19f8` and every scoring commit from `168302c` onward
is host-only, so the run reported `dynamic-corroboration-v3` and emitted no
categories at all.

Exercising `corroboration-v1` on real data therefore needs a **guest pull and
another baseline re-take** first. That is cheap -- the procedure is written down
and was executed twice on 24 Aug -- but it is a prerequisite, not a side effect
of the next detonation.

Read the first real verdict as sceptically as anything else this bench produces.
A model that has only ever been tested against inputs its author wrote is a
model whose first real disagreement is still ahead of it.

### 2. Benign rates — measured 25 Aug, and one scorer failed

`scripts/benign_rates.py` runs each categoriser over locally available software
and reports how often each category fires. Every corpus is *presumed* benign
rather than verified, and that is stated in the tool's own output: a category
firing is a finding to investigate before it is a false positive.

    module      corpus                                  result
    ─────────   ─────────────────────────────────────   ────────────────────
    static      300 System32 executables, signed        0 categories. PASS
    spec        9 local fixtures, 5 clean by label      0 on the clean 5. PASS
    extension   14 real installed browser extensions    4 at the top band. FAIL
    api         none                                    NOT MEASURED

**Static is clean across 300 binaries**, every one `No Evidence`. Three of its
six categories were exercised; the three needing capa, YARA and IOC extraction
were passed `None` and came back `unknown`, which is the honest partial report
the contract is for.

**The extension scorer failed, and finding out cost four defects.** On first
measurement **8 of 14 ordinary extensions rated `Strongly Corroborated`** --
Likely Malicious -- and one category fired on 14 of 14. The replacement for a
saturated scorer was itself saturated, one band lower.

Two were plain bugs:

- **`update_url` is universal.** Every store install has one; it is how updates
  are delivered. `external_control_surface` fired on all fourteen. Only an
  *off-store* update URL is a signal now.
- **Native messaging was counted twice** -- as a source string in
  `external_control_surface` and as a permission in `high_risk_permission`.
  Two categories firing on one fact is manufactured corroboration, which the
  model exists to prevent.

Two were miscalibration:

- **`declarativeNetRequestWithHostAccess` and `webRequestBlocking`** were in the
  reserved-capability set. They are MV3's *standard* content-blocking APIs and
  put two ordinary ad blockers at the top band.
- **`eval(` in vendor bundles** fired `dynamic_code_execution` on 7 of 14. Under
  MV3 the default policy forbids `unsafe-eval`, so that code cannot execute --
  the policy is the claim now and the source corroborates it.

And the broader miscalibration: **`strong` was set far too freely.** Four of
five categories could be emphatic on modest evidence, in a population where
broad access is ordinary. Only two conditions survived: two reserved
permissions together (1 of 14) and a broad `externally_connectable` (2 of 14).

That halved the top band, 8 to 4. **It did not fix it**, and the tuning stopped
there deliberately -- fitting five thresholds to fourteen samples is the
additive model's failure in new clothes.

#### What looked structural was a biased sample — corrected 25 Aug

The conclusion recorded above was that the five extension categories are facets
of one property, that corroboration across facets is not corroboration, and that
no threshold repairs it. **That was drawn from fourteen extensions installed on
this bench, and it was wrong.**

The extensions on a working machine are the ones somebody chose to install. That
population skews hard toward the capable — ad blockers, a password-adjacent
tool, `debugger` for one of them — which is exactly the property the categories
fire on. Measured against **394 extensions sampled at random from the store's own
sitemap**:

    band                       count    rate
    ─────────────────────────  ─────   ──────
    No Evidence                  287    72.8%
    Single Observation            79    20.1%
    Corroborated                  24     6.1%
    Strongly Corroborated          4     1.0%

    category                  present  emphatic
    broad_host_access           20.1%      --
    credential_surface           7.4%     2.8%
    external_control_surface     3.0%     0.0%
    high_risk_permission         2.5%     1.5%
    dynamic_code_execution       2.0%     1.0%

**The four at the top band do not read as false positives.** One holds `debugger`
with `cookies` across every site; another is exam-proctoring software with
`desktopCapture`, `browsingData` and `history`. Those are the extensions that
should attract attention. And "presumed benign" is a presumption — the store is
known to carry malicious extensions, so a 1% top band is not automatically a 1%
error rate.

#### The correction went further: I had over-corrected

Fixing the four defects was right — `update_url` being universal, the double-
counted native messaging, the standard blocking APIs, `eval(` in vendor bundles.
Those were correctness. **Cutting the `strong` conditions was calibration, and it
was calibrated to the biased sample.** Measured on 394:

    condition                          on 14      on 394
    ─────────────────────────────────  ────────   ───────
    content scripts on every site       43%        12.7%   correctly retired
    debugger or nativeMessaging         21%         1.5%   restored
    cookies + broad host                43%         2.8%   restored
    permissive CSP + eval in source     21%         1.0%   restored

Both conditions that survived the first cut fire in **none** of the 394. A
condition that never fires is not calibrated, it is absent.

Three are restored. The band distribution barely moved — three extensions from
Single Observation to Corroborated, the top band unchanged at four — which is
what an emphatic condition should do: separate within a band without inflating
it.

**`extension` is no longer held context-only.** `api` followed it off the
list on 26 Aug, which emptied it.

The lesson is not about extensions. **A rate measured on a convenience sample is
not a rate**, and the convenience sample here was three hundred metres from a
real one: the store publishes its whole catalogue in `robots.txt`.

#### The api scorer is unmeasured, and named as such

No corpus of real HTTP responses exists locally. `benign_rates.py` reports it as
`NOT MEASURED` rather than omitting it, because a scorer absent from a report
reads like one with nothing to report.

### 3. The unified report — **DONE, 25 Aug**

`static_triage_engine/verdict_report.py`, 16 tests, and the window now calls it
instead of building the page itself. 150 lines out of the Toplevel.

**The order is the argument**, and it is close to the reverse of what was there.
A reader meets: what we concluded, then why — every category that fired, in the
prose its module wrote to be read aloud — then what we could not see, then what
somebody else thinks, and only then how much happened.

The page it replaces opened with a twelve-row key/value table in which the
verdict sat between "Case Path" and five per-module subscores from the retired
additive model. **The evidence appeared nowhere at all.** A number at the top is
read as the finding and prose at the bottom is read as supporting material; the
model's whole claim is that the corroboration *is* the finding and the number
describes it, so the page has to say that first. The tests pin the ordering
rather than the wording, because the wording will change and the order should
not.

Coverage sits above the per-module detail deliberately: a gap qualifies
everything after it, and a reader who meets the detail first has formed a view
by the time they learn what was missing. Every module appears even when it did
not run, because silence about a module reads as nothing to report.

A case with no verdict document renders `Insufficient Coverage` rather than a
page of blanks — an unscored case and a clean one must not look alike.

### Standing items, neither urgent

- **The `0bw` deployer.** Etherscan's API needs a paid plan for chain 97 and no
  free public node has full archive state — six probed, all partial. The
  explorer's *web UI* shows the creator and creation transaction for free and
  403s scripted access, so it is a manual read. `scripts/chain_history.py`
  carries both automated routes for whenever one becomes available.
- **The FakeNet shim for `beacon_responder.py`.** Built, never wired, needed by
  nothing currently open.
- **The stale CA.** The guest's Root store holds `141C8310…` (live) and
  `6CDD5E8D…` (21 Aug, the re-mint bug's fingerprint). Untidy rather than
  broken; remove it on the new baseline, where a mistake costs one revert.
