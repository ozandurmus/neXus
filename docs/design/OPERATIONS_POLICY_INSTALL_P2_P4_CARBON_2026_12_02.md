<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 119 of 347 lines recovered. -->
<!-- Fable consultation 2026-12-02T20:58:36Z, model claude-fable-5-2; unaltered output -->

# Operations > Policy Installation P2 (Verify) and P3–P4 (Install): Design Report (Fable)

**Status:** DRAFT. Consultation output; not implementation authority until the Product Owner ratifies it. It approves no command literal, gate row, migration or switch.
**Date:** 2026-12-02
**Role:** REVIEWER (external design consultation, read-only; no files changed, nothing run, no device or host contacted).
**Answers:** `docs/design/OPERATIONS_POLICY_INSTALL_P2_P4_BRIEF_2026_12_02.md`
**Privacy:** every name below is synthetic (`FW-TANGO-04`, `CLS-ROMEO-01`, `POLICY-ALPHA`, `192.0.2.x`).
**Limit of this review:** I read the repository only. I had no access to vendor documentation, so every vendor statement marked **K** is general product knowledge and is `UNKNOWN` under the Vendor semantics law until official documentation and one real measurement confirm it.

---

## 0. Verdict

- **Split the contract.** Freeze P2 alone, per vendor, after one measured run each. P3 gets its own contract plus a constitutional amendment. P4 is a second amendment on top of a proven P3, not part of the same freeze.
- **P2 cannot be frozen "immediately".** No verify literal has been measured, and the draft's `CLASS_0_READ` label for all three verify commands is an assumption. What can be frozen now is the P2 *architecture* plus a two-command measurement plan.
- **Verify is not uniformly side-effect-free.** Check Point `verify-policy` is the only candidate that looks management-only. Panorama `validate-only` probably runs a job on each firewall. FortiManager preview probably writes to the FortiManager device database. ASA has no verify at all.
- **Two hazards the draft misses.** A Panorama push may commit a firewall's local candidate changes (K, needs proof). A Panorama validate job may be read by the P1 parser as an install and falsely turn rows `INSTALLED`.
- **P3/P4 are blocked in code today, by design.** `GateRow.violatesWriteMarkerDenylist()` rejects every `SIGNED_OFF` class 4 row with no exception. That is the right default; P3 adds exact-literal exceptions the way failover did.
- **The switch model needs one new thing: expiry.** None of the three switch mechanisms in the codebase has an owner-plus-expiry field. I recommend expiry on ON only; OFF never expires.

Fourteen decisions need the Product Owner; they are in section 7.

---

## 1. Findings and contradictions (reported, not reconciled)

| # | Finding | Consequence |
|---|---|---|
| C1 | The frozen P1 contract §1.2 says candidate read `GI-1` is unapproved and "may only ever come back in the non-login shell form, never `bash -lc`". The gate fixture holds `cp_policy_install_cpstat_vsid`, `SIGNED_OFF` since 2026-11-19, with the literal `bash -lc 'vsenv <VSID> && cpstat -f policy fw'`. Its `max_frequency` covers failover runs only. | Two authorities disagree on the shell form. The read is approved for failover, not for install monitoring ("command presence != command approval"). `PolicyInstallMonitoringService` still returns `UNKNOWN (GI-1)` for every non-VS0 virtual system. The PO must rule (Q13). |
| C2 | The frozen P1 contract §3.4 treats every enrolled FortiGate as directly managed and returns `NOT_APPLICABLE`. `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md` §5 records the PO answer "FortiGate: FortiManager-managed". | If the second is true, `NOT_APPLICABLE` understates: the real status is the FortiManager package status, which needs unapproved read `GI-3`. Draft question 6 is half-answered already (Q11). |
| C3 | The draft builds P3/P4 on "the five conditions of the 2026-09-22 amendment". That amendment says class 2+ stays outside it. The closer precedent, the 2026-11-18 static route record, lists "no scheduled or automatic execution" as condition 6 and names policy install as still prohibited. | P3 needs its own amendment. P4 would be the first scheduled class 3+ write, with no ratified precedent to borrow. |
| C4 | `GateRow.java:88`: `actionClass == CLASS_4_POLICY_DEPLOYMENT` is an unconditional denylist hit for any signed-off row; `PanConfigSyncGateTest` pins it. | P3 slice 1 is a reviewed change to this method with exact gate id + literal + scope exceptions. |
| C5 | The draft assumes mail routes `policy_install` and (static route record) `operations_change`. `NotificationRoute.TITLES` has neither. | One new route type is needed. I recommend `policy_install` only. |
| C6 | The draft puts the master switch in `scheduled_job_family`. `SCHEDULED_JOBS_SET` is open to `operation_admin`, has no expiry and no scope. | A family switch can turn a class 4 write ON with one operations administrator. Use a dedicated switch table (§3.4). |
| C7 | `PaloAltoJobsParser` says of its own input: "EXPECTED SHAPE, UNVERIFIED until the Product Owner's sample is recorded". | P1's Palo Alto `INSTALLED` rests on an unverified shape. P2 validate jobs make this urgent (§2.2). |
| C8 | The brief cites `ui2/service/.../platform/ActionClass.java`. The file is `ui2/platform-core/src/main/java/com/securityexpert/nexus/ui2/platform/ActionClass.java`. | Slices name the real path. |

One caution on the headline numbers, not verified: 117 `OUT_OF_DATE` against 51 `INSTALLED` is a high ratio. P1 derives a package's `last_change_at` with a fallback to `collected_at`, which can sit later than the real change. Before any install decision leans on `OUT_OF_DATE`, sample ten rows by hand. P4 must never choose targets from that state automatically.

---

## 2. Vendor semantics audit

Basis column: **R** = proven in repository; **D** = the draft cites vendor documentation, which I did not re-read; **K** = general knowledge, `UNKNOWN` until documented and measured.

### 2.1 Check Point (MDS domain)

| Stage | Mechanism | Basis | Notes |
|---|---|---|---|
| Save | Session `publish` | K | Overwatch never publishes. Unpublished work of other administrators is not part of an install. |
| Verify | `verify-policy policy-package '<PKG>'`, polled with `cp_policy_show_task` | D for the literal; R for the poll gate | Per **package**, not per target. Takes no `revision`, so it checks whatever is published at that moment. |
| Install | `install-policy` with explicit `targets.N` | D | Class 4. Without `targets` a package set to install on all gateways goes everywhere. |
| Rollback | `install-policy … revision '<PREVIOUS>'` | D, unmeasured | `revert-to-revision` and `fw unloadlocal` stay prohibited, as the draft says. |

`UNKNOWN`, measure first:
1. Whether `verify-policy` opens a session or lock, or changes `show-last-published-session`.
2. The `show-task` field shape for verifier errors and warnings.
3. MDS load of one verify (fork-storm incident history makes this a safety question).
4. Whether `revision` is honoured on this MDS version for installs.
5. Whether the management server offers any safe cancel for a running install task.

Multi-admin exposure: an install pushes everything *published* in the package's scope, including another administrator's published-but-not-yet-intended change. The draft's pinned-revision approval plus pre-send drift fence is the right control, and it depends on unknown 4.

**P2 realism: best candidate. `MEASURE_FIRST`, then freeze.**

### 2.2 Palo Alto (Panorama)

| Stage | Mechanism | Basis | Notes |
|---|---|---|---|
| Save | Candidate configuration | K | Never touched. |
| Commit to Panorama | `type=commit` | D | Never issued by Overwatch (draft rule; keep it). |
| Validate | `commit-all` with `<validate-only/>` | D for existence; exact XML `UNKNOWN` | Per device group and device. |
| Push | `commit-all` with explicit `<devices>` | D | Class 4. Without `<devices>` it reaches the whole device group. |
| Rollback | None scoped to one device group | D | Draft option PAN-R2 (manual revert, mail carries the diff) is the only safe one. |

`UNKNOWN`, measure first:
1. **Does validate-only create a job on the managed firewall?** (K: yes, the firewall validates the pushed configuration.) If so, verify contacts production gateways, and it is not a pure management-plane read.
2. **Does that firewall job match what `PaloAltoJobsParser` counts as a commit?** If it does, a verify flips the P1 row to `INSTALLED` without any install. Check the parser's type rule before the first validate is ever sent.
3. **Merge with device candidate.** (K: a Panorama push can merge and commit the firewall's own uncommitted local changes, and the interface default is on.) If confirmed, the push literal must switch it off explicitly; the exact element is `UNKNOWN`.
4. Commit and configuration locks on Panorama or the firewall. No lock read is gated today; one new class 0 read is needed.
5. `<include-template>` behaviour, and whether both HA peers can be named in one call.

Multi-admin exposure: `commit-all` pushes Panorama's *running* configuration for that device group, which contains everything any administrator committed to Panorama. Nothing in Panorama scopes a push to one administrator's change. The only defence is the diff: approval bound to a snapshot hash, refusal on drift.

**P2 realism: `MEASURE_FIRST`, second after Check Point. If unknown 1 is yes, treat validate as device-contacting: business-hours confirmation and per-device single-flight apply.**

### 2.3 FortiGate / FortiManager

| Stage | Mechanism | Basis | Notes |
|---|---|---|---|
| Save | ADOM database; workspace lock/save/unlock when workspace mode is on | K | |
| Verify | `securityconsole/install/preview` | D for the path | K: preview needs a prior install call with a preview flag that copies the package into the device database, then a cancel call. That is a management-plane write. |
| Install | `securityconsole/install/package` with explicit `scope` | D | Class 4. K: an install overwrites out-of-band local changes on the FortiGate. |
| Rollback | ADOM or device revision revert, then reinstall | D | Mutates the ADOM database. Manual only. |

Whether the estate's FortiGates are FortiManager-managed is contradiction C2. The existing FortiManager gates are all reads (`fmg_jsonrpc_*`); there is no task, workspace or package read.

**P2 realism: `UNSUPPORTED` in the first P2 freeze. Reopen after C2 is settled and `GI-3` is measured. Rows show "Verify: not supported for this vendor yet".**
     - *Cons:* Requires periodic re-attestation (`<= 90d`) and explicit admin re-enablement after trip.
   - **Option 6B — Non-Expiring Scoped Switches + Auto-Disable after `2` Install Failures or `3` Verify Failures:**
     - *Pros:* Fewer administrative renewals.
     - *Cons:* Permits a second scheduled `CLASS_4` attempt after a failed push if not manually quarantined.

7. **Q7 — Check Point VSX Non-VS0 Corroboration (`cp_policy_install_cpstat_vsid`)**
   - **(Recommended) Option 7A — Widen `V254`'s `cp_policy_install_cpstat_vsid` (with normalized non-login prefix) to P1 Inventory & P3/P4 Post-Checks:**
     - *Pros:* Resolves `UNKNOWN (GI-1)` VSX rows in P1 and enables per-VS runtime corroboration after P3/P4 installs.
     - *Cons:* Adds one bounded `cpstat` read per enrolled VS per inventory/post-check run (requires PO `max_frequency` widening).
   - **Option 7B — Keep Non-VS0 Virtual Systems `UNKNOWN (GI-1)` in P1 and Excluded from P3/P4 Wave 1:**
     - *Pros:* Zero change to gateway inventory read frequency.
     - *Cons:* Leaves VSX virtual systems `UNKNOWN` on this screen and unavailable for P3/P4 post-check corroboration.

---

### Recommended Next Checkpoint Routing

- **Immediate Next Step (`Stage 0` + `P2` Freeze):** Confirm `Q1`, `Q2`, and `Q7` -> execute the bounded 1-target `GI-4`/`GI-5`/`GI-6` + FMG `dvmdb` measurements -> freeze `OPERATIONS_POLICY_INSTALL_P2_VERIFY_CONTRACT_2026_12_03.md` on **`High` (Opus)**.
- **Stage 1 Implementation (`P2`):** Dispatch **Slice P2-1** (migration + gates + switches + `ArchUnit` fence) on **`High` (Opus)**, **Slices P2-2 & P2-3** (worker verify executors/mail + unified React console/drawers) in parallel on **`Normal (strong)` (Sonnet)**, and **Slice P2-4** (unit/oracle/`aiview` tests) on **`Fast/normal` (Haiku)**.

> **[Recovery gap: lines 120-347 of the original were not recovered.]**

