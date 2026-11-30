<!-- Fable consultation 2026-11-30T20:31:08Z, model claude-fable-5-1; unaltered output -->

I have what I need from the ASA contract, the Q3 council packet, the FortiGate readiness code and records, and the CP/PAN precedents. Writing the review now.

# Freeze review: FortiGate and Cisco ASA failover execution contracts (2026-11-30)

**Reviewer:** Fable (external, read-only). **Repository state:** `docs/failover-fg-asa-review-1130` at `31a50379`.
**Status of this document:** REVIEW OPINION. It authorizes nothing. Every device write below still needs the PO's literal-by-literal approval and, for ASA, the PO's freeze of the contract.

**Governance note (not reconciled here, per AGENTS.md authority hierarchy).** `PO_DECISION_RECORD_2026_11_13_FAILOVER_ASA_FORTIGATE_PHASE0.md` item 6 says the session-drop dispatch state goes through the decision council and the code-review plugin before it is built. The PO decision of 2026-11-30 23:45 routes the contracts to freeze through an external review. Whether this review replaces the council for Q3, or the council still runs, is the PO's call and must be written into the ASA contract §11.1 "Remaining before freeze" line. The code-review plugin on the implementing diff is unaffected either way.

---

## A. Cisco ASA execution contract

**Verdict: FREEZE_WITH_EDITS.** The contract is structurally complete, mirrors the frozen CP/PAN contracts, and its write literal and all six PO answers are recorded. It cannot be frozen as written because it still carries text that contradicts its own PO answers (multi-context mode, Check 10 options), promises transport distinctions the worker cannot make, and states the poll budget in two incompatible units. All edits are deletions or clarifications; none adds a command or a feature.

### A.1 Defects and exact edits

| # | Severity | Location | Defect | Edit |
| --- | --- | --- | --- | --- |
| A1 | Blocking | `FAILOVER_EXECUTION_ASA_CONTRACT_DRAFT_2026_11_18.md:25-28` (§1.1 item 2), `:71-78` (§3.2), `:87` (gate row `asa_failover_changeto_system`), `:125` (§4.3 "and `changeto system` if multi-context"), `:186` (§6.2 "10 s for changeto system") | Q2 was answered "single context only" (`:282`), yet §1.1 still lists multiple-context pairs as in scope "subject to Q2", §3.3 proposes a `changeto system` gate row, and §4.3/§6.2 mention it in the preamble. A frozen contract must not carry a gate row for a command the PO excluded. | Move §1.1 item 2 to §1.2 as "Multiple context mode: refused `UNSUPPORTED_MODE` (PO Q2, 2026-11-18)". Delete the `asa_failover_changeto_system` row. Keep §3.2 UNKNOWN 1 as a one-line note under §1.2 ("data-plane reads in the system space are unmeasured; out of scope"). Remove the two preamble mentions. |
| A2 | Blocking | `:178-181` (§6.1 Check 10) | Still presents Option A / Option B. Q5 is answered (b) at `:283`. | Replace item 6 with: "Check 10 is information only in both phases: traffic below 50 % or ARP below 80 % of the pre baseline is `WARN`, never blocking. Check 7 is the blocking continuity gate (PO Q5, 2026-11-18)." Also strike "see Q5" from the heading. |
| A3 | Blocking | `:117-121` (§4.2 item 4) | The text distinguishes "channel EOF, reset, or read timeout" and says a pre-flush failure "throws `NotSent`". Verified facts in the council packet (`ASA_FAILOVER_Q3_COUNCIL_PACKET_2026_11_23.md:114-123`, F12) show the interactive transport surfaces EOF, reset and silence all as `TIMED_OUT`, and a flush `IOException` as `ChannelFailed("command not sent")`, which today is `UNKNOWN` plus immediate stop, not `NotSent`. `NotSent` is thrown only by the mutation-switch check inside the send supplier. The contract must not describe a classification the code cannot produce. | Rewrite item 4 as three bullets exactly matching council D2: (i) mutation switch off inside `send` → `NotSent` → `delivery='NOT_SENT'`, clean stop, no incident; (ii) write/flush failure (`ChannelFailed`) → `delivery='UNKNOWN'`, immediate `unknown(...)`, incident (unchanged from CP/PAN); (iii) literal written and flushed, no prompt within the 30 s gate timeout (how EOF, reset and silence all present today) → `delivery='SESSION_DROPPED_AFTER_SEND'`, `job_step_attempt.outcome='SENT_AWAITING_OBSERVATION'`, observation poll begins. State that the 30 s write timeout is the drop detector. |
| A4 | Blocking | `:124-126` (§4.3 item 1), `:191` (§6.2), `:307-308` (§11.1 Q6) | "Every 3 s, up to 40 polls (120 s total)" treats 40 polls and 120 s as the same thing. A poll opens two new SSH sessions with a 30 s connect timeout each plus a preamble; one poll can take over a minute. 40 polls could therefore run far longer than 120 s, and the lease/owner-loss path (F9) then decides the outcome, not the contract. | Define the budget once: "wall-clock 120 s from the moment `dispatch()` returns (council D6), with a 3 s pause between poll passes; a pass that starts inside the budget may finish; a pass is never started after it. The '40' is an upper bound on passes, not a second budget." Add: "Worst case from send to `FAILOVER_TIMEOUT` is 30 s + 120 s + the last pass." Record this in §6.2. |
| A5 | Major | `:125` (§4.3 item 1) | Each poll pass re-runs the full preamble (`show curpriv`, `show mode`) before `show failover` on each endpoint: up to three commands × two endpoints per pass. §3.3 widens `max_frequency` for `show curpriv`/`show mode` only to "preamble of each SSH session", which is correct, but the per-run count is not stated for the PO. | Add one sentence to §3.3 rows `asa_show_curpriv` and `asa_show_mode`: "During switch confirmation this is at most once per new SSH session per endpoint per pass, bounded by the 120 s budget." The PO approves the ceiling, not a vague "preamble". |
| A6 | Major | `:113` (§4.2 item 2), §3.3 row `:86` | The contract does not say that nothing else is sent on the Active session after the write (no `exit`, no follow-up read) and that the write is sent with the interactive transport, not `ssh.exec`. The CP executor sends writes via `ssh.exec` (`CpFailoverJobExecutor.java:603`); ASA has only the interactive shell. | Add to §4.2 item 2: "The write is the last command on that session; the worker sends nothing further and closes both sessions in `finally`." Add `transport = SSH_INTERACTIVE` explicitly to the write row (the table header says it, the row should too since it is the only CLASS_2 row). |
| A7 | Major | `:157` (§5.2 Check 5) | `Sync Skipped` is accepted as PASS. The code (`AsaFailoverChecks.java:371-375`) cites the Cisco command reference. It was not seen in the 2026-11-13 measurement (`ASA_FAILOVER_MEASUREMENT_2026_11_13.md:36-39` shows `Sync Done` only). Documented but unmeasured on the estate. | Add "(documented ASA 9.18(1)+ Config Sync Optimization; not yet observed on the estate)" to the Check 5 row. No rule change. |
| A8 | Major | `:144-146` (§5.1 item 6) and §8 | Q4 requires a `READY` readiness run within 60 minutes. The scheduled readiness pass runs every 4 hours, so in practice an operator must trigger an on-demand readiness run before every start. §8 does not say so, and the UI flow will refuse with `READINESS_NOT_FRESH` with no hint. | Add to §8 item 2 "Start failover": "If the latest readiness run is older than 60 minutes the dialog says so and offers Run readiness check first." This is wording for an existing refusal, not a feature. |
| A9 | Minor | `:3-6` header, `:8-11` notice | The notice still says "answers the open questions in §10" though all are answered in §11/§11.1. | Replace the status block with: "Status: DRAFT pending PO freeze. All questions Q1–Q7 answered (§11, §11.1); Q7 is a first-run blocker only. Freeze precondition: the Q3 gate named in §11.1." |
| A10 | Minor | `:64` (§3.1) | References the measurement finding that the estate's own habit is `failover active` on the standby. Good. But the table row "Fail-safe behavior on peer degradation" is reasoning, not evidence; a frozen contract should not carry a safety argument that is not from vendor documentation. | Shorten the row to "Not evaluated; both forms are documented by Cisco. The choice is the PO's 2026-11-13 decision, for cross-vendor symmetry." |
| A11 | Minor | `:211` (§7 item 3) | Says `FailoverVendor.CISCO_ASA.resumeSupported()` stays `false`. Verified (`FailoverVendor.java:14`). Also `executionAvailable()` is `false` today; the contract never names the flip. | Add to §3 or a new §3.4 "Implementation delta": gate row `asa_failover_inactive_switch` (SIGNED_OFF only at freeze), `FailoverVendor.CISCO_ASA` `available=true` plus the `writeMayDropSession` descriptor flag, one migration replacing `failover_dispatch_intent_delivery_check` (council F1), and the `max_frequency` widenings. Lists what the implementing diff may touch and nothing else. |
| A12 | Minor | `:48` (§2 ledger row) | Says `dispatch` claims in a separate transaction "before writing to the SSH channel". Correct per F4. Fine. But the row's write description still says "sets `failover_run.mutation_possible = true`" at `mutationAdmission`; per F3 it is `prepareDispatch` that sets it. | Change "`mutationAdmission(possibleSend=true)` sets" to "`prepareDispatch` sets". |

Items verified against the code and found correct, no edit: check numbering and blocking set (`AsaFailoverJobExecutor.java:248-253`, `AsaFailoverChecks.java:432-437`), the identity gate on `ha_pair_identity` with exact equality, Check 6 two-sample rule matching the measurement (`rerr` cumulative, `ASA_FAILOVER_MEASUREMENT_2026_11_13.md:31-35`), history read keeps the tail (`:55`), no `terminal pager 0` (PO 2026-11-15), concurrency and fence reuse (council F7–F9).

### A.2 Recommended answers to the open questions

| Question | Recommendation | One-line reason |
| --- | --- | --- |
| Q3 (session-dropping dispatch state) | **Accept Option A with D1–D9 as proposed, two amendments:** D2 as rewritten in edit A3 (timeout after flush is the only qualifying ending; flush failure stays `UNKNOWN`); D6 as wall-clock 120 s from `dispatch()` return (edit A4). | Options B/B-then-A make every successful switch an incident by design; C and D falsify or blur the audit record. A keeps "observation, never the reply, confirms" and leaves CP/PAN byte-identical (F5, F6, F10). |
| Q3 sub-decision D8 | Confirm: resume-return readers stay `REPLY_RECEIVED`-only and check_point-only. | `cisco_asa` has no return step; a new value must never leak into a CP-only path. |
| Q3 sub-decision D9 | Confirm wording "session dropped after send; confirmed by observation" / "…; not confirmed". | Never show a dropped session as OK before the two-sided serial pass. |
| Q7 (pilot pair) | Keep as a first-run blocker, not a freeze blocker. Choose the pair at pilot time from the quietest readiness history. `FW-FOXTROT-07` is a recommendation only. | The measurement found recent operator-initiated role moves on that "quiet" pair (`ASA_FAILOVER_MEASUREMENT_2026_11_13.md:46-50`); re-check before choosing. |
| Freeze gate (new) | The PO states in §11.1 whether this review discharges the 2026-11-13 item 6 council requirement for Q3. | Authority hierarchy forbids the engineering session from reconciling the two records. |

No other open question remains in the document.

---

## B. FortiGate: what an execution contract must contain

**Freeze readiness today: DO_NOT_FREEZE, and do not draft to freeze yet.** Two prerequisites are unmet and are not the contract's to decide:

1. **Design Q2 (per-member HA management addresses) is open** (`PO_DECISION_RECORD_2026_11_13_FAILOVER_ASA_FORTIGATE_PHASE0.md:19`). The adopted model (`FAILOVER_FORTIGATE_ASA_DESIGN_DRAFT.md:244-248`) requires two enrolled members. Live readiness is a one-device unit `fgt-single|<device id>` (`FgtFailoverJobExecutor.java:55`, `CpFailoverService.java:110`) whose every result is marked `PRIMARY_REPORT`. A switch confirmed from one address is one-sided evidence, which the evidence law forbids. Until two members with their own addresses and recorded serials exist, the confirmation predicate in §4 below cannot be written truthfully.
2. **The write literal has no citation in the repository.** `diagnose sys ha reset-uptime` is called "Fortinet's production method" in the design draft (`:135`) on the strength of side-session notes that are not in the repository (`:5-7`). The vendor semantics law requires official documentation in the repository before freezing a safety-critical semantic.

Once both are closed, the contract should have these sections, each grounded in a precedent:

| § | Section | Must contain | Grounding |
| --- | --- | --- | --- |
| 1 | Scope and unit | FGCP active-passive, exactly two members, each enrolled on its own HA management address with its own SSH trust record and recorded serial (`device_platform_facts` source `fgt_get_system_status`, `ha_pair_identity`). Refused fail-closed: a-a, `number of vcluster` > 1, FGSP, more than two members, standalone, override enabled, latched failover flag. VDOMs allowed, all HA commands in `config global`. | Design §3.2, §10 item 3; `FgtFailoverChecks.parseHaStatus` already parses mode and vcluster count; ASA contract §1. |
| 2 | Action class, RBAC, approvals, windows, ledger, concurrency | Verbatim reuse of ASA §2 with `vendor='fortinet'`, routes `/api/v2/fgt-failover/*`; `FailoverVendor.FORTINET` `resume=false`; `writeMayDropSession` set only if the measurement in §9 shows the session drops. | ASA §2; council D3, U5. |
| 3 | Command literals and gate table | Reads: `get system status`, `get system ha status`, `show full-configuration system ha`, `diagnose sys ha checksum cluster`, `diagnose sys ha dump-by group`, `execute ha failover status`, `get system performance status`, `get system arp`, `show system interface`, context moves. Write: `diagnose sys ha reset-uptime`, global context, once per run, on the verified primary only, CLASS_2, timeout, retry none. Widened `max_frequency` for pre, poll, post. Explicit "never sent" list from design §8.2. A session-carry read is **missing**: `diagnose sys session stat` is not approved (`PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md:34`); the PO must either approve it or record that FortiGate session continuity is not evaluated, as Check Point's is (design §2 item 2). | V247, V248/V249, design §8; PAN §4. |
| 4 | Target connection, session behaviour, reconnect and confirmation | Which address the write goes to (the primary's own HA-mgmt address), what happens to it (nothing documented: a per-member HA management address does not move with the role, unlike ASA). Confirmation predicate: in one poll pass both members answer on their own addresses, `get system status` serial equals the recorded serial for that address, `get system ha status` on both reports the former secondary's serial as Primary and the former primary's serial as Secondary, both `in-sync`, HA health OK. Poll 3 s, wall-clock budget to be set by measurement (FGCP election plus `ha-uptime-diff-margin` logic is not an ASA-shaped transition). | ASA §4 as template, corrected for addresses that do not swap; design §5.2 last paragraph is written for the single cluster address and must be replaced. |
| 5 | Preconditions | Request-time: as ASA §5.1 including the 60 min readiness freshness if the PO wants parity. Worker PRECHECK: checks 1–5, 7, 8 PASS; **check 8 must become fully blocking again** (override disabled, flag not latched, monitored-interface counts equal, and secondary HA uptime above `ha-uptime-diff-margin`), because the uptime margin is exactly what makes `reset-uptime` move the primary. Today the uptime term is information only (`FgtFailoverChecks.java:525-528`) because its semantics are unmeasured; that is acceptable for readiness and unacceptable for execution. | Design §4.2, §10 item 5; Argon review §1c; readiness record engineering note 2026-11-17. |
| 6 | Post-checks, timings, outcome classes | Same checks on both members; expected roles by serial; sessions carried only if §3 approves the read; Check 10 information. `SUCCEEDED` / `STOPPED` pre-write / `OUTCOME_UNKNOWN` table as ASA §6.3. | ASA §6. |
| 7 | Recovery, failback, point of no return | No return step, no second write. Failback is the same command on the new primary **but is impossible until the new secondary's HA uptime exceeds the margin** (default 300 s after its reset); the contract must state the earliest failback time and that check 8 enforces it. `reset_cnt` increments permanently (information). | Design §5.2 F1 side effects; Argon §1c. |
| 8 | UI flow | As ASA §8 with vendor badge `FortiGate` and the stepper without `RETURNING`. | ASA §8. |
| 9 | Real-environment validation plan | The one cluster; measurement of U-F1..U-F9 below is a precondition to the first switch, and some of them (session drop, prompt return, time to re-election) can only be measured by the attended write itself. | ASA §9. |
| 10/11 | Questions and PO answers | Q2 (addresses), session-carry read, poll budget, pilot. | ASA §10–11. |

### B.1 UNKNOWN vendor semantics that need official Fortinet documentation or a measurement before freeze

| ID | UNKNOWN | Needs |
| --- | --- | --- |
| U-F1 | What `diagnose sys ha reset-uptime` does exactly: resets this unit's HA uptime to zero and triggers re-election; whether the effect is persistent (no latch) and whether Fortinet labels it for testing or production. | Official FortiOS CLI reference or HA guide page cited in the repository. |
| U-F2 | Whether the command asks for confirmation (`y/n`) or prints anything, and whether the SSH session to the primary's own HA-mgmt address stays up after the role change. | Measurement (attended write). Decides `writeMayDropSession` for FortiGate (council U5). |
| U-F3 | Election order with `override disable`: monitored interfaces, then uptime above `ha-uptime-diff-margin`, then priority, then serial. Design §3.2 states it; no repository citation. | Official documentation cited; it is the whole basis of check 8 and of the write's expected effect. |
| U-F4 | Semantics and unit of the uptime field in `diagnose sys ha dump-by group` (absolute vs relative to peer; seconds vs other). First live run ended NOT_READY on it (readiness record engineering note). | Measurement on the cluster plus documentation; until then check 8's uptime term cannot block, and execution cannot be frozen. |
| U-F5 | Output shapes of `diagnose sys ha checksum cluster` and `execute ha failover status` on FortiOS 7.4; parsers accept documented forms only (`FgtFailoverChecks.java:25-26`). | Shape measurement (the readiness shape log already exists). |
| U-F6 | Whether `get system ha status` on 7.4 already reports uptime, priority and the failover flag, making `dump-by group` and `failover status` redundant (design §10 item 5 last bullet). | Measurement. |
| U-F7 | Time from `reset-uptime` to a settled two-member `in-sync` status; sets the poll budget. 120 s is borrowed from ASA, not measured. | Attended write measurement. |
| U-F8 | Whether a per-member HA management address (`ha-mgmt-interface`) answers for that physical unit regardless of role, and presents a per-unit host key. | Network team (Q2) plus measurement of the trust store once enrolled. |
| U-F9 | Session continuity read: `diagnose sys session stat` shape per VDOM and whether its count is comparable pre/post. Not approved. | PO decision, then shape measurement. |
| U-F10 | Check 7 version parity is `DERIVED` from HA sync (PO 2026-11-17 amendment). For execution the PO should confirm a derived parity suffices, or approve reading `get system status` on the second member once enrolled. | PO decision; no new command if both members are enrolled (the read is already approved). |

---

## C. Device commands each vendor's execution would send

Legend: R = read (CLASS_0), W = write (CLASS_2 operational state change). "Rollback" is what Overwatch does automatically: for every write the answer is **none**; recovery is always a new approved run or manual action. UNPROVEN marks a command whose semantics or output shape are not proven by repository evidence or by a vendor citation present in the repository.

### C.1 Cisco ASA

| # | Literal | R/W | When | Expected effect | Rollback | Evidence status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `show curpriv` | R | First command of every SSH session (pre, each poll pass, post), both endpoints | Privilege level; `<15` stops `PRIVILEGE_NOT_15` | n/a | Proven (V78, inventory use; `AsaFailoverJobExecutor.java:323`) |
| 2 | `show mode` | R | Second command of every session | `single` required; else `UNSUPPORTED_MODE` | n/a | Proven (V78; `:327-330`) |
| 3 | `show failover` | R | Pre: 2× per member 5 s apart; poll: 1× per member per pass; post: 2× per member | Roles, serials, links, monitored interfaces, versions, stateful counters | n/a | Proven on estate (V212/V222; measurement 2026-11-13) |
| 4 | `show failover state` | R | Pre and post, once per member | Configuration sync state | n/a | Proven for `Sync Done`; **`Sync Skipped` UNPROVEN on estate** (documented only) |
| 5 | `show failover history` | R | Pre and post, once per member (paged, tail kept) | Last role change age (information) | n/a | Proven on estate; reason text after `no failover active` UNPROVEN (never used by a rule) |
| 6 | `show conn count` | R | Pre and post, once per member | Session count; Check 7 blocking | n/a | Proven on estate |
| 7 | `show traffic` | R | Pre on Active, post on new Active | 1-min bytes/s (information) | n/a | Signed off V249; shape on estate not recorded in the documents read: **UNPROVEN shape** |
| 8 | `show arp statistics` | R | Pre on Active, post on new Active | ARP entry count (information) | n/a | Same as 7: **UNPROVEN shape** |
| **9** | **`no failover active`** | **W** | Once per run, on the verified Active (serial = `preActiveSerial`), after checks 1–8 PASS, last command on that session | Active steps down to `Standby Ready`; mate becomes Active; management IPs swap with the roles | **None.** Failback is the same literal on the new Active under a new approval | Effect documented (Cisco Command Reference A–H, cited in contract §3.1). **UNPROVEN:** prompt return vs session drop (U1), time to settled roles (U3) |

Never sent (contract §3.1, design §8.2): `failover active`, `failover reset`, `failover reload-standby`, `failover exec`, `write standby`, `changeto system` (removed by edit A1), `terminal pager 0`.

### C.2 FortiGate (would-be execution; nothing approved today beyond readiness reads)

| # | Literal | R/W | When | Expected effect | Rollback | Evidence status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `get system status` | R | Start of every session, each member | Serial for identity, version, VDOM mode | n/a | Proven (inventory; serial parse PO 2026-11-13) |
| 2 | `config global` / `end` | R (context move) | Around every HA read and the write when VDOMs are on | Context only | n/a | Proven (`fgt_context_moves`, live 2026-11-17) |
| 3 | `get system ha status` | R | Pre, poll, post, each member | Mode, members, health, sync, HBDEV/MONDEV | n/a | Proven (one estate shape 2026-09-26 plus documented forms) |
| 4 | `show full-configuration system ha` | R | Pre and post, each member | `override`, `ha-uptime-diff-margin`, `session-pickup`, priority | n/a | Proven (approved read) |
| 5 | `diagnose sys ha checksum cluster` | R | Pre and post | Checksums equal across members | n/a | Approved V247; **UNPROVEN shape** |
| 6 | `diagnose sys ha dump-by group` | R | Pre and post | Per-member HA uptime, reset count | n/a | Approved V247; **UNPROVEN semantics** (U-F4) |
| 7 | `execute ha failover status` | R | Pre and post | Failover flag latched or not | n/a | Approved V247; **UNPROVEN shape** |
| 8 | `get system performance status` | R | Pre and post on primary | Traffic rate (information) | n/a | Signed off V249; **UNPROVEN shape** |
| 9 | `get system arp` (per VDOM via `config vdom` / `edit <vdom>` / `end`) | R | Pre and post on primary | ARP count (information) | n/a | Signed off V249; **UNPROVEN shape** |
| 10 | `show system interface` | R | Pre and post when VDOMs are on | VDOM list for ARP | n/a | Proven (inventory read) |
| 11 | `diagnose sys session stat` | R | Would be pre and post per VDOM | Session count for continuity | n/a | **Not approved; UNPROVEN** |
| **12** | **`diagnose sys ha reset-uptime`** | **W** | Once per run, in `config global` on the verified primary, after checks PASS including a blocking uptime margin | Primary's HA uptime resets to zero; with override disabled and the secondary's uptime above the margin, the secondary is elected primary; persistent, no latch | **None.** Failback is the same literal on the new primary, possible only after the new secondary's uptime exceeds the margin | **UNPROVEN:** no vendor citation in the repository, effect, confirmation prompt, session behaviour and settle time unmeasured (U-F1, U-F2, U-F3, U-F7) |

Never sent (design §8.2, PO 2026-11-13 and Argon §1c): `execute ha failover set 1`, `execute ha failover unset 1`, `diagnose sys ha reset-uptime-primary-only`, any `config system ha` change, `diagnose sys ha checksum recalculate`, `execute ha manage`.

---

## Summary for the PO

- **ASA:** FREEZE_WITH_EDITS. Twelve edits, four blocking (A1–A4), all deletions or clarifications. Q3: accept Option A with D2 and D6 tightened as above. The PO decides whether this review discharges the 2026-11-13 council requirement. The only write is `no failover active`, approved in Q1; its session behaviour is proven only by the pilot.
- **FortiGate:** DO_NOT_FREEZE. No contract can be written truthfully until per-member addresses exist (Q2) and `diagnose sys ha reset-uptime` has an official citation in the repository plus the uptime-margin semantics are measured. Ten UNKNOWNs listed; the write literal itself is UNPROVEN.
- **Write list for approval:** two literals in total, one per vendor, in tables C.1 row 9 and C.2 row 12. Neither has an automatic rollback.
