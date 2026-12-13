# FortiGate (FGCP active-passive) failover execution contract

**Status:** FROZEN — PO APPROVED 2026-12-02 09:45 (chat, verbatim "onay ok kontratı doldur devam et"): the Product Owner
APPROVED the FortiGate failover write literal `diagnose sys ha reset-uptime` (on the current primary, HA override
disabled) and the freeze of this FortiGate failover execution contract. Decision record:
`PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md` (RATIFIED). Vendor evidence:
`FGT_HA_FAILOVER_COMMAND_RESEARCH_2026_12_02.md`.

**Amendment A1 — FROZEN, PO APPROVED 2026-12-03 00:11** (decision record
`PO_DECISION_RECORD_2026_12_03_FGT_FAILOVER_PAIR_A1.md`, RATIFIED): the two-member FortiGate pair enrolled on per-unit
(`ha-mgmt`) addresses. It amends §1, §4, §5, §6, §8 and §10 as written in the "Amendment A1" chapter at the end of this
document; where that chapter and an earlier section differ for a pair unit, the chapter governs. The single-address unit
is unchanged.

Scope of this document: the sections the external freeze review (`FABLE_FAILOVER_FGT_ASA_FREEZE_REVIEW_2026_11_30.md`
part B) requires of a FortiGate execution contract. Everything not stated here is the Palo Alto flow unchanged
(`FAILOVER_EXECUTION_PAN_CONTRACT.md`, `FAILOVER_EXECUTION_CP_CONTRACT.md`: approvals, windows, roles, ledger, incidents,
fleet fence, run screen).

**Review deviations accepted by the PO.** The review of 2026-11-30 said "DO_NOT_FREEZE" until (1) per-member HA
management addresses exist (design question Q2) and (2) the write literal has an official citation in the repository.
(2) is closed by `FGT_HA_FAILOVER_COMMAND_RESEARCH_2026_12_02.md` §1. (1) is **not** closed: the PO froze the contract
for the one-address unit, which means the confirmation of the switch is one-sided evidence (the unit answering on the
cluster address reports both roles). That is recorded here as an accepted risk (§4, §10), not reconciled away.
A second open point is reported, not reconciled: `PO_DECISION_RECORD_2026_11_13_FAILOVER_ASA_FORTIGATE_PHASE0.md` item 6
routes the session-drop dispatch state through the decision council and the code-review plugin before it is built; this
contract adds a FortiGate-only delivery value (§4) on the PO's 2026-12-02 brief, behind the person review before ship.

## 1. Scope and unit

- **Unit:** the FortiGate single-address FGCP unit, `cluster_ref = fgt-single|<device id>`: one enrolled FortiGate
  gateway (its cluster management address), readiness on (`UI2_FGT_FAILOVER_READINESS=on`), no corroborated peer of its
  own. Exactly one member is bound to the approval and to the run (`V297__fgt_failover_execution.sql` widens
  `failover_approval.failover_request_binding` and `ui2_failover_run_guard` for this one shape only; every other unit
  still binds exactly two members).
- **Accepted:** FGCP **active-passive**, exactly two members listed by `get system ha status` (one Primary, one
  Secondary), virtual clustering off (`number of vcluster: 1`), HA health OK, both members `in-sync`, HA override
  **disabled**, no failover flag latched. VDOMs are allowed; the HA reads and the write run in `config global` when VDOMs
  are on (the approved context moves).
- **Refused (fail closed, nothing sent):** active-active, virtual clustering, FGSP, standalone, more or fewer than two
  members, override enabled, latched failover flag, out-of-sync, health not OK, any blocking readiness check not PASS.
- **Not covered:** virtual systems, scheduled starts (immediate start only), resume. A two-member FortiGate pair
  enrolled on per-unit addresses was not covered on 2026-12-02; it is covered by Amendment A1 (end of this document).

## 2. Action class, RBAC, approvals, windows, switches, ledger, concurrency

- **Action class:** CLASS_2 operational state change (Java `ActionClass.CLASS_2_OPERATIONAL_STATE_CHANGE`, gate
  `action_class = operational-state-change`), like `clusterXL_admin down` and the PAN suspend. Never console-submittable.
- **Routes:** `/api/v2/fgt-failover/*` with the Palo Alto actions and roles: approvals (`cp_failover_approve`), runs
  (`cp_failover_start`), incident release (`cp_failover_incident_release`, security_admin). No resume and no config sync.
- **Approval policy:** as CP/PAN — `ADMIN_SINGLE` (a security_admin acting alone: one dialog, the request approves itself
  and starts at once, PO rule "admin one action") or `OPERATION_ADMIN_TWO_PERSON` (operation_admin plus a second, distinct
  approver). Request validity window 30 to 120 minutes (`MIN_APPROVAL_WINDOW` / `MAX_APPROVAL_WINDOW`).
- **Switches, all must allow:**
  1. the global `NEXUS_FAILOVER_MUTATION_ENABLED=true` (process setting, service and worker);
  2. the FortiGate readiness switch `UI2_FGT_FAILOVER_READINESS=on` (the unit exists only then);
  3. the **FortiGate failover execution switch**: a database row (`failover_vendor_execution_switch`, vendor `fortinet`),
     seeded **OFF**, changed only by a `security_admin` (route action `fgt_failover_execution_switch`) with a mandatory
     reason of 8 to 500 characters, audited (`fn_audit_capture`, reason and actor tier-2 redacted). Read on every
     request and by the worker before any device contact and again immediately before the write. A missing or
     unreadable row is OFF.
- **Ledger:** the CP/PAN dispatch ledger unchanged: `prepareDispatch` (intent, attempt, `mutation_possible=true`)
  before the send; one claimed send; `confirmDispatch` only on observed roles; any stop after the send is
  `OUTCOME_UNKNOWN` with an incident (quarantine) that a security_admin releases.
- **Concurrency:** the estate-wide failover fence (one failover write at a time, `fleet.failover.execution` task lease,
  `UNRESOLVED_DISPATCH`, `OPEN_INCIDENT`) applies unchanged; job type `fgt_cluster_failover`, worker purpose
  `FAILOVER_EXECUTION`, failover module.

## 3. Command literals and gate table

Every command the run sends resolves through its `gate_registry` row before the first contact; a row that does not
resolve KNOWN for the required reads, or for the write, stops the run before any contact (`COMMAND_GATE_UNAVAILABLE`).
Information reads that are not signed off are not sent and leave their check UNKNOWN.

| # | Gate id | Literal | R/W | Shell | When | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `fgt_get_system_status` | `get system status` | R | top (once in `config global` when refused) | pre; before the write on the write's own session; every poll pass; post | SIGNED_OFF (inventory) |
| 2 | `fgt_context_moves` | `config global` / `config vdom` / `edit <vdom>` / `end` | R (context) | context | around global reads, the write and per-VDOM ARP | SIGNED_OFF |
| 3 | `fgt_get_system_ha_status` | `get system ha status` | R | cli | pre; every poll pass; post | SIGNED_OFF (inventory) |
| 4 | `fgt_show_full_configuration_system_ha` | `show full-configuration system ha` | R | top_or_global | pre; post | SIGNED_OFF |
| 5 | `fgt_failover_checksum_cluster` | `diagnose sys ha checksum cluster` | R | top_or_global | pre; post | SIGNED_OFF (V247) |
| 6 | `fgt_failover_dump_by_group` | `diagnose sys ha dump-by group` | R | top_or_global | pre; post | SIGNED_OFF (V247) |
| 7 | `fgt_failover_ha_failover_status` | `execute ha failover status` | R | top_or_global | pre; post | SIGNED_OFF (V247) |
| 8 | `fgt_failover_performance_status` | `get system performance status` | R | top_or_global | pre; post (information) | as signed off (V248/V249) |
| 9 | `fgt_failover_arp` | `get system arp` | R | top_or_global (per VDOM) | pre; post (information) | as signed off (V248/V249) |
| 10 | `fgt_show_system_interface` | `show system interface` | R | global | pre; post, multi-VDOM only (VDOM list) | SIGNED_OFF (inventory) |
| **11** | **`fgt_failover_reset_uptime`** | **`diagnose sys ha reset-uptime`** | **W** | top_or_global (`config global` when VDOMs are on) | **once per run, on the verified primary** | **SIGNED_OFF — PO 2026-12-02 09:45** |

Write row: timeout 30 s, retry none, `max_frequency` "once per FortiGate failover run (1 per request), on the verified
primary only; never console-submittable". The reads keep their own rows; their `max_frequency` text records the
failover use (pre and post once; `get system status` and `get system ha status` also once per poll pass, default every
10 s for at most 300 s). No read is added: `diagnose sys ha dump-by group` is already gated; `diagnose sys ha history
read` and `show system ha` are **not used** (`show full-configuration system ha` covers override, margin and pickup).

**Never sent:** `execute ha failover set 1`, `execute ha failover unset 1`, `diagnose sys ha reset-uptime-primary-only`,
any `config system ha` change (priority, override, margin), `diagnose sys ha checksum recalculate`, `execute ha manage`,
`execute reboot`, `diagnose sys session stat`, `diagnose sys ha history read`, any answer to any prompt.

## 4. Target connection, session behaviour, reconnect and confirmation

- **Address:** the one enrolled cluster address of the unit (its `ssh_exec` endpoint), trusted host key required
  (`TRUSTED_CONNECTION_REQUIRED` otherwise; a mismatching key is never accepted for failover execution). The inventory
  has no per-unit (reserved management) address for this unit; when one exists the unit is a two-member pair and out of
  scope (§1).
- **Before the write**, on the write's own fresh session (in `config global` when VDOMs are on): `get system status`
  must name the serial the pre-check saw as Primary; else stop before anything is sent (`PRIMARY_CHANGED_BEFORE_WRITE`,
  `PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE`). Then the mutation admission and both switches again, then ledger-before.
- **The write** is sent once, never recorded in the job transcript, its answer text never stored:
  - prompt back with no text or with text → `REPLIED` (delivery `REPLY_RECEIVED`);
  - a CLI error → `REFUSED`: stop, OUTCOME_UNKNOWN with incident, no poll (`WRITE_REFUSED_BY_DEVICE`);
  - any `(y/n)` question → never answered: `UNEXPECTED_PROMPT_NOT_ANSWERED`, OUTCOME_UNKNOWN with incident (no prompt is
    documented for this command, so none is ever answered);
  - **the channel drops or times out after the literal was written → SENT**, never a failure and never a success:
    delivery `SESSION_DROPPED_AFTER_SEND` (new value; never a reply); the run goes on to the confirmation;
  - nothing could be written → delivery `UNKNOWN`, OUTCOME_UNKNOWN with incident.
- **Confirmation (CONFIRM, step `CONFIRMING`):** every poll interval (setting `UI2_FGT_FAILOVER_POLL_SECONDS`, default 10,
  bounds 3-60) until the budget (setting `UI2_FGT_FAILOVER_CONFIRM_BUDGET_SECONDS`, default 300, bounds 60-900) counted
  from the send: reconnect to the cluster address, `get system status`, `get system ha status`. **Settled** when the
  unit answering is the former secondary (serial), the HA status lists it as Primary and the former primary as Secondary,
  mode a-p, health OK, both `in-sync`. A pass that cannot connect or read counts as unreachable and is polled again. An
  answering serial that is neither of the two pre-check serials stops `IDENTITY_MISMATCH`. Settled → `confirmDispatch`
  (ledger-after); budget ended first → `SENT_NOT_CONFIRMED` (OUTCOME_UNKNOWN with incident, never success).
- **Evidence grade (accepted risk):** the confirmation is the report of the unit answering on the cluster address
  (`basis: PRIMARY_REPORT`), not two independent observations. The PO accepted this for the one-address unit.

## 5. Preconditions

- **Request time (service):** vendor gate (§2 switches), the unit is the single-address FGCP unit, immediate start only
  (`FGT_SCHEDULE_NOT_OFFERED` for a schedule), trusted host key on the member, approval window and roles as PAN.
- **Worker PRECHECK (step `PRECHECK`):** both switches and the mutation admission; every required read gated; then the
  readiness reads and checks on the cluster address, recorded as phase `pre`:
  - checks 1-5, 7, 8 must PASS (check 6 sessions carried: not evaluated; check 9 last failover: information; check 10
    traffic and ARP: information);
  - the answering unit is the reported Primary (`ANSWERED_BY_SECONDARY` otherwise);
  - override disabled (check 8, restated);
  - Configuration Status in-sync for both members (check 4) and checksums equal;
  - exactly two members (check 1);
  - session pickup recorded (check 5 requires `session-pickup enable`; connectionless and NAT pickup are information);
  - the uptime difference already exceeding the margin is **not** required (the write creates it); the secondary's HA
    uptime against `ha-uptime-diff-margin` is recorded as information (its field semantics are unmeasured, M5).
  Any refusal stops before anything is sent: outcome `FAILED_PRECHECK` with the check named.

## 6. Post-checks, timings, outcome classes

- **POSTCHECK (step `POSTCHECK`):** the same reads and checks again (phase `post`), the roles must still be swapped
  (`UNEXPECTED_ROLES` otherwise), every blocking check PASS (`POSTCHECK_FAILED` otherwise); traffic and ARP (check 10)
  compared with this run's pre-check as information; plus the information row "Switch measurement" (check 11):
  `writeAnswer`, `sessionDropped` (true / false / UNKNOWN), `settleSeconds`, `polls`, `unreachablePolls`, the poll
  settings. Derived values only.
- **Outcomes:**

| Outcome | Meaning | Stored as |
| --- | --- | --- |
| `SUCCEEDED` | roles confirmed and every post-check passed | run DONE, outcome `SUCCEEDED`, message `NO_PROBLEMS_FOUND` |
| `FAILED_PRECHECK` | a check or the identity refused before the write; nothing sent | run STOPPED, outcome `FAILED_PRECHECK`, the reason as message |
| `FAILED` | stopped before the write for any other reason (switch off, gate, window, admission, connection); nothing sent | run STOPPED, outcome `FAILED`, the reason as message |
| `SENT_NOT_CONFIRMED` | the write was sent (or may have been) and the new roles were not confirmed in the budget | run STOPPED, outcome `OUTCOME_UNKNOWN`, message `SENT_NOT_CONFIRMED`, incident |
| after the write, any other stop | post-check failure, refused write, prompt, owner loss, uncertain delivery | run STOPPED, outcome `OUTCOME_UNKNOWN`, the reason as message, incident |

Never "success" without the observed roles.

## 7. Recovery, failback, point of no return

- The point of no return is the send of `diagnose sys ha reset-uptime`. There is no return step and no second write:
  Overwatch **never fails back automatically**.
- Failback is the same command on the new primary, through a **new** request and approval, possible only once the new
  secondary's HA uptime exceeds `ha-uptime-diff-margin` (default 300 s after its own reset); before that the election
  does not move the role back (`FGT_HA_FAILOVER_COMMAND_RESEARCH_2026_12_02.md` §1, §3). `reset_cnt` increments
  permanently (information).
- A run that ends OUTCOME_UNKNOWN leaves an incident; the operator verifies the roles on the device (or by a readiness
  run) and a security_admin releases the incident with a reason. Nothing is resent.

## 8. UI

- The failover detail of a FortiGate unit shows the execution switch (On / Off / Unknown, the age of the setting); a
  security_admin turns it on or off with a reason. aiview sees the state, never the button or the actor.
- The Fail over button appears for the unit while the server offers execution (`executionOffered`: readiness on, switch
  ON, single-address unit, role may start); it is enabled only while the latest readiness is READY and no incident or
  refusal applies.
- The dialog names the method (reset-uptime, override disabled), that the session may drop, that there is no return
  step and no automatic failback, and the one-dialog path for a security_admin acting alone.
- The run stepper is **Pre-checks → Fail over → Confirm new roles → Post-checks** (no Return), with live state and
  the result in words; check 11 is shown in words. Masked (aiview) names only.

## 9. Real-environment validation plan (tonight's pilot)

The one FGCP cluster, attended by the PO. Recommended (not enforced by code): a READY readiness run shortly before the
start, so the button is enabled; the run repeats every pre-check itself. The UNKNOWNs below are measured by this run and recorded in check 11; the run is `REAL_ENV_VALIDATED`
only after the PO confirms the roles on the device.

## 10. UNKNOWN list

| ID | Unknown | Handling |
| --- | --- | --- |
| U-F2 / M1 | SSH session on the cluster address during the role change | measured (`sessionDropped`); a drop after the send is SENT |
| U-F7 / M2 | settle time | measured (`settleSeconds`); budget default 300 s, settable |
| M3 | exact answer of `diagnose sys ha reset-uptime` | classified (`writeAnswer`), never stored |
| U-F8 / M4 | whether the unit taking the cluster address presents the same SSH host key | not accepted automatically; a different key ends `SENT_NOT_CONFIRMED` and the roles are verified on the device; the PO may check the two units' host keys before the pilot |
| U-F4 / M5 | uptime field semantics of `dump-by group` | information only |
| U-F9 | session continuity read | not approved; check 6 not evaluated |
| Q2 | per-unit management addresses | single-address unit: open, one-sided confirmation accepted (§4); a pair enrolled on per-unit addresses: Amendment A1 (both members observed directly) |

## 11. PO questions and answers

| Question | Answer |
| --- | --- |
| Approve `diagnose sys ha reset-uptime` on the current primary, override disabled? | APPROVED 2026-12-02 09:45 |
| Freeze this contract for the one-address unit (one-sided confirmation)? | APPROVED 2026-12-02 09:45 |
| Approve `diagnose sys session stat`? | Not asked; session continuity not evaluated |
| Per-member addresses (Q2)? | Answered for an enrolled pair by Amendment A1 (PO 2026-12-03 00:11) |
| A1 item 1: reads on the secondary's own address (count doubles), text-only migration? | APPROVED 2026-12-03 00:11 (V299) |
| A1 item 2: refuse a failback inside `ha-uptime-diff-margin`? | No: warning only, never a refusal (PO 2026-12-03 00:11, PO 2026-11-18) |
| A1 item 3: `ha-mgmt-status` as a precondition? | No: information only (PO 2026-12-03 00:11) |

## Commands for PO approval

| Literal | Class | Where | Approval |
| --- | --- | --- | --- |
| `diagnose sys ha reset-uptime` | CLASS_2 write | the verified current primary, via the enrolled cluster address, `config global` when VDOMs are on, once per run | **APPROVED — PO 2026-12-02 09:45** |
| `get system status`, `get system ha status`, `show full-configuration system ha`, context moves | CLASS_0 read | as §3 | already approved (inventory / readiness) |
| `diagnose sys ha checksum cluster`, `diagnose sys ha dump-by group`, `execute ha failover status` | CLASS_0 read | as §3 | already approved (PO 2026-11-17) |
| `get system performance status`, `get system arp`, `show system interface` | CLASS_0 read | as §3, information | as already signed off |

## Amendment A1 — two-member pair on per-unit (`ha-mgmt`) addresses (FROZEN, PO 2026-12-03 00:11)

Synthetic identities only: pair `CLS-ROMEO-01`, members `FW-TANGO-01` (`192.0.2.11`) and `FW-TANGO-02` (`192.0.2.12`).
No new device command, no schema change, no new unit-reference scheme. Decision record:
`PO_DECISION_RECORD_2026_12_03_FGT_FAILOVER_PAIR_A1.md`.

### A1 §1 — Unit

- **Pair unit:** a `fortinet` unit reference that is not `fgt-single|…`, resolves to exactly two enrolled gateway
  members, whose two device rows both carry the same raw `devices.cluster_member_ref` starting with `fgt-ha|` (inventory's
  serial-corroborated pair claim, `FortiGatePlan.haPairClaim` / `recordHaPairClaim`), and for which `ha_pair_identity`
  (V209) holds a row. The listing name is never enough (`JooqDeviceRepository.fortigatePair`). Failure before any contact:
  `PAIR_NOT_SERIAL_CORROBORATED`.
- Once the second member is enrolled and both inventories ran, the `fgt-single|` unit of the first member disappears and
  the pair appears; no operator choice between the two shapes.
- Approvals and runs bind both members (`target_member_ids`, V297 already admits two `fortinet` members); the mutation
  admission compares both; the run guard quarantines both on any post-send stop; a later run overlapping either member is
  blocked (`OPEN_INCIDENT`). An incident left by a single-address run on one member keeps fencing the pair by overlap.
- Accepted / refused shapes as §1 (active-passive, two members, health OK, in-sync, override disabled on **both** members).

### A1 §4 — Connection, the write and the confirmation

- Each member is read on its own endpoint with its own credential reference and its own trusted host key
  (`TRUSTED_CONNECTION_REQUIRED` per member). One reader serves both members and one step sequence numbers all attempts.
- **Identity gates** (exact string equality, in memory, reported as relationships): G1 each member answers with its own
  recorded serial (`IDENTITY_MISMATCH` / `RECORDED_SERIAL_MISSING`); G2 the two answering serials differ
  (`SAME_UNIT_ON_BOTH_ADDRESSES`); G3 each member's own HA status lists exactly one Primary and one Secondary whose
  serials are the two answering serials (`PEER_NOT_CORROBORATED`); G4 both views name the same Primary
  (`ROLE_VIEWS_DISAGREE`); G5 the `ha_pair_identity` serials equal the two answering serials (`PAIR_IDENTITY_MISMATCH`
  FAIL / `PAIR_IDENTITY_NOT_RECORDED` UNKNOWN). Roles come from G3/G4 on every run, never from stored roles, names or order.
- **Before the write**, on a fresh session to the current primary's own address (`config global` when VDOMs are on):
  `get system status` must name the pre-check primary's serial **and** `get system ha status` on the same session must
  still list it as Primary and the peer as Secondary (a unit-pinned address answers `get system status` with its own
  serial whatever its role); else `PRIMARY_CHANGED_BEFORE_WRITE` / `PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE`, nothing sent.
  Then the mutation admission with both members, both switches again, ledger-before on the primary, the one write.
- **Confirmation:** every poll pass reads the former secondary first, then the former primary, each on its own address
  (`get system status`, `get system ha status`). **Settled** only when, in the same pass, the former secondary answers
  with its pinned serial and its own HA status lists it as Primary and the former primary as Secondary (A-P, health OK,
  both in-sync), **and** the former primary answers with its pinned serial and independently reports the same swapped
  roles. A member that cannot be read is counted per member and polled again. An address answering with another serial
  stops at once: `MEMBER_IDENTITY_CHANGED` (also catches a floating address enrolled as a member). The former primary's
  report alone is never a confirmation; budget exhausted → `SENT_NOT_CONFIRMED`. Evidence basis `BOTH_MEMBERS_DIRECT`
  replaces `PRIMARY_REPORT` for the pair.

### A1 §5 — Preconditions

- Request time: the unit is the single-address unit **or** a pair unit; trusted host key on **every** member; immediate
  start only.
- PRECHECK: both members read; a member not read → readiness `UNKNOWN` (`MEMBER_UNREACHABLE`), execution
  `FAILED_PRECHECK`; G1-G5; each of checks 1-9 evaluated on each member's own observation and combined (PASS only if both
  PASS, FAIL if either FAILs, otherwise UNKNOWN; `basis: BOTH_MEMBERS`); `ANSWERED_BY_SECONDARY` does not apply to a pair
  member; override disabled on both members (`OVERRIDE_NOT_DISABLED`). A pair is READY whichever member is primary.
- Failback margin (PO item 2): when a FortiGate switch was dispatched on either member less than
  `ha-uptime-diff-margin` ago (ledger time; 300 s when not reported), check 8 carries `warning: UPTIME_MARGIN_NOT_ELAPSED`
  as information. **Never a refusal.**
- `ha-mgmt-status` (PO item 3): `haMgmtEnabled` on check 8, information only.

### A1 §6 — Post-checks and rows

- POSTCHECK reads both members again, re-applies G1-G5, requires the swapped roles in both views (`UNEXPECTED_ROLES`)
  and every combined blocking check PASS (`POSTCHECK_FAILED`).
- Check rows are written per member device id: check 1 PASS carries `role: ACTIVE` on the primary and `STANDBY` on the
  secondary; check 10 is the primary's reading, the secondary's row `NOT_EVALUATED` / `NOT_ACTIVE_MEMBER`; in the post
  phase check 10 compares the new primary with the former primary's pre-check reading (`acrossMembers: true`).
- Check 11 (information) adds `newPrimaryDirect`, `formerPrimaryDirect`, `unreachablePollsNewPrimary`,
  `unreachablePollsFormerPrimary`, `basis: BOTH_MEMBERS_DIRECT`; outcomes as §6.

### A1 §8 — UI

- The pair is offered execution as the single-address unit (`executionOffered`, `canApprove`, `canStart`;
  `canSchedule` stays false). The dialog says each member is read on its own address, the command goes to the current
  primary only, both members confirm, and failing back is a new failover the other way.
- The member columns of a pair never read "as the primary reports"; the confirming step says it waits for the former
  secondary to answer as primary on its own address and the former primary to agree. Masked (aiview) names only.
- Amendment 2026-12-13 (screens): the readiness card of a two-member FortiGate unit reads "FortiGate · FGCP active-passive
  (each member read on its own address)"; the one-member unit keeps "(as the primary reports)". A finished (DONE) FortiGate
  run, not masked, adds one sentence under "Failover verified": the former primary stays secondary, nothing moves back by
  itself, and failing back is a new failover on the new primary through a new request and approval, possible once the new
  secondary's HA uptime is above the margin (300 s by default, a device setting). Words only; no number is read from the
  device. The readiness check words (checks 5, 8, 11 and the Check Point check 13 wording) are produced under a guarded
  path and are not changed here. Status line unchanged (FROZEN).

### A1 §10 — UNKNOWNs

| ID | Unknown | Handling |
| --- | --- | --- |
| A1-U1 | semantics of `ha-mgmt-status` | information only (`haMgmtEnabled`) |
| A1-U2 | a floating cluster address enrolled as one member | G1-G5 cannot see it before the write; the pinned-identity rule ends the run `MEMBER_IDENTITY_CHANGED` (OUTCOME_UNKNOWN, incident) |
| A1-U3 | a failback sent inside `ha-uptime-diff-margin` | warned on check 8, never refused; may end `SENT_NOT_CONFIRMED` with an incident |
| A1-U4 | per-unit override / priority not synchronised by FGCP | override required disabled on both members (only adds refusals) |

Status: `AUTOMATED_VALIDATED` after merge; `REAL_ENV_VALIDATED` only after an attended pair run with PO role
confirmation on the device and a reverse-direction (failback) run.
