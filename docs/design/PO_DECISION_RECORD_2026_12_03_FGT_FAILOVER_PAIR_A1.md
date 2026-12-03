# PO decision record -- 2026-12-03: FortiGate failover Amendment A1 (two-member pair on per-unit addresses) frozen

**Status: RATIFIED -- PO APPROVED 2026-12-03 00:11 (relayed by the PO session in the implementation directive of lane
G1690).** Implementation authority for Amendment A1 of `FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md` (FROZEN):
the FortiGate two-member FGCP pair enrolled on each member's own (`ha-mgmt`) address. Context:
`PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md` (the write literal and the single-address unit), the
external design consultation `FGT_FAILOVER_PAIR_HAMGMT_AMENDMENT_FABLE_2026_12_03.md` (Fable, DRAFT proposal, its §5 PO
items) and the cross-check `FGT_FAILOVER_PAIR_HAMGMT_AMENDMENT_CARBON_2026_12_03.md` (Argon). The two consultation
documents live in the PO design worktree; their binding content is restated in the contract amendment, not here.
Identities in this record are synthetic (`CLS-ROMEO-01`, `FW-TANGO-01` on `192.0.2.11`, `FW-TANGO-02` on `192.0.2.12`).

## Request

Fail over a two-member FortiGate pair whose members are enrolled on their own addresses, confirm the switch on both
members, and fail back the other way, without changing the single-address unit (`fgt-single|<device id>`) delivered
on 2026-12-02.

## Decision (PO 2026-12-03 00:11) on the three confirmation items of the Fable proposal §5

1. **Gate-row scope -- APPROVED.** The already-approved FortiGate reads may run on the secondary member's own address;
   for a pair the per-run read count doubles. Recorded by the text-only migration
   `V299__fgt_failover_pair_gate_texts.sql` (number reserved through `reserve-migration.sh`). No new device command, no
   new gate row, no schema change.
2. **Failback uptime margin -- WARN ONLY, NEVER REFUSE.** `UPTIME_MARGIN_NOT_ELAPSED` is **not** a refusal. "The
   operator must be able to run readiness checks and failover/failback back-to-back" (PO 2026-12-03 00:11) and "warn,
   do not refuse" (PO 2026-11-18). When an earlier FortiGate switch on either member was dispatched less than
   `ha-uptime-diff-margin` ago (Overwatch's own ledger time; 300 s when the configuration does not report a margin),
   check 8 carries the warning as information; the run starts and runs as usual.
3. **`ha-mgmt-status` -- INFORMATION ONLY.** Recorded on check 8 as `haMgmtEnabled` (true / false / UNKNOWN); never a
   precondition. The pinned-identity rule of the confirmation (`MEMBER_IDENTITY_CHANGED`) is the guard.

Cross-check adopted (Argon, 2026-12-03): on the write's own session to the current primary, `get system status` **and**
`get system ha status` are both read (both already gated before the write by V297), because a unit-pinned address
answers `get system status` with its own serial whatever its role.

## Command table (unchanged literals)

| Literal | Gate id | Class | Where (pair) | Approval |
| --- | --- | --- | --- | --- |
| `diagnose sys ha reset-uptime` | `fgt_failover_reset_uptime` | CLASS_2 operational state change | the current primary's own address, once per run | `PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md` |
| `get system status`, `get system ha status` | existing rows | read | each member's own address: pre, the write's own session (primary), every poll pass, post | earlier records; scope by this record |
| the other readiness reads and context moves | existing rows | read | each member's own address: pre, post | earlier records; scope by this record |

Never sent: unchanged from the 2026-12-02 record.

## What this record changes

- A pair unit is a `fortinet` reference that is not `fgt-single|`, resolves to exactly two enrolled gateways, whose
  two device rows both carry the same raw `fgt-ha|` reference (inventory's serial-corroborated pair claim), and for which
  `ha_pair_identity` holds a row. No new reference scheme.
- Readiness and execution read both members on their own addresses, apply identity gates G1-G5, combine checks 1-9
  (PASS only if both PASS), send the one write to the member that is primary now, lock both members, and confirm only
  when the former secondary itself answers as primary and the former primary agrees in the same pass. Failback is a new
  run that resolves the roles afresh.
- The service and the controller offer execution for the pair as for the single-address unit (immediate start only,
  trusted host key on every member).

## What this record does not change

The single-address unit and its tests; scheduled FortiGate starts (none); automatic failback (none); resume (none);
session continuity read (not approved). Status after merge: `AUTOMATED_VALIDATED`. `REAL_ENV_VALIDATED` only after an
attended pair run with PO role confirmation on the device and a second run in the reverse direction (failback).
