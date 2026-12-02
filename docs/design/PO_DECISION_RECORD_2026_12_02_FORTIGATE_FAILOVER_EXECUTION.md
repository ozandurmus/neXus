# PO decision record -- 2026-12-02: FortiGate failover execution (reset-uptime) approved and contract frozen

**Status: RATIFIED -- PO APPROVED (chat, 2026-12-02 09:45, relayed by the PO session).** Implementation authority for
the FortiGate failover execution of `FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md` (FROZEN) and its one write gate
row. Context: `PO_DECISION_RECORD_2026_11_13_FAILOVER_ASA_FORTIGATE_PHASE0.md` item 3 (reset-uptime chosen as the design
method), `PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md` (the readiness reads),
`FABLE_FAILOVER_FGT_ASA_FREEZE_REVIEW_2026_11_30.md` part B (what the contract had to contain),
`FGT_HA_FAILOVER_COMMAND_RESEARCH_2026_12_02.md` (official Fortinet citations).

## Request (PO 2026-12-02 09:30, quoted)

"Bu akşam forti firewall için failover yapacağız overwatch üzerinden... akşam normal butona tıklayarak failover yapmak
istiyorum. Ön ve son kontrolleri de yapılsın."

## Decision (PO 2026-12-02 09:45, quoted)

"onay ok kontratı doldur devam et" -- APPROVED:

1. the FortiGate failover write literal `diagnose sys ha reset-uptime`, sent on the **current primary**, with HA override
   **disabled**, once per run;
2. the freeze of the FortiGate failover execution contract (`FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md`),
   including its single-address unit (the one enrolled cluster address; the confirmation is the report of the unit that
   answers there, one-sided evidence accepted while design question Q2 stays open).

## Command table

| Literal | Gate id | Class | Where | Frequency | Approval |
| --- | --- | --- | --- | --- | --- |
| `diagnose sys ha reset-uptime` | `fgt_failover_reset_uptime` | CLASS_2 operational state change | the verified current primary, enrolled cluster address, `config global` when VDOMs are on | once per FortiGate failover run (1 per request); timeout 30 s; no retry | **this record** |
| `get system status`, `get system ha status` | `fgt_get_system_status`, `fgt_get_system_ha_status` | read | cluster address | pre; before the write; once per confirmation poll (default 10 s, budget 300 s); post | earlier records (inventory) |
| `show full-configuration system ha`, `diagnose sys ha checksum cluster`, `diagnose sys ha dump-by group`, `execute ha failover status` | existing rows | read | cluster address | pre; post | earlier records (2026-11-17) |
| `get system performance status`, `get system arp`, `show system interface`, context moves | existing rows | read | cluster address | pre; post (information) | earlier records |

Not approved and never sent: `execute ha failover set 1` / `unset 1` (vendor: "intended for testing purposes"),
`diagnose sys ha reset-uptime-primary-only`, `diagnose sys ha history read`, `diagnose sys session stat`, any
`config system ha` change, any answer to a prompt.

## What this record changes

- Migration `V297__fgt_failover_execution.sql` inserts `fgt_failover_reset_uptime` SIGNED_OFF, appends the
  failover use to the `max_frequency` text of the reused read rows, accepts `fortinet` approvals, lets an approval and a
  run of the single-address unit bind exactly its one member, adds the delivery value `SESSION_DROPPED_AFTER_SEND`,
  maps `fgt_cluster_failover` to the failover module, and creates the audited execution switch row (seeded OFF).
- The FortiGate failover execution switch is **OFF** until a security_admin turns it on in the Failover screen (reason
  recorded). The global failover mutation switch and the FortiGate readiness switch must be on as well.
- Overwatch never fails back automatically; failback is a new request with the same command on the new primary after
  the margin.

## What this record does not change

No other vendor; no two-member FortiGate pair execution (Q2 open); no scheduled FortiGate start; no resume; no session
continuity read. Real-environment validation is tonight's attended pilot; the build is not DONE before it.
