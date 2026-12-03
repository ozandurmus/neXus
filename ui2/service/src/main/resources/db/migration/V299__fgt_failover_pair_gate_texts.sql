-- V299 -- FortiGate failover, Amendment A1: the two-member pair on per-unit (ha-mgmt) addresses
-- (docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1, FROZEN -- PO 2026-12-03 00:11;
-- docs/design/PO_DECISION_RECORD_2026_12_03_FGT_FAILOVER_PAIR_A1.md, RATIFIED, item 1).
-- TEXT ONLY. No schema change, no new gate row, no new command, no change of action class, sign-off state, timeout or
-- retry. V209 and V297 already admit a two-member 'fortinet' approval and run; this file only records, in the gate rows
-- the run already uses, that the already-approved FortiGate reads may also run on the secondary member's own address,
-- so the per-run count doubles for a pair, and that the one write goes to the current primary's own address.
-- Every statement is repeatable (bounded to the named rows, appended once), so the dry run can execute the file twice
-- inside one rolled-back transaction:
--   BEGIN; \i V299__fgt_failover_pair_gate_texts.sql; \i V299__fgt_failover_pair_gate_texts.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V299_fgt_failover_pair_gate_texts', true);
SELECT set_config('app.action_id', 'fgt_failover_pair_gate_texts_by_migration', true);

-- 1. The reads of the pre- and post-check: once per member on a two-member pair.
UPDATE gate_registry
   SET max_frequency = max_frequency || '; FortiGate pair (Amendment A1, PO 2026-12-03): the same counts on each member''s own address (twice per run for a two-member pair)'
 WHERE gate_id IN ('fgt_show_full_configuration_system_ha', 'fgt_failover_checksum_cluster', 'fgt_failover_dump_by_group',
                   'fgt_failover_ha_failover_status', 'fgt_failover_performance_status', 'fgt_failover_arp',
                   'fgt_show_system_interface', 'fgt_context_moves')
   AND max_frequency NOT LIKE '%FortiGate pair (Amendment A1, PO 2026-12-03)%';

-- 2. get system status and get system ha status: also on the write's own session, and once per member per poll pass.
UPDATE gate_registry
   SET max_frequency = max_frequency || '; FortiGate pair (Amendment A1, PO 2026-12-03): the same counts on each member''s own address, and both reads once more on the write''s own session to the current primary'
 WHERE gate_id IN ('fgt_get_system_status', 'fgt_get_system_ha_status')
   AND max_frequency NOT LIKE '%FortiGate pair (Amendment A1, PO 2026-12-03)%';

-- 3. The write row: still once per run, on the verified primary only; for a pair on that member's own address.
UPDATE gate_registry
   SET session_reuse_rule = session_reuse_rule || '; FortiGate pair (Amendment A1, PO 2026-12-03): its own SSH session on the current primary''s own address, after get system status AND get system ha status on the same session still name it primary'
 WHERE gate_id = 'fgt_failover_reset_uptime'
   AND session_reuse_rule NOT LIKE '%FortiGate pair (Amendment A1, PO 2026-12-03)%';
