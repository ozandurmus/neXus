-- V489 -- the Palo Alto rule hit-count read may run against four firewalls at a time (PO 2026-12-29: "Shall the Panorama
-- read ask 4 firewalls at the same time and no longer wait for the Check Point read?" -- "yes, both").
-- TEXT ONLY, one row, one column: session_reuse_rule. Command, action class, sign-off state, timeout, retry and frequency
-- are unchanged. Repeatable: the row is matched on its former text.
SELECT set_config('app.actor_fingerprint', 'migration:V489_pan_hit_count_four_firewalls', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

UPDATE gate_registry
SET session_reuse_rule = 'existing authenticated transport and member credential; serial per firewall; at most 4 firewalls at a time (PO 2026-12-29)'
WHERE gate_id = 'pan_policy_rule_hit_count'
  AND session_reuse_rule = 'existing authenticated transport and member credential; serial';
