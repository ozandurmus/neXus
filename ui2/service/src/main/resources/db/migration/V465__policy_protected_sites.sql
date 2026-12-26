-- V465 -- Policy settings: the protected sites (PO decision record 2026-12-26, rule decisions, method line 3). A rule
-- written for a protected site is not proposed for disabling only because it is unused. Which location that is, is
-- environment data: it is chosen in the product, never written into the repository.
--
-- One additive column on the one-row V360 settings table (its audit trigger records every change with the actor and the old
-- and new row). The names are IPAM location values of the estate, so the audit keeps only their digest (tier 2: location).
-- Empty by default: nothing is protected until a security admin chooses. Repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V465_policy_protected_sites', true);
SELECT set_config('app.action_id', 'policy_schedule_settings_by_migration', true);

-- The redaction rule exists before the column does, so no value is ever audited in full.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('policy_schedule_settings', 'protected_sites', 2, 'V465: IPAM location names of the estate')
ON CONFLICT (table_name, column_name) DO NOTHING;

ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS protected_sites TEXT[] NOT NULL DEFAULT '{}'
    CONSTRAINT ck_policy_schedule_settings_protected_sites CHECK (cardinality(protected_sites) <= 200);
COMMENT ON COLUMN policy_schedule_settings.protected_sites IS
    'IPAM location values whose networks the rule decisions treat as protected; empty: none chosen.';
