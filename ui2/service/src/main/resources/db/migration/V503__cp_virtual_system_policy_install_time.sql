-- V503 -- GI-1: the installed policy of every Check Point virtual system
-- (docs/design/PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md; PO 2026-12-30 "Evet, okunsun").
-- One nullable column holds, per virtual system (context = VSID), the policy name, the install time and, when there is no
-- value, the reason. The device's own columns keep their meaning (VS 0 / physical). Expand-safe: an older image's upsert
-- on device_id does not name the column and leaves it as it is.
ALTER TABLE device_policy_install ADD COLUMN virtual_system_policies jsonb;

COMMENT ON COLUMN device_policy_install.virtual_system_policies IS
    'Per Check Point virtual system of this member: context (VSID), policy_name, installed_at_text, installed_at, unknown_reason, observed_at.';

SELECT set_config('app.actor_fingerprint', 'migration:V503_cp_virtual_system_policy_install_time', true);
SELECT set_config('app.action_id', 'gate_registry_seed_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('cp_policy_install_cpstat_vsid_inventory', 'check_point', 'cp_gaia_gateway', 'expert', 'SSH_EXEC',
     '. /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv <VSID> >/dev/null && cpstat -f policy fw',
     'read', 'SIGNED_OFF', 30, 'none',
     'once per virtual system per inventory run; no further virtual system of a device after 3 failed reads in a row',
     'the inventory SSH session; serial, one virtual system after the other',
     'non-zero exit, timeout or missing line -> UNKNOWN with its reason for that virtual system; the inventory run continues',
     'policy name and install time only; raw output parsed in memory and discarded', '[]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md (RATIFIED)')
ON CONFLICT (gate_id) DO NOTHING;
