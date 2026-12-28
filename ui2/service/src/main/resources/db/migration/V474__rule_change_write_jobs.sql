-- barrier-release: V474 widens the rule change job action CHECK by a value only new code writes, adds a column with a default and new tables, widens the ledger step CHECK by two words only new code writes, inserts ten signed-off gate rows under new ids and replaces ui2_apply_module_role_grants and ui2_apply_change_role_grants with the same grants plus those of the new tables; an older image keeps working on this schema.
-- V474 -- Rule changes: the job that writes new rules from a narrowing (docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md,
-- FROZEN 2026-12-27, sections 3 to 6). Storage, order and the gate rows of the lines W1-W10 (approved by the Product
-- Owner 2026-12-27). No device command is sent by this migration; every switch stays as it is.
--   rule_change_job.action      now also WRITE; rule_change_job.rehearsal: discard instead of publish.
--   rule_change_write           one per WRITE job: request number, narrowed rule, label, plan, request lines. Never changed.
--   rule_change_write_item      the label, every new object and every new rule with its state and planned request body.
--   rule_change_daily_limit     new rules a day per manager; no row means 200.
--   rule_change_rehearsal_fact  what a rehearsal showed about the manager (tests T1-T10): closed words and numbers only.
--   rule_change_request.step    now also OBJECT_CREATE and RULE_COMMENT.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V474_rule_change_write_jobs', true);
SELECT set_config('app.action_id', 'rule_change_write_jobs_migration', true);

ALTER TABLE rule_change_job DROP CONSTRAINT IF EXISTS rule_change_job_action_check;
ALTER TABLE rule_change_job ADD CONSTRAINT rule_change_job_action_check
    CHECK (action IN ('DISABLE', 'ENABLE', 'DELETE', 'CREATE', 'WRITE'));
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS rehearsal BOOLEAN NOT NULL DEFAULT FALSE;

-- What was ordered never turns into something else: a rehearsal stays a rehearsal, a write stays a write.
CREATE OR REPLACE FUNCTION ui2_rule_change_order_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.rehearsal IS DISTINCT FROM OLD.rehearsal OR (OLD.action = 'WRITE') IS DISTINCT FROM (NEW.action = 'WRITE') THEN
        RAISE EXCEPTION 'RULE_CHANGE_FIXED: the kind of a job does not change';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_order_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_order_guard ON rule_change_job;
CREATE TRIGGER rule_change_order_guard BEFORE UPDATE ON rule_change_job
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_order_guard();

CREATE TABLE IF NOT EXISTS rule_change_write (
    job_id         TEXT        PRIMARY KEY REFERENCES rule_change_job(job_id) ON DELETE CASCADE,
    request_number TEXT        NOT NULL CHECK (char_length(request_number) BETWEEN 1 AND 40),
    level          TEXT        NOT NULL CHECK (level IN ('EXACT', 'EXACT_CLEAN', 'PRACTICAL', 'FEWEST')),
    layer          TEXT        NOT NULL,
    anchor_uid     TEXT        NOT NULL,
    anchor_name    TEXT,
    anchor_digest  TEXT        NOT NULL CHECK (char_length(anchor_digest) = 64),
    label_text     TEXT        NOT NULL,
    change_count   INTEGER     NOT NULL CHECK (change_count BETWEEN 0 AND 100),
    request_lines  TEXT        NOT NULL,
    plan           JSONB       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by     TEXT        NOT NULL CHECK (btrim(created_by) <> '')
);

CREATE TABLE IF NOT EXISTS rule_change_write_item (
    job_id       TEXT        NOT NULL REFERENCES rule_change_write(job_id) ON DELETE CASCADE,
    seq          INTEGER     NOT NULL CHECK (seq >= 1),
    kind         TEXT        NOT NULL CHECK (kind IN ('LABEL', 'OBJECT', 'RULE')),
    name         TEXT        NOT NULL,
    request_line TEXT        CHECK (request_line IN ('W3', 'W4', 'W5', 'W6', 'W7', 'W8', 'W9')),
    request_body JSONB,
    state        TEXT        NOT NULL DEFAULT 'PLANNED' CHECK (state IN
                     ('PLANNED', 'SKIPPED', 'INTENT', 'WRITTEN', 'REFUSED', 'UNCLEAR', 'PROVEN', 'TAKEN_BACK')),
    note         TEXT        CHECK (char_length(note) <= 80),
    manager_uid  TEXT,
    used_name    TEXT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, seq),
    CHECK ((request_line IS NULL) = (request_body IS NULL))
);

CREATE TABLE IF NOT EXISTS rule_change_daily_limit (
    manager_device_id TEXT        PRIMARY KEY,
    new_rules_per_day INTEGER     NOT NULL CHECK (new_rules_per_day BETWEEN 1 AND 10000),
    changed_by        TEXT        NOT NULL CHECK (btrim(changed_by) <> ''),
    changed_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rule_change_rehearsal_fact (
    job_id      TEXT        NOT NULL REFERENCES rule_change_write(job_id) ON DELETE CASCADE,
    test        TEXT        NOT NULL CHECK (test ~ '^T([1-9]|10)$'),
    fact        TEXT        NOT NULL CHECK (fact ~ '^[A-Z0-9_]{1,60}$'),
    value       TEXT        NOT NULL CHECK (value ~ '^[A-Za-z0-9_ .,:=-]{0,80}$'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, test, fact)
);

ALTER TABLE rule_change_request DROP CONSTRAINT IF EXISTS rule_change_request_step_check;
ALTER TABLE rule_change_request ADD CONSTRAINT rule_change_request_step_check CHECK (step IN ('LOCK_ADD',
    'RULE_DISABLE', 'RULE_ENABLE', 'RULE_REMOVE_DESCRIPTION', 'RULE_DELETE', 'RULE_CREATE', 'RULE_MOVE', 'COMMIT',
    'LOCK_REMOVE', 'OBJECT_CREATE', 'RULE_COMMENT'));

CREATE OR REPLACE FUNCTION ui2_rule_change_write_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_TABLE_NAME = 'rule_change_write_item' THEN
        IF (to_jsonb(NEW) - 'state' - 'note' - 'manager_uid' - 'used_name' - 'updated_at')
           = (to_jsonb(OLD) - 'state' - 'note' - 'manager_uid' - 'used_name' - 'updated_at') THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'RULE_CHANGE_FIXED: what was ordered does not change';
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_write_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_write_fixed ON rule_change_write;
CREATE TRIGGER rule_change_write_fixed BEFORE UPDATE ON rule_change_write
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_write_guard();
DROP TRIGGER IF EXISTS rule_change_write_item_fixed ON rule_change_write_item;
CREATE TRIGGER rule_change_write_item_fixed BEFORE UPDATE ON rule_change_write_item
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_write_guard();
-- The states of contract section 4, with the transitions of a rule and one more: an item found there already
-- (SKIPPED) is proven by that read.
CREATE OR REPLACE FUNCTION ui2_rule_change_write_item_state_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NOT (OLD.state = 'SKIPPED' AND NEW.state = 'PROVEN')
       AND NOT ui2_rule_change_transition_allowed('rule', OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: item % to %', OLD.state, NEW.state;
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_write_item_state_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_write_item_state ON rule_change_write_item;
CREATE TRIGGER rule_change_write_item_state BEFORE UPDATE ON rule_change_write_item
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_write_item_state_guard();
DROP TRIGGER IF EXISTS rule_change_write_list_guard ON rule_change_write;
CREATE TRIGGER rule_change_write_list_guard BEFORE INSERT OR DELETE ON rule_change_write
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();
DROP TRIGGER IF EXISTS rule_change_write_item_list_guard ON rule_change_write_item;
CREATE TRIGGER rule_change_write_item_list_guard BEFORE INSERT OR DELETE ON rule_change_write_item
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();

-- Audit. The items are written in the same audited transaction as their job row and are covered by its digest.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rule_change_write', 'request_number', 2, 'V474: operator typed request number'),
    ('rule_change_write', 'layer', 2, 'V474: layer name or identifier of the estate'),
    ('rule_change_write', 'anchor_name', 2, 'V474: rule name of the estate'),
    ('rule_change_write', 'label_text', 2, 'V474: operator typed label text'),
    ('rule_change_write', 'plan', 2, 'V474: object names, addresses and rule names of the estate')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_rule_change_write ON rule_change_write;
CREATE TRIGGER trg_audit_rule_change_write AFTER INSERT OR UPDATE OR DELETE ON rule_change_write
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('job_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_daily_limit ON rule_change_daily_limit;
CREATE TRIGGER trg_audit_rule_change_daily_limit AFTER INSERT OR UPDATE OR DELETE ON rule_change_daily_limit
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('manager_device_id');

GRANT SELECT, INSERT ON rule_change_write, rule_change_write_item TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON rule_change_daily_limit TO ui2_app;
GRANT SELECT, INSERT ON rule_change_rehearsal_fact TO ui2_app;

-- The service gets its rights through the grant function, so a role created later has them too. The change program's
-- rights are in its own function further down.
CREATE OR REPLACE FUNCTION ui2_apply_module_role_grants(p_role_prefix TEXT DEFAULT 'ui2_')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_suffixes CONSTANT TEXT[] := ARRAY['service', 'policy', 'packet_analysis', 'backup', 'inventory',
        'diagnostics', 'failover', 'configuration', 'compliance', 'scheduler', 'worker_general'];
    v_suffix  TEXT;
    v_role    TEXT;
    v_present TEXT[] := ARRAY[]::TEXT[];
    v_missing INTEGER := 0;
    v_rec     RECORD;
    v_privs   TEXT;
BEGIN
    FOREACH v_suffix IN ARRAY v_suffixes LOOP
        v_role := p_role_prefix || v_suffix;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            v_present := array_append(v_present, v_suffix);
            EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', v_role);
            BEGIN
                EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_role);
            EXCEPTION WHEN insufficient_privilege THEN
                RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner); grant it as the owner',
                    current_database(), v_role;
            END;
        ELSE
            v_missing := v_missing + 1;
            RAISE NOTICE 'module database role % does not exist; its grants are skipped until it exists (then run SELECT ui2_apply_module_role_grants())', v_role;
        END IF;
    END LOOP;

    -- Tables and views: (relation, role suffix, privilege letters).
    FOR v_rec IN
        SELECT g.table_name, g.role_suffix, g.privs
        FROM (VALUES
        ('actor_authz_state', 'service', 'SIUD'),
        ('advisory', 'service', 'SIUD'),
        ('advisory', 'compliance', 'S'),
        ('advisory_feed_run', 'service', 'SIUD'),
        ('advisory_feed_run', 'scheduler', 'SIU'),
        ('advisory_feed_run', 'worker_general', 'SIU'),
        ('advisory_product_rule', 'service', 'S'),
        ('advisory_product_rule', 'compliance', 'S'),
        ('artefact_retention_ledger', 'service', 'SI'),
        ('artefact_retention_ledger', 'backup', 'SI'),
        ('artefact_retention_ledger', 'worker_general', 'SI'),
        ('artefact_store_quota', 'service', 'SIUD'),
        ('artefact_store_quota', 'backup', 'S'),
        ('artefact_store_quota', 'diagnostics', 'S'),
        ('artefact_store_quota', 'configuration', 'S'),
        ('artefact_store_quota', 'worker_general', 'S'),
        ('artefact_store_refusal', 'service', 'SI'),
        ('artefact_store_refusal', 'backup', 'I'),
        ('artefact_store_refusal', 'diagnostics', 'I'),
        ('artefact_store_refusal', 'configuration', 'I'),
        ('artefact_store_refusal', 'worker_general', 'I'),
        ('asa_config_relation', 'service', 'SIUD'),
        ('asa_config_relation', 'backup', 'SIU'),
        ('asa_config_relation', 'worker_general', 'SIU'),
        ('audit_log', 'service', 'S'),
        ('audit_log', 'scheduler', 'S'),
        ('audit_log', 'worker_general', 'S'),
        ('authz_decisions', 'service', 'SI'),
        ('backup_artefact', 'service', 'SUD'),
        ('backup_artefact', 'backup', 'SIUD'),
        ('backup_artefact', 'configuration', 'S'),
        ('backup_artefact', 'compliance', 'S'),
        ('backup_artefact', 'scheduler', 'S'),
        ('backup_artefact', 'worker_general', 'SIUD'),
        ('backup_artefact_content_listing', 'service', 'SD'),
        ('backup_artefact_content_listing', 'backup', 'SIUD'),
        ('backup_artefact_content_listing', 'worker_general', 'SIUD'),
        ('backup_artefact_deletion_request', 'service', 'SIUD'),
        ('backup_artefact_deletion_request', 'backup', 'SU'),
        ('backup_artefact_deletion_request', 'worker_general', 'SU'),
        ('backup_artefact_entry', 'service', 'SD'),
        ('backup_artefact_entry', 'backup', 'SIUD'),
        ('backup_artefact_entry', 'configuration', 'S'),
        ('backup_artefact_entry', 'worker_general', 'SIUD'),
        ('backup_artefact_retrieval', 'service', 'SI'),
        ('backup_baseline', 'service', 'SIUD'),
        ('backup_baseline', 'backup', 'SIU'),
        ('backup_baseline', 'worker_general', 'SIU'),
        ('backup_deviation_record', 'service', 'SU'),
        ('backup_deviation_record', 'backup', 'SIU'),
        ('backup_deviation_record', 'worker_general', 'SIU'),
        ('backup_endpoint_ineligibility', 'service', 'SD'),
        ('backup_endpoint_ineligibility', 'backup', 'SID'),
        ('backup_endpoint_ineligibility', 'scheduler', 'S'),
        ('backup_endpoint_ineligibility', 'worker_general', 'SID'),
        ('backup_policy', 'service', 'SU'),
        ('backup_policy', 'backup', 'S'),
        ('backup_policy', 'scheduler', 'SU'),
        ('backup_policy', 'worker_general', 'SU'),
        ('checkpoint_jumbo_page_load', 'service', 'SIUD'),
        ('checkpoint_jumbo_statement', 'service', 'SIUD'),
        ('cluster_member_diff', 'service', 'SID'),
        ('cluster_member_diff', 'configuration', 'SID'),
        ('cluster_member_diff', 'compliance', 'S'),
        ('cluster_member_diff', 'worker_general', 'SID'),
        ('compliance_evaluation', 'service', 'SIUD'),
        ('compliance_evaluation', 'compliance', 'SIUD'),
        ('configuration_artefact', 'service', 'SD'),
        ('configuration_artefact', 'diagnostics', 'S'),
        ('configuration_artefact', 'failover', 'S'),
        ('configuration_artefact', 'configuration', 'SIU'),
        ('configuration_artefact', 'compliance', 'S'),
        ('configuration_artefact', 'worker_general', 'SIU'),
        ('configuration_notification', 'service', 'SUD'),
        ('configuration_notification', 'configuration', 'SIU'),
        ('configuration_notification', 'scheduler', 'SU'),
        ('configuration_notification', 'worker_general', 'SIU'),
        ('configuration_run_deviation_entry', 'service', 'SIUD'),
        ('configuration_run_deviation_entry', 'configuration', 'SIUD'),
        ('configuration_run_deviation_entry', 'compliance', 'S'),
        ('configuration_run_deviation_entry', 'worker_general', 'SIUD'),
        ('configuration_run_deviation_summary', 'service', 'SIUD'),
        ('configuration_run_deviation_summary', 'configuration', 'SIUD'),
        ('configuration_run_deviation_summary', 'compliance', 'S'),
        ('configuration_run_deviation_summary', 'worker_general', 'SIUD'),
        ('cp_device_archive', 'service', 'S'),
        ('cp_device_archive', 'backup', 'SIU'),
        ('cp_device_archive', 'configuration', 'S'),
        ('cp_device_archive', 'worker_general', 'SIU'),
        ('cp_domain_server_placement', 'service', 'SD'),
        ('cp_domain_server_placement', 'policy', 'SIUD'),
        ('cp_domain_server_placement', 'inventory', 'SIUD'),
        ('cp_domain_server_placement', 'worker_general', 'SIUD'),
        ('cp_inventory_projection', 'service', 'SD'),
        ('cp_inventory_projection', 'inventory', 'SIUD'),
        ('cp_inventory_projection', 'worker_general', 'SIUD'),
        ('cp_policy_domain_run', 'service', 'SD'),
        ('cp_policy_domain_run', 'policy', 'SIU'),
        ('cp_policy_domain_run', 'worker_general', 'SIU'),
        ('cp_policy_json_chunk', 'service', 'SD'),
        ('cp_policy_json_chunk', 'policy', 'SIUD'),
        ('cp_policy_json_chunk', 'worker_general', 'SIUD'),
        ('cp_policy_object_inventory', 'service', 'SD'),
        ('cp_policy_object_inventory', 'policy', 'SIUD'),
        ('cp_policy_object_inventory', 'worker_general', 'SIUD'),
        ('credential_failure_alert', 'service', 'SU'),
        ('credential_failure_alert', 'policy', 'SIU'),
        ('credential_failure_alert', 'backup', 'SIU'),
        ('credential_failure_alert', 'inventory', 'SIU'),
        ('credential_failure_alert', 'diagnostics', 'SIU'),
        ('credential_failure_alert', 'failover', 'SIU'),
        ('credential_failure_alert', 'configuration', 'SIU'),
        ('credential_failure_alert', 'scheduler', 'S'),
        ('credential_failure_alert', 'worker_general', 'SIU'),
        ('credential_references', 'service', 'SIUD'),
        ('credential_references', 'policy', 'S'),
        ('credential_references', 'backup', 'S'),
        ('credential_references', 'inventory', 'S'),
        ('credential_references', 'diagnostics', 'S'),
        ('credential_references', 'failover', 'S'),
        ('credential_references', 'configuration', 'S'),
        ('credential_references', 'worker_general', 'S'),
        ('credentials', 'service', 'SIUD'),
        ('credentials', 'policy', 'S'),
        ('credentials', 'backup', 'S'),
        ('credentials', 'inventory', 'S'),
        ('credentials', 'diagnostics', 'S'),
        ('credentials', 'failover', 'S'),
        ('credentials', 'configuration', 'S'),
        ('credentials', 'worker_general', 'S'),
        ('cutover_assessment', 'service', 'SIUD'),
        ('cutover_assessment_flow', 'service', 'SIUD'),
        ('cutover_segment', 'service', 'SIUD'),
        ('device_configuration_index', 'service', 'SD'),
        ('device_configuration_index', 'configuration', 'SIUD'),
        ('device_configuration_index', 'compliance', 'S'),
        ('device_configuration_index', 'worker_general', 'SIUD'),
        ('device_configuration_override', 'service', 'SIUD'),
        ('device_configuration_override', 'configuration', 'S'),
        ('device_configuration_override', 'compliance', 'S'),
        ('device_configuration_override', 'worker_general', 'S'),
        ('device_configuration_run', 'service', 'SD'),
        ('device_configuration_run', 'diagnostics', 'S'),
        ('device_configuration_run', 'failover', 'S'),
        ('device_configuration_run', 'configuration', 'SIU'),
        ('device_configuration_run', 'compliance', 'S'),
        ('device_configuration_run', 'scheduler', 'S'),
        ('device_configuration_run', 'worker_general', 'SIU'),
        ('device_crash_alert', 'service', 'SUD'),
        ('device_crash_alert', 'inventory', 'SIU'),
        ('device_crash_alert', 'diagnostics', 'SIU'),
        ('device_crash_alert', 'scheduler', 'S'),
        ('device_crash_alert', 'worker_general', 'SIU'),
        ('device_crash_entry', 'service', 'SD'),
        ('device_crash_entry', 'inventory', 'SIU'),
        ('device_crash_entry', 'diagnostics', 'SIU'),
        ('device_crash_entry', 'worker_general', 'SIU'),
        ('device_identity_check', 'service', 'SIUD'),
        ('device_identity_check', 'policy', 'SI'),
        ('device_identity_check', 'backup', 'SI'),
        ('device_identity_check', 'inventory', 'SIU'),
        ('device_identity_check', 'diagnostics', 'SI'),
        ('device_identity_check', 'failover', 'SI'),
        ('device_identity_check', 'configuration', 'SI'),
        ('device_identity_check', 'worker_general', 'SIU'),
        ('device_install_event', 'service', 'SIUD'),
        ('device_install_event', 'backup', 'SIU'),
        ('device_install_event', 'inventory', 'SIU'),
        ('device_install_event', 'configuration', 'SIU'),
        ('device_install_event', 'worker_general', 'SIU'),
        ('device_interface', 'service', 'SD'),
        ('device_interface', 'inventory', 'SIUD'),
        ('device_interface', 'diagnostics', 'SIU'),
        ('device_interface', 'worker_general', 'SIUD'),
        ('device_interface_address', 'service', 'SD'),
        ('device_interface_address', 'inventory', 'SIUD'),
        ('device_interface_address', 'diagnostics', 'SIU'),
        ('device_interface_address', 'worker_general', 'SIUD'),
        ('device_inventory_ha', 'service', 'SD'),
        ('device_inventory_ha', 'inventory', 'SIUD'),
        ('device_inventory_ha', 'failover', 'S'),
        ('device_inventory_ha', 'compliance', 'S'),
        ('device_inventory_ha', 'worker_general', 'SIUD'),
        ('device_inventory_run', 'service', 'SD'),
        ('device_inventory_run', 'inventory', 'SIU'),
        ('device_inventory_run', 'failover', 'S'),
        ('device_inventory_run', 'compliance', 'S'),
        ('device_inventory_run', 'scheduler', 'S'),
        ('device_inventory_run', 'worker_general', 'SIU'),
        ('device_license_item', 'service', 'SIUD'),
        ('device_license_item', 'inventory', 'SIUD'),
        ('device_license_item', 'compliance', 'S'),
        ('device_license_item', 'worker_general', 'SIUD'),
        ('device_lifecycle_read', 'service', 'SIUD'),
        ('device_lifecycle_read', 'inventory', 'SIU'),
        ('device_lifecycle_read', 'compliance', 'S'),
        ('device_lifecycle_read', 'worker_general', 'SIU'),
        ('device_live_patch_item', 'service', 'SIUD'),
        ('device_live_patch_item', 'inventory', 'SIUD'),
        ('device_live_patch_item', 'compliance', 'S'),
        ('device_live_patch_item', 'worker_general', 'SIUD'),
        ('device_onboarding', 'service', 'SIUD'),
        ('device_onboarding', 'inventory', 'SIU'),
        ('device_onboarding', 'worker_general', 'SIU'),
        ('device_platform_facts', 'service', 'SIUD'),
        ('device_platform_facts', 'policy', 'S'),
        ('device_platform_facts', 'backup', 'SIU'),
        ('device_platform_facts', 'inventory', 'SIU'),
        ('device_platform_facts', 'diagnostics', 'S'),
        ('device_platform_facts', 'failover', 'S'),
        ('device_platform_facts', 'configuration', 'SIU'),
        ('device_platform_facts', 'compliance', 'S'),
        ('device_platform_facts', 'worker_general', 'SIU'),
        ('device_policy_install', 'service', 'SD'),
        ('device_policy_install', 'policy', 'S'),
        ('device_policy_install', 'inventory', 'SIUD'),
        ('device_policy_install', 'compliance', 'S'),
        ('device_policy_install', 'worker_general', 'SIUD'),
        ('device_route', 'service', 'SD'),
        ('device_route', 'inventory', 'SIUD'),
        ('device_route', 'diagnostics', 'S'),
        ('device_route', 'worker_general', 'SIUD'),
        ('device_secret_reference', 'service', 'SIUD'),
        ('device_secret_reference', 'policy', 'S'),
        ('device_secret_reference', 'backup', 'S'),
        ('device_secret_reference', 'inventory', 'S'),
        ('device_secret_reference', 'diagnostics', 'S'),
        ('device_secret_reference', 'failover', 'S'),
        ('device_secret_reference', 'configuration', 'S'),
        ('device_secret_reference', 'worker_general', 'S'),
        ('device_software_version_history', 'service', 'SIUD'),
        ('device_software_version_history', 'backup', 'SIU'),
        ('device_software_version_history', 'inventory', 'SIU'),
        ('device_software_version_history', 'configuration', 'SIU'),
        ('device_software_version_history', 'worker_general', 'SIU'),
        ('devices', 'service', 'SIUD'),
        ('devices', 'policy', 'S'),
        ('devices', 'backup', 'S'),
        ('devices', 'inventory', 'SU'),
        ('devices', 'diagnostics', 'S'),
        ('devices', 'failover', 'S'),
        ('devices', 'configuration', 'S'),
        ('devices', 'compliance', 'S'),
        ('devices', 'scheduler', 'S'),
        ('devices', 'worker_general', 'SU'),
        ('discovery_acknowledgement', 'service', 'SIUD'),
        ('discovery_candidate', 'service', 'SIUD'),
        ('discovery_candidate', 'inventory', 'SIU'),
        ('discovery_candidate', 'failover', 'S'),
        ('discovery_candidate', 'worker_general', 'SIU'),
        ('discovery_run', 'service', 'SIUD'),
        ('discovery_run', 'inventory', 'SIU'),
        ('discovery_run', 'scheduler', 'SI'),
        ('discovery_run', 'worker_general', 'SIU'),
        ('endpoint_admission', 'service', 'SIUD'),
        ('endpoint_admission', 'policy', 'SIUD'),
        ('endpoint_admission', 'backup', 'SIUD'),
        ('endpoint_admission', 'inventory', 'SIUD'),
        ('endpoint_admission', 'diagnostics', 'SIUD'),
        ('endpoint_admission', 'failover', 'SIUD'),
        ('endpoint_admission', 'configuration', 'SIUD'),
        ('endpoint_admission', 'worker_general', 'SIUD'),
        ('endpoints', 'service', 'SIUD'),
        ('endpoints', 'policy', 'S'),
        ('endpoints', 'backup', 'S'),
        ('endpoints', 'inventory', 'SU'),
        ('endpoints', 'diagnostics', 'S'),
        ('endpoints', 'failover', 'S'),
        ('endpoints', 'configuration', 'S'),
        ('endpoints', 'compliance', 'S'),
        ('endpoints', 'scheduler', 'S'),
        ('endpoints', 'worker_general', 'SU'),
        ('failover_approval', 'service', 'SIUD'),
        ('failover_approval', 'failover', 'SU'),
        ('failover_approval', 'scheduler', 'S'),
        ('failover_approval', 'worker_general', 'SU'),
        ('failover_check_result', 'service', 'SD'),
        ('failover_check_result', 'failover', 'SIU'),
        ('failover_check_result', 'worker_general', 'SIU'),
        ('failover_dispatch_intent', 'service', 'SD'),
        ('failover_dispatch_intent', 'failover', 'SIU'),
        ('failover_dispatch_intent', 'worker_general', 'SIU'),
        ('failover_grant_consumption', 'service', 'SI'),
        ('failover_grant_consumption', 'failover', 'SI'),
        ('failover_grant_consumption', 'scheduler', 'SI'),
        ('failover_grant_consumption', 'worker_general', 'SI'),
        ('failover_quarantine', 'service', 'SIUD'),
        ('failover_quarantine', 'failover', 'SIU'),
        ('failover_quarantine', 'scheduler', 'S'),
        ('failover_quarantine', 'worker_general', 'SIU'),
        ('failover_resume', 'service', 'SIU'),
        ('failover_resume', 'failover', 'SU'),
        ('failover_resume', 'worker_general', 'SU'),
        ('failover_run', 'service', 'SIUD'),
        ('failover_run', 'failover', 'SU'),
        ('failover_run', 'scheduler', 'SIU'),
        ('failover_run', 'worker_general', 'SIU'),
        ('failover_schedule_ledger', 'service', 'SI'),
        ('failover_schedule_ledger', 'failover', 'SI'),
        ('failover_schedule_ledger', 'scheduler', 'SI'),
        ('failover_schedule_ledger', 'worker_general', 'SI'),
        ('failover_schedules', 'service', 'SIUD'),
        ('failover_schedules', 'failover', 'SU'),
        ('failover_schedules', 'scheduler', 'SU'),
        ('failover_schedules', 'worker_general', 'SU'),
        ('gate_registry', 'service', 'SIUD'),
        ('gate_registry', 'policy', 'S'),
        ('gate_registry', 'packet_analysis', 'S'),
        ('gate_registry', 'backup', 'S'),
        ('gate_registry', 'inventory', 'S'),
        ('gate_registry', 'diagnostics', 'S'),
        ('gate_registry', 'failover', 'S'),
        ('gate_registry', 'configuration', 'S'),
        ('gate_registry', 'compliance', 'S'),
        ('gate_registry', 'scheduler', 'S'),
        ('gate_registry', 'worker_general', 'S'),
        ('grid_member', 'service', 'SD'),
        ('grid_member', 'inventory', 'SIUD'),
        ('grid_member', 'worker_general', 'SIUD'),
        ('ha_pair_identity', 'service', 'S'),
        ('ha_pair_identity', 'inventory', 'SIU'),
        ('ha_pair_identity', 'failover', 'S'),
        ('ha_pair_identity', 'configuration', 'S'),
        ('ha_pair_identity', 'worker_general', 'SIU'),
        ('https_endpoint_cert_trust', 'service', 'SIUD'),
        ('https_endpoint_cert_trust', 'policy', 'SIU'),
        ('https_endpoint_cert_trust', 'backup', 'SIU'),
        ('https_endpoint_cert_trust', 'inventory', 'SIU'),
        ('https_endpoint_cert_trust', 'diagnostics', 'SIU'),
        ('https_endpoint_cert_trust', 'failover', 'SIU'),
        ('https_endpoint_cert_trust', 'configuration', 'SIU'),
        ('https_endpoint_cert_trust', 'worker_general', 'SIU'),
        ('infoblox_grid_summary', 'service', 'SD'),
        ('infoblox_grid_summary', 'inventory', 'SIUD'),
        ('infoblox_grid_summary', 'worker_general', 'SIUD'),
        ('job_reconciliation', 'service', 'S'),
        ('job_reconciliation', 'scheduler', 'SI'),
        ('job_reconciliation', 'worker_general', 'SI'),
        ('job_step_attempt', 'service', 'S'),
        ('job_step_attempt', 'policy', 'SIU'),
        ('job_step_attempt', 'packet_analysis', 'SIU'),
        ('job_step_attempt', 'backup', 'SIU'),
        ('job_step_attempt', 'inventory', 'SIU'),
        ('job_step_attempt', 'diagnostics', 'SIU'),
        ('job_step_attempt', 'failover', 'SIU'),
        ('job_step_attempt', 'configuration', 'SIU'),
        ('job_step_attempt', 'scheduler', 'SU'),
        ('job_step_attempt', 'worker_general', 'SIU'),
        ('job_steps', 'service', 'SIUD'),
        ('job_steps', 'policy', 'SIU'),
        ('job_steps', 'packet_analysis', 'SIU'),
        ('job_steps', 'backup', 'SIU'),
        ('job_steps', 'inventory', 'SIU'),
        ('job_steps', 'diagnostics', 'SIU'),
        ('job_steps', 'failover', 'SIU'),
        ('job_steps', 'configuration', 'SIU'),
        ('job_steps', 'scheduler', 'SU'),
        ('job_steps', 'worker_general', 'SIU'),
        ('jobs', 'service', 'SIUD'),
        ('jobs', 'policy', 'SU'),
        ('jobs', 'packet_analysis', 'SU'),
        ('jobs', 'backup', 'SU'),
        ('jobs', 'inventory', 'SIU'),
        ('jobs', 'diagnostics', 'SU'),
        ('jobs', 'failover', 'SU'),
        ('jobs', 'configuration', 'SU'),
        ('jobs', 'scheduler', 'SIU'),
        ('jobs', 'worker_general', 'SIU'),
        ('known_exploited_cve', 'service', 'SIUD'),
        ('known_exploited_cve', 'compliance', 'S'),
        ('ldap_settings', 'service', 'SIU'),
        ('lifecycle_catalog', 'service', 'SIU'),
        ('lifecycle_catalog', 'compliance', 'S'),
        ('lifecycle_catalog_upload', 'service', 'SIUD'),
        ('lifecycle_feed_run', 'service', 'SIUD'),
        ('lifecycle_vendor_entry', 'service', 'SIUD'),
        ('local_auth_mode_settings', 'service', 'SIU'),
        ('local_break_glass_event', 'service', 'SI'),
        ('local_credentials', 'service', 'SIUD'),
        ('local_password_history', 'service', 'SID'),
        ('local_password_policy_settings', 'service', 'SIUD'),
        ('management_endpoint_pan_cert_trust', 'service', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'policy', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'backup', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'inventory', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'diagnostics', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'failover', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'configuration', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'worker_general', 'SIU'),
        ('management_endpoint_ssh_trust', 'service', 'SIU'),
        ('management_endpoint_ssh_trust', 'policy', 'SIU'),
        ('management_endpoint_ssh_trust', 'backup', 'SIU'),
        ('management_endpoint_ssh_trust', 'inventory', 'SIU'),
        ('management_endpoint_ssh_trust', 'diagnostics', 'SIU'),
        ('management_endpoint_ssh_trust', 'failover', 'SIU'),
        ('management_endpoint_ssh_trust', 'configuration', 'SIU'),
        ('management_endpoint_ssh_trust', 'worker_general', 'SIU'),
        ('module_runtime_control', 'service', 'S'),
        ('module_runtime_control', 'policy', 'S'),
        ('module_runtime_control', 'packet_analysis', 'S'),
        ('module_runtime_control', 'backup', 'S'),
        ('module_runtime_control', 'inventory', 'S'),
        ('module_runtime_control', 'diagnostics', 'S'),
        ('module_runtime_control', 'failover', 'S'),
        ('module_runtime_control', 'configuration', 'S'),
        ('module_runtime_control', 'compliance', 'S'),
        ('module_runtime_control', 'scheduler', 'S'),
        ('module_runtime_control', 'worker_general', 'S'),
        ('notification_routes', 'service', 'SIUD'),
        ('notification_routes', 'scheduler', 'S'),
        ('notification_routes', 'worker_general', 'S'),
        ('notification_settings', 'service', 'SU'),
        ('notification_settings', 'scheduler', 'S'),
        ('notification_settings', 'worker_general', 'S'),
        ('notification_state', 'service', 'SIUD'),
        ('notification_state', 'scheduler', 'SIU'),
        ('notification_state', 'worker_general', 'SIU'),
        ('packet_analysis_capture', 'service', 'SIUD'),
        ('packet_analysis_capture', 'packet_analysis', 'SUD'),
        ('packet_analysis_case', 'service', 'SIUD'),
        ('packet_analysis_case', 'packet_analysis', 'SUD'),
        ('packet_analysis_host_telemetry', 'service', 'SIUD'),
        ('packet_analysis_host_telemetry', 'packet_analysis', 'SUD'),
        ('packet_analysis_ledger', 'service', 'SI'),
        ('packet_analysis_ledger', 'packet_analysis', 'SI'),
        ('packet_analysis_run', 'service', 'SIUD'),
        ('packet_analysis_run', 'packet_analysis', 'SUD'),
        ('pan_config_sync', 'service', 'SIU'),
        ('pan_config_sync', 'failover', 'SU'),
        ('pan_config_sync', 'worker_general', 'SU'),
        ('pan_vsys_zone_set', 'service', 'SIUD'),
        ('pan_vsys_zone_set', 'inventory', 'SIUD'),
        ('pan_vsys_zone_set', 'worker_general', 'SIUD'),
        ('panorama_assignment', 'service', 'SD'),
        ('panorama_assignment', 'inventory', 'SIUD'),
        ('panorama_assignment', 'configuration', 'SIUD'),
        ('panorama_assignment', 'worker_general', 'SIUD'),
        ('path_validation', 'service', 'SI'),
        ('path_validation', 'diagnostics', 'SI'),
        ('path_validation', 'worker_general', 'SI'),
        ('path_validation_hop', 'service', 'S'),
        ('path_validation_hop', 'diagnostics', 'SI'),
        ('path_validation_hop', 'worker_general', 'SI'),
        ('policy_change_actor_link', 'service', 'SD'),
        ('policy_change_actor_link', 'policy', 'SIU'),
        ('policy_change_actor_link', 'worker_general', 'SIU'),
        ('policy_change_cursor', 'service', 'SD'),
        ('policy_change_cursor', 'policy', 'SIU'),
        ('policy_change_cursor', 'worker_general', 'SIU'),
        ('policy_change_evidence', 'service', 'SD'),
        ('policy_change_evidence', 'policy', 'SIU'),
        ('policy_change_evidence', 'worker_general', 'SIU'),
        ('policy_collection_domain', 'service', 'SIUD'),
        ('policy_collection_domain', 'policy', 'SIU'),
        ('policy_collection_domain', 'scheduler', 'S'),
        ('policy_collection_domain', 'worker_general', 'SIU'),
        ('policy_collection_request', 'service', 'SIUD'),
        ('policy_collection_request', 'policy', 'SU'),
        ('policy_collection_request', 'scheduler', 'SIU'),
        ('policy_collection_request', 'worker_general', 'SIU'),
        ('policy_offline_analysis', 'service', 'SIUD'),
        ('policy_revision', 'service', 'SD'),
        ('policy_revision', 'policy', 'SIU'),
        ('policy_revision', 'worker_general', 'SIU'),
        ('policy_rule_history', 'service', 'SD'),
        ('policy_rule_history', 'policy', 'S'),
        ('policy_rule_history', 'compliance', 'S'),
        ('policy_rule_history', 'worker_general', 'S'),
        ('policy_rule_history_baseline', 'service', 'SD'),
        ('policy_rule_history_baseline', 'policy', 'S'),
        ('policy_rule_history_baseline', 'compliance', 'S'),
        ('policy_rule_history_baseline', 'worker_general', 'S'),
        ('policy_snapshot', 'service', 'SD'),
        ('policy_snapshot', 'policy', 'SIU'),
        ('policy_snapshot', 'compliance', 'S'),
        ('policy_snapshot', 'worker_general', 'SIU'),
        ('policy_target_binding', 'service', 'SD'),
        ('policy_target_binding', 'policy', 'SIUD'),
        ('policy_target_binding', 'compliance', 'S'),
        ('policy_target_binding', 'worker_general', 'SIUD'),
        ('policy_unit_checkpoint', 'service', 'SD'),
        ('policy_unit_checkpoint', 'policy', 'SIUD'),
        ('policy_unit_checkpoint', 'worker_general', 'SIUD'),
        ('provenance_records', 'service', 'SD'),
        ('provenance_records', 'policy', 'SI'),
        ('provenance_records', 'packet_analysis', 'SI'),
        ('provenance_records', 'backup', 'SI'),
        ('provenance_records', 'inventory', 'SI'),
        ('provenance_records', 'diagnostics', 'SI'),
        ('provenance_records', 'failover', 'SI'),
        ('provenance_records', 'configuration', 'SI'),
        ('provenance_records', 'worker_general', 'SI'),
        ('pseudonym_registry', 'service', 'SI'),
        ('pseudonym_registry', 'packet_analysis', 'SI'),
        ('rbac_permissions', 'service', 'S'),
        ('rbac_role_permissions', 'service', 'SIUD'),
        ('rbac_roles', 'service', 'SIUD'),
        ('report_run', 'service', 'SIU'),
        ('role_bindings', 'service', 'SIUD'),
        ('root_identity', 'service', 'SI'),
        ('runtime_instance_heartbeat', 'service', 'S'),
        ('runtime_instance_heartbeat', 'policy', 'SIU'),
        ('runtime_instance_heartbeat', 'packet_analysis', 'SIU'),
        ('runtime_instance_heartbeat', 'backup', 'SIU'),
        ('runtime_instance_heartbeat', 'inventory', 'SIU'),
        ('runtime_instance_heartbeat', 'diagnostics', 'SIU'),
        ('runtime_instance_heartbeat', 'failover', 'SIU'),
        ('runtime_instance_heartbeat', 'configuration', 'SIU'),
        ('runtime_instance_heartbeat', 'compliance', 'SIU'),
        ('runtime_instance_heartbeat', 'scheduler', 'SIU'),
        ('runtime_instance_heartbeat', 'worker_general', 'SIU'),
        ('runtime_task_lease', 'service', 'SIUD'),
        ('runtime_task_lease', 'policy', 'SIUD'),
        ('runtime_task_lease', 'packet_analysis', 'SIUD'),
        ('runtime_task_lease', 'backup', 'SIUD'),
        ('runtime_task_lease', 'inventory', 'SIUD'),
        ('runtime_task_lease', 'diagnostics', 'SIUD'),
        ('runtime_task_lease', 'failover', 'SIUD'),
        ('runtime_task_lease', 'configuration', 'SIUD'),
        ('runtime_task_lease', 'compliance', 'SIUD'),
        ('runtime_task_lease', 'scheduler', 'SIUD'),
        ('runtime_task_lease', 'worker_general', 'SIUD'),
        ('saml_settings', 'service', 'SIU'),
        ('sanitize_job', 'service', 'SIU'),
        ('sanitize_ledger', 'service', 'SI'),
        ('sanitize_revert_job', 'service', 'SIU'),
        ('sanitize_vault_entry', 'service', 'SI'),
        ('scheduled_job_family', 'service', 'SU'),
        ('scheduled_job_family', 'scheduler', 'SIU'),
        ('scheduled_job_family', 'worker_general', 'SIU'),
        ('script', 'service', 'SIU'),
        ('script', 'scheduler', 'S'),
        ('script', 'worker_general', 'S'),
        ('script_version', 'service', 'SI'),
        ('script_version', 'scheduler', 'S'),
        ('script_version', 'worker_general', 'S'),
        ('secrets_metadata', 'service', 'SIUD'),
        ('secrets_metadata', 'policy', 'S'),
        ('secrets_metadata', 'backup', 'S'),
        ('secrets_metadata', 'inventory', 'S'),
        ('secrets_metadata', 'diagnostics', 'S'),
        ('secrets_metadata', 'failover', 'S'),
        ('secrets_metadata', 'configuration', 'S'),
        ('secrets_metadata', 'worker_general', 'S'),
        ('sessions', 'service', 'SIUD'),
        ('ssh_host_key_observation', 'service', 'SIUD'),
        ('ssh_host_key_observation', 'policy', 'SIU'),
        ('ssh_host_key_observation', 'backup', 'SIU'),
        ('ssh_host_key_observation', 'inventory', 'SIU'),
        ('ssh_host_key_observation', 'diagnostics', 'SIU'),
        ('ssh_host_key_observation', 'failover', 'SIU'),
        ('ssh_host_key_observation', 'configuration', 'SIU'),
        ('ssh_host_key_observation', 'worker_general', 'SIU'),
        ('ssh_trust_settings', 'service', 'SU'),
        ('ssh_trust_settings', 'policy', 'S'),
        ('ssh_trust_settings', 'backup', 'S'),
        ('ssh_trust_settings', 'inventory', 'S'),
        ('ssh_trust_settings', 'diagnostics', 'S'),
        ('ssh_trust_settings', 'failover', 'S'),
        ('ssh_trust_settings', 'configuration', 'S'),
        ('ssh_trust_settings', 'worker_general', 'S'),
        ('static_route_preview', 'service', 'SIU'),
        ('static_route_preview', 'diagnostics', 'SIU'),
        ('static_route_preview', 'worker_general', 'SIU'),
        ('support_bundle_item', 'service', 'SIU'),
        ('support_bundle_item', 'worker_general', 'SIU'),
        ('support_bundle_request', 'service', 'SIU'),
        ('support_bundle_request', 'worker_general', 'SIU'),
        ('support_bundle_upload', 'service', 'SIU'),
        ('support_bundle_upload_host_key', 'service', 'SIU'),
        ('system_log_chunk', 'service', 'SD'),
        ('system_log_chunk', 'diagnostics', 'SIUD'),
        ('system_log_chunk', 'worker_general', 'SIUD'),
        ('system_log_cursor', 'service', 'SD'),
        ('system_log_cursor', 'diagnostics', 'SIUD'),
        ('system_log_cursor', 'worker_general', 'SIUD'),
        ('system_log_file', 'service', 'SD'),
        ('system_log_file', 'diagnostics', 'SIUD'),
        ('system_log_file', 'worker_general', 'SIUD'),
        ('system_log_gap', 'service', 'SD'),
        ('system_log_gap', 'diagnostics', 'SIUD'),
        ('system_log_gap', 'worker_general', 'SIUD'),
        ('system_log_measurement', 'service', 'SD'),
        ('system_log_measurement', 'diagnostics', 'SIU'),
        ('system_log_measurement', 'worker_general', 'SIU'),
        ('system_log_run', 'service', 'SIUD'),
        ('system_log_run', 'diagnostics', 'SIUD'),
        ('system_log_run', 'scheduler', 'SI'),
        ('system_log_run', 'worker_general', 'SIUD'),
        ('system_log_settings', 'service', 'SIUD'),
        ('system_log_settings', 'diagnostics', 'S'),
        ('system_log_settings', 'scheduler', 'S'),
        ('system_log_settings', 'worker_general', 'S'),
        ('system_log_spike_directory', 'service', 'SD'),
        ('system_log_spike_directory', 'diagnostics', 'SIUD'),
        ('system_log_spike_directory', 'worker_general', 'SIUD'),
        ('topology_conflict', 'service', 'SID'),
        ('topology_link_override', 'service', 'SIU'),
        ('topology_snapshot', 'service', 'SID'),
        ('zone_matrix_access_log', 'service', 'SI'),
        ('zone_matrix_reference_confirmation', 'service', 'SI'),
        ('zone_matrix_revision', 'service', 'SI'),
        ('zone_matrix_version', 'service', 'SIU'),
        -- Step 0 read-only SECURITY DEFINER projection views
        ('v_latest_effective_running_config', 'service', 'S'),
        ('v_latest_effective_running_config', 'inventory', 'S'),
        ('v_latest_effective_running_config', 'diagnostics', 'S'),
        ('v_latest_effective_running_config', 'failover', 'S'),
        ('v_latest_effective_running_config', 'configuration', 'S'),
        ('v_latest_effective_running_config', 'compliance', 'S'),
        ('v_latest_effective_running_config', 'worker_general', 'S'),
        ('v_compliance_device_evidence', 'service', 'S'),
        ('v_compliance_device_evidence', 'compliance', 'S'),
        ('v_active_pseudonym_lookup', 'service', 'S'),
        ('v_active_pseudonym_lookup', 'packet_analysis', 'S'),
        -- V253 .. V362 tables (this migration): per table, the roles whose own code touches it; see the header of V363.
        -- A table owned by one unit but read and written only by service code is granted to service alone.
        -- unit failover
        ('failover_sequence', 'service', 'SIU'),
        ('failover_sequence', 'failover', 'S'),
        ('failover_sequence', 'scheduler', 'SIU'),
        ('failover_sequence', 'worker_general', 'S'),
        ('failover_actor_authority', 'service', 'SI'),
        ('failover_actor_authority', 'failover', 'S'),
        ('failover_actor_authority', 'scheduler', 'S'),
        ('failover_actor_authority', 'worker_general', 'S'),
        ('failover_vendor_execution_switch', 'service', 'SU'),
        ('failover_vendor_execution_switch', 'failover', 'S'),
        ('failover_vendor_execution_switch', 'worker_general', 'S'),
        -- unit script
        ('script_run', 'service', 'SIU'),
        ('script_run', 'scheduler', 'SIU'),
        ('script_run_notification', 'service', 'SI'),
        ('script_run_notification', 'scheduler', 'S'),
        ('script_execution_settings', 'service', 'SIU'),
        ('script_execution_settings', 'scheduler', 'S'),
        -- unit policy
        ('zone_matrix_finding', 'service', 'SI'),
        ('zone_matrix_run', 'service', 'SIU'),
        ('pan_policy_json_chunk', 'service', 'SD'),
        ('pan_policy_json_chunk', 'policy', 'SIUD'),
        ('pan_policy_json_chunk', 'worker_general', 'SIUD'),
        ('pan_policy_object_inventory', 'service', 'SD'),
        ('pan_policy_object_inventory', 'policy', 'SIUD'),
        ('pan_policy_object_inventory', 'worker_general', 'SIUD'),
        ('pan_policy_snapshot_scope', 'service', 'SD'),
        ('pan_policy_snapshot_scope', 'policy', 'SIUD'),
        ('pan_policy_snapshot_scope', 'worker_general', 'SIUD'),
        ('cutover_settings', 'service', 'SIU'),
        ('zone_matrix_settings', 'service', 'SIU'),
        ('policy_change_proposal', 'service', 'SIU'),
        ('policy_change_proposal_event', 'service', 'SI'),
        ('policy_change_proposal_item', 'service', 'SIUD'),
        ('change_feed_settings', 'service', 'SIU'),
        ('policy_schedule_settings', 'service', 'SIU'),
        ('overview_attention_settings', 'service', 'SIU'),
        -- unit diagnostics
        ('device_metric_hourly', 'service', 'S'),
        ('device_metric_hourly', 'diagnostics', 'SIUD'),
        ('device_metric_hourly', 'worker_general', 'SIUD'),
        ('device_metric_sample', 'service', 'S'),
        ('device_metric_sample', 'diagnostics', 'SID'),
        ('device_metric_sample', 'worker_general', 'SID'),
        ('snmp_poll_state', 'service', 'S'),
        ('snmp_poll_state', 'diagnostics', 'SIUD'),
        ('snmp_poll_state', 'worker_general', 'SIUD'),
        ('snmp_polling_override', 'service', 'SIUD'),
        ('snmp_polling_override', 'diagnostics', 'S'),
        ('snmp_polling_override', 'worker_general', 'S'),
        ('snmp_polling_settings', 'service', 'SIUD'),
        ('snmp_polling_settings', 'diagnostics', 'S'),
        ('snmp_polling_settings', 'worker_general', 'S'),
        ('log_coverage', 'service', 'SIUD'),
        ('log_detection_settings', 'service', 'SIU'),
        ('log_event_count', 'service', 'SIUD'),
        ('log_finding', 'service', 'SIUD'),
        ('log_finding_action', 'service', 'SID'),
        ('log_index_state', 'service', 'SIUD'),
        ('log_provisional_template', 'service', 'SIU'),
        ('log_template', 'service', 'SIUD'),
        ('log_template_catalog', 'service', 'SIUD'),
        ('log_template_count', 'service', 'SIUD'),
        ('log_template_device_stat', 'service', 'SIUD'),
        ('log_template_device_window', 'service', 'SIUD'),
        ('log_template_index_state', 'service', 'SIUD'),
        ('log_finding_suppression', 'service', 'SIU'),
        ('log_template_reclassification', 'service', 'SI'),
        ('rou_ledger_coverage', 'service', 'SIUD'),
        ('rou_ledger_cumulative', 'service', 'SIUD'),
        ('rou_ledger_daily', 'service', 'SIUD'),
        ('rou_ledger_gateway_alias', 'service', 'SIUD'),
        ('rou_ledger_rule', 'service', 'SIUD'),
        ('rou_ledger_upload', 'service', 'SIUD'),
        ('rou_ledger_value_set', 'service', 'SIUD'),
        ('log_event_count_daily', 'service', 'SIUD'),
        ('log_retention_state', 'service', 'SIU'),
        ('log_review_label', 'service', 'SIU'),
        ('log_review_sample', 'service', 'SI'),
        ('log_review_sample_item', 'service', 'SI'),
        ('rou_ledger_settings', 'service', 'SIU'),
        -- unit configuration
        ('device_admin_account', 'service', 'S'),
        ('device_admin_account', 'configuration', 'SID'),
        ('device_admin_account', 'worker_general', 'SID'),
        -- unit backup
        ('backup_deviation_settings', 'service', 'SIU'),
        -- unit reporting
        ('report_settings', 'service', 'SIU'),
        -- unit platform-shared
        ('advisory_fix_rule_decision', 'service', 'SI'),
        ('event_trigger_settings', 'service', 'SIU'),
        ('event_trigger_settings', 'policy', 'S'),
        ('event_trigger_settings', 'packet_analysis', 'S'),
        ('event_trigger_settings', 'backup', 'S'),
        ('event_trigger_settings', 'inventory', 'S'),
        ('event_trigger_settings', 'diagnostics', 'S'),
        ('event_trigger_settings', 'failover', 'S'),
        ('event_trigger_settings', 'configuration', 'S'),
        ('event_trigger_settings', 'scheduler', 'S'),
        ('event_trigger_settings', 'worker_general', 'S'),
        ('event_intake_counter_hour', 'service', 'SIUD'),
        ('event_trigger_scope', 'service', 'SIUD'),
        ('policy_change_event', 'service', 'SIUD'),
        ('event_intake_limit_setting', 'service', 'SIU'),
        ('event_intake_retention_setting', 'service', 'SIU'),
        ('event_intake_counter_setting', 'service', 'SIU'),
        ('event_intake_listener_setting', 'service', 'SIU'),
        ('event_intake_source', 'service', 'SIUD'),
        ('splunk_setting', 'service', 'SIU')
        ) AS g(table_name, role_suffix, privs)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        v_privs := concat_ws(', ',
            CASE WHEN v_rec.privs LIKE '%S%' THEN 'SELECT' END,
            CASE WHEN v_rec.privs LIKE '%I%' THEN 'INSERT' END,
            CASE WHEN v_rec.privs LIKE '%U%' THEN 'UPDATE' END,
            CASE WHEN v_rec.privs LIKE '%D%' THEN 'DELETE' END);
        EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_privs, v_rec.table_name,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Column-level UPDATE:
    -- 1. module_runtime_control: each worker updates its own heartbeat / drain / pool metrics.
    -- 2. devices: SSH-contacting workers update ssh_identity_unverified (SshHostKeyPolicyStore, design §6.2 F2),
    --    and configuration updates observed facts and HA pair claim columns without table-level UPDATE on devices.
    FOR v_rec IN
        SELECT g.role_suffix, g.table_name, g.column_list
        FROM (VALUES
        ('policy', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('packet_analysis', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('backup', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('inventory', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('diagnostics', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('failover', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('configuration', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('compliance', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('scheduler', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('worker_general', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('policy', 'devices', 'ssh_identity_unverified'),
        ('backup', 'devices', 'ssh_identity_unverified'),
        ('diagnostics', 'devices', 'ssh_identity_unverified'),
        ('failover', 'devices', 'ssh_identity_unverified'),
        ('configuration', 'devices', 'ssh_identity_unverified,observed_hostname,observed_model,observed_software_version,observed_ha_role,ha_pair_claim,ha_unit_token,cluster_member_ref')
        ) AS g(role_suffix, table_name, column_list)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT UPDATE (%s) ON TABLE public.%I TO %I',
            (SELECT string_agg(format('%I', c), ', ') FROM unnest(string_to_array(v_rec.column_list, ',')) AS c),
            v_rec.table_name, p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Sequences (only those a non-identity INSERT or nextval() needs; identity columns need no grant).
    FOR v_rec IN
        SELECT g.role_suffix, g.sequence_name
        FROM (VALUES
        ('service', 'endpoint_permit_epoch'),
        ('policy', 'endpoint_permit_epoch'),
        ('backup', 'endpoint_permit_epoch'),
        ('inventory', 'endpoint_permit_epoch'),
        ('diagnostics', 'endpoint_permit_epoch'),
        ('failover', 'endpoint_permit_epoch'),
        ('configuration', 'endpoint_permit_epoch'),
        ('worker_general', 'endpoint_permit_epoch'),
        ('service', 'failover_schedule_ledger_id_seq'),
        ('failover', 'failover_schedule_ledger_id_seq'),
        ('scheduler', 'failover_schedule_ledger_id_seq'),
        ('worker_general', 'failover_schedule_ledger_id_seq'),
        ('service', 'local_break_glass_event_event_id_seq'),
        ('service', 'local_password_history_history_id_seq')
        ) AS g(role_suffix, sequence_name)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE public.%I TO %I', v_rec.sequence_name,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Functions the module paths call directly (all others stay at their existing, unchanged privileges).
    FOR v_rec IN
        SELECT g.role_suffix, g.function_signature
        FROM (VALUES
        ('service', 'audit_machine_session_event(text, text)'),
        ('service', 'audit_report_download(uuid)'),
        ('service', 'audit_support_bundle_download(uuid)'),
        ('service', 'ui2_failover_lease_settled(text)'),
        ('service', 'ui2_release_settled_failover_leases(text)'),
        ('service', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('service', 'ui2_config_sync_lease_settled(text)'),
        ('service', 'ui2_release_settled_config_sync_leases()'),
        ('failover', 'ui2_failover_lease_settled(text)'),
        ('failover', 'ui2_release_settled_failover_leases(text)'),
        ('failover', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('failover', 'ui2_config_sync_lease_settled(text)'),
        ('failover', 'ui2_release_settled_config_sync_leases()'),
        ('worker_general', 'ui2_failover_lease_settled(text)'),
        ('worker_general', 'ui2_release_settled_failover_leases(text)'),
        ('worker_general', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('worker_general', 'ui2_config_sync_lease_settled(text)'),
        ('worker_general', 'ui2_release_settled_config_sync_leases()'),
        ('service', 'ui2_release_orphan_quarantines()'),
        ('service', 'ui2_quarantine_owner_gone(text)'),
        ('policy', 'ui2_release_orphan_quarantines()'),
        ('policy', 'ui2_quarantine_owner_gone(text)'),
        ('packet_analysis', 'ui2_release_orphan_quarantines()'),
        ('packet_analysis', 'ui2_quarantine_owner_gone(text)'),
        ('backup', 'ui2_release_orphan_quarantines()'),
        ('backup', 'ui2_quarantine_owner_gone(text)'),
        ('inventory', 'ui2_release_orphan_quarantines()'),
        ('inventory', 'ui2_quarantine_owner_gone(text)'),
        ('diagnostics', 'ui2_release_orphan_quarantines()'),
        ('diagnostics', 'ui2_quarantine_owner_gone(text)'),
        ('failover', 'ui2_release_orphan_quarantines()'),
        ('failover', 'ui2_quarantine_owner_gone(text)'),
        ('configuration', 'ui2_release_orphan_quarantines()'),
        ('configuration', 'ui2_quarantine_owner_gone(text)'),
        ('compliance', 'ui2_release_orphan_quarantines()'),
        ('compliance', 'ui2_quarantine_owner_gone(text)'),
        ('scheduler', 'ui2_release_orphan_quarantines()'),
        ('scheduler', 'ui2_quarantine_owner_gone(text)'),
        ('worker_general', 'ui2_release_orphan_quarantines()'),
        ('worker_general', 'ui2_quarantine_owner_gone(text)'),
        ('service', 'ui2_record_software_version(text, text, text, text)'),
        ('backup', 'ui2_record_software_version(text, text, text, text)'),
        ('inventory', 'ui2_record_software_version(text, text, text, text)'),
        ('configuration', 'ui2_record_software_version(text, text, text, text)'),
        ('worker_general', 'ui2_record_software_version(text, text, text, text)'),
        -- V258: the script output download audit; V260: the failover actor-authority recheck (service writes, the others read).
        ('service', 'audit_script_output_download(text)'),
        ('service', 'ui2_failover_actor_standing(text, text, text)'),
        ('service', 'ui2_failover_same_person(text, text)'),
        ('scheduler', 'ui2_failover_actor_standing(text, text, text)'),
        ('scheduler', 'ui2_failover_same_person(text, text)'),
        ('failover', 'ui2_failover_actor_standing(text, text, text)'),
        ('failover', 'ui2_failover_same_person(text, text)'),
        ('worker_general', 'ui2_failover_actor_standing(text, text, text)'),
        ('worker_general', 'ui2_failover_same_person(text, text)')
        ) AS g(role_suffix, function_signature)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.function_signature,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Step 0 helper functions granted to every present module role.
    FOREACH v_suffix IN ARRAY v_present LOOP
        v_role := p_role_prefix || v_suffix;
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_current_role_module() TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_schema_version_check(text) TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_capability_owner_module(text) TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_next_task_lease_epoch() TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_job_owner_valid(text, bigint) TO %I', v_role);
    END LOOP;

    -- V364..V466: what those migrations granted only to the module roles that existed while they ran.
    FOR v_rec IN SELECT * FROM (VALUES
        ('event_trigger_timing_setting', 'service', 'SELECT, INSERT, UPDATE'),
        ('event_trigger_silence_setting', 'service', 'SELECT, INSERT, UPDATE'),
        ('script', 'scheduler', 'UPDATE'),
        ('policy_scheduled_run_hold', 'service', 'SELECT'),
        ('policy_scheduled_run_hold', 'policy', 'SELECT, INSERT, UPDATE, DELETE'),
        ('policy_scheduled_run_hold', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('policy_change_investigation_access_log', 'service', 'SELECT, INSERT'),
        ('policy_insight_count_collection', 'service', 'SELECT, INSERT'),
        ('policy_insight_count', 'service', 'SELECT, INSERT'),
        ('policy_capture_ledger', 'service', 'SELECT'),
        ('policy_rule_history_object', 'service', 'SELECT'),
        ('policy_counter_collection', 'service', 'SELECT, DELETE'),
        ('policy_counter_sample', 'service', 'SELECT, DELETE'),
        ('policy_cleanup_run', 'service', 'SELECT, INSERT, UPDATE'),
        ('estate_label_group', 'service', 'SELECT, INSERT, UPDATE'),
        ('estate_label', 'service', 'SELECT, INSERT, UPDATE'),
        ('policy_cleanup_run_step', 'service', 'SELECT, INSERT'),
        ('estate_label_assignment', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('access_path_tufin_setting', 'service', 'SELECT, INSERT, UPDATE'),
        ('access_path_query', 'service', 'SELECT, INSERT, UPDATE'),
        ('access_path_pair', 'service', 'SELECT, INSERT, UPDATE'),
        ('access_path_run', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('access_path_rule', 'service', 'SELECT'),
        ('access_path_tufin_setting', 'worker_general', 'SELECT'),
        ('access_path_query', 'worker_general', 'SELECT'),
        ('access_path_run', 'worker_general', 'SELECT, UPDATE'),
        ('access_path_pair', 'worker_general', 'SELECT, UPDATE'),
        ('access_path_rule', 'worker_general', 'SELECT, INSERT, DELETE'),
        ('ipam_network', 'service', 'SELECT, INSERT, UPDATE'),
        ('ipam_label_mapping', 'service', 'SELECT, INSERT, UPDATE'),
        ('ipam_network_label', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ipam_vrf_mapping', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ipam_vrf_tenant_mapping', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ipam_dc_network', 'service', 'SELECT, INSERT, DELETE'),
        ('tufin_rule_query_run', 'service', 'SELECT, INSERT, UPDATE, DELETE'),
        ('tufin_rule_query_firewall', 'service', 'SELECT'),
        ('tufin_rule_query_row', 'service', 'SELECT'),
        ('tufin_rule_saved_query', 'service', 'SELECT, INSERT, UPDATE'),
        ('tufin_rule_query_run', 'worker_general', 'SELECT, UPDATE'),
        ('tufin_rule_query_firewall', 'worker_general', 'SELECT, INSERT, UPDATE'),
        ('tufin_rule_query_row', 'worker_general', 'SELECT, INSERT, DELETE'),
        ('backup_job_authorization', 'service', 'SELECT, INSERT'),
        ('backup_job_authorization', 'scheduler', 'SELECT, INSERT'),
        ('backup_job_authorization', 'backup', 'SELECT'),
        ('backup_job_authorization', 'worker_general', 'SELECT'),
        ('generic_device_connection', 'service', 'SELECT'),
        ('generic_device_check_request', 'service', 'SELECT, INSERT'),
        ('generic_device_connection', 'worker_general', 'SELECT, INSERT, UPDATE'),
        ('generic_device_check_request', 'worker_general', 'SELECT'),
        ('topology_source_read_run', 'service', 'SELECT'),
        ('topology_source_read_request', 'service', 'SELECT'),
        ('topology_source_class_read', 'service', 'SELECT'),
        ('ts_aci_object', 'service', 'SELECT'),
        ('ts_aci_subnet', 'service', 'SELECT'),
        ('ts_address', 'service', 'SELECT'),
        ('ts_address_set', 'service', 'SELECT'),
        ('ts_route', 'service', 'SELECT'),
        ('ts_contract', 'service', 'SELECT'),
        ('ts_contract_relation', 'service', 'SELECT'),
        ('ts_contract_clause', 'service', 'SELECT'),
        ('ts_filter_entry', 'service', 'SELECT'),
        ('ts_graph_node', 'service', 'SELECT'),
        ('ts_device_selection', 'service', 'SELECT'),
        ('ts_redirect_policy', 'service', 'SELECT'),
        ('ts_virtual_server', 'service', 'SELECT'),
        ('ts_binding', 'service', 'SELECT'),
        ('ts_backend_group', 'service', 'SELECT'),
        ('ts_backend', 'service', 'SELECT'),
        ('ts_lb_setting', 'service', 'SELECT'),
        ('ts_route_domain', 'service', 'SELECT'),
        ('topology_source_read_run', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('topology_source_read_run', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('topology_source_read_request', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('topology_source_read_request', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('topology_source_class_read', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('topology_source_class_read', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_aci_object', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_aci_object', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_aci_subnet', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_aci_subnet', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_address', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_address', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_address_set', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_address_set', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_route', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_route', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract_relation', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract_relation', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract_clause', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_contract_clause', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_filter_entry', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_filter_entry', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_graph_node', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_graph_node', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_device_selection', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_device_selection', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_redirect_policy', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_redirect_policy', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_virtual_server', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_virtual_server', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_binding', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_binding', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_backend_group', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_backend_group', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_backend', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_backend', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_lb_setting', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_lb_setting', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_route_domain', 'diagnostics', 'SELECT, INSERT, UPDATE, DELETE'),
        ('ts_route_domain', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('access_path_comparison', 'service', 'SELECT, INSERT, DELETE'),
        ('access_path_comparison_pair', 'service', 'SELECT, INSERT'),
        ('switch_read_run', 'service', 'SELECT'),
        ('switch_read_row', 'service', 'SELECT'),
        ('switch_vrf', 'service', 'SELECT'),
        ('switch_feature', 'service', 'SELECT'),
        ('switch_vdc', 'service', 'SELECT'),
        ('switch_hsrp_group', 'service', 'SELECT'),
        ('switch_route_detail', 'service', 'SELECT'),
        ('switch_config_version', 'service', 'SELECT'),
        ('switch_read_run', 'inventory', 'SELECT, INSERT'),
        ('switch_read_run', 'worker_general', 'SELECT, INSERT'),
        ('switch_read_row', 'inventory', 'SELECT, INSERT'),
        ('switch_read_row', 'worker_general', 'SELECT, INSERT'),
        ('switch_vrf', 'inventory', 'SELECT, INSERT'),
        ('switch_vrf', 'worker_general', 'SELECT, INSERT'),
        ('switch_feature', 'inventory', 'SELECT, INSERT'),
        ('switch_feature', 'worker_general', 'SELECT, INSERT'),
        ('switch_vdc', 'inventory', 'SELECT, INSERT'),
        ('switch_vdc', 'worker_general', 'SELECT, INSERT'),
        ('switch_hsrp_group', 'inventory', 'SELECT, INSERT'),
        ('switch_hsrp_group', 'worker_general', 'SELECT, INSERT'),
        ('switch_route_detail', 'inventory', 'SELECT, INSERT'),
        ('switch_route_detail', 'worker_general', 'SELECT, INSERT'),
        ('switch_config_version', 'inventory', 'SELECT, INSERT, UPDATE, DELETE'),
        ('switch_config_version', 'worker_general', 'SELECT, INSERT, UPDATE, DELETE'),
        ('manager_read_pause', 'service', 'SELECT, INSERT, DELETE'),
        ('policy_rule_index_policy', 'service', 'SELECT'),
        ('policy_rule_index', 'service', 'SELECT'),
        ('job_live_event', 'service', 'SELECT'),
        ('job_live_event', 'policy', 'SELECT, INSERT'),
        ('job_live_event', 'worker_general', 'SELECT, INSERT'),
        ('rule_change_vendor_switch', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_target_permission', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_account_permission', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_manager_certificate', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_job', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_approval', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_decision', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_part', 'service', 'SELECT, INSERT, DELETE'),
        ('rule_change_item', 'service', 'SELECT, INSERT, DELETE'),
        ('rule_change_batch', 'service', 'SELECT, INSERT, DELETE'),
        ('rule_change_rule', 'service', 'SELECT, INSERT, DELETE'),
        ('rule_change_export', 'service', 'SELECT, INSERT'),
        ('rule_change_copy_read', 'service', 'SELECT, INSERT'),
        ('rule_change_request', 'service', 'SELECT'),
        ('rule_change_copy', 'service', 'SELECT'),
        ('policy_edit_format_settings', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_write', 'service', 'SELECT, INSERT'),
        ('rule_change_write_item', 'service', 'SELECT, INSERT'),
        ('rule_change_daily_limit', 'service', 'SELECT, INSERT, UPDATE'),
        ('rule_change_rehearsal_fact', 'service', 'SELECT')
        ) AS g(table_name, role_suffix, privs)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present)) OR to_regclass('public.' || v_rec.table_name) IS NULL;
        EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.table_name,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;
    FOR v_rec IN SELECT * FROM (VALUES
        ('service', 'ui2_backup_requester_standing(text,text,text)'),
        ('scheduler', 'ui2_backup_requester_standing(text,text,text)'),
        ('backup', 'ui2_backup_requester_standing(text,text,text)'),
        ('worker_general', 'ui2_backup_requester_standing(text,text,text)'),
        ('service', 'ui2_manager_reads_paused(text,text)'),
        ('policy', 'ui2_manager_reads_paused(text,text)'),
        ('packet_analysis', 'ui2_manager_reads_paused(text,text)'),
        ('backup', 'ui2_manager_reads_paused(text,text)'),
        ('inventory', 'ui2_manager_reads_paused(text,text)'),
        ('diagnostics', 'ui2_manager_reads_paused(text,text)'),
        ('failover', 'ui2_manager_reads_paused(text,text)'),
        ('configuration', 'ui2_manager_reads_paused(text,text)'),
        ('compliance', 'ui2_manager_reads_paused(text,text)'),
        ('scheduler', 'ui2_manager_reads_paused(text,text)'),
        ('worker_general', 'ui2_manager_reads_paused(text,text)'),
        ('service', 'ui2_job_manager_reads_paused(text)'),
        ('policy', 'ui2_job_manager_reads_paused(text)'),
        ('packet_analysis', 'ui2_job_manager_reads_paused(text)'),
        ('backup', 'ui2_job_manager_reads_paused(text)'),
        ('inventory', 'ui2_job_manager_reads_paused(text)'),
        ('diagnostics', 'ui2_job_manager_reads_paused(text)'),
        ('failover', 'ui2_job_manager_reads_paused(text)'),
        ('configuration', 'ui2_job_manager_reads_paused(text)'),
        ('compliance', 'ui2_job_manager_reads_paused(text)'),
        ('scheduler', 'ui2_job_manager_reads_paused(text)'),
        ('worker_general', 'ui2_job_manager_reads_paused(text)'),
        ('backup', 'ui2_job_live_event_prune()'),
        ('worker_general', 'ui2_job_live_event_prune()'),
        ('backup', 'ui2_rule_change_copy_prune()'),
        ('worker_general', 'ui2_rule_change_copy_prune()')
        ) AS g(role_suffix, function_signature)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present))
            OR to_regprocedure('public.' || v_rec.function_signature) IS NULL;
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.function_signature,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- V267: on zone matrix findings the service updates the lifecycle columns only.
    IF 'service' = ANY (v_present) AND to_regclass('public.zone_matrix_finding') IS NOT NULL THEN
        EXECUTE format('GRANT UPDATE (first_observed_any_version, last_observed_at, resolved_at, resolution_reason) '
            || 'ON TABLE public.zone_matrix_finding TO %I', p_role_prefix || 'service');
    END IF;

    RETURN v_missing;
END
$fn$;

REVOKE ALL ON FUNCTION ui2_apply_module_role_grants(TEXT) FROM PUBLIC;

SELECT ui2_apply_module_role_grants();

-- The ten lines of contract section 3. Read only by RuleChangeRequestGate and the Check Point client of ui2-change;
-- GateResolver keeps refusing these class 3 rows.
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);
INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('rule_change_w1', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w1',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-objects by name, or hosts and networks by address; once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W1 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w2', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w2',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-object by UID; per reused object, per object of a narrowed cell of the old rule and per new object in the proof',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W2 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w3', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w3',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-host, once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W3 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w4', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w4',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-network, once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W4 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w5', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w5',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-address-range, once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W5 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w6', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w6',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-service-tcp, once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W6 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w7', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w7',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-service-udp, once per new object',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W7 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w8', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w8',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-access-rule directly above the narrowed rule; at most 100 changes in one publish and 200 new rules a day per manager (changeable)',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W8 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w9', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w9',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; set-access-rule: the comment of the narrowed rule, once per job',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'a refused or warned request discards the whole session; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W9 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)'),
    ('rule_change_w10', 'check_point', 'cp_management', 'not_applicable', 'CP_WEB_API', /* id */ 'rule_change_w10',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-sessions, once before the first write',
     'one request at a time and one job per manager; no redirect followed; the session of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W10 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27)')
ON CONFLICT (gate_id) DO NOTHING;
SELECT set_config('app.action_id', 'rule_change_write_jobs_migration', true);

-- The change program's rights: those of V470 and the tables of a write job.
CREATE OR REPLACE FUNCTION ui2_apply_change_role_grants(p_role TEXT DEFAULT 'ui2_change')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_rec RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', p_role);
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        RAISE NOTICE 'database role % does not exist; its grants are skipped until it exists', p_role;
        RETURN 1;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', p_role);
    BEGIN
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), p_role);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner)', current_database(), p_role;
    END;
    FOR v_rec IN SELECT * FROM (VALUES
        ('jobs', 'SELECT, UPDATE'),
        ('job_step_attempt', 'SELECT, INSERT, UPDATE'),
        ('module_runtime_control', 'SELECT'),
        ('runtime_task_lease', 'SELECT, UPDATE, DELETE'),
        ('endpoint_admission', 'SELECT, UPDATE, DELETE'),
        ('runtime_instance_heartbeat', 'SELECT, INSERT, UPDATE'),
        ('event_trigger_settings', 'SELECT'),
        ('devices', 'SELECT'),
        ('endpoints', 'SELECT'),
        ('credentials', 'SELECT'),
        ('credential_references', 'SELECT'),
        ('gate_registry', 'SELECT'),
        ('rule_change_vendor_switch', 'SELECT'),
        ('rule_change_target_permission', 'SELECT'),
        ('rule_change_account_permission', 'SELECT'),
        ('rule_change_manager_certificate', 'SELECT'),
        ('job_live_event', 'SELECT, INSERT'),
        ('rule_change_job', 'SELECT'),
        ('rule_change_part', 'SELECT'),
        ('rule_change_item', 'SELECT'),
        ('rule_change_approval', 'SELECT'),
        ('rule_change_decision', 'SELECT'),
        ('rule_change_batch', 'SELECT, UPDATE'),
        ('rule_change_rule', 'SELECT, UPDATE'),
        ('rule_change_request', 'SELECT, INSERT'),
        ('rule_change_copy', 'SELECT, INSERT'),
        ('policy_edit_format_settings', 'SELECT'),
        ('rule_change_write', 'SELECT'),
        ('rule_change_write_item', 'SELECT'),
        ('rule_change_daily_limit', 'SELECT'),
        ('rule_change_rehearsal_fact', 'SELECT, INSERT')
    ) AS g(tbl_name, privs)
    LOOP
        IF to_regclass('public.' || v_rec.tbl_name) IS NOT NULL THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, p_role);
        END IF;
    END LOOP;
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_release_orphan_quarantines()'),
        ('ui2_quarantine_owner_gone(text)'),
        ('ui2_release_settled_failover_leases(text)'),
        ('ui2_failover_lease_settled(text)'),
        ('ui2_release_settled_config_sync_leases()'),
        ('ui2_config_sync_lease_settled(text)'),
        ('ui2_current_role_module()'),
        ('ui2_schema_version_check(text)'),
        ('ui2_capability_owner_module(text)'),
        ('ui2_next_task_lease_epoch()'),
        ('ui2_job_owner_valid(text,bigint)'),
        ('ui2_manager_reads_paused(text,text)'),
        ('ui2_job_manager_reads_paused(text)')
    ) AS f(signature)
    LOOP
        IF to_regprocedure('public.' || v_rec.signature) IS NOT NULL THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.signature, p_role);
        END IF;
    END LOOP;
    EXECUTE format('GRANT UPDATE (admission_grants, admission_wait_ms, drain_ack_at, drain_ack_generation, '
        || 'drain_generation, drain_requested, owner_heartbeat_at, owner_instance, pool_active, pool_idle, pool_pending, '
        || 'pool_timeouts, pool_wait_nanos) ON TABLE public.module_runtime_control TO %I', p_role);
    EXECUTE format('GRANT INSERT (entry_id, manager_device_id, fingerprint_sha256, subject_cn, issuer_cn, not_after) '
        || 'ON TABLE public.rule_change_manager_certificate TO %I', p_role);
    -- V466: the run writes states and outcomes only; it cannot write a job, an approval or a decision otherwise.
    IF to_regclass('public.rule_change_approval') IS NOT NULL THEN
        EXECUTE format('GRANT UPDATE (state, state_reason, updated_at, updated_by) ON TABLE public.rule_change_job TO %I', p_role);
        EXECUTE format('GRANT UPDATE (used_at) ON TABLE public.rule_change_approval TO %I', p_role);
        EXECUTE format('GRANT UPDATE (taken_at) ON TABLE public.rule_change_decision TO %I', p_role);
        EXECUTE format('GRANT UPDATE (outcome, detail, completed_at) ON TABLE public.rule_change_request TO %I', p_role);
    END IF;
    -- V474: of a write job the run writes only the states of its items.
    IF to_regclass('public.rule_change_write_item') IS NOT NULL THEN
        EXECUTE format('GRANT UPDATE (state, note, manager_uid, used_name, updated_at) ON TABLE public.rule_change_write_item TO %I',
            p_role);
    END IF;
    RETURN 0;
END
$fn$;
REVOKE ALL ON FUNCTION ui2_apply_change_role_grants(TEXT) FROM PUBLIC;

SELECT ui2_apply_change_role_grants();
