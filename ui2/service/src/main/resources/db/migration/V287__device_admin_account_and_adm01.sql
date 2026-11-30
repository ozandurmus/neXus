-- V287 -- Administrator accounts (PO 2026-11-30, "Give me the admin lists on all firewalls and management servers as a
-- report"): the device_admin_account table and the report template ADM-01 through Reports R1
-- (docs/design/REPORTS_R1_CONTRACT.md, FROZEN; docs/design/ADMIN_ACCOUNTS_REPORT_2026_11_30.md).
--
-- One table. Each row is one administrator account as an ALREADY STORED configuration states it (FortiGate "config system
-- admin", Cisco ASA "username" lines, Palo Alto and Panorama mgt-config/users, Check Point Gaia "add user"/"set user"): the
-- account name, the role or profile the vendor names, how it authenticates, three closed three-valued flags (second factor,
-- public key configured, password configured) and a short closed-vocabulary detail. No device command is added. Never a
-- password, a hash, a key or a real name: the worker reads only whether a hash or key line exists (raw-evidence law).
-- The worker replaces a device's rows of one source in one transaction on every configuration collection; a source that could
-- not be parsed leaves the previous rows alone. The key is (device, account name, source); account_id is the audit row key.
--
-- Expand-safe (MigrationAdditiveFenceTest, V270 / V277 / V285 pattern): a new table, and the report_run.template_id CHECK
-- replaced by one that adds 'ADM-01' to the existing ids (NOT VALID, validated at once; report_run is small and every
-- existing row holds an admitted id). Older images write only their own ids and render unknown history ids cleanly.
-- Every statement is repeatable so the dry run can run the file twice in one transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V287_device_admin_account_and_adm01', true);
SELECT set_config('app.action_id', 'device_admin_account_schema_by_migration', true);

CREATE TABLE IF NOT EXISTS device_admin_account (
    account_id TEXT PRIMARY KEY CHECK (account_id ~ '^[0-9a-f-]{36}$'),
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    vendor TEXT NOT NULL CHECK (char_length(vendor) BETWEEN 1 AND 40),
    source TEXT NOT NULL CHECK (source ~ '^[A-Z][A-Z0-9_]{2,40}$'),
    account_name TEXT NOT NULL CHECK (char_length(account_name) BETWEEN 1 AND 128),
    role_profile TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (char_length(role_profile) BETWEEN 1 AND 128),
    auth_source TEXT NOT NULL DEFAULT 'UNKNOWN'
        CHECK (auth_source IN ('LOCAL', 'REMOTE', 'RADIUS', 'TACACS_PLUS', 'LDAP', 'SAML', 'UNKNOWN')),
    two_factor TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (two_factor IN ('YES', 'NO', 'UNKNOWN')),
    public_key TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (public_key IN ('YES', 'NO', 'UNKNOWN')),
    password_set TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (password_set IN ('YES', 'NO', 'UNKNOWN')),
    detail TEXT NOT NULL DEFAULT '' CHECK (char_length(detail) <= 300),
    collected_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT device_admin_account_key UNIQUE (device_id, account_name, source)
);
CREATE INDEX IF NOT EXISTS device_admin_account_device ON device_admin_account(device_id, source);
COMMENT ON TABLE device_admin_account IS
    'Administrator accounts as a stored device configuration states them (ADM-01). Safe fields only: never a password, hash, key or real name. Rows of one (device, source) are replaced together by the configuration collection.';
COMMENT ON COLUMN device_admin_account.account_name IS 'The account name as the configuration writes it; tier-2 redacted in the audit log, pseudonymised (USR-) for the aiview persona.';
COMMENT ON COLUMN device_admin_account.password_set IS 'Whether a password hash line exists in the configuration (YES); the hash is never read or stored. UNKNOWN when the configuration does not say.';

-- Audit classification (UI2_0_B1_02A section 4): the account name, its role or profile name and the detail text name
-- configuration objects and people; the rest is listed in AuditRedactionPolicyTest.AUDITED_IN_FULL.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('device_admin_account', 'account_name', 2, 'administrator account name'),
    ('device_admin_account', 'role_profile', 2, 'vendor role or custom profile name'),
    ('device_admin_account', 'detail', 2, 'device-derived configuration detail')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON device_admin_account TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_device_admin_account ON device_admin_account;
CREATE TRIGGER trg_audit_device_admin_account
    AFTER INSERT OR UPDATE OR DELETE ON device_admin_account
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('account_id');

-- Module-role grants (the V242 / V261 / V272 / V282 pattern): the configuration job runs in the worker and replaces a device's
-- rows (select, insert, delete; never update); the report and the device screen read in ui2-service (select only).
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT', 'device_admin_account'),
        ('ui2_configuration', 'SELECT, INSERT, DELETE', 'device_admin_account'),
        ('ui2_worker_general', 'SELECT, INSERT, DELETE', 'device_admin_account')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- report_run.template_id: the closed template list plus 'ADM-01'.
DO $tpl$
DECLARE v_name TEXT;
BEGIN
    FOR v_name IN SELECT conname FROM pg_constraint
                  WHERE conrelid = 'public.report_run'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE '%template_id%' LOOP
        EXECUTE format('ALTER TABLE report_run DROP CONSTRAINT %I', v_name);
    END LOOP;
END
$tpl$;

ALTER TABLE report_run ADD CONSTRAINT chk_report_run_template_id
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01', 'ADM-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
