-- V284 -- SMTP relay credential (docs/design/SCRIPT_EXECUTION_CONTRACT.md section 3.5, FROZEN): "relay credential (if any)
-- as a credential-store reference".
--
-- The reference column already exists: notification_settings.smtp_credential_ref TEXT NULL since V51, classified tier 2
-- ("credential location") by V153, and unused until now. This migration only makes a change of it audited: the V100/V193
-- audit trigger lists the columns it watches, and the reference joins that list, so choosing, changing or clearing the relay
-- login is recorded as notification_settings_update (actor and time; the audit row never carries a value).
--
-- Expand-safe (MigrationAdditiveFenceTest): CREATE OR REPLACE TRIGGER swaps the definition in one statement, so there is no
-- moment without audit, and an older image that never writes the column is unaffected. No table or column is added, so the
-- audit classification, AuditPresentationAllowlist and module role grants are unchanged.
CREATE OR REPLACE TRIGGER trg_audit_notification_settings_config
AFTER UPDATE OF syslog_enabled, syslog_host, syslog_port, syslog_protocol, syslog_facility,
    smtp_enabled, smtp_host, smtp_port, smtp_starttls, smtp_from, smtp_to,
    forward_audit_to_syslog, notify_job_failure, notification_identity, smtp_credential_ref ON notification_settings
FOR EACH ROW EXECUTE FUNCTION fn_audit_notification_config();
