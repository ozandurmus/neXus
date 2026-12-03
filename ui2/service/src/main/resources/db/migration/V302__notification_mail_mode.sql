-- V302 -- Notification mail mode (PO 2026-12-02 15:30, backlog notification__combined_alert_digest): alarm mails (backup
-- failures, deviations and every other notification type) arrive as ONE combined mail per send cycle and recipient set
-- ('combined', the default) instead of one mail per type ('per_type', the earlier behaviour).
--
-- Expand-safe: one column with a default and a CHECK; an older image that never writes it is unaffected. The V100/V193/V284
-- audit trigger lists the columns it watches; the new column joins that list, so a change is audited as
-- notification_settings_update (actor and time).
ALTER TABLE notification_settings
    ADD COLUMN mail_mode TEXT NOT NULL DEFAULT 'combined'
        CHECK (mail_mode IN ('combined', 'per_type'));

CREATE OR REPLACE TRIGGER trg_audit_notification_settings_config
AFTER UPDATE OF syslog_enabled, syslog_host, syslog_port, syslog_protocol, syslog_facility,
    smtp_enabled, smtp_host, smtp_port, smtp_starttls, smtp_from, smtp_to,
    forward_audit_to_syslog, notify_job_failure, notification_identity, smtp_credential_ref, mail_mode
ON notification_settings
FOR EACH ROW EXECUTE FUNCTION fn_audit_notification_config();
