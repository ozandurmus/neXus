-- V309 -- CRITICAL log-detection cards go to the notification forwarder, behind a setting that is off by default.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 12 question 7 and PO_DECISION_RECORD_2026_11_24_LOG_DETECTION_ENGINE.md
-- row 7: "None through P3; after the P3 check, CRITICAL memory, disk and unexpected-reboot cards go to the existing forwarder".
-- The P3 check (a reviewed week of card volume) is a Product Owner action, so the feature ships off and the Product Owner
-- switches it on afterwards (configurable, not a constant: PO 2026-12-02).
--
-- 1. log_detection_settings.notify_critical  the switch, beside the P1 and P2 switches: same row, same audit trigger
--    (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
-- 2. Notification route type log_finding_critical ("Critical log findings"), one digest row per announced card; the type
--    CHECK is widened and the route seeded enabled the way V189 did for backup_size_anomaly. The route is only a digest
--    channel: nothing reaches it while notify_critical is false, and the digest watermark starts at "now", so no
--    historical row is sent. Recipients stay empty (the global recipients apply).
-- Every statement is repeatable (IF NOT EXISTS, drop-then-add, ON CONFLICT DO NOTHING), so the dry run can run the file
-- twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V309_log_critical_finding_notification', true);
SELECT set_config('app.action_id', 'log_critical_finding_notification_by_migration', true);

ALTER TABLE log_detection_settings ADD COLUMN IF NOT EXISTS notify_critical BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN log_detection_settings.notify_critical IS
    'Send one syslog line and one mail digest row per CRITICAL card of the closed list (card.reboot.unexpected, card.memory.dimm, card.disk) once the P1 shadow period has ended. Off by default; switched on by a security_admin after the P3 card-volume check.';

-- The type CHECK is replaced by a superset (the V266/V270/V273 pattern, MigrationAdditiveFenceTest): dropped inside a DO block,
-- added NOT VALID and validated at once (notification_routes holds a handful of rows, every one of an older type). It only
-- widens the closed set, so an older image (which writes and reads the ten earlier types and skips an unknown one) keeps working.
DO $widen$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.notification_routes'::regclass
               AND conname = 'notification_routes_type_check') THEN
        EXECUTE 'ALTER TABLE notification_routes DROP CONSTRAINT notification_routes_type_check';
    END IF;
END
$widen$;
ALTER TABLE notification_routes ADD CONSTRAINT notification_routes_type_check
    CHECK (type IN ('admin_event', 'login_security', 'backup_failure', 'job_failure',
        'config_change', 'compliance_regression', 'device_health', 'security_scan', 'device_crash_file',
        'backup_size_anomaly', 'log_finding_critical')) NOT VALID;
ALTER TABLE notification_routes VALIDATE CONSTRAINT notification_routes_type_check;
INSERT INTO notification_routes(type, enabled, watermark_audit, watermark_time, updated_by)
VALUES ('log_finding_critical', true, 0, now(), 'log-critical-finding-migration')
ON CONFLICT (type) DO NOTHING;
