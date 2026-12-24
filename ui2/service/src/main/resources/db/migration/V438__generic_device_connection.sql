-- V438 -- connection state of the Generic Devices (cisco_nxos, cisco_apic, citrix_adc, f5_bigip) and its warning mail
-- (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 1: "measure the connection state of
-- each device; a warning mail can be sent on an error"). Additive, no device command: the check is a TCP connect plus
-- the TLS handshake or the SSH identification line.
--   generic_device_connection     one row per checked device, written by the general worker: last check, closed result
--                                 code, failures in a row and the derived state (two failures in a row turn it
--                                 NOT_REACHABLE). Runtime state, not audited.
--   generic_device_check_request  one insert-only row per manual check an operator asks for; audited. The worker answers a
--                                 request newer than the device's last check.
--   notification route type generic_device_connection, enabled.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V438_generic_device_connection', true);
SELECT set_config('app.action_id', 'generic_device_connection_by_migration', true);

CREATE TABLE IF NOT EXISTS generic_device_connection (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    last_checked_at TIMESTAMPTZ NOT NULL,
    last_result TEXT NOT NULL CHECK (last_result IN ('REACHABLE', 'NO_ROUTE_OR_REFUSED', 'NO_TLS_ANSWER',
        'CERTIFICATE_CHANGED', 'NO_SSH_BANNER', 'TIMEOUT')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    connection_state TEXT NOT NULL CHECK (connection_state IN ('UNKNOWN', 'REACHABLE', 'NOT_REACHABLE')),
    state_changed_at TIMESTAMPTZ NOT NULL
);
COMMENT ON TABLE generic_device_connection IS
    'Connection state of one Generic Device (runtime state of the hourly check; no address, no identity).';

CREATE TABLE IF NOT EXISTS generic_device_check_request (
    request_id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    requested_by TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS idx_generic_device_check_request_device
    ON generic_device_check_request (device_id, requested_at);
COMMENT ON TABLE generic_device_check_request IS 'One row per manual connection check an operator asked for. Insert-only.';

DROP TRIGGER IF EXISTS tr_audit_generic_device_check_request ON generic_device_check_request;
CREATE TRIGGER tr_audit_generic_device_check_request AFTER INSERT ON generic_device_check_request
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('request_id');

GRANT SELECT, INSERT, UPDATE ON generic_device_connection TO ui2_app;
GRANT SELECT, INSERT ON generic_device_check_request TO ui2_app;

-- Module-role grants (the V360 pattern): the routes and the mail router run in ui2-service, the check in the general ui2-worker.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT', 'generic_device_connection'),
        ('ui2_service', 'SELECT, INSERT', 'generic_device_check_request'),
        ('ui2_worker_general', 'SELECT, INSERT, UPDATE', 'generic_device_connection'),
        ('ui2_worker_general', 'SELECT', 'generic_device_check_request')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The type CHECK is replaced by a superset (the V337 pattern): it only widens the closed set, so an older image (which
-- skips an unknown type) keeps working. The route starts enabled with its watermark at now.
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
        'backup_size_anomaly', 'log_finding_critical', 'generic_device_connection')) NOT VALID;
ALTER TABLE notification_routes VALIDATE CONSTRAINT notification_routes_type_check;
INSERT INTO notification_routes(type, enabled, watermark_audit, watermark_time, updated_by)
VALUES ('generic_device_connection', true, 0, now(), 'generic-device-connection-migration')
ON CONFLICT (type) DO NOTHING;
