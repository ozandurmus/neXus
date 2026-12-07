-- V330 -- direct Check Point syslog receiver: the stored listener setting and the enrolled sources (PO 2026-12-02).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) sections 2 and 2.1:
-- a security_admin chooses the transport (UDP or TCP) and the port at run time, and enrolls each Check Point sender by
-- its exact address. Nothing here is a default: no row in event_intake_listener_setting means the receiver does not listen,
-- and no row in event_intake_source means every sender is refused as UNKNOWN_SOURCE.
--   1. event_intake_listener_setting: a singleton (setting_id = 'LISTENER'). transport and port are both NULL (an explicit
--      "do not listen") or both set (UDP or TCP, port 1-65535). The reason (8-500 characters) and the actor are kept like
--      event_trigger_settings; the port is audited in full, the reason and the actor are tier-2 redacted.
--   2. event_intake_source: one row per enrolled sender. source_id is opaque (the setting_key pattern of V291, never an IPv4
--      literal); vendor is CHECK_POINT only; source_address is one host address (a prefix length is refused) and is UNIQUE,
--      because the sender address is the only join key with the wire; domain_label is optional (at most 128 characters).
--      The address, the domain label, the reason and the actor are tier-2 redacted in the audit log.
-- Both tables are written only through the audited path (tr_audit_*). The service role may delete a source row (removal of an
-- enrollment); nobody deletes the listener setting. No job, gate row, command or device access is involved.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V330__event_intake_receiver_and_sources.sql; \i V330__event_intake_receiver_and_sources.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V330_event_intake_receiver_and_sources', true);
SELECT set_config('app.action_id', 'event_intake_receiver_and_sources_by_migration', true);

CREATE TABLE IF NOT EXISTS event_intake_listener_setting (
    setting_id TEXT NOT NULL PRIMARY KEY CHECK (setting_id = 'LISTENER'),
    transport TEXT NULL CHECK (transport IS NULL OR transport IN ('UDP', 'TCP')),
    port INTEGER NULL CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT event_intake_listener_setting_pair_check CHECK ((transport IS NULL) = (port IS NULL))
);
COMMENT ON TABLE event_intake_listener_setting IS
    'Direct syslog receiver listener setting (PO 2026-12-02 section 2.1): one row; transport and port both NULL = do not listen. No row = not listening. Changed only through the audited security_admin path.';
COMMENT ON COLUMN event_intake_listener_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

CREATE TABLE IF NOT EXISTS event_intake_source (
    source_id TEXT NOT NULL PRIMARY KEY CHECK (source_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_id !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'),
    vendor TEXT NOT NULL CHECK (vendor = 'CHECK_POINT'),
    source_address INET NOT NULL CHECK (masklen(source_address) = CASE family(source_address) WHEN 4 THEN 32 ELSE 128 END),
    domain_label TEXT NULL CHECK (domain_label IS NULL OR char_length(domain_label) <= 128),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT event_intake_source_address_key UNIQUE (source_address)
);
COMMENT ON TABLE event_intake_source IS
    'Enrolled senders of the direct syslog feed (PO 2026-12-02 section 2, control 1): the exact sender address is the join key with the wire. The address and the domain label are tier-2 redacted in the audit log.';
COMMENT ON COLUMN event_intake_source.source_id IS 'Opaque identifier (never an address); also the key of the EVENT_SOURCE kill-switch row of event_trigger_settings.';

-- Classified before the first row is written, so no audit row ever carries the text of an address, a label or a reason.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_intake_listener_setting', 'reason', 2, 'operator free text (receiver listener setting reason)'),
    ('event_intake_listener_setting', 'updated_by', 2, 'actor fingerprint of the operator'),
    ('event_intake_source', 'source_address', 2, 'sender address of an enrolled event source'),
    ('event_intake_source', 'domain_label', 2, 'operator label of the enrolled source domain'),
    ('event_intake_source', 'reason', 2, 'operator free text (source enrollment reason)'),
    ('event_intake_source', 'created_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_event_intake_listener_setting ON event_intake_listener_setting;
CREATE TRIGGER tr_audit_event_intake_listener_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_intake_listener_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('setting_id');

DROP TRIGGER IF EXISTS tr_audit_event_intake_source ON event_intake_source;
CREATE TRIGGER tr_audit_event_intake_source
    AFTER INSERT OR UPDATE OR DELETE ON event_intake_source
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('source_id');

GRANT SELECT, INSERT, UPDATE ON event_intake_listener_setting TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON event_intake_source TO ui2_app;

-- Only the service role reads and changes these tables (the receiver and the settings routes run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_intake_listener_setting TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.event_intake_source TO ui2_service;
    END IF;
END
$grants$;
