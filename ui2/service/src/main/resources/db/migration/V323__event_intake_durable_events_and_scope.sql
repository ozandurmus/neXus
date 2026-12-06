-- V323 -- direct Check Point syslog feed: accepted events and the per-source debounce scope are stored durably (PO 2026-12-02).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) section 2 (closed operation
-- allowlist, outcome UNKNOWN unless proven, keyed dedupe, no raw line persisted, "receiving and recording events does not submit
-- any job") and docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md Q6 (debounce 90 s quiet / 10 min max
-- wait, kill switch, one scope per unit). The table shapes follow section 4.1 of the DRAFT design
-- docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md, reduced to what the two ratified records name. Left out on
-- purpose: target_source_id / device_id / domain_ref (an enrolled source is not resolved to a Domain or a collection unit; that is
-- an open PO question), identity_outcome and binding_profile (no identity binding exists for plain syslog), security_grade and
-- transport (one transport class), device_event_time (never persisted), the job columns of the scope (active_job_id, cooldown,
-- hourly counters: added expand-safe by the lane that submits jobs) and the TRIGGERED / DEFERRED_* trigger outcomes (nothing
-- here submits a job).
--   1. policy_change_event: one row per accepted event. event_source_id is the opaque id of the enrolled source with no foreign
--      key, so removing an enrolment never deletes evidence. A keyed dedupe hash (hmac-sha256:<hex>) is unique per source and UTC
--      day; the 24-hour rule across midnight is checked by the writer. trigger_outcome says what the event did to the scope.
--   2. event_trigger_scope: one row per enrolled source (scope_kind EVENT_SOURCE), moved only by the pure state machine
--      EventTriggerScopeStateMachine under a row lock: dirty = a debounce is running, trigger_due_at = when it matures.
-- Both tables hold derived evidence written by the receiver path as a system actor; neither has an audit trigger by decision and
-- neither carries an address, a label, a host or administrator name or a line. Every closed-word column has a named CHECK, so a
-- later word is an expand-safe replacement. Every statement is repeatable, so the dry run can run the file twice inside one
-- rolled-back transaction:
--   BEGIN; \i V323__event_intake_durable_events_and_scope.sql; \i V323__event_intake_durable_events_and_scope.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V323_event_intake_durable_events_and_scope', true);
SELECT set_config('app.action_id', 'event_intake_durable_events_and_scope_by_migration', true);

CREATE TABLE IF NOT EXISTS policy_change_event (
    event_id UUID NOT NULL PRIMARY KEY,
    event_source_id TEXT NOT NULL,
    vendor TEXT NOT NULL,
    event_class TEXT NOT NULL,
    event_outcome TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    dedupe_bucket DATE NOT NULL,
    dedupe_key TEXT NULL,
    trigger_outcome TEXT NOT NULL,
    CONSTRAINT policy_change_event_source_check CHECK (event_source_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND event_source_id !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'),
    CONSTRAINT policy_change_event_vendor_check CHECK (vendor = 'CHECK_POINT'),
    CONSTRAINT policy_change_event_class_check CHECK (event_class IN
        ('POLICY_INSTALLED', 'CONFIG_COMMITTED', 'PANORAMA_PUSHED', 'MANAGER_INSTALLED', 'HEARTBEAT')),
    CONSTRAINT policy_change_event_outcome_check CHECK (event_outcome IN ('SUCCEEDED', 'FAILED', 'SUBMITTED', 'UNKNOWN')),
    CONSTRAINT policy_change_event_dedupe_key_check CHECK (dedupe_key IS NULL OR dedupe_key ~ '^hmac-sha256:[0-9a-f]{64}$'),
    CONSTRAINT policy_change_event_trigger_outcome_check CHECK (trigger_outcome IN
        ('DEBOUNCING', 'COALESCED', 'NOT_TRIGGERED_KILL_SWITCH', 'NOT_TRIGGERED_FAILED_INSTALL', 'NOT_TRIGGERED_OUTCOME_UNKNOWN'))
);
COMMENT ON TABLE policy_change_event IS
    'Accepted direct-syslog events (PO 2026-12-02 section 2): closed words, an opaque enrolled source id, a keyed dedupe hash and the receive time; no address, label, host or administrator name, no raw line. Written once per event by the receiver path as a system actor; removed after 90 days.';
COMMENT ON COLUMN policy_change_event.event_source_id IS 'Opaque id of the enrolled source (event_intake_source.source_id); no foreign key, so removing an enrolment keeps the evidence.';
COMMENT ON COLUMN policy_change_event.dedupe_bucket IS 'UTC day of received_at; part of the per-source unique key. The 24-hour rule across midnight is applied by the writer.';
COMMENT ON COLUMN policy_change_event.dedupe_key IS 'hmac-sha256:<hex> keyed hash of the vendor dedupe token, or NULL when the event carried none (such an event is never a duplicate).';
COMMENT ON COLUMN policy_change_event.trigger_outcome IS 'What the event did to the debounce scope: DEBOUNCING or COALESCED (a successful install with the kill switch open), NOT_TRIGGERED_KILL_SWITCH (switch OFF, missing or unreadable), NOT_TRIGGERED_FAILED_INSTALL, NOT_TRIGGERED_OUTCOME_UNKNOWN (no explicit success).';

CREATE UNIQUE INDEX IF NOT EXISTS policy_change_event_dedupe_key_idx
    ON policy_change_event (event_source_id, dedupe_bucket, dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS policy_change_event_received_at_idx ON policy_change_event (received_at);
CREATE INDEX IF NOT EXISTS policy_change_event_source_received_idx ON policy_change_event (event_source_id, received_at DESC);

CREATE TABLE IF NOT EXISTS event_trigger_scope (
    scope_kind TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    first_event_at TIMESTAMPTZ NULL,
    last_event_at TIMESTAMPTZ NULL,
    last_event_id UUID NULL,
    trigger_due_at TIMESTAMPTZ NULL,
    max_due_at TIMESTAMPTZ NULL,
    dirty BOOLEAN NOT NULL DEFAULT false,
    defer_reason TEXT NULL,
    PRIMARY KEY (scope_kind, scope_ref),
    CONSTRAINT event_trigger_scope_kind_check CHECK (scope_kind = 'EVENT_SOURCE'),
    CONSTRAINT event_trigger_scope_ref_check CHECK (scope_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND scope_ref !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'),
    CONSTRAINT event_trigger_scope_defer_reason_check CHECK (defer_reason IS NULL OR defer_reason IN
        ('DEFERRED_SOURCE_BUSY', 'DEFERRED_BACKUP_WINDOW', 'DEFERRED_WINDOW_GUARD')),
    CONSTRAINT event_trigger_scope_dirty_due_check CHECK (NOT dirty OR (trigger_due_at IS NOT NULL AND max_due_at IS NOT NULL))
);
COMMENT ON TABLE event_trigger_scope IS
    'Per-source debounce scope (PO 2026-11-26 Q6): dirty = a debounce window is running, trigger_due_at = 90 s after the newest event capped at max_due_at (10 minutes after the first). Moved only by the pure scope state machine under a row lock; it submits no job. The scope is keyed by the enrolled source only: no Domain or collection unit is resolved.';
COMMENT ON COLUMN event_trigger_scope.scope_ref IS 'Opaque id of the enrolled source (event_intake_source.source_id); never an address or a label.';

-- Derived evidence written by the receiver path: ui2_app and the service role read, write and (retention) delete; nobody else.
GRANT SELECT, INSERT, UPDATE, DELETE ON policy_change_event TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON event_trigger_scope TO ui2_app;

DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.policy_change_event TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.event_trigger_scope TO ui2_service;
    END IF;
END
$grants$;
