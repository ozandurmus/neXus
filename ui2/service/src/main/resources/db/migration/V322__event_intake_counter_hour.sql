-- V322 -- direct Check Point syslog receiver: the hourly accept and drop counters (PO 2026-12-02; design 4.6 and 8 step 2).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) section 2 and
-- docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md (DRAFT: only the counter idea and the metric words are taken)
-- sections 4.6 ("all noise, drops and duplicates are counted in memory and flushed in batches to an hourly counter row, not one
-- row per frame") and 8 step 2 (the 14-day pilot measurement record). Without it a pod restart erases the pilot's evidence.
-- One derived table:
--   event_intake_counter_hour  one row per UTC hour, source and closed outcome word, holding how many frames the receiver counted.
--     source_id = '' means "sender not enrolled"; otherwise it is the opaque source id of V330 (never an address). The outcome
--     is one of the receiver's closed ReceiveOutcome words or FLUSH_TICK, a heartbeat row: its event_count is the number of
--     flush passes that ran in that hour, so a read can tell "the receiver was up and counted zero" from "nothing was recorded".
--     No address, label or line is stored: opaque id, closed words, integers, hour.
-- Audit (like V295 and V300): the table is derived, written by the flush pass in ui2-service as a system job; it counts what the
-- receiver saw and records no operator action, so an audit row per upsert would only copy counters. It is listed in
-- AuditCoverageCompletenessTest.NOT_MUTATION_BEARING with that reason. Retention (90 days) removes old hours from the service.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V322__event_intake_counter_hour.sql; \i V322__event_intake_counter_hour.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V322_event_intake_counter_hour', true);
SELECT set_config('app.action_id', 'event_intake_counter_hour_by_migration', true);

CREATE TABLE IF NOT EXISTS event_intake_counter_hour (
    hour_bucket TIMESTAMPTZ NOT NULL,
    source_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    event_count BIGINT NOT NULL CHECK (event_count >= 0),
    PRIMARY KEY (hour_bucket, source_id, outcome),
    CONSTRAINT event_intake_counter_hour_bucket_check CHECK (date_trunc('hour', hour_bucket AT TIME ZONE 'UTC') = hour_bucket AT TIME ZONE 'UTC'),
    CONSTRAINT event_intake_counter_hour_source_check CHECK (source_id = ''
        OR (source_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND source_id !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$')),
    CONSTRAINT event_intake_counter_hour_outcome_check CHECK (outcome IN ('ACCEPTED', 'DUPLICATE', 'OVERSIZE', 'UNKNOWN_SOURCE',
        'RATE_LIMITED_SOURCE', 'RATE_LIMITED_GLOBAL', 'QUEUE_FULL', 'FLOOD_FUSE', 'CONNECTION_LIMIT', 'FRAMING_ERROR', 'UNPARSABLE',
        'NOT_ALLOWLISTED', 'NOT_EVALUABLE', 'VENDOR_MISMATCH', 'RECORD_FAILED', 'FLUSH_TICK')),
    CONSTRAINT event_intake_counter_hour_tick_check CHECK (outcome <> 'FLUSH_TICK' OR source_id = '')
);
COMMENT ON TABLE event_intake_counter_hour IS
    'Hourly counters of the direct syslog receiver (PO 2026-12-02 section 2; design 4.6): frames counted per UTC hour, opaque source id (empty = sender not enrolled) and closed outcome word; FLUSH_TICK rows are the heartbeat (number of flush passes in the hour). No address, label or line. Derived, retained 90 days.';
COMMENT ON COLUMN event_intake_counter_hour.source_id IS 'Opaque id of the enrolled source (V330); the empty string means the sender is not enrolled. Never an address.';
COMMENT ON COLUMN event_intake_counter_hour.outcome IS 'A closed receiver outcome word, or FLUSH_TICK (heartbeat: event_count = flush passes that ran in the hour).';

GRANT SELECT, INSERT, UPDATE, DELETE ON event_intake_counter_hour TO ui2_app;

-- Only the service role writes, reads and prunes this table (the flusher, the pilot read and the retention pass run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.event_intake_counter_hour TO ui2_service;
    END IF;
END
$grants$;
