-- V478 -- a received policy change event starts one policy read (PO 2026-12-28, chat; PO decision record 2026-11-26 Q6,
-- docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN)).
--   1. event_intake_source gains the binding of an enrolled source: manager_device_id (the device id token of an enrolled
--      Check Point manager of the policy sources) and, optionally, manager_domain_ref (the opaque policy container reference of
--      one of its domains). NULL manager = not bound, and nothing is submitted for the source. No foreign key: a manager that
--      is gone leaves a binding that submits nothing (closed reason word). Both are opaque references, audited in full.
--   2. event_trigger_scope gains submit_reason: the closed word saying why the last pass submitted no job for the scope. It is
--      a new column, not a wider defer_reason, so an older image keeps reading the scope.
--   3. A partial index over event-triggered jobs: the hourly caps and the newest job of a source are counted from stored rows.
-- No gate row, command, session, frequency or switch changes: every kill-switch row stays as it is.
-- Additive and repeatable, so a dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V478__event_trigger_source_binding_and_submit_reason.sql; \i V478__event_trigger_source_binding_and_submit_reason.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V478_event_trigger_source_binding_and_submit_reason', true);
SELECT set_config('app.action_id', 'event_trigger_source_binding_and_submit_reason_by_migration', true);

ALTER TABLE event_intake_source
    ADD COLUMN IF NOT EXISTS manager_device_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS manager_domain_ref TEXT NULL;

ALTER TABLE event_trigger_scope ADD COLUMN IF NOT EXISTS submit_reason TEXT NULL;

DO $checks$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.event_intake_source'::regclass
            AND conname = 'event_intake_source_binding_check') THEN
        ALTER TABLE event_intake_source ADD CONSTRAINT event_intake_source_binding_check
            CHECK ((manager_device_id IS NULL OR (vendor = 'CHECK_POINT' AND char_length(manager_device_id) BETWEEN 1 AND 128))
                AND (manager_domain_ref IS NULL OR (manager_device_id IS NOT NULL
                    AND char_length(manager_domain_ref) BETWEEN 1 AND 100))) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.event_trigger_scope'::regclass
            AND conname = 'event_trigger_scope_submit_reason_check') THEN
        ALTER TABLE event_trigger_scope ADD CONSTRAINT event_trigger_scope_submit_reason_check
            CHECK (submit_reason IS NULL OR submit_reason ~ '^[A-Z][A-Z_]{2,59}$') NOT VALID;
    END IF;
END
$checks$;

CREATE INDEX IF NOT EXISTS jobs_event_trigger_submitted ON jobs (trigger_event_source_id, submitted_at DESC)
    WHERE trigger_window_exemption IS NOT NULL;

COMMENT ON COLUMN event_intake_source.manager_device_id IS 'Device id token of the Check Point management server whose policy an event of this source re-reads; NULL = not bound, nothing is submitted.';
COMMENT ON COLUMN event_intake_source.manager_domain_ref IS 'Opaque policy container reference of one domain of the manager; NULL = the whole manager (changed domains only).';
COMMENT ON COLUMN event_trigger_scope.submit_reason IS 'Closed word: why the last pass submitted no job for this scope; NULL after a submit.';
