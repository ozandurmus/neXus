-- V501 -- a publish starts the read of only the changed policy (PO 2026-12-28, step 2;
-- docs/design/PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md (RATIFIED), addendum of 2026-12-30).
--   policy_publish_trial gains what became of the read of a result's policy list: read_state (PENDING: waiting to start;
--   STARTED; NOT_STARTED), the closed word read_reason (why it waits or was not started), the policy ids still to read, the
--   job ids started and, per stored policy, the changed uids it held when the result was judged (the check compares with
--   them). earlier_digests is no longer written; the column stays for an older image. Rows from before have read_state NULL:
--   nothing was started for them.
-- No gate row, command, session, frequency or switch changes: every kill-switch row stays as it is.
-- Additive and repeatable, so a dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V501__policy_publish_read.sql; \i V501__policy_publish_read.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V501_policy_publish_read', true);
SELECT set_config('app.action_id', 'policy_publish_read_by_migration', true);

ALTER TABLE policy_publish_trial
    ADD COLUMN IF NOT EXISTS known_uids JSONB NULL,
    ADD COLUMN IF NOT EXISTS read_state TEXT NULL,
    ADD COLUMN IF NOT EXISTS read_reason TEXT NULL,
    ADD COLUMN IF NOT EXISTS read_pending TEXT[] NULL,
    ADD COLUMN IF NOT EXISTS read_jobs TEXT[] NULL;

DO $checks$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.policy_publish_trial'::regclass
            AND conname = 'policy_publish_trial_read_state_check') THEN
        ALTER TABLE policy_publish_trial ADD CONSTRAINT policy_publish_trial_read_state_check
            CHECK (read_state IS NULL OR read_state IN ('PENDING', 'STARTED', 'NOT_STARTED')) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.policy_publish_trial'::regclass
            AND conname = 'policy_publish_trial_read_reason_check') THEN
        ALTER TABLE policy_publish_trial ADD CONSTRAINT policy_publish_trial_read_reason_check
            CHECK (read_reason IS NULL OR read_reason ~ '^[A-Z][A-Z_]{2,59}$') NOT VALID;
    END IF;
END
$checks$;

CREATE INDEX IF NOT EXISTS policy_publish_trial_pending_read_idx ON policy_publish_trial (event_source_id, judged_at)
    WHERE read_state = 'PENDING';

COMMENT ON COLUMN policy_publish_trial.read_state IS 'What became of the read of would_read: PENDING (waiting to start), STARTED, NOT_STARTED; NULL = judged before reads at publish.';
COMMENT ON COLUMN policy_publish_trial.read_reason IS 'Closed word: why the read waits or was not started; NULL otherwise.';
COMMENT ON COLUMN policy_publish_trial.read_pending IS 'Policy ids of would_read still to be read.';
COMMENT ON COLUMN policy_publish_trial.read_jobs IS 'Job ids of the reads started for this result.';
COMMENT ON COLUMN policy_publish_trial.known_uids IS 'Policy id to the changed uids it held when the result was judged (opaque uids).';
