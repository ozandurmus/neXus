-- barrier-release: V490 widens the decision CHECK by one word only new code writes and replaces the ledger guard so that it accepts everything it accepted before and one more kind of row; no column, grant or application SQL of an older image changes.
-- V490 -- Rule changes: a security_admin releases the configuration lock an ended job left on the manager
-- (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 6.1, amendment of 2026-12-29). No gate row, no device
-- command, no new table or grant.
--   rule_change_decision   one more decision word, RELEASE_LOCK.
--   rule_change_request    besides a running job, an ended one may record the removal of its own lock, and nothing else:
--                          only while the engine job of a taken RELEASE_LOCK decision is at work, and only for a batch
--                          whose lock add was accepted.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V490_rule_change_release_lock', true);
SELECT set_config('app.action_id', 'rule_change_release_lock_migration', true);

ALTER TABLE rule_change_decision DROP CONSTRAINT IF EXISTS rule_change_decision_decision_check;
ALTER TABLE rule_change_decision ADD CONSTRAINT rule_change_decision_decision_check
    CHECK (decision IN ('CONTINUE', 'COMMIT_AGAIN', 'TAKE_BACK', 'COMPARE', 'RELEASE_LOCK'));

CREATE OR REPLACE FUNCTION ui2_rule_change_request_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.outcome IS NULL AND EXISTS (SELECT 1 FROM rule_change_job j JOIN rule_change_approval a
                ON a.job_id = j.job_id AND a.used_at IS NOT NULL
                WHERE j.job_id = NEW.job_id AND j.state = 'RUNNING') THEN
            RETURN NEW;
        END IF;
        IF NEW.outcome IS NULL AND NEW.step = 'LOCK_REMOVE' AND NEW.rule_uid = '' AND NOT NEW.take_back
           AND EXISTS (SELECT 1 FROM rule_change_job j
                JOIN rule_change_decision d ON d.job_id = j.job_id
                JOIN jobs e ON e.job_id = d.engine_job_id
                WHERE j.job_id = NEW.job_id AND j.state IN ('STOPPED', 'UNCLEAR', 'CANCELLED')
                  AND d.decision = 'RELEASE_LOCK' AND d.taken_at IS NOT NULL AND e.state IN ('CLAIMED', 'EXECUTING'))
           AND EXISTS (SELECT 1 FROM rule_change_request r WHERE r.job_id = NEW.job_id AND r.batch_no = NEW.batch_no
                  AND r.step = 'LOCK_ADD' AND r.outcome = 'ACCEPTED') THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'RULE_CHANGE_LEDGER: a request is recorded for an approved running job, without an outcome';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.outcome IS NULL AND NEW.outcome IS NOT NULL
       AND (to_jsonb(NEW) - 'outcome' - 'detail' - 'completed_at')
           = (to_jsonb(OLD) - 'outcome' - 'detail' - 'completed_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'RULE_CHANGE_LEDGER: a row is completed once and never changed or removed';
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_request_guard() FROM PUBLIC;
