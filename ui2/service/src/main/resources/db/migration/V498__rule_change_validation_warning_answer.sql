-- barrier-release: V498 widens the decision CHECK by two words only new code writes; no column, grant, function or constraint an older image relies on changes.
-- V498 -- Rule changes: the answer to a Panorama validation warning
-- (docs/design/PO_DECISION_RECORD_2026_12_30_PAN_VALIDATION_WARNING_ASKS.md). No device command, no gate row, no new
-- table or grant; every switch stays as it is.
--   rule_change_decision   two more decision words, VALIDATION_GO_ON and VALIDATION_TAKE_BACK. The run that asked is still
--                          going and takes the answer itself, so such a row has no engine job.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V498_rule_change_validation_answer', true);
SELECT set_config('app.action_id', 'rule_change_validation_answer_migration', true);

ALTER TABLE rule_change_decision DROP CONSTRAINT IF EXISTS rule_change_decision_decision_check;
ALTER TABLE rule_change_decision ADD CONSTRAINT rule_change_decision_decision_check
    CHECK (decision IN ('CONTINUE', 'COMMIT_AGAIN', 'TAKE_BACK', 'COMPARE', 'RELEASE_LOCK', 'COMMIT_ALL',
                        'VALIDATION_GO_ON', 'VALIDATION_TAKE_BACK'));
