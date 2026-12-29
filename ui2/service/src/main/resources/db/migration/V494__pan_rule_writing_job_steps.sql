-- barrier-release: V494 widens the ledger step CHECK and the write item request line CHECK by values only new code writes; no table, column or grant changes and an older image keeps working on this schema.
-- V494 -- Rule changes: the job that writes new rules from a narrowing on Panorama
-- (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md, FROZEN 2026-12-29). Storage only; no device command is sent
-- by this migration, the gate rows are those of V492 and every switch stays as it is.
--   rule_change_request.step             now also OBJECT_DELETE (A7), VALIDATE (V2) and REVERT (V1).
--   rule_change_write_item.request_line  now also A1, A2, A3, A4 and A6.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V494_pan_rule_writing_job_steps', true);
SELECT set_config('app.action_id', 'pan_rule_writing_job_steps_migration', true);

ALTER TABLE rule_change_request DROP CONSTRAINT IF EXISTS rule_change_request_step_check;
ALTER TABLE rule_change_request ADD CONSTRAINT rule_change_request_step_check CHECK (step IN ('LOCK_ADD',
    'RULE_DISABLE', 'RULE_ENABLE', 'RULE_REMOVE_DESCRIPTION', 'RULE_DELETE', 'RULE_CREATE', 'RULE_MOVE', 'COMMIT',
    'LOCK_REMOVE', 'OBJECT_CREATE', 'RULE_COMMENT', 'OBJECT_DELETE', 'VALIDATE', 'REVERT'));

ALTER TABLE rule_change_write_item DROP CONSTRAINT IF EXISTS rule_change_write_item_request_line_check;
ALTER TABLE rule_change_write_item ADD CONSTRAINT rule_change_write_item_request_line_check
    CHECK (request_line IN ('W3', 'W4', 'W5', 'W6', 'W7', 'W8', 'W9', 'A1', 'A2', 'A3', 'A4', 'A6'));
