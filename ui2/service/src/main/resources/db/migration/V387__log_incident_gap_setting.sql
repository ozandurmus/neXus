-- V387 -- the log detection incident grouping gap becomes an operator setting.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.4 item 2: findings of one device and one template at most 10 minutes
-- apart form one incident (PROVISIONAL, revisited at the shadow review). The PO rule 2026-12-02 01:00 "configurable, not
-- constant": the 10 minutes were a compiled constant (INCIDENT_GAP) in both the layer A and the layer B evaluator, so the shadow
-- review could not widen or tighten the grouping without a release.
--
-- log_detection_settings gains one NOT NULL column with the shipped number as its default, so the singleton row (and an image
-- that does not know the column) keeps working and nothing visible changes until a security administrator edits it: same row,
-- same audit trigger (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
--   incident_gap_minutes  default 10, 1..240   minutes between two findings of one device and one template that still form one incident
-- An engineering range, not a policy limit (the screen warns about the rest). A change regroups only evaluations made after it:
-- stored findings are never rewritten.
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V387__log_incident_gap_setting.sql; \i V387__log_incident_gap_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V387_log_incident_gap_setting', true);
SELECT set_config('app.action_id', 'log_incident_gap_setting_by_migration', true);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS incident_gap_minutes INTEGER NOT NULL DEFAULT 10
        CONSTRAINT log_detection_settings_incident_gap_minutes_check CHECK (incident_gap_minutes BETWEEN 1 AND 240);

COMMENT ON COLUMN log_detection_settings.incident_gap_minutes IS
    'Minutes between two findings of one device and one template that still form one incident (design 3.4 item 2). PROVISIONAL, default 10, revisited at the shadow review; PO rule 2026-12-02: configurable, not constant. Applies to evaluations made after a change; stored findings are not regrouped.';
