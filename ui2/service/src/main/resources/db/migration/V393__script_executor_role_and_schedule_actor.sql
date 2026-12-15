-- V393 -- Script Executor permission (PO 2026-12-15, Mythos M-01; docs/design/PO_DECISION_RECORD_2026_12_15_SECURITY_REVIEW_DECISIONS.md).
-- 1. role:script_executor: the selectively granted permission to run a script (now or on a schedule). Its grant lives in
--    ActionRegistry (the route authority, action script_run); this row only makes the role listed and bindable to one user or
--    one directory group like the built-in roles (V27, V137, V345), with no rbac_role_permissions rows. Repeatable.
-- 2. script.schedule_actor_fingerprint: the actor who last set the script's schedule (a gate actor fingerprint, never a name).
--    A scheduled run is held to the script_run rule for that actor when it is dispatched, so a schedule whose owner lost the
--    permission is refused with a reason on the run record instead of running silently. Existing schedules are owned by the
--    script's creator until someone sets the schedule again.
-- rbac_roles and script carry audit triggers (V153, V251): fn_audit_capture refuses a write without both the actor
-- fingerprint and the action id, so both are set for this transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V393_script_executor_role_and_schedule_actor', true);
SELECT set_config('app.action_id', 'script_executor_role_by_migration', true);

INSERT INTO rbac_roles (id, name, token_string, description, is_system)
SELECT gen_random_uuid(), 'Script Executor', 'role:script_executor',
       'Run scripts now or on a schedule (granted on top of an Operations role)', true
WHERE NOT EXISTS (SELECT 1 FROM rbac_roles WHERE token_string = 'role:script_executor');

ALTER TABLE script ADD COLUMN IF NOT EXISTS schedule_actor_fingerprint TEXT
    CHECK (schedule_actor_fingerprint IS NULL OR btrim(schedule_actor_fingerprint) <> '');

UPDATE script
   SET schedule_actor_fingerprint = created_by_actor_fingerprint
 WHERE schedule IS NOT NULL AND schedule_actor_fingerprint IS NULL;
