-- barrier-release: V456 adds 20 MEASUREMENT_ONLY gate rows, replaces ui2_job_module (V455's mapping plus router_command_trial in the diagnostics branch), widens the system_log_measurement vendor/source CHECK by the router sources and adds a partial unique index that only rows of the new job type enter; no column or application SQL changes, so an older image keeps working on this schema.
-- V456 -- Cisco router read commands, one trial run (PO APPROVED 2026-12-26, chat;
-- docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md and ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md, FROZEN).
-- No regular read is part of this: the trial is started by hand only.
--   1. The eleven IOS XR rows XR1..XR11 and nine IOS rows IO1..IO9, literals byte for byte, class 0 read, retry none.
--      GateResolver resolves MEASUREMENT_ONLY as UNKNOWN for every caller; only RouterCommandTrial resolves them.
--   2. ui2_job_module: V455's mapping byte-for-byte plus router_command_trial in the diagnostics branch.
--   3. system_log_measurement: the V448 vendor/source list plus one cisco_iosxr or cisco_ios source per row (the gate id).
--      A row holds the outcome, duration, size, counts and line shapes only.
--   4. At most one router trial that has not ended.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create, IF NOT EXISTS).
SELECT set_config('app.actor_fingerprint', 'migration:V456_router_command_trial', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('iosxr_read_xr1', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show version', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR1 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr2', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show inventory', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR2 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr3', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show vrf all', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR3 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr4', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show ipv4 interface', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR4 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr5', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show ipv4 vrf all interface', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR5 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr6', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show route ipv4 unicast summary', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR6 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr7', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show route vrf all ipv4 unicast summary', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR7 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr8', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show route ipv4 unicast', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read; sent only when XR6 of the same session is known and at most 50000 routes',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR8 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr9', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show route vrf all ipv4 unicast', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read; sent only when XR7 of the same session is known and at most 50000 routes',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR9 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr10', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show hsrp brief', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR10 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_read_xr11', 'cisco_iosxr', 'cisco_iosxr', 'exec', 'SSH_INTERACTIVE',
     'show vrrp brief', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR11 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io1', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show version', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO1 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io2', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show inventory', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO2 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io3', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show vrf', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO3 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io4', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show ip interface', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO4 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io5', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show ip route summary', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO5 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io6', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show ip route', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read; sent only when IO5 of the same session is known and at most 50000 routes',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO6 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io7', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show ip route vrf *', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read; sent only when IO3 of the same session is known and at most 20 tables',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO7 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io8', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show standby brief', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO8 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_read_io9', 'cisco_ios', 'cisco_ios', 'exec', 'SSH_INTERACTIVE',
     'show vrrp brief', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'trial only: issued solely by the router_command_trial job, started by hand (security_admin or the masked persona), once per job; one such job at a time; no schedule and no regular read',
     'one SSH session and one login attempt per job, a changed host key refused before the login; the rows of the router kind in the contract order, strictly serial, on the interactive exec shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'a refused command -> REFUSED; not authorized -> NOT_AUTHORIZED; EMPTY; TIMEOUT; over 16 MiB -> OVER_LIMIT; an unmet size guard -> SIZE_UNKNOWN or TABLE_TOO_LARGE; no retry, no other form',
     'the answer is held in memory only and discarded; only the outcome, duration, size, line count, the counts of a size row and line shapes of a closed keyword list are stored, never a name, address, serial or value; a secret-looking line withholds the shapes of the row',
     '["outcome", "elapsedMs", "bytes", "lineCount", "routeCount", "tableCount", "shapes", "otherShapeLines", "shapesWithheld"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO9 (RATIFIED; PO APPROVED 2026-12-26, chat)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_f5_bigip','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement','f5_bigip_topology_read','router_command_trial') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

ALTER TABLE system_log_measurement DROP CONSTRAINT IF EXISTS system_log_measurement_vendor_source_check;
ALTER TABLE system_log_measurement ADD CONSTRAINT system_log_measurement_vendor_source_check CHECK (
    (vendor = 'palo_alto' AND source IN ('pan_system', 'pan_config'))
    OR (vendor = 'check_point' AND source IN (
        'cp_syslog_measure_stat', 'cp_syslog_measure_stat_ext',
        'cp_syslog_measure_ls_sa', 'cp_syslog_measure_ls_spike', 'cp_syslog_measure_ls_hcp', 'cp_syslog_measure_ls_crash',
        'cp_syslog_measure_tail_messages', 'cp_syslog_measure_tail_fwd', 'cp_syslog_measure_tail_cpd',
        'cp_syslog_measure_tail_cpwd', 'cp_syslog_measure_tail_fwk', 'cp_syslog_measure_tail_spike',
        'cp_syslog_measure_tail_spike_csv', 'cp_syslog_measure_head_sar', 'cp_syslog_measure_hcp_listing',
        'cp_spike_layout_review', 'cp_policy_global_properties_hit_count'))
    OR (vendor = 'cisco_nxos' AND source IN (
        'nxos_measure_n1', 'nxos_measure_n2', 'nxos_measure_n3', 'nxos_measure_n4', 'nxos_measure_n5', 'nxos_measure_n6',
        'nxos_measure_n7', 'nxos_measure_n8', 'nxos_measure_n9', 'nxos_measure_n10', 'nxos_measure_n11', 'nxos_measure_n12',
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16'))
    OR (vendor = 'f5_bigip' AND source IN (
        'f5_measure_f0a', 'f5_measure_f1', 'f5_measure_f2', 'f5_measure_f3', 'f5_measure_f4', 'f5_measure_f5',
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9',
        'f5_ssh_measure_s1', 'f5_ssh_measure_s2', 'f5_ssh_measure_s3', 'f5_ssh_measure_s4', 'f5_ssh_measure_s5',
        'f5_ssh_measure_s6', 'f5_ssh_measure_s7', 'f5_ssh_measure_s8', 'f5_ssh_measure_s9', 'f5_ssh_measure_s10'))
    OR (vendor = 'cisco_apic' AND source IN (
        'apic_measure_a0a', 'apic_measure_a0c', 'apic_measure_a0b', 'apic_measure_a1', 'apic_measure_a2', 'apic_measure_a3',
        'apic_measure_a4', 'apic_measure_a5', 'apic_measure_a6', 'apic_measure_a7', 'apic_measure_a8', 'apic_measure_a9',
        'apic_measure_a10', 'apic_measure_a11', 'apic_measure_a12', 'apic_measure_a13', 'apic_measure_a14', 'apic_measure_a15',
        'apic_measure_c1', 'apic_measure_c2', 'apic_measure_c3', 'apic_measure_c4', 'apic_measure_c5', 'apic_measure_c6', 'apic_measure_c7',
        'apic_measure_c8', 'apic_measure_c9', 'apic_measure_c10', 'apic_measure_c11', 'apic_measure_c12', 'apic_measure_c13'))
    OR (vendor = 'citrix_adc' AND source IN (
        'citrix_measure_n0a', 'citrix_measure_n15', 'citrix_measure_n5', 'citrix_measure_n6', 'citrix_measure_n7', 'citrix_measure_n9', 'citrix_measure_n11a', 'citrix_measure_n11b', 'citrix_measure_n12a', 'citrix_measure_n12b', 'citrix_measure_n12c', 'citrix_measure_n12d', 'citrix_measure_n13a', 'citrix_measure_n13b', 'citrix_measure_n0b'))
    OR (vendor = 'cisco_iosxr' AND source IN (
        'iosxr_read_xr1', 'iosxr_read_xr2', 'iosxr_read_xr3', 'iosxr_read_xr4', 'iosxr_read_xr5', 'iosxr_read_xr6', 'iosxr_read_xr7', 'iosxr_read_xr8', 'iosxr_read_xr9', 'iosxr_read_xr10', 'iosxr_read_xr11'))
    OR (vendor = 'cisco_ios' AND source IN (
        'ios_read_io1', 'ios_read_io2', 'ios_read_io3', 'ios_read_io4', 'ios_read_io5', 'ios_read_io6', 'ios_read_io7', 'ios_read_io8', 'ios_read_io9')));

CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_active_router_command_trial ON jobs (job_type)
    WHERE job_type = 'router_command_trial' AND state IN ('REQUESTED', 'CLAIMED', 'EXECUTING');
