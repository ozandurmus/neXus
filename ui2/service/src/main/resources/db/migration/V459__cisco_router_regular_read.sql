-- barrier-release: V459 adds 20 signed-off gate rows, replaces ui2_job_module (V456's mapping plus the two router job types in the
-- inventory branch), widens three CHECK constraints of the switch read tables, adds switch_hsrp_group.protocol with a default and
-- drops NOT NULL from its preempt column. An older image keeps working: its switch rows still satisfy every constraint and its
-- inserts get the default protocol.
-- V459 -- Cisco IOS XR and IOS routers: enrolment and regular read, started by hand (PO APPROVED 2026-12-26, chat;
-- docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md sections 1 to 4 and ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md,
-- FROZEN). No schedule.
--   1. The eleven IOS XR and nine IOS literals, class 0 read, retry none, under their own scopes cisco_iosxr_router_read and
--      cisco_ios_router_read, so the MEASUREMENT_ONLY trial rows of V456 are unchanged.
--   2. ui2_job_module: V456's mapping byte-for-byte plus the two new job types in the inventory branch.
--   3. The router read is stored in the switch read tables of V442, by class (N8: routes of the tables other than the default).
-- No raw answer is stored. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V459_cisco_router_regular_read', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('iosxr_router_xr1', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show version', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR1 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr2', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show inventory', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR2 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr3', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show vrf all', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR3 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr4', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ipv4 interface', 'read', 'SIGNED_OFF', 60, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR4 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr5', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ipv4 vrf all interface', 'read', 'SIGNED_OFF', 60, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR5 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr6', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show route ipv4 unicast summary', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR6 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr7', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show route vrf all ipv4 unicast summary', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR7 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr8', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show route ipv4 unicast', 'read', 'SIGNED_OFF', 120, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'sent only when the size is known from XR6 and at most 50,000 routes; refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR8 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr9', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show route vrf all ipv4 unicast', 'read', 'SIGNED_OFF', 120, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'sent only when the size is known from XR7 and at most 50,000 routes in all tables; refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR9 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr10', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show hsrp brief', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR10 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('iosxr_router_xr11', 'cisco_iosxr', 'cisco_iosxr_router_read', 'exec', 'SSH_INTERACTIVE',
     'show vrrp brief', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row XR11 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io1', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show version', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO1 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io2', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show inventory', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO2 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io3', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show vrf', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO3 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io4', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ip interface', 'read', 'SIGNED_OFF', 60, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO4 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io5', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ip route summary', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO5 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io6', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ip route', 'read', 'SIGNED_OFF', 120, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'sent only when the size is known from IO5 and at most 50,000 routes; refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO6 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io7', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show ip route vrf *', 'read', 'SIGNED_OFF', 120, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'sent only when the size is known from IO3 and at most 20 tables; refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO7 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io8', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show standby brief', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO8 (RATIFIED; PO APPROVED 2026-12-26, chat)'),
    ('ios_router_io9', 'cisco_ios', 'cisco_ios_router_read', 'exec', 'SSH_INTERACTIVE',
     'show vrrp brief', 'read', 'SIGNED_OFF', 30, 'none',
     'by hand now: the cisco_router_inventory_read job (device_confirm_cisco_router for a DRAFT router), started by a security_admin or the masked persona; once a day at 06:00 Europe/Istanbul only after the router kind is validated on a real unit; no schedule in this build',
     'one SSH session and one login attempt per job, a changed host key refused before the login; each literal of the router kind sent once, in the approved order, on the interactive exec shell; run ceiling 15 minutes; no enable, no terminal setting, pager answered with a space',
     'refused, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; a refused login holds the other routers of the kind; no retry, no other form',
     'the answer is held in memory only, parsed and discarded; descriptions, MAC addresses, uptime and user names are not stored; names and addresses are masked for aiview; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md row IO9 (RATIFIED; PO APPROVED 2026-12-26, chat)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_f5_bigip','device_confirm_cisco_nxos','nxos_inventory_read','device_confirm_cisco_router','cisco_router_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement','f5_bigip_topology_read','router_command_trial') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

ALTER TABLE switch_read_row DROP CONSTRAINT IF EXISTS switch_read_row_row_id_check;
ALTER TABLE switch_read_row ADD CONSTRAINT switch_read_row_row_id_check
    CHECK (row_id IN ('N1', 'N2', 'N10', 'N3', 'N4', 'N5', 'N6', 'N7', 'N8'));

ALTER TABLE switch_hsrp_group ADD COLUMN IF NOT EXISTS protocol TEXT NOT NULL DEFAULT 'hsrp'
    CHECK (protocol IN ('hsrp', 'vrrp'));
ALTER TABLE switch_hsrp_group ALTER COLUMN preempt DROP NOT NULL;
ALTER TABLE switch_hsrp_group DROP CONSTRAINT IF EXISTS switch_hsrp_group_state_check;
ALTER TABLE switch_hsrp_group ADD CONSTRAINT switch_hsrp_group_state_check
    CHECK (state IN ('initial', 'learn', 'listen', 'speak', 'standby', 'active', 'backup', 'master', 'unknown'));

ALTER TABLE switch_route_detail DROP CONSTRAINT IF EXISTS switch_route_detail_source_check;
ALTER TABLE switch_route_detail ADD CONSTRAINT switch_route_detail_source_check
    CHECK (source IN ('direct', 'local', 'static', 'hsrp', 'ospf', 'bgp', 'eigrp', 'rip', 'isis'));
