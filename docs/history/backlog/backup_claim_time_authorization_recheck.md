# Backup claim-time authorization re-check (BK-12/BW-4; from branch feature/backup-claim-authorization)

status: planned · target: docs/design/BACKUP_LINE_IMPLEMENTATION_AUDIT_2026_09_15.md BK-12/BW-4; re-implement on main, next free migration

2026-12-24 backlog truth: waits for nobody (can be developed now). Verified open: no claim-time authorization re-check found in the job-engine lease or worker-backup code (audit BW-4). Needs a reserved migration number if the job row must store the decision.

Built 2026-12-24 (migration V435). The reason and requester authority are kept with the job; the worker rechecks enrollment, backup target, requester role/identity or schedule switch before any device session. Not covered: (a) a directory user removed from an AD group is not detected at claim, only a revoked role binding, a disabled local identity or a lost root identity; (b) a revoked admitting binding refuses the job even if the actor holds the role through another binding; (c) the audit screen shows the new table's columns as UNCLASSIFIED until AuditPresentationAllowlist names them; (d) UI2_BACKUP_PILOT_DEVICE_IDS, if ever set, must also be set on the worker pods. Real-environment check still open.
