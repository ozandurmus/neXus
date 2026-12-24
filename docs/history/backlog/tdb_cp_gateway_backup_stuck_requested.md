# TDB-P1: scheduled backups not claimed before 03:00 stay REQUESTED forever; the same devices miss nightly backups and stale MDS export rows block the scheduled export

status: automated_validated · target: 

2026-12-24: the two scheduled MDS exports of 02:30 sorted behind 51 gateway backups of 02:00 and ended BACKUP_WINDOW_MISSED (last completed export 2026-12-02). Fix automated-validated: the claim statement takes a scheduled cp_mds_export before the waiting backups; manual export, window, slots and serialisation unchanged. Real-environment proof open until an export has completed at night. Open risk for the PO: the backup module has two claim loops, so two exports can hold both and push the tail of the gateway queue past 03:00 (F4, capacity).

2026-12-24: the scheduled backup start window is now 02:00-04:00 Europe/Istanbul (F4, window part only; slots, claim loops and submission times unchanged). Effects and the open deploy/drain risk: section 10 of docs/design/ROOT_CAUSE_CP_GATEWAY_BACKUP_STUCK_REQUESTED_2026_12_22.md. Real-environment proof stays open until a night has run.
