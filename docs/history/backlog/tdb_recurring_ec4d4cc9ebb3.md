# TDB-P1: PAN firewall backup stores nothing when the SSH sign-in for the CLI config is refused after the XML API succeeded; reason is discarded

status: planned · target: 

2026-12-24 backlog truth: waits for PO decision. Verified open: PanSetConfigReader still keeps only the SSH result class. RCA option A (keep a safe reason class) adds no command; option B reverses a recorded choice and is the PO's.

2026-12-29 backlog truth audit: PARTLY. Missing: A firewall backup still stores nothing when the CLI sign-in fails (PO choice, option B). On main: commit 12e3a11cdb; PaloAltoBackupExecutorTest (reason now kept). See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
