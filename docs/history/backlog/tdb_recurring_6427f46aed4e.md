# TDB-P1: PAN backup drops the endpoint port (always 443); keygen CONNECT_REFUSED leaves affected firewalls without backup

status: planned · target: 

2026-12-24 backlog truth: waits for PO decision. Verified open: BackupJobExecutor still builds ApiTarget from the host only and drops the configured port (RCA option A, no command or gate change). PO 2026-12-18: the PO decides whether it interrupts. That these are the same devices as d55ac86ead71 is a hypothesis in the RCA, not proven.

Fixed on main by commit 12e3a11cd: the Palo Alto backup keeps the configured endpoint port and names the failure cause. Verified in the code 2026-12-27.
