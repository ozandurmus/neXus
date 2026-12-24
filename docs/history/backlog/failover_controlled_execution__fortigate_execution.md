# FortiGate (FGCP a-p) failover execution: reset-uptime with pre-check, role confirmation and post-check; tonight's pilot measures the UNKNOWNs

status: in_progress · target: docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md

2026-12-02: code, V297 gate row and UI built with automated tests; person review before ship; REAL_ENV_VALIDATED only after the PO pilot confirms the roles on the device (contract section 9).

2026-12-24 backlog truth: waits for device access (attended PO pair run). The live runs of 2026-12-02 and 12-12 ended SENT_NOT_CONFIRMED although the unit switched, because the enrolled address stays with the former primary (ad6fbe2fa2). Amendment A1 (FROZEN, PO 2026-12-03) covers this for a pair with both members enrolled on their own addresses and is built (16b6c3813f). Missing proof: an attended pair run with role confirmation and a failback run (A1 status line); whether any run so far was a pair run is not recorded.
