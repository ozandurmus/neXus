# Rule object usage: attribute every uploaded row to its stored policy by rule identity, no policy selection (ledger amendment D17)

status: in_progress · target: RULE_OBJECT_USAGE_CONTRACT

Implemented on lane q-20261130-0948-G1224-D60: POST /api/v2/policy/offline-analyses binds rows by rule uuid (CP rule_uid + optional layer uuid, PAN Rule UUID + firewall serial for shared device-group rules), one analysis per policy under a shared upload id; screen and CLI upload need no policy when the rule column is mapped. Automated tests green; not deployed or validated on HOST-A. Open: the snapshot stores no Check Point layer uid, so layer narrowing confirms only a layer's top-level sections.
