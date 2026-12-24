# S7: CP retention read measurement (waiting PO gate)

status: planned · target: 

2026-12-16: Waiting on PO gate approval of docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md (PROPOSED -- awaiting PO approval; docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md D1). Scope once PO approves per AGENTS.md 2026-09-26 amendment: bounded in-memory parser for mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties extracting only hit-count.enable-hit-count and hit-count.keep-hit-count-data-up-to under JobTranscriptScope.withoutRecording, unit tests proving sibling sections are discarded, and one PO-approved sanitized measurement run on one named domain.

2026-12-24 backlog truth: waits for device access. Out of date: the gate was approved (V404/V405) and two live runs returned an empty answer (ROOT_CAUSE_CP_RETENTION_EMPTY_ANSWER_2026_12_18.md). The PO approved a third and last run on 2026-12-18; its result is not recorded in the repository.
