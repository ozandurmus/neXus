# Path P1: Tufin oracle access (security review, exact-request gate)

status: planned · target: PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md P1

Done when: measurement record committed; correlation table populated and confirmed for the sampled devices; reader pinned to the approved request set by an architecture test.

2026-12-16: P1 documents written (DRAFT -- DO NOT FREEZE): docs/design/TUFIN_ORACLE_SECURITY_REVIEW_DRAFT_2026_12_16.md (credential boundary: existing credential store, purpose-bound row, dedicated oracle pod with one-host /32 egress, bank-CA TLS without bypass, GET-only client pinned by architecture tests TUFIN-1..5, outcome-only storage, aiview starts runs only over a stored PO-approved sample; PO questions Q-S1..Q-S8) and docs/design/TUFIN_ORACLE_REQUEST_GATE_DRAFT_2026_12_16.md (rows R0-R6 incl. the path query R3, all PROPOSED -- awaiting PO approval after measurement; version and official reference UNKNOWN / not read; PO questions G-1..G-8). No request to Tufin was made. Next: PO answers, dedicated read-only account, version and reference from the Tufin administrator, then per-row measurement approval.

2026-12-24 backlog truth: waits for PO decision. Q-S1..Q-S8 / G-1..G-8 answers, read-only account, then measurement approval.

2026-12-29 backlog truth audit: PARTLY. Missing: Frozen security review and exact-request gate, and a measurement record. On main: TufinPathClient.java, TufinPathClientTest; docs/design/PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
