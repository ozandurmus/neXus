# TDB-P2: Panorama CLI running-config read still streaming at the fixed timeout; backup stored partial (same cause as d8bcdbf1af5d, new signature)

status: planned · target: 

Same failure as tdb_recurring_d8bcdbf1af5d; new signature because of the 2026-12-22 counters. Not fixed. See docs/design/ROOT_CAUSE_RECURRING_a546a0df1878_2026_12_25.md.

2026-12-29 backlog truth audit: PARTLY. Missing: The read deadline is unchanged; counters from a failed run must be read, then the PO approves a timeout. On main: commit 20c7731257 (timing counters); docs/design/ROOT_CAUSE_RECURRING_a546a0df1878_2026_12_25.md. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
