# TDB-P2: Panorama CLI running-config read still streaming at the fixed timeout; backup stored partial

status: planned · target:

PO 2026-12-22: keep both XML and text running config on Panorama; option C rejected. 2026-11-15 regression check: not proven in our code (read loop old and new read a synthetic 5 MB answer in about 0.2 s; JSch buffers and window unchanged; negotiated cipher/MAC may differ, unmeasured). No read behaviour changed. Timed-out reads now report bytes, first_byte_ms, echo, cipher and mac; read them after the next failed nightly run. Not fixed. See the 2026-12-22 addendum of docs/design/ROOT_CAUSE_RECURRING_d8bcdbf1af5d_2026_12_19.md.

2026-12-24 backlog truth: waits for device access. Waits for the next failed nightly run to read the new timing fields.

2026-12-29 backlog truth audit: PARTLY. Missing: Same as a546a0df1878: the deadline is unchanged and waits for the counters and a PO approval. On main: commit 20c7731257 (timing counters); PanSetConfigReaderFormatTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
