-- barrier-release: V273 log_finding_labels_check is replaced only to widen the allowed labels with EXPECTED_WINDOW (no row and no older writer is affected).
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 4.6 (FROZEN): a layer-B finding inside a failover run that Overwatch
-- ran is labelled EXPECTED_WINDOW. The label vocabulary is closed by log_finding_labels_check (V273); this adds that one
-- word and nothing else. The other three window sources of 4.6 (upgrade, policy install, HA role change) are not added.
-- No data change: no existing row carries the label, so the new constraint holds for every row at once.
ALTER TABLE log_finding DROP CONSTRAINT IF EXISTS log_finding_labels_check;
ALTER TABLE log_finding ADD CONSTRAINT log_finding_labels_check CHECK (labels <@ ARRAY['HISTORY_UNDER_7_DAYS', 'CHRONIC',
    'FLEET_BACKGROUND', 'PROVISIONAL_CAP', 'BASELINE_LEARNING', 'PROVISIONAL_TEMPLATE', 'CATALOG_BASELINE',
    'CATALOG_PREVALENCE', 'HA_ROLE_UNKNOWN', 'STATISTICAL_FLOOR', 'EXPECTED_WINDOW']::text[]) NOT VALID;
ALTER TABLE log_finding VALIDATE CONSTRAINT log_finding_labels_check;
