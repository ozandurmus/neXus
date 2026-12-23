-- barrier-release: V419 only widens the two vendor CHECKs of the direct syslog tables (V323, V330); no column or grant changes and an older image writes only CHECK_POINT, so it keeps working on this schema.
-- V419 -- direct syslog feed: enrolled sources and recorded events of four vendors (PO 2026-12-23).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md (RATIFIED), which extends
-- docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) to Palo Alto, Fortinet and Cisco ASA.
-- The vendor words are the enrolled source words: a firewall source (PALO_ALTO, FORTIGATE) is separate from a manager source
-- (PANORAMA, FORTIMANAGER); CHECK_POINT is the management server and CISCO_ASA the firewall or context. Nothing here adds a
-- trigger: jobs keeps its CHECK_POINT-only trigger_vendor check (V291). Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V419_event_intake_source_vendors', true);
SELECT set_config('app.action_id', 'event_intake_source_vendors_by_migration', true);

ALTER TABLE event_intake_source DROP CONSTRAINT IF EXISTS event_intake_source_vendor_check;
ALTER TABLE event_intake_source ADD CONSTRAINT event_intake_source_vendor_check
    CHECK (vendor IN ('CHECK_POINT', 'PALO_ALTO', 'PANORAMA', 'FORTIGATE', 'FORTIMANAGER', 'CISCO_ASA'));

ALTER TABLE policy_change_event DROP CONSTRAINT IF EXISTS policy_change_event_vendor_check;
ALTER TABLE policy_change_event ADD CONSTRAINT policy_change_event_vendor_check
    CHECK (vendor IN ('CHECK_POINT', 'PALO_ALTO', 'PANORAMA', 'FORTIGATE', 'FORTIMANAGER', 'CISCO_ASA'));
