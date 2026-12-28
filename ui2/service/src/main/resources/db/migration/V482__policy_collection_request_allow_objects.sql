-- barrier-release: V482 replaces the V399 policy_collection_request mode CHECK only to widen the allowed values with OBJECTS (no existing row and no older writer is affected).
-- V482 -- policy_collection_request.mode accepts OBJECTS (PO 2026-12-28).
--
-- The short read of one Check Point domain's object lists (PolicyCollectionRepository.Mode.OBJECTS,
-- PO_DECISION_RECORD_2026_12_28_OBJECT_LISTS_READ.md). The new CHECK keeps every existing value
-- (CHANGED_ONLY, FULL, CONFIG_LOG_BACKFILL) and adds the one mode. policy_scheduled_run_hold.mode (V377) is written only
-- for an automatic request and this read is never automatic.
ALTER TABLE policy_collection_request DROP CONSTRAINT IF EXISTS policy_collection_request_mode_check;
ALTER TABLE policy_collection_request ADD CONSTRAINT policy_collection_request_mode_check
    CHECK (mode IN ('CHANGED_ONLY', 'FULL', 'CONFIG_LOG_BACKFILL', 'OBJECTS'));
