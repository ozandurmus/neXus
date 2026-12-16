-- barrier-release: V399 replaces the V125 policy_collection_request mode CHECK only to widen the allowed values with CONFIG_LOG_BACKFILL (no existing row and no older writer is affected).
-- V399 -- policy_collection_request.mode accepts CONFIG_LOG_BACKFILL (PO 2026-12-16, G2550 / D20261216-10).
--
-- The one-time Panorama config-log re-read (PolicyCollectionRepository.Mode.CONFIG_LOG_BACKFILL, PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md)
-- was added in Java without widening the V125 column CHECK, so the request insert was refused at the database
-- (policy_collection_request_mode_check) and the whole transaction, job row included, rolled back.
-- The new CHECK keeps every existing value (CHANGED_ONLY, FULL) and adds the one mode. The other mode columns the path
-- writes are unchanged: policy_scheduled_run_hold.mode (V377) is written only for an automatic request and the backfill is
-- never automatic, and jobs carries the same capability and kind as any other policy collection.
ALTER TABLE policy_collection_request DROP CONSTRAINT IF EXISTS policy_collection_request_mode_check;
ALTER TABLE policy_collection_request ADD CONSTRAINT policy_collection_request_mode_check
    CHECK (mode IN ('CHANGED_ONLY', 'FULL', 'CONFIG_LOG_BACKFILL'));
