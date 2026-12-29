-- V483 -- more of the F5 virtual server answer is kept (LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md, lane 1;
-- PO_DECISION_RECORD_2026_12_29_LOAD_BALANCER_PATH_STOP.md). The command, session, timeout and frequency of S7 are
-- unchanged. Only new nullable columns: rows read before this version keep NULL (unknown) until the next read, and an older
-- image keeps working on this schema. No name and no value of the answer gets a column.
--   ts_virtual_server.address_any, port_any, mask_any, source_any
--       'yes': the word any (source: also no source at all), the value column is null; 'no': a value; 'unknown'.
--       The protocol any is the word ANY in service_type.
--   ts_virtual_server.unmodelled_setting
--       'yes': the server has a setting the parser does not model. The setting is not named.
--   topology_source_read_request.setting_counts
--       S7 only: numbers under closed names (servers by kind and by absent setting).
-- Every statement is repeatable.
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS address_any TEXT
    CHECK (address_any IN ('yes', 'no', 'unknown') AND (address_any <> 'yes' OR address IS NULL));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS port_any TEXT
    CHECK (port_any IN ('yes', 'no', 'unknown') AND (port_any <> 'yes' OR port IS NULL));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS mask_any TEXT
    CHECK (mask_any IN ('yes', 'no', 'unknown') AND (mask_any <> 'yes' OR ip_mask IS NULL));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS source_any TEXT
    CHECK (source_any IN ('yes', 'no', 'unknown') AND (source_any <> 'yes' OR source_network IS NULL));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS unmodelled_setting TEXT
    CHECK (unmodelled_setting IN ('yes', 'no'));
ALTER TABLE topology_source_read_request ADD COLUMN IF NOT EXISTS setting_counts JSONB
    CHECK (setting_counts IS NULL OR (request_id = 'S7' AND jsonb_typeof(setting_counts) = 'object'
        AND NOT jsonb_path_exists(setting_counts, '$.* ? (@.type() != "number")')));
