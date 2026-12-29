-- V491 -- more of the Citrix nsmode (N15) and route (N7) answers is kept (LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md,
-- lane 2; PO_DECISION_RECORD_2026_12_29_LOAD_BALANCER_PATH_STOP.md). The commands, session, timeouts and frequency are
-- unchanged. Only new nullable columns: rows read before this version keep NULL (unknown) until the next read, and an older
-- image keeps working on this schema. No name of the answer gets a column.
--   ts_lb_setting.layer2_mode, mac_based_forwarding (N15)
--       'yes' / 'no': as the unit says; 'unknown': absent or unreadable, never read as off. NULL on the N5 row.
--   ts_route.distance, route_state (N7)
--       NULL: not in the answer, unreadable (distance) or a route of another source. route_state 'UNKNOWN': a state outside
--       the two words.
-- Every statement is repeatable.
ALTER TABLE ts_lb_setting ADD COLUMN IF NOT EXISTS layer2_mode TEXT
    CHECK (layer2_mode IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_lb_setting ADD COLUMN IF NOT EXISTS mac_based_forwarding TEXT
    CHECK (mac_based_forwarding IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_route ADD COLUMN IF NOT EXISTS distance INTEGER
    CHECK (distance BETWEEN 0 AND 255);
ALTER TABLE ts_route ADD COLUMN IF NOT EXISTS route_state TEXT
    CHECK (route_state IN ('UP', 'DOWN', 'UNKNOWN'));
