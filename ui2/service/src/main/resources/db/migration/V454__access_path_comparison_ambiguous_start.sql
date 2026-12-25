-- V454 -- path check: a pair with an ambiguous start keeps every start candidate and where its branches end, and a stop at a
-- switch or fabric node keeps the kind of that node. Closed codes and opaque ids only, as in V440: no address, name or rule.
-- Additive only. Every statement is repeatable. The V440 table grants cover the new columns.
ALTER TABLE access_path_comparison_pair
    ADD COLUMN IF NOT EXISTS stop_node_kind TEXT
        CHECK (stop_node_kind IS NULL OR stop_node_kind IN ('FIREWALL', 'SWITCH', 'FABRIC')),
    ADD COLUMN IF NOT EXISTS start_candidates TEXT;
