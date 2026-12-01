-- V288 -- Palo Alto policy object inventory, storage only (docs/design/PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md,
-- FROZEN 2026-11-30, section 3.1; build child policy_collection_gaps__pan_inventory_storage, PANINV-1). ADDITIVE: three new
-- tables. No existing table, trigger or function is altered; an older image ignores them. Every statement is repeatable.
--
--   pan_policy_object_inventory  manifest, one row per Panorama source and scope (Shared, or one device group): the latest
--                                generation of that scope's parsed object definitions and its evidence age (collected_at)
--   pan_policy_json_chunk        immutable chunks of a generation (a separate table from cp_policy_json_chunk: the Check Point
--                                collector of an older image deletes every cp_policy_json_chunk generation its three
--                                manifests do not name, so sharing it would lose Palo Alto generations after a rollback)
--   pan_policy_snapshot_scope    the generations a stored device-group snapshot was mapped with, so it stays reconstructable
-- No raw XML, no external-list credential, no description text is stored (contract 3.2). Scope names are presentation only,
-- never a join key.
SELECT set_config('app.actor_fingerprint', 'migration:V288_pan_policy_object_inventory', true);
SELECT set_config('app.action_id', 'pan_policy_object_inventory_by_migration', true);

CREATE TABLE IF NOT EXISTS pan_policy_object_inventory (
    source_id TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('SHARED', 'DEVICE_GROUP')),
    parent_scope_ref TEXT,
    depth SMALLINT NOT NULL CHECK (depth BETWEEN 0 AND 32),
    scope_name TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    attempted_at TIMESTAMPTZ NOT NULL,
    attempt_status TEXT NOT NULL CHECK (attempt_status IN ('RESOLVED', 'COLLECTION_FAILED')),
    attempt_reason TEXT,
    content_hash TEXT NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    object_count INTEGER NOT NULL CHECK (object_count >= 0),
    chunk_generation TEXT NOT NULL,
    chunk_count INTEGER NOT NULL CHECK (chunk_count >= 0),
    PRIMARY KEY (source_id, scope_ref),
    CONSTRAINT pan_inventory_parent_scope CHECK ((scope_kind = 'SHARED') = (parent_scope_ref IS NULL)),
    CONSTRAINT pan_inventory_attempt_reason CHECK ((attempt_status = 'RESOLVED') = (attempt_reason IS NULL))
);
COMMENT ON TABLE pan_policy_object_inventory IS
    'Latest generation of the parsed object definitions of one Panorama scope (Shared or a device group). collected_at is the age of the stored generation; a failed read updates only attempted_at, attempt_status and attempt_reason.';
COMMENT ON COLUMN pan_policy_object_inventory.scope_ref IS
    'Opaque: ref(sourceId, "shared") for Shared; the container ref of the device group otherwise. Never parsed.';
COMMENT ON COLUMN pan_policy_object_inventory.scope_name IS
    'Presentation only (Shared or the device-group name); never a join key; masked in AIView.';
COMMENT ON COLUMN pan_policy_object_inventory.content_hash IS
    'SHA-256 hex of the canonical parsed item list, never of raw XML.';

CREATE TABLE IF NOT EXISTS pan_policy_json_chunk (
    generation TEXT NOT NULL,
    source_id TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    payload BYTEA NOT NULL CHECK (octet_length(payload) <= 1048576),
    plain_bytes INTEGER NOT NULL CHECK (plain_bytes BETWEEN 0 AND 1048576),
    unreferenced_since TIMESTAMPTZ,
    PRIMARY KEY (generation, ordinal)
);
COMMENT ON COLUMN pan_policy_json_chunk.unreferenced_since IS
    'Set on the lowest remaining chunk of a generation when the garbage collector first saw no manifest, snapshot link or checkpoint naming it; cleared when one names it again. Null on every other chunk.';

CREATE TABLE IF NOT EXISTS pan_policy_snapshot_scope (
    policy_id TEXT NOT NULL REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE,
    depth SMALLINT NOT NULL CHECK (depth BETWEEN 0 AND 32),
    scope_ref TEXT NOT NULL,
    chunk_generation TEXT NOT NULL,
    content_hash TEXT NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (policy_id, depth),
    CONSTRAINT pan_snapshot_scope_ref UNIQUE (policy_id, scope_ref)
);
COMMENT ON TABLE pan_policy_snapshot_scope IS
    'The generations (Shared at depth 0, then each ancestor, then the group) a stored device-group snapshot was mapped with; written in the same transaction as the snapshot row and only when that write took effect.';

-- Presentation-only column, classified like the other device-group names (V153 convention).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('pan_policy_object_inventory', 'scope_name', 2, 'device-group name')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON pan_policy_object_inventory TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON pan_policy_json_chunk TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON pan_policy_snapshot_scope TO ui2_app;

-- Module-role grants (the V242 / V261 pattern for cp_policy_json_chunk, cp_policy_object_inventory and policy_snapshot):
-- the policy and worker roles write; the service reads and deletes with its source.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, DELETE ON TABLE public.pan_policy_object_inventory TO ui2_service;
        GRANT SELECT, DELETE ON TABLE public.pan_policy_json_chunk TO ui2_service;
        GRANT SELECT, DELETE ON TABLE public.pan_policy_snapshot_scope TO ui2_service;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_policy') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_object_inventory TO ui2_policy;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_json_chunk TO ui2_policy;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_snapshot_scope TO ui2_policy;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_worker_general') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_object_inventory TO ui2_worker_general;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_json_chunk TO ui2_worker_general;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.pan_policy_snapshot_scope TO ui2_worker_general;
    END IF;
END
$grants$;
