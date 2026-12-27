-- One Check Point policy read alone (brief 2026-12-27): the request names the stored policy (an opaque reference).
-- Empty for a domain or whole-source read, so every existing row and writer keeps its meaning. Additive only; the
-- table's grants are table-wide and jobs stays the audited admission path.
ALTER TABLE policy_collection_request ADD COLUMN policy_id TEXT NOT NULL DEFAULT '';
