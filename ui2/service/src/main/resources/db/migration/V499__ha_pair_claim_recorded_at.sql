-- V499 -- When a member's claim about its HA pair (V96 devices.ha_pair_claim) was last recorded by a read, so the screens can show
-- the claim's age (backlog asa_fortinet_cluster_view). One side's word stays one side's word: the time decides no pairing, health or
-- readiness. No backfill: a claim stored before this column has an unknown time and stays NULL.
--
-- The time is set by a trigger, not by the writer: every write of ha_pair_claim dates it, and the configuration module's
-- column-level UPDATE grants (V486) need no new column. SECURITY DEFINER with a fixed search_path like every trigger here (V261).
--
-- Expand-safe: one nullable column; an older image's writes of ha_pair_claim are dated by the trigger too.
SELECT set_config('app.actor_fingerprint', 'migration:V499_ha_pair_claim_recorded_at', true);
SELECT set_config('app.action_id', 'ha_pair_claim_recorded_at_by_migration', true);

ALTER TABLE devices ADD COLUMN ha_pair_claim_recorded_at timestamptz;

COMMENT ON COLUMN devices.ha_pair_claim_recorded_at IS
    'When a read last recorded ha_pair_claim. NULL with a claim = stored before the time was kept (unknown, never invented).';

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('devices', 'ha_pair_claim_recorded_at', 2, 'time of the claimed HA peer identity')
ON CONFLICT (table_name, column_name) DO NOTHING;

CREATE FUNCTION ui2_date_ha_pair_claim()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    NEW.ha_pair_claim_recorded_at := CASE WHEN NEW.ha_pair_claim IS NULL THEN NULL ELSE now() END;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_date_ha_pair_claim() FROM PUBLIC;

CREATE TRIGGER trg_date_ha_pair_claim BEFORE UPDATE OF ha_pair_claim ON devices
    FOR EACH ROW EXECUTE FUNCTION ui2_date_ha_pair_claim();
