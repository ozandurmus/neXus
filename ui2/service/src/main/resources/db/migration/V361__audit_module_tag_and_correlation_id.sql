-- V361 -- One audit ledger with a module tag and a correlation ID (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 7.1,
-- module structure step 4, Council S9).
--
-- audit_log and authz_decisions each get two nullable columns:
--   product_module  the unified closed module enum {inventory, policy, operations, recovery, change, shell}; derived on the
--                   server from the route (ProductModuleMapping), never read from client input;
--   correlation_id  one opaque UUID that ties the rows of one cross-module hand-off together (the validated
--                   X-Overwatch-Correlation-Id request header).
-- Both stay NULL for a row written by a worker, a migration or an image that predates this file: NULL means "no module/hand-off
-- known", never a guess. The existing correlation_run_id column (a run id, TEXT) is a different thing and is untouched.
--
-- ADDITIVE and rollback-safe: an older image inserts without the new columns and the rows simply carry NULL. No existing
-- function is replaced (fn_audit_capture and its siblings keep their bodies); one new BEFORE INSERT trigger on audit_log fills the
-- two columns from the transaction settings app.product_module / app.correlation_id (set by AuditedTransactionBoundary from the
-- request), so every writer of audit_log -- the 20-odd trigger functions that insert into it -- is covered without touching them.
-- A setting that is not a member of the enum / not a UUID is ignored (the audit row is still written, with NULL), because an
-- audit write must never fail for a tag.
--
-- Module-role grants: ui2_apply_module_role_grants() (V242, V261) grants audit_log and authz_decisions at table level (SELECT on
-- audit_log for the service, scheduler and worker_general roles, SELECT+INSERT on authz_decisions for the service role), so the new
-- columns are covered by the existing grants and the function needs no new entry; the grant matrix test asserts it.
-- Every statement is repeatable (IF NOT EXISTS, OR REPLACE, drop-then-create).

ALTER TABLE audit_log
    ADD COLUMN IF NOT EXISTS product_module TEXT
        CHECK (product_module IN ('inventory', 'policy', 'operations', 'recovery', 'change', 'shell')),
    ADD COLUMN IF NOT EXISTS correlation_id UUID;

ALTER TABLE authz_decisions
    ADD COLUMN IF NOT EXISTS product_module TEXT
        CHECK (product_module IN ('inventory', 'policy', 'operations', 'recovery', 'change', 'shell')),
    ADD COLUMN IF NOT EXISTS correlation_id UUID;

COMMENT ON COLUMN audit_log.product_module IS
    'Module of the request that caused the row (inventory, policy, operations, recovery, change, shell); NULL when not request-derived.';
COMMENT ON COLUMN audit_log.correlation_id IS
    'Opaque UUID of the cross-module hand-off the row belongs to (X-Overwatch-Correlation-Id); NULL when none was presented.';
COMMENT ON COLUMN authz_decisions.product_module IS
    'Module of the route the decision was made for (inventory, policy, operations, recovery, change, shell).';
COMMENT ON COLUMN authz_decisions.correlation_id IS
    'Opaque UUID of the cross-module hand-off the decision belongs to (X-Overwatch-Correlation-Id); NULL when none was presented.';

CREATE INDEX IF NOT EXISTS idx_audit_log_product_module ON audit_log(product_module, occurred_at DESC)
    WHERE product_module IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_log_correlation_id ON audit_log(correlation_id)
    WHERE correlation_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_authz_decisions_product_module ON authz_decisions(product_module, decided_at DESC)
    WHERE product_module IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_authz_decisions_correlation_id ON authz_decisions(correlation_id)
    WHERE correlation_id IS NOT NULL;

CREATE OR REPLACE FUNCTION ui2_tag_audit_log_context() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_module TEXT := nullif(current_setting('app.product_module', true), '');
    v_corr   TEXT := nullif(current_setting('app.correlation_id', true), '');
BEGIN
    IF NEW.product_module IS NULL AND v_module IN ('inventory', 'policy', 'operations', 'recovery', 'change', 'shell') THEN
        NEW.product_module := v_module;
    END IF;
    IF NEW.correlation_id IS NULL
       AND v_corr ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        NEW.correlation_id := v_corr::uuid;
    END IF;
    RETURN NEW;
END
$fn$;

REVOKE ALL ON FUNCTION ui2_tag_audit_log_context() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_tag_audit_log_context ON audit_log;
CREATE TRIGGER trg_tag_audit_log_context
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION ui2_tag_audit_log_context();
