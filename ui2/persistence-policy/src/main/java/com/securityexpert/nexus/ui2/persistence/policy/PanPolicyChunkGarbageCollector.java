package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The second instance of the {@link PolicyChunkGarbageCollector} algorithm, over {@code pan_policy_json_chunk}
 * (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.5): clear the stamp of a generation something names again, stamp the lowest
 * chunk of an unnamed one, delete it only after the safety age and only when the same DELETE statement re-checks that
 * nothing names it. "Named" means a {@code pan_policy_object_inventory} manifest row, a {@code pan_policy_snapshot_scope}
 * link or a {@code policy_unit_checkpoint} row whose links ({@code panScopeLinks}) name the generation. The safety age,
 * batch and pause settings are {@link PolicyChunkGarbageCollector.Settings}; a run is skipped while a policy collection
 * job is claimed or executing. The Check Point collector and its SQL constants are not touched by this class.
 */
public final class PanPolicyChunkGarbageCollector {

    public static final String UNREFERENCED_PREDICATE = "not exists (select 1 from pan_policy_object_inventory i where i.chunk_generation = %1$s.generation) "
            + "and not exists (select 1 from pan_policy_snapshot_scope s where s.chunk_generation = %1$s.generation) "
            + "and not exists (select 1 from policy_unit_checkpoint u, jsonb_array_elements(u.snapshot->'panScopeLinks') l "
            + "where l->>'generation' = %1$s.generation)";

    /**
     * The same three naming sources as {@link #UNREFERENCED_PREDICATE}, read once into one set. Written as the negated
     * predicate, PostgreSQL looked the sources up once per stamped row and expanded every checkpoint snapshot each
     * time: over the 60 s statement limit at 3,000 stamps and 17,000 checkpoints, which ends every later run.
     */
    public static final String CLEAR = "with named as materialized ("
            + "select i.chunk_generation as generation from pan_policy_object_inventory i "
            + "union select s.chunk_generation from pan_policy_snapshot_scope s "
            + "union select l->>'generation' from policy_unit_checkpoint u, jsonb_array_elements(u.snapshot->'panScopeLinks') l) "
            + "update pan_policy_json_chunk c set unreferenced_since = null "
            + "where c.unreferenced_since is not null and c.generation in (select n.generation from named n)";

    public static final String STAMP = "update pan_policy_json_chunk c set unreferenced_since = now() "
            + "where (c.generation, c.ordinal) in (select k.generation, k.ordinal from pan_policy_json_chunk k "
            + "where k.unreferenced_since is null "
            + "and not exists (select 1 from pan_policy_json_chunk p where p.generation = k.generation and p.ordinal < k.ordinal) "
            + "and " + UNREFERENCED_PREDICATE.formatted("k") + " limit {0})";

    /** One statement: the outer NOT EXISTS against every manifest source is the guarantee, whatever the subquery chose. */
    public static final String DELETE = "delete from pan_policy_json_chunk c "
            + "where (c.generation, c.ordinal) in (select d.generation, d.ordinal from pan_policy_json_chunk d "
            + "where d.generation in (select m.generation from pan_policy_json_chunk m "
            + "where m.unreferenced_since < now() - ({0}::bigint * interval '1 second')) "
            + "order by d.generation desc, d.ordinal desc limit {1}) "
            + "and " + UNREFERENCED_PREDICATE.formatted("c");

    private static final System.Logger LOG = System.getLogger(PanPolicyChunkGarbageCollector.class.getName());
    private static final String ACTOR = "system:worker";

    private final AuditedTransactionBoundary tx;
    private final PolicyChunkGarbageCollector.Settings settings;

    public PanPolicyChunkGarbageCollector(TransactionBoundary boundary, PolicyChunkGarbageCollector.Settings settings) {
        this.tx = new AuditedTransactionBoundary(Objects.requireNonNull(boundary, "boundary"));
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    public PolicyChunkGarbageCollector.Result runOnce() {
        if (policyCollectionRunning()) {
            LOG.log(System.Logger.Level.INFO, "[PAN_POLICY_CHUNK_GC] skipped: a policy collection is running");
            return new PolicyChunkGarbageCollector.Result(true, 0, 0, 0, 0);
        }
        int cleared = bounded("pan_policy_chunk_gc_clear", CLEAR);
        int stamped = bounded("pan_policy_chunk_gc_stamp", STAMP, settings.batchRows() * 4);
        long deleted = 0;
        int batches = 0;
        while (batches < settings.maxBatches()) {
            int rows = bounded("pan_policy_chunk_gc_delete", DELETE, settings.safetyAge().toSeconds(), settings.batchRows());
            batches++;
            deleted += rows;
            if (rows < settings.batchRows()) break;
            if (!pause()) break;
        }
        if (cleared > 0 || stamped > 0 || deleted > 0)
            LOG.log(System.Logger.Level.INFO, "[PAN_POLICY_CHUNK_GC] cleared={0} stamped={1} deleted={2} batches={3}",
                    cleared, stamped, deleted, batches);
        else
            LOG.log(System.Logger.Level.INFO,
                    "[PAN_POLICY_CHUNK_GC] nothing to do: no stamp to clear, no generation to stamp, none stamped longer ago than the safety age");
        return new PolicyChunkGarbageCollector.Result(false, cleared, stamped, deleted, batches);
    }

    private boolean policyCollectionRunning() {
        return tx.inTransaction(ACTOR, "policy_chunk_gc_check", db -> db.fetchOne(
                "select exists(select 1 from jobs where capability_id in ('cp_policy_collect','pan_policy_collect') "
                        + "and state in ('CLAIMED','EXECUTING'))").get(0, Boolean.class));
    }

    private int bounded(String action, String sql, Object... bindings) {
        long timeoutMillis = settings.statementTimeout().toMillis();
        return tx.inTransaction(ACTOR, action, db -> {
            db.fetch("select set_config('statement_timeout', {0}, true), set_config('lock_timeout', '5s', true)",
                    String.valueOf(timeoutMillis));
            return db.execute(sql, bindings);
        });
    }

    private boolean pause() {
        if (settings.pause().isZero()) return true;
        try {
            Thread.sleep(settings.pause().toMillis());
            return true;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
