package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PanScopeInventory;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PanScopeLink;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * The Palo Alto policy object inventory (contract 3.1, 3.4): one manifest row per Panorama source and scope, whose
 * generation holds that scope's parsed object definitions as immutable chunks. Writes follow the Check Point inventory
 * order (chunks first, manifest last) and run through the audit boundary. This class never sees raw XML.
 */
public class PanPolicyInventoryRepository {
    /** The scope a generation belongs to: {@code kind} is {@code SHARED} or {@code DEVICE_GROUP}. */
    public record Scope(String ref, String kind, String parentRef, int depth, String name) {}
    /** A manifest row as readers see it. {@code attemptStatus} is a storage word, never a capability state. */
    public record ScopeState(String scopeRef, String scopeKind, int depth, String scopeName, OffsetDateTime collectedAt,
            OffsetDateTime attemptedAt, String attemptStatus, String attemptReason, int objectCount, String generation) {}
    /**
     * One manifest row of a whole source with its parent link, for readers that need the scope tree (Insights I11): the
     * generation and hash name the stored items. Read-only; the writer never reads it.
     */
    public record ScopeNode(String scopeRef, String scopeKind, String parentRef, int depth, String scopeName, OffsetDateTime collectedAt,
            OffsetDateTime attemptedAt, String attemptStatus, String attemptReason, int objectCount, String generation, String contentHash) {}
    public static final String ACTOR = "system:worker";
    private static final String ACTION = "policy_collect_pan_inventory";
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final TransactionBoundary tx;
    private final PanPolicyChunkStore chunks;

    public PanPolicyInventoryRepository(TransactionBoundary tx) {
        this.tx = tx;
        this.chunks = new PanPolicyChunkStore(tx);
    }

    /**
     * Stores one scope read in this run (G-1): an equal content hash keeps the generation and refreshes only the times and
     * the status; anything else writes a new generation and then publishes the manifest. The manifest never moves back to
     * an older {@code collected_at}. Returns the link a snapshot mapped from these items must carry.
     */
    public PanScopeLink publish(String sourceId, Scope scope, String collectedAt, String attemptedAt, List<PanScopeItem> items) {
        List<PanScopeItem> canonical = PanScopeInventory.canonical(items);
        String json = PanScopeInventory.json(canonical);
        String hash = PanScopeInventory.hash(canonical);
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(sourceId, scope.ref(), scope.kind(), scope.name(), collectedAt, attemptedAt));
        var current = tx.inTransaction(db -> db.fetch("select content_hash, chunk_generation, chunk_count, "
            + "(select count(*) from pan_policy_json_chunk c where c.generation = i.chunk_generation) as present "
            + "from pan_policy_object_inventory i where source_id = {0} and scope_ref = {1}", sourceId, scope.ref())
            .stream().findFirst());
        if (current.isPresent() && hash.equals(current.get().get("content_hash", String.class))
                && current.get().get("present", Long.class) == current.get().get("chunk_count", Integer.class).longValue()
                && current.get().get("present", Long.class) > 0) {
            String generation = current.get().get("chunk_generation", String.class);
            PolicyJsonWrite.guarded("PanPolicyInventoryRepository.publish", "INVENTORY_REFRESH", 0, () ->
                new AuditedTransactionBoundary(tx).inTransaction(ACTOR, ACTION, db -> db.execute(
                    "update pan_policy_object_inventory set collected_at = greatest(collected_at, {2}::timestamptz), "
                        + "attempted_at = greatest(attempted_at, {3}::timestamptz), attempt_status = 'RESOLVED', attempt_reason = null "
                        + "where source_id = {0} and scope_ref = {1}", sourceId, scope.ref(), collectedAt, attemptedAt)));
            return new PanScopeLink(scope.depth(), scope.ref(), generation, hash);
        }
        var manifest = chunks.write(sourceId, scope.ref(), json, ACTOR);
        PolicyJsonWrite.guarded("PanPolicyInventoryRepository.publish", "INVENTORY_UPSERT", PolicyJsonWrite.bytes(scope.name()), () ->
            new AuditedTransactionBoundary(tx).inTransaction(ACTOR, ACTION, db -> db.execute(
                "insert into pan_policy_object_inventory(source_id, scope_ref, scope_kind, parent_scope_ref, depth, scope_name, "
                    + "collected_at, attempted_at, attempt_status, attempt_reason, content_hash, object_count, chunk_generation, chunk_count) "
                    + "values ({0},{1},{2},{3},{4},{5},{6}::timestamptz,{7}::timestamptz,'RESOLVED',null,{8},{9},{10},{11}) "
                    + "on conflict (source_id, scope_ref) do update set scope_kind = excluded.scope_kind, "
                    + "parent_scope_ref = excluded.parent_scope_ref, depth = excluded.depth, scope_name = excluded.scope_name, "
                    + "collected_at = excluded.collected_at, attempted_at = excluded.attempted_at, attempt_status = 'RESOLVED', "
                    + "attempt_reason = null, content_hash = excluded.content_hash, object_count = excluded.object_count, "
                    + "chunk_generation = excluded.chunk_generation, chunk_count = excluded.chunk_count "
                    + "where pan_policy_object_inventory.collected_at <= excluded.collected_at",
                sourceId, scope.ref(), scope.kind(), scope.parentRef(), (short) scope.depth(), scope.name(), collectedAt, attemptedAt,
                hash, canonical.size(), manifest.generation(), manifest.count())));
        return new PanScopeLink(scope.depth(), scope.ref(), manifest.generation(), hash);
    }

    /**
     * A scope read that failed (G-2): only the attempt columns change; the previous generation and its
     * {@code collected_at} stay, and a scope that was never stored has nothing to update. Returns whether a row changed.
     */
    public boolean markFailed(String sourceId, String scopeRef, String attemptedAt, String reason) {
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(sourceId, scopeRef, attemptedAt, reason));
        String code = reason != null && reason.matches("[A-Za-z][A-Za-z0-9_]{0,79}") ? reason : "COLLECTION_FAILED";
        return PolicyJsonWrite.guarded("PanPolicyInventoryRepository.markFailed", "INVENTORY_ATTEMPT", 0, () ->
            new AuditedTransactionBoundary(tx).inTransaction(ACTOR, ACTION, db -> db.execute(
                "update pan_policy_object_inventory set attempted_at = greatest(attempted_at, {2}::timestamptz), "
                    + "attempt_status = 'COLLECTION_FAILED', attempt_reason = {3} where source_id = {0} and scope_ref = {1}",
                sourceId, scopeRef, attemptedAt, code) > 0));
    }

    /** True when every named generation still has its chunks (a resumed unit is re-mapped otherwise, G-4). */
    public boolean generationsPresent(List<String> generations) {
        if (generations.isEmpty()) return true;
        return tx.inTransaction(db -> {
            var found = db.fetch("select distinct generation from pan_policy_json_chunk where generation = any({0})",
                (Object) generations.toArray(String[]::new));
            return found.size() == Set.copyOf(generations).size();
        });
    }

    /** The links of one stored snapshot, Shared first (depth ascending); empty for a snapshot stored before this build. */
    public List<PanScopeLink> links(String policyId) {
        return tx.inTransaction(db -> db.fetch("select depth, scope_ref, chunk_generation, content_hash from pan_policy_snapshot_scope "
            + "where policy_id = {0} order by depth", policyId)
            .map(row -> new PanScopeLink(row.get("depth", Integer.class), row.get("scope_ref", String.class),
                row.get("chunk_generation", String.class), row.get("content_hash", String.class))));
    }

    /**
     * The items of one generation, parsed and checked against the hash the snapshot linked it with: a missing chunk, an
     * unparsable text or a different hash is {@code PAN_INVENTORY_UNREADABLE}, never an empty list.
     */
    public List<PanScopeItem> read(PanScopeLink link) {
        try {
            int count = tx.inTransaction(db -> db.fetchOne("select count(*) as n from pan_policy_json_chunk where generation = {0}",
                link.generation()).get("n", Integer.class));
            if (count == 0) throw new IllegalStateException("PAN_INVENTORY_UNREADABLE");
            var items = List.of(JSON.readValue(chunks.read(link.generation(), count), PanScopeItem[].class));
            if (!PanScopeInventory.hash(items).equals(link.contentHash())) throw new IllegalStateException("PAN_INVENTORY_UNREADABLE");
            return items;
        } catch (java.io.IOException | RuntimeException unreadable) {
            throw new IllegalStateException("PAN_INVENTORY_UNREADABLE", unreadable);
        }
    }

    /** Manifest rows of the named scopes of one source, in the order of {@code scopeRefs}; a scope with no row is absent. */
    public List<ScopeState> states(String sourceId, List<String> scopeRefs) {
        if (scopeRefs.isEmpty()) return List.of();
        Map<String, ScopeState> byRef = new TreeMap<>();
        tx.inTransaction(db -> db.fetch("select scope_ref, scope_kind, depth, scope_name, collected_at, attempted_at, attempt_status, "
            + "attempt_reason, object_count, chunk_generation from pan_policy_object_inventory "
            + "where source_id = {0} and scope_ref = any({1})", sourceId, (Object) scopeRefs.toArray(String[]::new)))
            .forEach(row -> byRef.put(row.get("scope_ref", String.class), new ScopeState(row.get("scope_ref", String.class),
                row.get("scope_kind", String.class), row.get("depth", Integer.class), row.get("scope_name", String.class),
                row.get("collected_at", OffsetDateTime.class), row.get("attempted_at", OffsetDateTime.class),
                row.get("attempt_status", String.class), row.get("attempt_reason", String.class),
                row.get("object_count", Integer.class), row.get("chunk_generation", String.class))));
        return scopeRefs.stream().map(byRef::get).filter(java.util.Objects::nonNull).toList();
    }

    /** Every stored scope of one source with its parent, Shared first then by depth and name; empty when none is stored. */
    public List<ScopeNode> sourceScopes(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select scope_ref, scope_kind, parent_scope_ref, depth, scope_name, collected_at, attempted_at, "
            + "attempt_status, attempt_reason, object_count, chunk_generation, content_hash from pan_policy_object_inventory "
            + "where source_id = {0} order by depth, scope_ref", sourceId)
            .map(row -> new ScopeNode(row.get("scope_ref", String.class), row.get("scope_kind", String.class),
                row.get("parent_scope_ref", String.class), row.get("depth", Integer.class), row.get("scope_name", String.class),
                row.get("collected_at", OffsetDateTime.class), row.get("attempted_at", OffsetDateTime.class),
                row.get("attempt_status", String.class), row.get("attempt_reason", String.class), row.get("object_count", Integer.class),
                row.get("chunk_generation", String.class), row.get("content_hash", String.class))));
    }

    /**
     * The current generation of every stored scope as {@code {"objects": [...]}} documents, for the estate name catalogue:
     * a snapshot keeps only its rule closure, so the names of the other visible definitions are read from here. An
     * unreadable generation is skipped (the catalogue counts what it could read).
     */
    public List<String> currentDocuments() {
        var rows = tx.inTransaction(db -> db.fetch("select chunk_generation, chunk_count from pan_policy_object_inventory"));
        List<String> out = new java.util.ArrayList<>();
        for (var row : rows) {
            try { out.add("{\"objects\":" + chunks.read(row.get("chunk_generation", String.class), row.get("chunk_count", Integer.class)) + "}"); }
            catch (RuntimeException unreadable) { /* skipped: the next load retries */ }
        }
        return out;
    }

    /** Cheap change marker of the manifest rows a domain read depends on (attempt times change without a new snapshot). */
    public Optional<String> revision(String sourceId, List<String> scopeRefs) {
        if (scopeRefs.isEmpty()) return Optional.empty();
        return Optional.of(String.join("|", states(sourceId, scopeRefs).stream().map(s ->
            s.scopeRef() + "," + s.generation() + "," + s.collectedAt() + "," + s.attemptedAt() + "," + s.attemptStatus()).toList()));
    }
}
