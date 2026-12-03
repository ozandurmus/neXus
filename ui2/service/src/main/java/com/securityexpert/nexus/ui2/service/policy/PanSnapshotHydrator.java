package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.policy.PanScopeInventory;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PanScopeLink;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.*;

/**
 * The one load boundary for a stored Palo Alto device-group snapshot (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.3, R-S2/R-S3):
 * the snapshot keeps only its rule closure; the full {@code objects} map every reader saw before is rebuilt here from the
 * inventory generations the snapshot is linked to, by the mapper's own two-order resolution
 * ({@link PanoramaPolicyMapper#reconstruct}). A snapshot with no links (stored before the inventory, or written with its
 * full map) is returned as it is. A missing or unreadable generation never reads as an empty object list: the pruned map
 * stays and the snapshot carries the fixed failure {@link #UNREADABLE}, which the domain views report as UNKNOWN.
 */
final class PanSnapshotHydrator {
    /** Fixed failure reason of a snapshot whose inventory generations could not be read. */
    static final String UNREADABLE = "PAN_OBJECT_INVENTORY_UNREADABLE";
    /** The parsed generations kept at once are bounded by item count (a Shared scope can hold tens of thousands). */
    private static final int CACHED_ITEMS = 150_000;
    private final PanPolicyInventoryRepository inventory;
    /** Generations are immutable, so a parsed one is valid for as long as it exists; keyed by generation and hash. */
    private final Map<String, List<PanScopeItem>> items = new LinkedHashMap<>(16, 0.75f, true);

    PanSnapshotHydrator(PanPolicyInventoryRepository inventory) { this.inventory = inventory; }

    PolicySnapshot hydrate(PolicySnapshot snapshot) {
        var meta = snapshot.metadata();
        if (inventory == null || !"PAN".equals(meta.vendor())) return snapshot;
        List<PanScopeLink> links;
        try { links = inventory.links(meta.id()); }
        catch (RuntimeException unavailable) { return unreadable(snapshot); }
        if (links.isEmpty()) return snapshot;
        try {
            for (int depth = 0; depth < links.size(); depth++)
                if (links.get(depth).depth() != depth) throw new IllegalStateException(UNREADABLE);
            if (!links.get(0).scopeRef().equals(PanScopeInventory.sharedRef(meta.sourceId()))
                    || !links.get(links.size() - 1).scopeRef().equals(meta.containerId())) throw new IllegalStateException(UNREADABLE);
            List<List<PanScopeItem>> chain = new ArrayList<>();
            for (PanScopeLink link : links) chain.add(read(link));
            return new PolicySnapshot(meta, snapshot.sections(),
                    PanoramaPolicyMapper.reconstruct(meta.id(), chain, snapshot.objects()), snapshot.failures());
        } catch (RuntimeException unreadable) {
            return unreadable(snapshot);
        }
    }

    /** The items of one stored generation, through the same bounded cache the snapshot rebuild uses; unreadable throws. */
    List<PanScopeItem> items(PanScopeLink link) { return read(link); }

    private List<PanScopeItem> read(PanScopeLink link) {
        String key = link.generation() + "|" + link.contentHash();
        synchronized (items) {
            var held = items.get(key);
            if (held != null) return held;
        }
        var read = inventory.read(link);
        synchronized (items) {
            items.put(key, read);
            int held = 0;
            for (var generation : items.values()) held += generation.size();
            // Least recently used first; the generation just read always stays.
            for (var eldest = items.entrySet().iterator(); held > CACHED_ITEMS && items.size() > 1 && eldest.hasNext();) {
                var entry = eldest.next();
                if (entry.getKey().equals(key)) continue;
                held -= entry.getValue().size();
                eldest.remove();
            }
        }
        return read;
    }

    private static PolicySnapshot unreadable(PolicySnapshot snapshot) {
        List<PolicySnapshot.CollectionFailure> failures = new ArrayList<>(snapshot.failures());
        failures.add(new PolicySnapshot.CollectionFailure(snapshot.metadata().containerId(), UNREADABLE));
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(), snapshot.objects(), failures);
    }

    /** True for a snapshot hydrated into the degraded form; such a snapshot is never cached. */
    static boolean degraded(PolicySnapshot snapshot) {
        return snapshot.failures().stream().anyMatch(f -> UNREADABLE.equals(f.reason()));
    }
}
