package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.lang.ref.WeakReference;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.HopPolicySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;
import com.securityexpert.nexus.ui2.service.policy.PolicyLookup;

/**
 * Stage A5a production binding of the A4 {@link HopPolicySource} port to stored policy (PATH_ANALYSIS_DESIGN.md §5,
 * FROZEN): per unit, the routing member's device and policy context are matched to the one stored snapshot whose targets
 * name exactly that device and context; the snapshot comes through the policy parse cache, the Check Point
 * {@code policy_target_binding} rows and the Palo Alto serial are added, and the staleness rule is applied.
 *
 * <p>Context mapping (topology {@code device_interface.context} vocabulary to {@code PolicySnapshot.Target.context}):
 * {@code physical} is the no-virtual-system context {@code ''} for both vendors (V185: {@code ''} = physical gateway);
 * a Palo Alto vsys id is the same vsys name the policy target carries (exact string equality, nothing else). A Check
 * Point VSID is never compared with the virtual-system reference a VS policy target carries (AGENTS.md identity law: no
 * invented equivalence): such a unit is tied to the one target whose name is the virtual system's reported name
 * ({@link VirtualSystemTie}, §5 amendment 2026-12-26) and the rest of the binding runs with that target's device id and
 * context. The inventory is read once per query, and only when the path meets a virtual system. A Panorama target listed without
 * a vsys ({@code ''}) is not equated with {@code vsys1} either: that relation is unmeasured. A Cisco ASA is single
 * context (the collector refuses multiple-context units, A0-ASA-19), so only {@code physical} maps, to {@code ''}.</p>
 *
 * <p>Several Check Point policies of one source and domain that match a unit: the one the management's stored list reports
 * as installed on it is bound, and the hop says so ({@link InstalledPolicy}, PO 2026-12-28); otherwise the unit is
 * ambiguous. The list is read at most once per query and only then.</p>
 *
 * <p>Staleness (§5): a snapshot last read, or confirmed unchanged by a completed collection
 * ({@link PathPolicyCatalog#confirmedUnchanged}), more than {@link #MAX_POLICY_AGE} before the query, with an unreadable
 * collection time, or whose matching target is {@code OUT_OF_SYNC}, is bound {@code stale}: the hop is
 * {@code UNKNOWN (STALE_OR_OUT_OF_SYNC_POLICY)} and the last-known evaluation is context only. The hop's collection time
 * stays the time of the read.</p>
 *
 * <p>Prepared per-device rule views are kept in a small bounded cache keyed by policy, device, context, serial and
 * binding rows, valid only while the policy parse cache hands out the same snapshot instance and the stored expiring
 * horizon is the one the view was prepared with (a changed setting is never answered from a view that judged with the old one).</p>
 */
public final class PathPolicyBinder {

    public static final Duration MAX_POLICY_AGE = Duration.ofHours(24);
    static final String CONTEXT_PHYSICAL = "physical";
    private static final int PREPARED_KEPT = 16;
    /** A prepared view judges schedules at its preparation instant; it is reused only while that instant is this close to the query's. */
    static final Duration PREPARED_REUSE = Duration.ofMinutes(15);

    private final PathPolicyCatalog catalog;

    private record PreparedKey(String policyId, String deviceId, String context, String serial,
            HopPolicyEvaluator.Binding binding, PolicyLookup.Reading reading) {
    }

    private record PreparedEntry(WeakReference<PolicySnapshot> snapshot, HopPolicyEvaluator.Prepared prepared, Instant asOf,
            Duration horizon, Map<String, ClusterMemberBounds.Bound> memberBounds) {
    }

    private final Map<PreparedKey, PreparedEntry> prepared = new LinkedHashMap<>(16, 0.75f, true);

    public PathPolicyBinder(PathPolicyCatalog catalog) {
        this.catalog = Objects.requireNonNull(catalog, "catalog");
    }

    /** A source for one query at {@code now}: the catalog is read at most once, each unit is bound once by the engine. */
    public HopPolicySource forQuery(Instant now) {
        return forQuery(now, PolicyLookup.Reading.FIRST_MATCH);
    }

    /** As above with the caller's reading of the access rules: the path analysis asks for every possible rule. */
    public HopPolicySource forQuery(Instant now, PolicyLookup.Reading reading) {
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(reading, "reading");
        // The stored expiring horizon, read once per query (the setting is a convenience: an unreadable value is the 14-day default).
        final Duration horizon = catalog.expiringHorizon();
        // One per query: the cluster members' inventory is read at most once, and only when a bound policy needs it.
        final ClusterMemberBounds cluster = catalog.clusterBounds(now);
        final InstalledPolicy.Lists lists = InstalledPolicy.onceEach(catalog);
        return new HopPolicySource() {
            private List<PolicySnapshot.Metadata> metadata;
            private Optional<VirtualSystemTie.Estate> estate;

            @Override
            public HopPolicy policyFor(TopologyGraph.Node node) {
                if (metadata == null) {
                    metadata = List.copyOf(catalog.catalog());
                }
                return bind(node, metadata, now, reading, horizon, cluster, lists, () -> {
                    if (estate == null) {
                        estate = catalog.virtualSystems();
                    }
                    return estate;
                });
            }
        };
    }

    /** The policy context a topology context maps to, or empty when the relation is not proven. */
    static Optional<String> policyContext(String vendor, String topologyContext) {
        if (topologyContext == null || topologyContext.isBlank()) {
            return Optional.empty();
        }
        if (TopologyInput.VENDOR_FORTINET.equals(vendor)) {
            return Optional.of(CONTEXT_PHYSICAL.equals(topologyContext) ? "root" : topologyContext);
        }
        if (CONTEXT_PHYSICAL.equals(topologyContext)) {
            return Optional.of("");
        }
        return TopologyInput.VENDOR_PALO_ALTO.equals(vendor) ? Optional.of(topologyContext) : Optional.empty();
    }

    private HopPolicySource.HopPolicy bind(TopologyGraph.Node node, List<PolicySnapshot.Metadata> metadata, Instant now,
            PolicyLookup.Reading reading, Duration horizon,
            ClusterMemberBounds cluster, InstalledPolicy.Lists lists,
            Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems) {
        if (node.kind() == TopologyGraph.NodeKind.CLOUD || node.activeMemberDeviceId().isEmpty()) {
            return new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN);
        }
        String policyVendor = TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor()) ? "CP"
                : TopologyInput.VENDOR_PALO_ALTO.equals(node.vendor()) ? "PAN"
                : TopologyInput.VENDOR_CISCO_ASA.equals(node.vendor()) ? "ASA"
                : TopologyInput.VENDOR_FORTINET.equals(node.vendor()) ? "FGT" : null;
        if (policyVendor == null) {
            return new HopPolicySource.Unbound(PathReasons.UNSUPPORTED_NODE_VENDOR);
        }
        final String policyId;
        final String deviceId;
        final String context;
        Optional<String> tie = Optional.empty();
        Optional<InstalledPolicy.Chosen> installed = Optional.empty();
        if (VirtualSystemTie.isVirtualSystem(node)) {
            Optional<VirtualSystemTie.Estate> estate = virtualSystems.get();
            if (estate.isEmpty()) {
                return new HopPolicySource.Unbound(PathReasons.POLICY_CONTEXT_UNPROVEN);
            }
            VirtualSystemTie.Answer answer = VirtualSystemTie.tie(node, metadata, estate.get(), lists);
            if (answer instanceof VirtualSystemTie.Refused refused) {
                return new HopPolicySource.Unbound(refused.reason());
            }
            var tied = (VirtualSystemTie.Tied) answer;
            policyId = tied.policyId();
            deviceId = tied.deviceId();
            context = tied.context();
            installed = tied.installed();
            tie = Optional.of(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME);
        } else {
            Optional<String> mapped = policyContext(node.vendor(), node.context());
            if (mapped.isEmpty()) {
                return new HopPolicySource.Unbound(PathReasons.POLICY_CONTEXT_UNPROVEN);
            }
            context = mapped.get();
            deviceId = node.activeMemberDeviceId().get();
            List<PolicySnapshot.Metadata> candidates = new ArrayList<>();
            for (PolicySnapshot.Metadata m : metadata) {
                if (policyVendor.equals(m.vendor()) && targets(m, deviceId, context)) {
                    candidates.add(m);
                }
            }
            if (candidates.isEmpty()) {
                return new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN);
            }
            if (candidates.size() > 1) {
                List<PolicySnapshot.Target> matched = new ArrayList<>();
                for (PolicySnapshot.Metadata m : candidates) {
                    for (PolicySnapshot.Target t : m.targets()) {
                        if (deviceId.equals(t.deviceId()) && context.equals(t.context())) {
                            matched.add(t);
                        }
                    }
                }
                installed = InstalledPolicy.among(candidates, matched, lists);
                if (installed.isEmpty()) {
                    return new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_AMBIGUOUS);
                }
            }
            policyId = installed.map(InstalledPolicy.Chosen::policyId).orElseGet(() -> candidates.get(0).id());
        }
        Optional<PolicySnapshot> found = catalog.find(policyId);
        if (found.isEmpty() || !policyVendor.equals(found.get().metadata().vendor())
                || !targets(found.get().metadata(), deviceId, context)) {
            return new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN);
        }
        PolicySnapshot snapshot = found.get();
        String serial = "PAN".equals(policyVendor) ? catalog.panSerial(deviceId).orElse(null) : null;
        var device = new HopPolicyEvaluator.Device(deviceId, context, serial);
        var binding = "CP".equals(policyVendor)
                ? HopPolicyEvaluator.Binding.of(policyId, catalog.bindings(policyId), device)
                : HopPolicyEvaluator.Binding.NONE;
        Optional<Instant> collectedAt = instant(snapshot.metadata().collectedAt());
        boolean outOfSync = snapshot.metadata().targets().stream()
                .anyMatch(t -> deviceId.equals(t.deviceId()) && context.equals(t.context())
                        && "OUT_OF_SYNC".equals(t.syncStatus()));
        boolean stale = outOfSync || collectedAt.isEmpty() || collectedAt.get().plus(MAX_POLICY_AGE).isBefore(now)
                // Read too long ago: current only when a completed collection confirmed it unchanged within the limit.
                && catalog.confirmedUnchanged(policyId).filter(at -> !at.plus(MAX_POLICY_AGE).isBefore(now)).isEmpty();
        return new HopPolicySource.Bound(prepare(policyId, snapshot, device, binding, now, horizon, cluster.of(snapshot), reading), collectedAt, stale, tie,
                catalog.notDelivered(policyId),
                installed.map(chosen -> new HopPolicySource.InstalledOfSeveral(chosen.listCollectedAt())));
    }

    private static boolean targets(PolicySnapshot.Metadata m, String deviceId, String context) {
        return m.targets().stream().anyMatch(t -> deviceId.equals(t.deviceId()) && context.equals(t.context()));
    }

    private static Optional<Instant> instant(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(Instant.parse(text));
        } catch (DateTimeParseException unreadable) {
            return Optional.empty();
        }
    }

    private HopPolicyEvaluator.Prepared prepare(String policyId, PolicySnapshot snapshot, HopPolicyEvaluator.Device device,
            HopPolicyEvaluator.Binding binding, Instant now, Duration horizon, Map<String, ClusterMemberBounds.Bound> memberBounds,
            PolicyLookup.Reading reading) {
        var key = new PreparedKey(policyId, device.deviceId(), device.context(), device.panSerial(), binding, reading);
        synchronized (prepared) {
            PreparedEntry entry = prepared.get(key);
            if (entry != null && entry.snapshot().get() == snapshot && entry.horizon().equals(horizon) && entry.memberBounds().equals(memberBounds) && !now.isBefore(entry.asOf()) && !entry.asOf().plus(PREPARED_REUSE).isBefore(now)) {
                return entry.prepared();
            }
        }
        // Prepared outside the lock: a large policy must not hold every other query.
        // Schedules are judged at the query's instant (the Policy lookup's rule: a rule is left out only when proven expired).
        HopPolicyEvaluator.Prepared made = HopPolicyEvaluator.prepare(snapshot, device, binding, HopPolicyEvaluator.DEFAULT_WORK, now,
                catalog.scheduleObjects(snapshot), horizon, memberBounds, reading);
        synchronized (prepared) {
            prepared.put(key, new PreparedEntry(new WeakReference<>(snapshot), made, now, horizon, memberBounds));
            while (prepared.size() > PREPARED_KEPT) {
                prepared.remove(prepared.keySet().iterator().next());
            }
        }
        return made;
    }

    /** Diagnostics and tests: how many prepared device views are held. */
    int preparedHeld() {
        synchronized (prepared) {
            return prepared.size();
        }
    }
}
