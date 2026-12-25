package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * The fleet-wide hygiene summary Policy > Hygiene opens on: per stored container, how many rules are shadowed, conflicting,
 * disabled, unused, expired and broad, with UNKNOWN counted separately and never folded into "clean", plus the time of the
 * snapshot each count was read from. It is the same per-snapshot analysis the container view runs, computed here in the
 * background from the stored snapshots; nothing contacts a device.
 *
 * <p>CPU bound: one container is analysed at a time, and a container whose snapshots are unchanged (same ids, collection
 * times and artefact references) is skipped, so a steady fleet costs one catalog read per tick. A container whose analysis
 * fails stays absent from the summary as {@code PENDING} and is retried on a later tick; it never shows zeros.
 *
 * <p>Cisco ASA and FortiGate HA pairs (PO decision record 2026-11-14 decision 6): an HA pair context whose outcome is
 * {@link HaPolicyPairing.Outcome#SAME} counts once via deterministic representative {@code memberA}; divergent
 * ({@link HaPolicyPairing.Outcome#HA_POLICY_DIVERGENT}) and {@link HaPolicyPairing.Outcome#UNKNOWN} pairs are never merged.
 * SAME proves only that the policy content is identical, not that the members' rule hit counters are: only the classes that
 * come from policy content (shadowed, conflict, disabled, expired, broad, and UNKNOWN for content reasons) are counted once.
 * {@code unused} findings and UNKNOWN findings that rest on hit counters are member-specific runtime evidence, so the peer
 * member's own hit-derived counts are added to the totals and listed on the row as {@code peerMemberSpecific}. A pair whose
 * peer member is not analysed yet stays PENDING, never a half count.
 */
@Component
public class PolicyHygieneFleetSummary {
    private static final System.Logger LOG = System.getLogger(PolicyHygieneFleetSummary.class.getName());
    /** The default "unused for N days" threshold; the summary itself uses the stored operator setting ({@code PolicyQueryService#unusedDays}). */
    public static final int DAYS = 180;
    /** Counted classes in display order; {@code unknown} is reported beside them, not among them. */
    public static final List<String> COUNTED = List.of("shadowed", "conflict", "disabled", "unused", "expired", "broad");

    /** What one stored snapshot (one policy) adds to its container's numbers; a label filter keeps or drops it whole. */
    record Part(String policyId, Map<String, Integer> counts, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons, int rules,
            PolicySnapshot.RuleCounts ruleCounts, String collectedAt, int hitUnused, int hitOnlyUnknown, int expiredEnded, int expiringSoon,
            java.time.Instant asOf) {}

    /** A container's numbers: the sum of its parts. */
    record Entry(String fingerprint, List<Part> parts, Map<String, Integer> counts, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons,
            int rules, PolicySnapshot.RuleCounts ruleCounts, String snapshotAt, int hitUnused, int hitOnlyUnknown, int expiredEnded, int expiringSoon,
            java.time.Instant asOf) {

        static Entry of(String fingerprint, List<Part> parts) {
            Map<String, Integer> total = new TreeMap<>();
            PolicyHygiene.CLASSES.forEach(c -> total.put(c, 0));
            Map<String, Integer> unknownReasons = new HashMap<>(), blockerReasons = new HashMap<>();
            int rules = 0, hitUnused = 0, hitOnlyUnknown = 0, ended = 0, endingSoon = 0;
            PolicySnapshot.RuleCounts ruleCounts = PolicySnapshot.RuleCounts.ZERO;
            // The oldest analysis instant of the parts; null as soon as one report names none (then no detail is claimed).
            java.time.Instant asOf = null;
            boolean asOfKnown = true;
            String snapshotAt = "";
            for (Part part : parts) {
                part.counts().forEach((c, n) -> total.merge(c, n, Integer::sum));
                part.unknownReasons().forEach((r, n) -> unknownReasons.merge(r, n, Integer::sum));
                part.blockerReasons().forEach((r, n) -> blockerReasons.merge(r, n, Integer::sum));
                hitUnused += part.hitUnused(); hitOnlyUnknown += part.hitOnlyUnknown();
                ended += part.expiredEnded(); endingSoon += part.expiringSoon();
                if (part.asOf() == null) asOfKnown = false;
                else if (asOf == null || part.asOf().isBefore(asOf)) asOf = part.asOf();
                rules += part.rules();
                ruleCounts = ruleCounts.plus(part.ruleCounts());
                if (part.collectedAt() != null && part.collectedAt().compareTo(snapshotAt) > 0) snapshotAt = part.collectedAt();
            }
            return new Entry(fingerprint, List.copyOf(parts), total, unknownReasons, blockerReasons, rules, ruleCounts, snapshotAt, hitUnused,
                hitOnlyUnknown, ended, endingSoon, asOfKnown ? asOf : null);
        }

        /** The numbers of the kept policies only; {@code null} keeps all of them. */
        Entry only(Set<String> keep) {
            return keep == null ? this : of(fingerprint, parts.stream().filter(part -> keep.contains(part.policyId())).toList());
        }
    }
    private final PolicyQueryService policies;
    private volatile HaPolicyPairService haPairs;
    /** The pair index of the last tick that evaluated successfully; view() only reads it, never evaluates pairs itself. */
    private volatile PairIndex publishedPairs = PairIndex.UNAVAILABLE;
    private final Map<String, Entry> entries = new HashMap<>();
    /** Enrolled ASA / FortiGate gateways missing from the counts, by vendor, counts only; empty until a tick read it (unknown, never zero). */
    private volatile Map<String, LocalFirewallPolicyService.GatewayCoverage> publishedCoverage = Map.of();
    private volatile java.util.function.Supplier<Map<String, LocalFirewallPolicyService.GatewayCoverage>> coverageSource = Map::of;

    @Autowired
    public PolicyHygieneFleetSummary(PolicyQueryService policies) { this(policies, null); }

    public PolicyHygieneFleetSummary(PolicyQueryService policies, HaPolicyPairService haPairs) {
        this.policies = policies;
        this.haPairs = haPairs;
    }

    @Autowired(required = false)
    public void setHaPolicyPairService(HaPolicyPairService haPairs) {
        this.haPairs = haPairs;
    }

    /** Shared with the insight count writer (Policy Insights S4 contract section 9, Q6); a private one when nothing else is wired. */
    private volatile PolicyBackgroundLock backgroundLock = new PolicyBackgroundLock();

    @Autowired(required = false)
    public void setBackgroundLock(PolicyBackgroundLock lock) {
        if (lock != null) this.backgroundLock = lock;
    }

    @Autowired(required = false)
    public void setLocalFirewallPolicyService(LocalFirewallPolicyService local) {
        this.coverageSource = local::gatewayCoverage;
    }

    /** Test seam: the coverage a tick publishes. */
    void setCoverageSource(java.util.function.Supplier<Map<String, LocalFirewallPolicyService.GatewayCoverage>> source) {
        this.coverageSource = source;
    }

    private record PairSlot(String vendor, String sourceId, String context) {}

    private record PairIndex(
            boolean available,
            Map<PairSlot, HaPolicyPairing.Result> byMemberContext,
            Set<PairSlot> omittedDuplicates,
            Map<PairSlot, PairSlot> peerOf,
            int countedOnce,
            int divergent,
            int unknown) {
        static final PairIndex UNAVAILABLE = new PairIndex(false, Map.of(), Set.of(), Map.of(), 0, 0, 0);

        HaPolicyPairing.Result match(Container container) {
            if (!available || !HaPolicyPairing.VENDORS.contains(container.vendor()) || container.sourceId() == null || container.containerName() == null) {
                return null;
            }
            return byMemberContext.get(new PairSlot(container.vendor(), container.sourceId(), container.containerName()));
        }

        PairSlot peerSlot(Container container) {
            if (!available || container.sourceId() == null || container.containerName() == null) return null;
            return peerOf.get(new PairSlot(container.vendor(), container.sourceId(), container.containerName()));
        }

        boolean isOmittedDuplicate(Container container) {
            if (!available || !HaPolicyPairing.VENDORS.contains(container.vendor()) || container.sourceId() == null || container.containerName() == null) {
                return false;
            }
            return omittedDuplicates.contains(new PairSlot(container.vendor(), container.sourceId(), container.containerName()));
        }
    }

    /** Evaluates the pairs once; null when the evaluation failed, so the caller keeps the last good index. */
    private PairIndex pairIndex(List<Container> containers) {
        var service = haPairs;
        if (service == null) return PairIndex.UNAVAILABLE;
        List<HaPolicyPairing.Result> results;
        try {
            results = service.evaluatePairs();
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.WARNING, "[HYGIENE_SUMMARY] HA pair evaluation unavailable: {0}", unavailable.getClass().getSimpleName());
            return null;
        }
        if (results == null) return null;
        Set<PairSlot> presentSlots = new HashSet<>();
        for (var container : containers) {
            if (HaPolicyPairing.VENDORS.contains(container.vendor()) && container.sourceId() != null && container.containerName() != null) {
                presentSlots.add(new PairSlot(container.vendor(), container.sourceId(), container.containerName()));
            }
        }
        Map<PairSlot, HaPolicyPairing.Result> byMemberContext = new LinkedHashMap<>();
        Set<PairSlot> omitted = new HashSet<>();
        Map<PairSlot, PairSlot> peers = new HashMap<>();
        int countedOnce = 0, divergent = 0, unknown = 0;
        for (HaPolicyPairing.Result result : results) {
            if (result == null || !HaPolicyPairing.VENDORS.contains(result.vendor())) continue;
            if (result.context() != null) {
                PairSlot slotA = new PairSlot(result.vendor(), result.memberA(), result.context());
                PairSlot slotB = new PairSlot(result.vendor(), result.memberB(), result.context());
                if (result.outcome() == HaPolicyPairing.Outcome.SAME
                        && presentSlots.contains(slotA) && presentSlots.contains(slotB)) {
                    byMemberContext.put(slotA, result);
                    byMemberContext.put(slotB, result);
                    omitted.add(slotB);
                    peers.put(slotA, slotB);
                    countedOnce++;
                    continue;
                }
                HaPolicyPairing.Result effective = result.outcome() == HaPolicyPairing.Outcome.SAME
                        ? new HaPolicyPairing.Result(result.pairRef(), result.vendor(), result.context(),
                                HaPolicyPairing.Outcome.UNKNOWN, HaPolicyPairing.Reason.MEMBER_POLICY_MISSING,
                                result.memberA(), result.memberB(), result.newerCollectedAt(), result.olderCollectedAt())
                        : result;
                byMemberContext.put(slotA, effective);
                byMemberContext.put(slotB, effective);
                if (effective.outcome() == HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT) divergent++;
                else unknown++;
            } else {
                if (result.outcome() == HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT) divergent++;
                else unknown++;
            }
        }
        return new PairIndex(true, byMemberContext, omitted, peers, countedOnce, divergent, unknown);
    }

    /**
     * What a stored count was computed from: the snapshots, the HA pairing, the expiring horizon and the unused-days threshold (a
     * changed setting is a different analysis, so every count is recomputed and shown as PENDING until it is).
     */
    private static String fingerprint(Container container, HaPolicyPairing.Result match, int horizonDays, int unusedDays) {
        String base = container.fingerprint() + "horizon=" + horizonDays + ";unused=" + unusedDays + ";";
        if (match == null) return base;
        return base + "ha=" + match.pairRef() + "|" + match.outcome() + "|" + match.reason();
    }

    /** One stored container as the catalog presents it (source + container id); its snapshots are the catalog's policies. */
    private record Container(String sourceId, String sourceName, String vendor, String containerId, String containerName, List<Metadata> snapshots,
            String treeMarker) {
        String key() { return sourceId + "\u0000" + containerId; }
        String fingerprint() {
            return snapshots.stream().map(m -> m.id() + "|" + m.collectedAt() + "|" + m.artefactRef()).sorted().reduce("", (a, b) -> a + b + ";") + treeMarker;
        }
        String snapshotAt() {
            return snapshots.stream().map(Metadata::collectedAt).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse("");
        }
        /** The container with the kept policies only, for what a row shows; its key and fingerprint stay those of the whole one. */
        Container only(Set<String> keep) {
            return keep == null ? this : new Container(sourceId, sourceName, vendor, containerId, containerName,
                snapshots.stream().filter(m -> keep.contains(m.id())).toList(), treeMarker);
        }
    }
    private static boolean matches(Container container, Set<String> keep) {
        return keep == null || container.snapshots().stream().anyMatch(m -> keep.contains(m.id()));
    }
    private List<Container> containers() {
        Map<String, List<Metadata>> groups = new LinkedHashMap<>();
        for (var m : policies.catalog()) groups.computeIfAbsent(m.sourceId() + "\u0000" + m.containerId(), k -> new ArrayList<>()).add(m);
        Map<String, Map<String, Set<String>>> trees = new HashMap<>();
        return groups.values().stream().map(g -> new Container(g.get(0).sourceId(), g.get(0).sourceName(), g.get(0).vendor(),
            g.get(0).containerId(), g.get(0).containerName(), List.copyOf(g), treeMarker(g.get(0), groups, trees))).toList();
    }
    /**
     * A Palo Alto group's counters are judged over its device-group tree, so a newer snapshot of another group of that tree
     * makes this container's counts stale too.
     */
    private String treeMarker(Metadata metadata, Map<String, List<Metadata>> groups, Map<String, Map<String, Set<String>>> trees) {
        if (!"PAN".equals(metadata.vendor())) return "";
        var tree = trees.computeIfAbsent(metadata.sourceId(), policies::panTrees).getOrDefault(metadata.containerId(), Set.of());
        var marker = new StringBuilder();
        for (String container : new TreeSet<>(tree))
            for (var m : groups.getOrDefault(metadata.sourceId() + "\u0000" + container, List.of()))
                marker.append(container).append('@').append(m.collectedAt()).append(';');
        return marker.toString();
    }

    /** Analyses the first container whose snapshots changed since the last pass; false when every container is current. */
    public boolean refreshNext() {
        var all = containers();
        // Once per tick and outside the lock: pair evaluation reads the database and re-parses configurations.
        var evaluated = pairIndex(all);
        if (evaluated != null) publishedPairs = evaluated; // a failed tick keeps the last good index; none yet fails closed
        // The catalog read above ran the local lists, so their counts are current; a failed read keeps the last good coverage.
        try {
            var coverage = coverageSource.get();
            if (coverage != null && !coverage.isEmpty()) publishedCoverage = Map.copyOf(coverage);
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.WARNING, "[HYGIENE_SUMMARY] gateway coverage unavailable: {0}", unavailable.getClass().getSimpleName());
        }
        var pairs = publishedPairs;
        return refreshWith(all, pairs);
    }

    private synchronized boolean refreshWith(List<Container> all, PairIndex pairs) {
        Set<String> activeKeys = new HashSet<>();
        for (var c : all) activeKeys.add(c.key());
        entries.keySet().retainAll(activeKeys);
        int horizonDays = policies.expiringHorizonDays(), unusedDays = policies.unusedDays();
        // The omitted peer member is still analysed: its hit counters are member-specific evidence the summary must not drop.
        for (var container : all) {
            String fp = fingerprint(container, pairs.match(container), horizonDays, unusedDays);
            var known = entries.get(container.key());
            if (known != null && known.fingerprint().equals(fp)) continue;
            try {
                List<Part> parts = new ArrayList<>();
                for (var meta : container.snapshots()) {
                    var snapshot = policies.find(meta.id());
                    if (snapshot.isEmpty()) throw new IllegalStateException("Snapshot is no longer stored");
                    var report = policies.hygieneReport(snapshot.get(), unusedDays);
                    // The setting changed while this container was analysed: drop the pass, the next tick runs under one horizon.
                    if (report.expiringHorizonDays() != horizonDays) throw new IllegalStateException("Expiring horizon changed during the analysis");
                    parts.add(new Part(meta.id(), report.classes(), report.unknownReasons(), report.blockerReasons(),
                        snapshot.get().sections().stream().mapToInt(s -> s.rules().size()).sum(), snapshot.get().ruleCounts(), meta.collectedAt(),
                        report.hitUnused(), report.hitOnlyUnknown(), report.expiredEnded(), report.expiringSoon(), report.asOf()));
                }
                entries.put(container.key(), Entry.of(fp, parts));
            } catch (RuntimeException failed) {
                entries.remove(container.key());
                LOG.log(System.Logger.Level.WARNING, "[HYGIENE_SUMMARY] container skipped: {0}", failed.getClass().getSimpleName());
            }
            return true;
        }
        return false;
    }

    /** The rules by rulebase of a READY row or of the body total: integers only; a PENDING row never carries them (absent is "not analysed", not 0). */
    private static void putRuleCounts(Map<String, Object> target, PolicySnapshot.RuleCounts counts) {
        target.put("accessRules", counts.access());
        target.put("inlineLayerRules", counts.inlineLayer());
        target.put("natRules", counts.nat());
        target.put("otherRules", counts.other());
        target.put("inheritedAccessRules", counts.inheritedAccess());
        target.put("inheritedNatRules", counts.inheritedNat());
    }

    /** The cached summary; containers not analysed yet are listed as PENDING with no counts, never with zeros. */
    public Map<String, Object> view() { return view(null); }

    /**
     * The same summary narrowed by a label filter ({@code labels} null: not narrowed). Only containers holding a matching policy are
     * listed, and every number of a row and every total is of the matching policies only. An HA pair whose members carry different
     * labels is not merged away: the member that matches is listed with its own counts. The answer echoes the filter and names the
     * matching policy ids in {@code labelFilter}, so the screen narrows what it counts itself by the same set.
     */
    public synchronized Map<String, Object> view(PolicyLabelFilter.Chosen labels) {
        var all = containers();
        var pairs = publishedPairs;
        Set<String> keep = labels == null ? null
            : labels.matching(all.stream().flatMap(c -> c.snapshots().stream()).map(Metadata::id).toList());
        List<Map<String, Object>> rows = new ArrayList<>();
        Map<String, Integer> totals = new LinkedHashMap<>();
        COUNTED.forEach(c -> totals.put(c, 0)); totals.put("unknown", 0);
        Map<String, Integer> totalUnknownReasons = new HashMap<>(), totalBlockerReasons = new HashMap<>();
        int horizonDays = policies.expiringHorizonDays(), unusedDays = policies.unusedDays();
        Map<String, Integer> peerTotals = new LinkedHashMap<>(); peerTotals.put("unused", 0); peerTotals.put("unknown", 0);
        int rules = 0, pending = 0;
        // The rules by rulebase (PO 2026-12-09, section 9 item 4): access and NAT are never one mixed number; summed over the same READY rows as `rules`.
        PolicySnapshot.RuleCounts ruleTotals = PolicySnapshot.RuleCounts.ZERO;
        // "Expired" splits into ended and ending soon; the split is claimed only when every READY row carries it (never zeros for a missing one).
        int ready = 0, detailRows = 0, endedTotal = 0, endingSoonTotal = 0;
        java.time.Instant oldestAsOf = null;
        Map<PairSlot, Container> bySlot = new HashMap<>();
        for (var c : all) {
            if (HaPolicyPairing.VENDORS.contains(c.vendor()) && c.sourceId() != null && c.containerName() != null) {
                bySlot.put(new PairSlot(c.vendor(), c.sourceId(), c.containerName()), c);
            }
        }
        Map<PairSlot, PairSlot> representativeOf = new HashMap<>();
        pairs.peerOf().forEach((representative, omitted) -> representativeOf.put(omitted, representative));
        // Under a filter the pair numbers are of the listed rows only.
        Set<String> listedDivergent = new HashSet<>(), listedUnknown = new HashSet<>();
        int listedCountedOnce = 0;
        for (var container : all) {
            if (!matches(container, keep)) continue;
            if (pairs.isOmittedDuplicate(container)) {
                var representative = bySlot.get(representativeOf.get(new PairSlot(container.vendor(), container.sourceId(), container.containerName())));
                // Left out only while the member it is counted with is listed.
                if (keep == null || (representative != null && matches(representative, keep))) continue;
            }
            var match = pairs.match(container);
            String fp = fingerprint(container, match, horizonDays, unusedDays);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("sourceId", container.sourceId()); row.put("sourceName", container.sourceName()); row.put("vendor", container.vendor());
            row.put("containerId", container.containerId()); row.put("containerName", container.containerName());
            row.put("snapshotAt", container.only(keep).snapshotAt());
            if (match != null) {
                row.put("pairRef", match.pairRef());
                row.put("haContext", match.context());
                row.put("haOutcome", match.outcome().name());
                row.put("haReason", match.reason() == null ? null : match.reason().name());
            }
            var entry = entries.get(container.key());
            PairSlot peerSlot = pairs.peerSlot(container);
            Container peer = peerSlot == null ? null : bySlot.get(peerSlot);
            // A peer the filter drops adds nothing and cannot keep this row waiting.
            if (keep != null && peer != null && !matches(peer, keep)) { peer = null; peerSlot = null; }
            Entry peerEntry = peer == null ? null : entries.get(peer.key());
            boolean peerCurrent = peerSlot == null
                || (peer != null && peerEntry != null && peerEntry.fingerprint().equals(fingerprint(peer, pairs.match(peer), horizonDays, unusedDays)));
            if (keep != null && match != null) {
                String pair = match.pairRef() + "|" + match.context();
                if (match.outcome() == HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT) listedDivergent.add(pair);
                else if (match.outcome() == HaPolicyPairing.Outcome.UNKNOWN) listedUnknown.add(pair);
                else if (peerSlot != null) listedCountedOnce++;
            }
            if (entry == null || !entry.fingerprint().equals(fp) || !peerCurrent) {
                row.put("state", "PENDING"); pending++;
            } else {
                entry = entry.only(keep);
                if (peerEntry != null) peerEntry = peerEntry.only(keep);
                row.put("state", "READY"); row.put("rules", entry.rules()); row.put("snapshotAt", entry.snapshotAt());
                putRuleCounts(row, entry.ruleCounts());
                Map<String, Integer> counts = new LinkedHashMap<>();
                for (String c : COUNTED) counts.put(c, entry.counts().getOrDefault(c, 0));
                counts.put("unknown", entry.counts().getOrDefault("unknown", 0));
                row.put("counts", counts);
                counts.forEach((c, n) -> totals.merge(c, n, Integer::sum));
                ready++;
                if (entry.asOf() != null) {
                    // Content class like "expired" itself: a SAME pair is counted once through its representative, so the peer adds nothing here.
                    Map<String, Object> detail = new LinkedHashMap<>();
                    detail.put("ended", entry.expiredEnded()); detail.put("expiring", entry.expiringSoon()); detail.put("asOf", entry.asOf().toString());
                    detail.put("expiringHorizonDays", horizonDays);
                    row.put("expiredDetail", detail);
                    detailRows++; endedTotal += entry.expiredEnded(); endingSoonTotal += entry.expiringSoon();
                    if (oldestAsOf == null || entry.asOf().isBefore(oldestAsOf)) oldestAsOf = entry.asOf();
                }
                if (peerEntry != null) {
                    // Hit counters are per member: the peer's own hit-derived findings are added, its content findings are not (counted once).
                    Map<String, Integer> peerSpecific = new LinkedHashMap<>();
                    peerSpecific.put("unused", peerEntry.hitUnused());
                    peerSpecific.put("unknown", peerEntry.hitOnlyUnknown());
                    row.put("peerMemberSpecific", peerSpecific);
                    totals.merge("unused", peerEntry.hitUnused(), Integer::sum);
                    totals.merge("unknown", peerEntry.hitOnlyUnknown(), Integer::sum);
                    peerTotals.merge("unused", peerEntry.hitUnused(), Integer::sum);
                    peerTotals.merge("unknown", peerEntry.hitOnlyUnknown(), Integer::sum);
                }
                row.put("unknownReasons", ranked(entry.unknownReasons())); row.put("blockerReasons", ranked(entry.blockerReasons()));
                entry.unknownReasons().forEach((r, n) -> totalUnknownReasons.merge(r, n, Integer::sum));
                entry.blockerReasons().forEach((r, n) -> totalBlockerReasons.merge(r, n, Integer::sum));
                rules += entry.rules();
                ruleTotals = ruleTotals.plus(entry.ruleCounts());
            }
            rows.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("containers", rows); body.put("totals", totals);
        if (ready > 0 && detailRows == ready) {
            // totals.expired = ended + expiring (one rule once); asOf is the oldest analysis instant among the rows.
            Map<String, Object> detailTotals = new LinkedHashMap<>();
            detailTotals.put("ended", endedTotal); detailTotals.put("expiring", endingSoonTotal); detailTotals.put("asOf", oldestAsOf.toString()); detailTotals.put("expiringHorizonDays", horizonDays);
            body.put("expiredDetailTotals", detailTotals);
        }
        // totals = sum of the row counts + these peer-member hit-counter findings (listed per row as peerMemberSpecific).
        body.put("peerMemberSpecificTotals", peerTotals); body.put("rules", rules); body.put("pending", pending);
        putRuleCounts(body, ruleTotals);
        body.put("days", unusedDays); body.put("expiringHorizonDays", horizonDays);
        body.put("unknownReasons", ranked(totalUnknownReasons)); body.put("blockerReasons", ranked(totalBlockerReasons));
        if (pairs.available()) {
            body.put("haPairsCountedOnce", keep == null ? pairs.countedOnce() : listedCountedOnce);
            body.put("haPairsDivergent", keep == null ? pairs.divergent() : listedDivergent.size());
            body.put("haPairsUnknown", keep == null ? pairs.unknown() : listedUnknown.size());
        }
        if (labels != null) body.put("labelFilter", Map.of("values", labels.values(), "policyIds", keep.stream().sorted().toList()));
        // Enrolled gateways that are not in the counts above (no stored configuration yet / not readable), integers only.
        var coverage = publishedCoverage;
        if (!coverage.isEmpty()) {
            Map<String, Object> local = new LinkedHashMap<>();
            for (String vendor : List.of("cisco_asa", "fortinet")) {
                var c = coverage.get(vendor);
                if (c == null) continue;
                Map<String, Object> counts = new LinkedHashMap<>();
                counts.put("enrolled", c.enrolled()); counts.put("listed", c.listed());
                counts.put("noStoredConfiguration", c.noStoredConfiguration()); counts.put("notReadable", c.notReadable());
                local.put(vendor, counts);
            }
            if (!local.isEmpty()) body.put("localGateways", local);
        }
        return body;
    }

    /** Reason -> rule count, largest first, ties by reason text, so the answer is stable between reads. */
    private static Map<String, Integer> ranked(Map<String, Integer> counts) {
        Map<String, Integer> sorted = new LinkedHashMap<>();
        counts.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
            .forEach(e -> sorted.put(e.getKey(), e.getValue()));
        return sorted;
    }

    @Scheduled(fixedDelay = 30_000, initialDelay = 30_000)
    public void keepCurrent() {
        // The background lock first (S4 Q6): with the count writer, background work never holds both analysis slots.
        var lock = backgroundLock;
        lock.acquire();
        try { refreshNext(); }
        catch (RuntimeException failed) { LOG.log(System.Logger.Level.WARNING, "[HYGIENE_SUMMARY] pass skipped: {0}", failed.getClass().getSimpleName()); }
        finally { lock.release(); }
    }
}
