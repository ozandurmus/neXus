package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.securityexpert.nexus.ui2.platform.RuleLabel;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

/**
 * Policy Insights cleanup workflows, delivery step 6 (POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 12.6
 * Flow 12, Q33 FROZEN; research record docs/design/POLICY_INSIGHTS_RULE_ORDERING_VENDOR_RESEARCH_2026_12_20.md): read-only
 * rule ordering recommendations combining collected hit counts, cited official vendor best-practice criteria, and the I7
 * ({@link PolicyReorder}) crossed-rule equivalence checks.
 *
 * <p>Pure and read-only: reads the stored snapshot and existing I4/I7 results, contacts no device, stores nothing,
 * creates zero proposal write stages, and performs no automatic reorder. Every move is strictly inside one section/phase
 * of the same policy package (inherited PAN rules and cross-section moves are never recommended as verdict-safe).
 *
 * <p>Two recommendation categories:
 * <ol>
 * <li>{@link #CAT_UNSHADOW_PARTIAL}: an I4 partially shadowed rule promoted by {@link PolicyReorder} ({@code SAFE} or
 * {@code SAFE_INSPECTION_CHANGES}): the specific rule above the broader one (documented by Palo Alto Networks, PAN-1;
 * for Check Point it rests on first-match evaluation, CP-1).</li>
 * <li>{@link #CAT_HIGH_HIT_PROMOTE}: an enabled, non-anchor, non-scheduled rule whose collected hit count is strictly
 * greater than an earlier enabled rule's hit count in the same section/phase, cross-checked against every intermediate
 * enabled rule using the same {@link PolicyReorder} disjointness, verdict-effect and full-effect signature checks.
 * The move never passes a rule with as many or more collected hits. A move blocked by a conflict, anchor or analysis
 * budget is never recommended as verdict-safe and is listed under {@code blocked} with its closed blocker code.</li>
 * </ol>
 *
 * <p>Fail-closed inputs: a rule whose enabled state is unknown stays in place as an anchor; a counter that is missing,
 * invalid or not answered by every target is UNKNOWN (never zero); a Palo Alto rule inherited from Shared or an ancestor
 * device group is not evaluated, because this package does not own it.
 *
 * <p>Throughput speedup estimates are explicitly UNKNOWN and never computed (research record section 3, U-ORD-1).
 */
final class PolicyRuleOrdering {
    private PolicyRuleOrdering() {}

    static final String FLOW = "FLOW_12_RULE_ORDERING_RECOMMENDATION";
    static final String MODE = "READ_ONLY_RECOMMENDATION";
    static final String RESEARCH_REF = "docs/design/POLICY_INSIGHTS_RULE_ORDERING_VENDOR_RESEARCH_2026_12_20.md";
    static final String DISCLAIMER = "Read-only recommendation only; Overwatch has not reordered any rule. "
        + "Throughput speedup estimates are UNKNOWN and not computed.";
    static final int MAX_LISTED = 100;

    static final String CAT_UNSHADOW_PARTIAL = "UNSHADOW_PARTIAL";
    static final String CAT_HIGH_HIT_PROMOTE = "HIGH_HIT_PROMOTE";
    static final String REASON_SPECIFIC = "SPECIFIC_BEFORE_GENERAL";
    static final String REASON_HIT_COUNT = "HIGHER_HIT_COUNT_BELOW_LOWER";

    static final Set<String> CATEGORIES = Set.of(CAT_UNSHADOW_PARTIAL, CAT_HIGH_HIT_PROMOTE);
    static final Set<String> REASONS = Set.of(REASON_SPECIFIC, REASON_HIT_COUNT);
    static final Set<String> RESULTS = Set.of(PolicyReorder.SAFE, PolicyReorder.SAFE_INSPECTION_CHANGES);
    static final Set<String> EQUIVALENCES = Set.of(PolicyReorder.EQUIVALENT, PolicyReorder.CHANGES, PolicyReorder.NOT_PROVEN);
    static final Set<String> BLOCKERS = Set.of(
        PolicyReorder.UNSAFE_DIFFERENT_EFFECT, PolicyReorder.ANCHOR_BLOCKED,
        PolicyReorder.CROSSES_SECTION, PolicyReorder.NOT_PROVEN);

    /** What each count counts, for the CSV header. */
    private static final Map<String, String> COUNT_LABELS = countLabels();
    private static Map<String, String> countLabels() {
        Map<String, String> labels = new LinkedHashMap<>();
        labels.put("recommended", "Recommended moves");
        labels.put("blocked", "Blocked candidates");
        labels.put("excludedDisabled", "Disabled rules not evaluated");
        labels.put("excludedScheduled", "Scheduled rules not moved");
        labels.put("excludedNoHits", "Rules with UNKNOWN hit count");
        labels.put("excludedZeroHits", "Zero-hit rules not moved");
        labels.put("excludedTopOrNoLower", "Rules with no lower-hit rule directly above");
        labels.put("excludedInherited", "Inherited rules not evaluated");
        return Collections.unmodifiableMap(labels);
    }

    private static final ObjectMapper CANONICAL = new ObjectMapper().configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    record Citation(String id, String title, String url) {}
    private record Entry(Rule rule, int sectionOrdinal, String sectionId, Match match, Box box, boolean anchor,
            boolean scheduled, Long hits) {
        boolean unread() { return !anchor && !scheduled && match == null; }
    }

    /** Only pages that were fetched and state the claim (research record section 1). */
    private static final List<Citation> CP_CITATIONS = List.of(
        new Citation("CP-1", "Rules are checked top to bottom in each layer; the first match is enforced",
            "https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Ordered-Layers-and-Inline-Layers.htm"),
        new Citation("CP-3", "Network rules (source, destination, port) belong above application and content rules",
            "https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/Content/Topics-SECMG/Best-Practices-for-Access-Control-Rules.htm"),
        new Citation("CP-4", "Hit Count is independent of logging; default retention 3 months; zero covers enabled gateways only",
            "https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm"),
        new Citation("CP-5", "The API hit counts have no per-gateway breakdown",
            "https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/show-access-rulebase~v2.2.1"),
        new Citation("CP-6", "sk138033 symptom: hit count may not increment after creation or re-order",
            "https://support.checkpoint.com/results/sk/sk138033"));

    private static final List<Citation> PAN_CITATIONS = List.of(
        new Citation("PAN-1", "Top-to-bottom first match; more specific rules must precede more generic ones",
            "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy"),
        new Citation("PAN-2", "Panorama pre-rules, local rules, post-rules and default-rule evaluation order",
            "https://docs.paloaltonetworks.com/panorama/10-2/panorama-admin/panorama-overview/centralized-firewall-configuration-and-update-management/device-groups/device-group-policies"),
        new Citation("PAN-3", "A shadow warning generally means a broader rule sits above a more specific rule",
            "https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClVXCA0"),
        new Citation("PAN-4", "Rule usage persists through reboot and upgrade unless reset or renamed; not synchronized across HA",
            "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/view-policy-rule-usage.html"),
        new Citation("PAN-5", "Regenerating rule UUIDs resets their hit data",
            "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/enumeration-of-rules-within-a-rulebase"));

    private static final String HIT_ORDER_UNKNOWN =
        "Ordering by hit count is Overwatch's criterion: no official vendor page read here recommends it (UNKNOWN as vendor best practice).";

    private static final List<String> CP_CAVEATS = List.of(
        HIT_ORDER_UNKNOWN,
        "Check Point Hit Count default retention is 3 months; counts can decrease as older data ages out (CP-4).",
        "API hits carry no per-gateway breakdown; a zero count means only no enabled gateway matched (CP-4, CP-5).",
        "Known defect symptom sk138033: hit counts on specific rules may not increment after creation or re-order (CP-6).",
        "Rules with application or content criteria are never moved or crossed.",
        "ClusterXL/VSX hit aggregation, acceleration effects and throughput speedup estimates are UNKNOWN.");

    private static final List<String> PAN_CAVEATS = List.of(
        HIT_ORDER_UNKNOWN,
        "Recommendations stay inside one section of this package; rules inherited from Shared or ancestor device groups are not evaluated (PAN-2).",
        "Rule usage is not synchronized across firewalls of an HA pair; a rename or reset restarts it (PAN-4).",
        "Regenerating rule UUIDs resets their hit data (PAN-5).",
        "Per-position packet-processing throughput speedup estimates are UNKNOWN.");

    static Map<String, Object> assess(PolicySnapshot snapshot, PolicyReorder.Result reorder) {
        var meta = snapshot.metadata();
        String vendor = meta.vendor();
        boolean supported = PolicyUnionCover.SUPPORTED_VENDORS.contains(vendor);
        boolean complete = snapshot.failures().isEmpty();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("flow", FLOW);
        out.put("mode", MODE);
        out.put("supported", supported);
        out.put("vendor", vendor);
        out.put("packageId", meta.id());
        out.put("collectedAt", meta.collectedAt());
        out.put("snapshotComplete", complete);
        out.put("researchRef", RESEARCH_REF);
        out.put("disclaimer", DISCLAIMER);
        out.put("vendorCitations", citationsPayload(vendor));
        out.put("caveats", caveats(vendor));

        if (!supported || !complete) {
            out.put("counts", emptyCounts());
            out.put("recommendations", List.of());
            out.put("moreRecommendations", 0);
            out.put("blocked", List.of());
            out.put("moreBlocked", 0);
            out.put("digest", digest(out));
            return out;
        }

        List<Map<String, Object>> recommendations = new ArrayList<>();
        List<Map<String, Object>> blocked = new ArrayList<>();
        Set<String> seenUnshadow = new HashSet<>();

        int unshadowCount = 0;
        int highHitCount = 0;
        int safeCount = 0;
        int safeInspectionCount = 0;
        int excludedDisabled = 0;
        int excludedScheduled = 0;
        int excludedNoHits = 0;
        int excludedZeroHits = 0;
        int excludedTopOrNoLower = 0;
        int excludedInherited = 0;

        Set<String> inherited = new HashSet<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section) || !inherited(meta, section)) continue;
            for (Rule rule : section.rules()) inherited.add(rule.id());
        }
        excludedInherited = inherited.size();

        // 1. UNSHADOW_PARTIAL from existing I7 PolicyReorder (specific before general).
        if (reorder != null && reorder.moves() != null) {
            for (PolicyReorder.Move move : reorder.moves().values()) {
                if (inherited.contains(move.promoted().id())) continue;
                seenUnshadow.add(move.promoted().id());
                Long rHits = knownHits(snapshot, move.promoted());
                Long tHits = knownHits(snapshot, move.above().rule());
                Long delta = delta(rHits, tHits);
                List<String> cites = "CP".equals(vendor) ? List.of("CP-1") : List.of("PAN-1", "PAN-3");
                if (PolicyReorder.OFFERED.contains(move.result())) {
                    unshadowCount++;
                    if (PolicyReorder.SAFE.equals(move.result())) safeCount++;
                    else safeInspectionCount++;
                    recommendations.add(recRow(CAT_UNSHADOW_PARTIAL, move.result(), move.equivalence(),
                        move.promoted(), move.above().rule(), rHits, tHits, delta, cites,
                        REASON_SPECIFIC, move.crossed().size(), move.changedRules()));
                } else {
                    blocked.add(blockedRow(CAT_UNSHADOW_PARTIAL, move.result(),
                        move.promoted(), move.above().rule(), rHits, tHits, delta, cites));
                }
            }
        }

        // 2. HIGH_HIT_PROMOTE strictly within each section/phase using I7 disjointness & verdict checks.
        Budget budget = new Budget(PolicyReorder.TOTAL_WORK);
        Resolver resolver = Resolver.shadowing(snapshot, budget);
        int ordinal = 0;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section) || inherited(meta, section)) continue;
            ordinal++;
            List<Entry> entries = new ArrayList<>();
            for (Rule rule : section.rules()) {
                if (Boolean.FALSE.equals(rule.enabled())) {
                    excludedDisabled++;
                    continue;
                }
                boolean scheduled = isScheduled(snapshot, vendor, rule);
                Long hits = knownHits(snapshot, rule);
                if (scheduled) excludedScheduled++;
                Entry entry;
                if (scheduled) {
                    entry = new Entry(rule, ordinal, section.id(), null, null, true, true, hits);
                } else {
                    budget.rule(PolicyReorder.RULE_WORK);
                    try {
                        Match match = normalize(snapshot, section, rule, resolver);
                        Box box = match.problem() == null && !PolicyUnionCover.mixedPanZones(meta, match)
                            ? Box.of(match.selectors()) : null;
                        boolean anchor = box == null || PolicyPartialShadow.isApplyLayer(rule);
                        entry = new Entry(rule, ordinal, section.id(), anchor ? null : match, anchor ? null : box, anchor, false, hits);
                    } catch (Unknown limit) {
                        entry = new Entry(rule, ordinal, section.id(), null, null, false, false, hits);
                    }
                }
                entries.add(entry);
            }

            for (int i = 0; i < entries.size(); i++) {
                Entry r = entries.get(i);
                if (r.scheduled() || seenUnshadow.contains(r.rule().id())) continue;
                if (r.hits() == null) {
                    excludedNoHits++;
                    continue;
                }
                if (r.hits() <= 0L) {
                    excludedZeroHits++;
                    continue;
                }
                // The move never passes a rule with as many or more collected hits: targets start below the nearest one.
                int floor = i;
                while (floor > 0 && (entries.get(floor - 1).hits() == null || entries.get(floor - 1).hits() < r.hits())) floor--;
                boolean anyLower = false;
                for (int j = floor; j < i && !anyLower; j++) anyLower = lower(entries.get(j), r);
                if (!anyLower) {
                    excludedTopOrNoLower++;
                    continue;
                }
                List<String> cites = "CP".equals(vendor) ? List.of("CP-1", "CP-4") : List.of("PAN-1", "PAN-4");
                Walk walk = walkUp(snapshot, entries, i, floor, budget);
                if (walk.target() >= 0) {
                    Entry t = entries.get(walk.target());
                    highHitCount++;
                    if (PolicyReorder.SAFE.equals(walk.result())) safeCount++;
                    else safeInspectionCount++;
                    recommendations.add(recRow(CAT_HIGH_HIT_PROMOTE, walk.result(),
                        PolicyReorder.SAFE.equals(walk.result()) ? PolicyReorder.EQUIVALENT : PolicyReorder.CHANGES,
                        r.rule(), t.rule(), r.hits(), t.hits(), r.hits() - t.hits(), cites,
                        REASON_HIT_COUNT, i - walk.target(), walk.changedRules()));
                } else {
                    // Name the nearest lower-hit rule the move cannot reach.
                    int j = Math.min(walk.blockedAt(), i - 1);
                    while (j > floor && !lower(entries.get(j), r)) j--;
                    Entry t = entries.get(j);
                    if (!lower(t, r)) {
                        excludedTopOrNoLower++;
                        continue;
                    }
                    blocked.add(blockedRow(CAT_HIGH_HIT_PROMOTE, walk.blocker(),
                        r.rule(), t.rule(), r.hits(), t.hits(), delta(r.hits(), t.hits()), cites));
                }
            }
        }

        // Deterministic sort: UNSHADOW_PARTIAL first, SAFE before SAFE_INSPECTION_CHANGES, hitDelta desc, ruleNumber asc.
        recommendations.sort(PolicyRuleOrdering::compareRecommendations);
        blocked.sort(Comparator.comparing((Map<String, Object> m) -> String.valueOf(m.get("category")).equals(CAT_UNSHADOW_PARTIAL) ? 0 : 1)
            .thenComparing(m -> -longOrZero(m.get("hitDelta")))
            .thenComparingInt(m -> intValue(m.get("ruleNumber"))));

        int moreRecs = Math.max(0, recommendations.size() - MAX_LISTED);
        int moreBlocked = Math.max(0, blocked.size() - MAX_LISTED);
        List<Map<String, Object>> listedRecs = moreRecs > 0 ? new ArrayList<>(recommendations.subList(0, MAX_LISTED)) : recommendations;
        List<Map<String, Object>> listedBlocked = moreBlocked > 0 ? new ArrayList<>(blocked.subList(0, MAX_LISTED)) : blocked;

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("recommended", recommendations.size());
        counts.put("safe", safeCount);
        counts.put("safeInspectionChanges", safeInspectionCount);
        counts.put("unshadowPartial", unshadowCount);
        counts.put("highHitPromote", highHitCount);
        counts.put("blocked", blocked.size());
        counts.put("excludedDisabled", excludedDisabled);
        counts.put("excludedScheduled", excludedScheduled);
        counts.put("excludedNoHits", excludedNoHits);
        counts.put("excludedZeroHits", excludedZeroHits);
        counts.put("excludedTopOrNoLower", excludedTopOrNoLower);
        counts.put("excludedInherited", excludedInherited);

        out.put("counts", counts);
        out.put("recommendations", listedRecs);
        out.put("moreRecommendations", moreRecs);
        out.put("blocked", listedBlocked);
        out.put("moreBlocked", moreBlocked);
        out.put("digest", digest(out));
        return out;
    }

    /**
     * The highest safe target ({@code -1}: none) with its proof, and where and why the walk stopped ({@code blocker}
     * null: it reached the floor).
     */
    private record Walk(int target, String result, int changedRules, int blockedAt, String blocker) {}

    /**
     * Walks the subject upward one crossed entry at a time, down to {@code floor}: a move above entry j is verdict-safe
     * exactly when no entry from j to the subject blocks it, so the first blocker ends the walk.
     */
    private static Walk walkUp(PolicySnapshot snapshot, List<Entry> entries, int subjectIdx, int floor, Budget budget) {
        Entry r = entries.get(subjectIdx);
        if (r.anchor()) return new Walk(-1, null, 0, subjectIdx, PolicyReorder.ANCHOR_BLOCKED);
        if (r.unread()) return new Walk(-1, null, 0, subjectIdx, PolicyReorder.NOT_PROVEN);
        String vendor = snapshot.metadata().vendor();
        int target = -1, targetChanged = 0, changedRules = 0;
        for (int k = subjectIdx - 1; k >= floor; k--) {
            Entry c = entries.get(k);
            String blocker = null;
            if (c.anchor()) blocker = PolicyReorder.ANCHOR_BLOCKED;
            else if (c.unread()) blocker = PolicyReorder.NOT_PROVEN;
            else {
                budget.rule(PolicyReorder.RULE_WORK);
                try {
                    boolean takesPart = ("PAN".equals(vendor)
                        ? PolicyUnionCover.placementCovers(snapshot.metadata(), c.match(), r.match())
                        : compatible(c.match(), r.match()))
                        || !disjoint(c.match(), r.match(), snapshot.objects());
                    if (takesPart && PolicyPartialShadow.intersects(r.box(), c.box(), budget)) {
                        if (!PolicyEffectSignature.sameVerdict(c.rule(), r.rule())) blocker = PolicyReorder.UNSAFE_DIFFERENT_EFFECT;
                        else if (!PolicyEffectSignature.sameFull(vendor, c.rule(), r.rule())) changedRules++;
                    }
                } catch (Unknown limit) {
                    blocker = PolicyReorder.NOT_PROVEN;
                }
            }
            if (blocker != null) {
                return new Walk(target, result(targetChanged), targetChanged, k, blocker);
            }
            if (lower(c, r)) {
                target = k;
                targetChanged = changedRules;
            }
        }
        return new Walk(target, result(targetChanged), targetChanged, floor, null);
    }

    private static String result(int changedRules) {
        return changedRules == 0 ? PolicyReorder.SAFE : PolicyReorder.SAFE_INSPECTION_CHANGES;
    }

    private static boolean lower(Entry earlier, Entry subject) {
        return earlier.hits() != null && earlier.hits() < subject.hits();
    }

    /** True for a Palo Alto section that comes from Shared or an ancestor device group, not from this package's container. */
    private static boolean inherited(Metadata meta, Section section) {
        return "PAN".equals(meta.vendor()) && meta.containerName() != null && section.source() != null
            && !section.source().equals(meta.containerName());
    }

    private static boolean isScheduled(PolicySnapshot snapshot, String vendor, Rule rule) {
        if ("CP".equals(vendor) && !rule.extras().containsKey("time")) return false;
        for (String key : List.of("time", "schedule")) {
            for (String id : rule.extras().getOrDefault(key, List.of())) {
                var object = snapshot.objects().get(id);
                if (object == null || !"RESOLVED".equals(object.status()) || !"any".equals(object.type())) return true;
            }
        }
        return false;
    }

    /** The collected hit count, or null (UNKNOWN) when it is missing, invalid or a target did not answer. */
    private static Long knownHits(PolicySnapshot snapshot, Rule rule) {
        var counts = rule.hitCounts();
        if (counts == null || counts.hits() == null || counts.hits() < 0 || PolicyHygiene.targetMissing(snapshot, counts)) return null;
        return counts.hits();
    }

    private static Long delta(Long a, Long b) {
        return a != null && b != null ? a - b : null;
    }

    private static Map<String, Object> recRow(String category, String result, String equivalence,
            Rule rule, Rule target, Long ruleHits, Long targetHits, Long hitDelta,
            List<String> citationIds, String reason, int crossedCount, int changedRules) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("category", category);
        row.put("result", result);
        row.put("equivalence", equivalence);
        row.put("grade", "PROVEN");
        row.put("ruleId", rule.id());
        row.put("ruleNumber", rule.number());
        row.put("ruleLabel", RuleLabel.of(String.valueOf(rule.number()), rule.name(), rule.comment()));
        row.put("targetRuleId", target.id());
        row.put("targetRuleNumber", target.number());
        row.put("targetRuleLabel", RuleLabel.of(String.valueOf(target.number()), target.name(), target.comment()));
        row.put("positionsUp", Math.max(0, rule.number() - target.number()));
        row.put("ruleHits", ruleHits);
        row.put("targetHits", targetHits);
        row.put("hitDelta", hitDelta);
        row.put("citationIds", citationIds);
        row.put("reason", reason);
        row.put("crossedCount", crossedCount);
        row.put("changedRules", changedRules);
        return row;
    }

    private static Map<String, Object> blockedRow(String category, String blocker,
            Rule rule, Rule target, Long ruleHits, Long targetHits, Long hitDelta, List<String> citationIds) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("category", category);
        row.put("blocker", blocker);
        row.put("ruleId", rule.id());
        row.put("ruleNumber", rule.number());
        row.put("ruleLabel", RuleLabel.of(String.valueOf(rule.number()), rule.name(), rule.comment()));
        row.put("targetRuleId", target.id());
        row.put("targetRuleNumber", target.number());
        row.put("targetRuleLabel", RuleLabel.of(String.valueOf(target.number()), target.name(), target.comment()));
        row.put("ruleHits", ruleHits);
        row.put("targetHits", targetHits);
        row.put("hitDelta", hitDelta);
        row.put("citationIds", citationIds);
        return row;
    }

    private static int compareRecommendations(Map<String, Object> a, Map<String, Object> b) {
        int c = Integer.compare(
            CAT_UNSHADOW_PARTIAL.equals(a.get("category")) ? 0 : 1,
            CAT_UNSHADOW_PARTIAL.equals(b.get("category")) ? 0 : 1);
        if (c != 0) return c;
        c = Integer.compare(
            PolicyReorder.SAFE.equals(a.get("result")) ? 0 : 1,
            PolicyReorder.SAFE.equals(b.get("result")) ? 0 : 1);
        if (c != 0) return c;
        c = Long.compare(longOrZero(b.get("hitDelta")), longOrZero(a.get("hitDelta")));
        if (c != 0) return c;
        return Integer.compare(intValue(a.get("ruleNumber")), intValue(b.get("ruleNumber")));
    }

    private static long longOrZero(Object v) {
        return v instanceof Number n ? n.longValue() : 0L;
    }

    private static int intValue(Object v) {
        return v instanceof Number n ? n.intValue() : 0;
    }

    private static List<Map<String, Object>> citationsPayload(String vendor) {
        List<Citation> list = "CP".equals(vendor) ? CP_CITATIONS : "PAN".equals(vendor) ? PAN_CITATIONS : List.of();
        return list.stream().map(c -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", c.id());
            m.put("title", c.title());
            m.put("url", c.url());
            return m;
        }).toList();
    }

    private static List<String> caveats(String vendor) {
        return "CP".equals(vendor) ? CP_CAVEATS : "PAN".equals(vendor) ? PAN_CAVEATS : List.of();
    }

    private static Map<String, Object> emptyCounts() {
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("recommended", 0);
        counts.put("safe", 0);
        counts.put("safeInspectionChanges", 0);
        counts.put("unshadowPartial", 0);
        counts.put("highHitPromote", 0);
        counts.put("blocked", 0);
        counts.put("excludedDisabled", 0);
        counts.put("excludedScheduled", 0);
        counts.put("excludedNoHits", 0);
        counts.put("excludedZeroHits", 0);
        counts.put("excludedTopOrNoLower", 0);
        counts.put("excludedInherited", 0);
        return counts;
    }

    /** Rebuilds the payload from closed words, counts, opaque ids and pseudonymised rule labels for aiview. */
    @SuppressWarnings("unchecked")
    static Object mask(Object value, TopologyNamePseudonymizer names) {
        if (!(value instanceof Map<?, ?> raw)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("flow", FLOW);
        out.put("mode", MODE);
        out.put("supported", Boolean.TRUE.equals(raw.get("supported")));
        out.put("vendor", raw.get("vendor") instanceof String v && PolicyUnionCover.SUPPORTED_VENDORS.contains(v) ? v : "UNKNOWN");
        out.put("packageId", raw.get("packageId") instanceof String p ? p : null);
        out.put("collectedAt", raw.get("collectedAt") instanceof String c ? c : null);
        out.put("snapshotComplete", Boolean.TRUE.equals(raw.get("snapshotComplete")));
        out.put("researchRef", RESEARCH_REF);
        out.put("disclaimer", DISCLAIMER);
        String vendor = String.valueOf(out.get("vendor"));
        out.put("vendorCitations", citationsPayload(vendor));
        out.put("caveats", caveats(vendor));
        out.put("counts", raw.get("counts") instanceof Map<?, ?> m ? maskCounts(m) : emptyCounts());
        out.put("recommendations", raw.get("recommendations") instanceof List<?> list
            ? list.stream().map(item -> maskRecRow(item, names)).toList() : List.of());
        out.put("moreRecommendations", intValue(raw.get("moreRecommendations")));
        out.put("blocked", raw.get("blocked") instanceof List<?> list
            ? list.stream().map(item -> maskBlockedRow(item, names)).toList() : List.of());
        out.put("moreBlocked", intValue(raw.get("moreBlocked")));
        out.put("digest", raw.get("digest") instanceof String d && d.matches("[0-9a-f]{64}") ? d : null);
        return out;
    }

    private static Map<String, Object> maskCounts(Map<?, ?> raw) {
        Map<String, Object> out = emptyCounts();
        for (String k : List.copyOf(out.keySet())) out.put(k, intValue(raw.get(k)));
        return out;
    }

    private static Map<String, Object> maskRecRow(Object item, TopologyNamePseudonymizer names) {
        if (!(item instanceof Map<?, ?> raw)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("category", closed(raw.get("category"), CATEGORIES));
        out.put("result", closed(raw.get("result"), RESULTS));
        out.put("equivalence", closed(raw.get("equivalence"), EQUIVALENCES));
        out.put("grade", "PROVEN");
        out.put("ruleId", raw.get("ruleId") instanceof String s ? s : null);
        out.put("ruleNumber", intValue(raw.get("ruleNumber")));
        out.put("ruleLabel", maskLabel(raw.get("ruleLabel"), intValue(raw.get("ruleNumber")), names));
        out.put("targetRuleId", raw.get("targetRuleId") instanceof String s ? s : null);
        out.put("targetRuleNumber", intValue(raw.get("targetRuleNumber")));
        out.put("targetRuleLabel", maskLabel(raw.get("targetRuleLabel"), intValue(raw.get("targetRuleNumber")), names));
        out.put("positionsUp", intValue(raw.get("positionsUp")));
        out.put("ruleHits", raw.get("ruleHits") instanceof Number n ? n.longValue() : null);
        out.put("targetHits", raw.get("targetHits") instanceof Number n ? n.longValue() : null);
        out.put("hitDelta", raw.get("hitDelta") instanceof Number n ? n.longValue() : null);
        out.put("citationIds", maskCitations(raw.get("citationIds")));
        out.put("reason", closed(raw.get("reason"), REASONS));
        out.put("crossedCount", intValue(raw.get("crossedCount")));
        out.put("changedRules", intValue(raw.get("changedRules")));
        return out;
    }

    private static Map<String, Object> maskBlockedRow(Object item, TopologyNamePseudonymizer names) {
        if (!(item instanceof Map<?, ?> raw)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("category", closed(raw.get("category"), CATEGORIES));
        out.put("blocker", closed(raw.get("blocker"), BLOCKERS));
        out.put("ruleId", raw.get("ruleId") instanceof String s ? s : null);
        out.put("ruleNumber", intValue(raw.get("ruleNumber")));
        out.put("ruleLabel", maskLabel(raw.get("ruleLabel"), intValue(raw.get("ruleNumber")), names));
        out.put("targetRuleId", raw.get("targetRuleId") instanceof String s ? s : null);
        out.put("targetRuleNumber", intValue(raw.get("targetRuleNumber")));
        out.put("targetRuleLabel", maskLabel(raw.get("targetRuleLabel"), intValue(raw.get("targetRuleNumber")), names));
        out.put("ruleHits", raw.get("ruleHits") instanceof Number n ? n.longValue() : null);
        out.put("targetHits", raw.get("targetHits") instanceof Number n ? n.longValue() : null);
        out.put("hitDelta", raw.get("hitDelta") instanceof Number n ? n.longValue() : null);
        out.put("citationIds", maskCitations(raw.get("citationIds")));
        return out;
    }

    private static String maskLabel(Object raw, int ruleNumber, TopologyNamePseudonymizer names) {
        String s = raw instanceof String str ? str : "";
        if (s.isBlank() || names == null) return String.valueOf(ruleNumber);
        return names.maskPolicyName("rule", s);
    }

    private static List<String> maskCitations(Object raw) {
        if (!(raw instanceof List<?> list)) return List.of();
        Set<String> allowed = Set.of("CP-1", "CP-3", "CP-4", "CP-5", "CP-6", "PAN-1", "PAN-2", "PAN-3", "PAN-4", "PAN-5");
        return list.stream().filter(x -> x instanceof String s && allowed.contains(s)).map(String::valueOf).toList();
    }

    private static String closed(Object raw, Set<String> allowed) {
        return raw instanceof String s && allowed.contains(s) ? s : "UNKNOWN";
    }

    /** POL-01 Report.0 CSV export of the read-only rule-ordering recommendations. */
    @SuppressWarnings("unchecked")
    static byte[] csv(Map<String, Object> body, Instant generatedAt) {
        StringBuilder sb = new StringBuilder();
        sb.append("# POL-01 Flow 12 Rule Ordering Recommendation (Report.0, read-only)\n");
        sb.append("# Generated At,").append(PolicyQueryService.csvCell(generatedAt.toString())).append('\n');
        sb.append("# Vendor,").append(PolicyQueryService.csvCell(body.get("vendor"))).append('\n');
        sb.append("# Snapshot Collected At,").append(PolicyQueryService.csvCell(body.get("collectedAt"))).append('\n');
        sb.append("# Snapshot Complete,").append(PolicyQueryService.csvCell(body.get("snapshotComplete"))).append('\n');
        sb.append("# Research Record,").append(PolicyQueryService.csvCell(RESEARCH_REF)).append('\n');
        sb.append("# SHA-256 Digest,").append(PolicyQueryService.csvCell(body.get("digest"))).append('\n');
        sb.append("# Notice,").append(PolicyQueryService.csvCell(DISCLAIMER)).append('\n');
        sb.append("# Vendor Supported,").append(PolicyQueryService.csvCell(body.get("supported"))).append('\n');
        if (body.get("counts") instanceof Map<?, ?> counts) {
            COUNT_LABELS.forEach((key, label) -> sb.append("# ").append(label).append(',').append(PolicyQueryService.csvCell(counts.get(key))).append('\n'));
        }
        if (intValue(body.get("moreRecommendations")) > 0)
            sb.append("# +").append(intValue(body.get("moreRecommendations"))).append(" more recommended moves not listed\n");
        if (intValue(body.get("moreBlocked")) > 0)
            sb.append("# +").append(intValue(body.get("moreBlocked"))).append(" more blocked candidates not listed\n");
        for (Object caveat : body.get("caveats") instanceof List<?> l ? l : List.of()) sb.append("# Caveat,").append(PolicyQueryService.csvCell(caveat)).append('\n');
        for (Object citation : body.get("vendorCitations") instanceof List<?> l ? l : List.of()) {
            if (citation instanceof Map<?, ?> c) sb.append("# Citation,").append(PolicyQueryService.csvCell(c.get("id"))).append(',')
                .append(PolicyQueryService.csvCell(c.get("title"))).append(',').append(PolicyQueryService.csvCell(c.get("url"))).append('\n');
        }
        sb.append("status,category,result_or_blocker,equivalence,rule_number,rule_label,target_rule_number,target_rule_label,rule_hits,target_hits,hit_delta,citations,reason\n");
        List<Map<String, Object>> recs = body.get("recommendations") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
        for (Map<String, Object> r : recs) {
            sb.append(csvRow("RECOMMENDED", r.get("category"), r.get("result"), r.get("equivalence"),
                r.get("ruleNumber"), r.get("ruleLabel"), r.get("targetRuleNumber"), r.get("targetRuleLabel"),
                r.get("ruleHits"), r.get("targetHits"), r.get("hitDelta"),
                r.get("citationIds") instanceof List<?> cl ? String.join(" ", cl.stream().map(String::valueOf).toList()) : "",
                r.get("reason")));
        }
        List<Map<String, Object>> blk = body.get("blocked") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
        for (Map<String, Object> b : blk) {
            sb.append(csvRow("BLOCKED", b.get("category"), b.get("blocker"), "",
                b.get("ruleNumber"), b.get("ruleLabel"), b.get("targetRuleNumber"), b.get("targetRuleLabel"),
                b.get("ruleHits"), b.get("targetHits"), b.get("hitDelta"),
                b.get("citationIds") instanceof List<?> cl ? String.join(" ", cl.stream().map(String::valueOf).toList()) : "",
                ""));
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String csvRow(Object... cols) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cols.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(PolicyQueryService.csvCell(cols[i]));
        }
        return sb.append('\n').toString();
    }

    private static String digest(Map<String, Object> payload) {
        try {
            byte[] bytes = CANONICAL.writeValueAsBytes(payload);
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
            char[] out = new char[hash.length * 2];
            for (int i = 0; i < hash.length; i++) {
                int v = hash[i] & 0xFF;
                out[i * 2] = HEX[v >>> 4];
                out[i * 2 + 1] = HEX[v & 0x0F];
            }
            return new String(out);
        } catch (Exception e) {
            throw new IllegalStateException("Could not digest rule-ordering payload", e);
        }
    }
}
