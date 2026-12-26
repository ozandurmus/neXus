package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import java.math.BigInteger;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Public bridge exposing stored-policy normalization, upper-bound matching, NAT translation extraction, hygiene
 * cover verdicts and Check Point ordered-layer witness checks to {@code service.zonematrix} without widening the
 * package-private internals of {@link PolicyNormalization}, {@link HopNatEvaluator} or {@link HopPolicyEvaluator}.
 *
 * <p>Implements delivery step 3 of {@code docs/design/ZONE_MATRIX_CONTRACT.md} (FROZEN, rev 2, 2026-11-13): stored
 * snapshots only, never a network or device read.</p>
 */
public final class ZoneMatrixPolicyBridge {
    private ZoneMatrixPolicyBridge() {}

    public static final int RULE_WORK_BUDGET = PolicyHygiene.RULE_WORK;
    public static final int HYGIENE_WORK_BUDGET = PolicyHygiene.TOTAL_WORK;
    /** Same value Hygiene uses for an unknown-timezone one-time end (PO 2026-12-01): one shared constant, never a copy. */
    public static final Duration SCHEDULE_TIMEZONE_MARGIN = PolicySchedule.UNKNOWN_TIMEZONE_EXPIRY_MARGIN;

    static final long IPV4_MAX_LONG = 0xFFFF_FFFFL;

    /** The one fixed reason Amendment 2026-11-30 (A.4, 5.4) adds: a FortiGate setting absent without a cited default. */
    public static final String FGT_DEFAULT_UNPROVEN = "default setting unproven";

    public static final Set<String> DENY_ACTIONS = Set.of(
            "Drop", "Reject", "deny", "drop", "reset-client", "reset-server", "reset-both");
    public static final Set<String> ALLOW_ACTIONS = Set.of("Accept", "allow");
    public static final Set<String> ASK_INFORM_ACTIONS = Set.of("Ask", "Inform");
    public static final Set<String> CATCH_ALL_TERMINAL_ACTIONS = Set.of("Accept", "Drop", "Reject");
    public static final List<String> PORT_PROTOCOLS = List.of("tcp", "udp", "icmp");
    private static final Set<String> PAN_DEFAULT_SECTIONS = Set.of(PAN_PRE_DEFAULT, PAN_POST_DEFAULT, PAN_LOCAL_DEFAULT);
    private static final List<PortRange> FULL_PORT_RANGE = List.of(new PortRange(0, 65535));
    private static final Map<String, List<PortRange>> ALL_PORTS;
    static {
        Map<String, List<PortRange>> m = new TreeMap<>();
        for (String proto : PORT_PROTOCOLS) m.put(proto, FULL_PORT_RANGE);
        ALL_PORTS = Collections.unmodifiableMap(m);
    }

    /** Inclusive IPv4 interval {@code [start, end]} in {@code 0..0xFFFFFFFFL}. */
    public record IpRange(long start, long end) {
        public IpRange {
            if (start < 0 || end > IPV4_MAX_LONG || start > end)
                throw new IllegalArgumentException("invalid IPv4 range");
        }
    }

    /** Inclusive TCP/UDP port or encoded ICMP {@code type * 256 + code} interval {@code [low, high]} in {@code 0..65535}. */
    public record PortRange(int low, int high) {
        public PortRange {
            if (low < 0 || high > 65535 || low > high)
                throw new IllegalArgumentException("invalid port range");
        }
    }

    /** Referenced IPv6 Unique Local Address interval ({@code fc00::/7}) for §3.3 zone-definition gap reporting. */
    public record UlaRange(BigInteger start, BigInteger end) {}

    /**
     * Resolved address cell for {@code upperBoundMatch}.
     *
     * <ul>
     *   <li>{@code upperIpv4}: sorted, merged IPv4 ranges of the upper bound (for {@code any}, dynamic objects and
     *       access roles this is {@code 0.0.0.0-255.255.255.255}).</li>
     *   <li>{@code lowerIpv4}: sorted, merged IPv4 ranges proven to match (or, for an access role, the role's
     *       {@code networks} bound for proving {@code VIOLATION + IDENTITY_IGNORED}).</li>
     *   <li>{@code explicitIpv4}: sorted, merged non-{@code any} IPv4 ranges explicitly named by objects in the cell,
     *       used for §3.3 unassigned RFC 1918 gap detection.</li>
     *   <li>{@code hasIpv6}: true when the upper bound includes IPv6 ({@code any}, dynamic object, access role) or a
     *       referenced address object carries an IPv6 value; such an object's IPv4 values are still resolved
     *       (per-family resolution, §5.7 step 2) while its IPv6 part stays not evaluated.</li>
     *   <li>{@code notEvaluableReason}: non-null when the cell cannot be decided cleanly as static IPv4.</li>
     * </ul>
     */
    public record AddressBound(
            List<IpRange> upperIpv4,
            List<IpRange> lowerIpv4,
            List<IpRange> explicitIpv4,
            List<UlaRange> ulaRanges,
            boolean hasIpv6,
            boolean accessRole,
            boolean dynamicAddress,
            String notEvaluableReason) {}

    /**
     * Resolved service + application upper/lower port bounds for {@code upperBoundMatch}.
     *
     * <ul>
     *   <li>{@code upperAny}: upper bound permits any protocol/port (e.g. {@code service = any} or Check Point
     *       {@code application-site} in {@code service}).</li>
     *   <li>{@code lowerAny}: rule concretely permits {@code any} service without a Check Point application-site
     *       narrowing constraint.</li>
     *   <li>{@code panApplicationDefault}: Palo Alto {@code service = application-default}.</li>
     *   <li>{@code cpApplicationConstraint}: Check Point {@code application-site} / {@code application-group} narrows
     *       matching; {@code COMPLIANT} iff {@code upperPorts}/{@code upperAny} lies inside every touched cell, else
     *       {@code NOT_EVALUABLE "application constraint"} (unless concrete sibling {@code lowerPorts} already violate).</li>
     *   <li>{@code panApplicationNames} / {@code panApplicationNamesKnown}: for {@code panApplicationDefault} only, the
     *       exact Palo Alto application names the rule is restricted to (§4.3, delivery step 7), application groups
     *       expanded; known only when every name resolved ({@link ZoneMatrixPanApplications}). Empty and not known for
     *       application {@code any} and for every other rule.</li>
     *   <li>{@code panApplicationProblem}: why the names are not known, from the §5.4 vocabulary; null when known or
     *       for application {@code any}. Read only for an {@code ALLOW_LISTED} cell that lists {@code app:pan:} entries.</li>
     * </ul>
     */
    public record ServiceBound(
            boolean upperAny,
            boolean lowerAny,
            boolean panApplicationDefault,
            boolean cpApplicationConstraint,
            Map<String, List<PortRange>> upperPorts,
            Map<String, List<PortRange>> lowerPorts,
            String notEvaluableReason,
            Set<String> panApplicationNames,
            boolean panApplicationNamesKnown,
            String panApplicationProblem) {
        public ServiceBound {
            panApplicationNames = panApplicationNames == null || panApplicationNames.isEmpty()
                    ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(panApplicationNames));
            if (panApplicationNamesKnown && (!panApplicationDefault || panApplicationNames.isEmpty()))
                throw new IllegalArgumentException("application names are known only for a non-empty application-default set");
        }

        /** A bound without Palo Alto application names (every rule except an application-default one). */
        public ServiceBound(
                boolean upperAny,
                boolean lowerAny,
                boolean panApplicationDefault,
                boolean cpApplicationConstraint,
                Map<String, List<PortRange>> upperPorts,
                Map<String, List<PortRange>> lowerPorts,
                String notEvaluableReason) {
            this(upperAny, lowerAny, panApplicationDefault, cpApplicationConstraint, upperPorts, lowerPorts,
                    notEvaluableReason, Set.of(), false, null);
        }
    }

    /**
     * Upper-bound classification of a single rule in a security section or Palo Alto default-override section.
     */
    public record RuleUpperBound(
            String kind,
            String notApplicableKind,
            String notApplicableDetail,
            String unknownReason,
            String notEvaluableReason,
            AddressBound source,
            AddressBound destination,
            ServiceBound service,
            Set<String> baseFlags,
            List<String> targetDeviceIds,
            Set<String> rawInstallOnRefs) {
        /** {@code kind} values: {@code EVALUATE}, {@code APPLY_LAYER}, {@code ASK_INFORM}, {@code NOT_APPLICABLE}, {@code NOT_EVALUABLE}, {@code UNKNOWN}. */
        public boolean evaluableRule() {
            return "EVALUATE".equals(kind) || "APPLY_LAYER".equals(kind) || "ASK_INFORM".equals(kind);
        }
    }

    /** One security or non-security rule in stored evaluation order with its scope lineage. */
    public record ScopedRule(
            Section section,
            Rule rule,
            boolean outsideSecurityRulebase,
            boolean panDefaultOverrideSection,
            boolean scopeUnproven,
            int cpOrderedLayer,
            List<String> inlineParentPath) {}

    /** Destination or static NAT rule extracted from the same snapshot (§5.6). */
    public record NatRuleBound(
            String ruleId,
            int ruleNumber,
            List<IpRange> originalDest,
            List<IpRange> explicitTranslatedDest,
            boolean serviceAny,
            Map<String, List<PortRange>> originalService,
            List<IpRange> translatedDest,
            boolean unresolved) {}

    /** Hygiene cover information for a rule (§5.5, {@code ZM-25}). */
    public record HygieneCover(boolean coveredByEarlierDeny, boolean inlineLayerCover, String coveringRuleId) {}

    public enum OtherLayersVerdict { ALL_ALLOWED, DENIED, UNKNOWN }

    /** Pre-analysed snapshot ready for pure zone-matrix evaluation. */
    public record PreparedPolicy(
            PolicySnapshot snapshot,
            String vendor,
            boolean panoramaSourced,
            boolean hasPanIntrazoneNonAllowOverride,
            int orderedLayerCount,
            boolean allOrderedLayersEndKnown,
            boolean everyLayerAcceptsTheRest,
            Map<String, Boolean> inlineLayerHasExplicitCatchAll,
            Map<String, Boolean> inlineLayerPresent,
            List<ScopedRule> scopedRules,
            Map<String, RuleUpperBound> ruleBounds,
            List<NatRuleBound> natRules,
            Map<String, HygieneCover> hygieneCovers,
            boolean hygieneBudgetReached,
            long hygieneMillis,
            ZoneMatrixOrderedLayerLookup orderedLayerLookup,
            boolean asaHasOutAccessGroup) {}

    /** Joins stored Check Point domain object inventory when available (same as {@link PolicyQueryService#analysis}). */
    public static PolicySnapshot withDomainObjects(PolicyQueryService queryService, PolicySnapshot snapshot) {
        if (queryService == null || snapshot == null || snapshot.metadata() == null
                || !"CP".equals(snapshot.metadata().vendor())) {
            return snapshot;
        }
        try {
            PolicyDomainIndex index = queryService.domainIndex(
                    snapshot.metadata().sourceId(), snapshot.metadata().containerId());
            Map<String, PolicyObject> merged = PolicyQueryService.breadthObjects(snapshot, index, queryService.scheduleZone(snapshot));
            return merged == snapshot.objects()
                    ? snapshot
                    : new PolicySnapshot(snapshot.metadata(), snapshot.sections(), merged, snapshot.failures());
        } catch (RuntimeException unavailable) {
            return snapshot;
        }
    }

    /** Prepares a stored snapshot for deterministic zone-matrix evaluation. */
    public static PreparedPolicy prepare(PolicySnapshot rawSnapshot, Instant now) {
        return prepare(rawSnapshot, now, Map.of());
    }

    /**
     * As above with the cluster members' address bounds ({@link ClusterMemberBounds#of}). A cell naming such a cluster object
     * reads as at most those addresses: it can leave zone pairs untouched and never proves a violation or a compliance.
     */
    public static PreparedPolicy prepare(PolicySnapshot rawSnapshot, Instant now, Map<String, ClusterMemberBounds.Bound> memberBounds) {
        Objects.requireNonNull(rawSnapshot, "snapshot");
        Objects.requireNonNull(now, "now");
        PolicySnapshot snapshot = rawSnapshot.withPageSplitsMerged();
        String vendor = snapshot.metadata() == null || snapshot.metadata().vendor() == null
                ? "" : snapshot.metadata().vendor();

        boolean localPan = "PAN".equals(vendor)
                && snapshot.sections().stream().anyMatch(s -> PAN_LOCAL_RULES.equals(s.name()));
        boolean panoramaSourced = "PAN".equals(vendor) && !localPan;
        boolean hasPanIntrazoneNonAllowOverride = localPan && hasPanNonAllowIntrazoneOverride(snapshot);

        // 1. Classify sections and rules in stored order, tracking CP ordered layers and inline parent paths.
        List<ScopedRule> scopedRules = new ArrayList<>();
        Set<Integer> orderedLayers = new LinkedHashSet<>();
        Map<Integer, List<Rule>> orderedLayerRules = new LinkedHashMap<>();
        Map<String, List<Rule>> inlineLayerRulesByParent = new LinkedHashMap<>();
        Map<String, Boolean> inlineLayerBroken = new HashMap<>();

        if ("CP".equals(vendor)) {
            classifyCheckPointSections(snapshot, scopedRules, orderedLayers, orderedLayerRules,
                    inlineLayerRulesByParent, inlineLayerBroken);
        } else if ("PAN".equals(vendor)) {
            classifyPaloAltoSections(snapshot, scopedRules);
        } else if (ASA.equals(vendor)) {
            classifyAsaSections(snapshot, scopedRules);
        } else if (FGT.equals(vendor)) {
            classifyFgtSections(snapshot, scopedRules);
        }

        // 2. Compute per-rule upperBoundMatch with per-rule work budget.
        Map<String, RuleUpperBound> ruleBounds = new LinkedHashMap<>();
        for (ScopedRule sr : scopedRules) {
            if (sr.outsideSecurityRulebase() && !sr.panDefaultOverrideSection()) continue;
            if (sr.scopeUnproven()) {
                ruleBounds.put(sr.rule().id(), new RuleUpperBound(
                        "UNKNOWN", null, null, "unsupported evaluation scope", null,
                        null, null, null, Set.of(), resolveTargets(snapshot, sr.rule(), false), Set.of()));
                continue;
            }
            if (sr.panDefaultOverrideSection()) {
                ruleBounds.put(sr.rule().id(), evaluatePanDefaultRule(snapshot, sr.rule()));
            } else {
                ruleBounds.put(sr.rule().id(), computeUpperBound(snapshot, sr.rule(), now, memberBounds));
            }
        }

        // 3. Determine explicit universal catch-all rules for CP ordered layers and inline layers.
        // A layer's rest is accounted for by an explicit catch-all rule, else by its read implicit cleanup action.
        boolean allOrderedEndKnown = !orderedLayers.isEmpty();
        // Traffic no rule of any layer matched passes only when every ordered layer lets its rest through.
        boolean everyLayerAccepts = !orderedLayers.isEmpty();
        Map<Integer, List<Section>> orderedSections = "CP".equals(vendor) ? cpOrderedSections(snapshot) : Map.of();
        for (int layer : orderedLayers) {
            List<Rule> rules = orderedLayerRules.getOrDefault(layer, List.of());
            boolean catchAll = endsWithUniversalCatchAll(snapshot, rules, null);
            String end = catchAll ? null : snapshot.layerEndAction(orderedSections.getOrDefault(layer, List.of()));
            if (!catchAll && end == null) allOrderedEndKnown = false;
            if (!PolicySnapshot.LAYER_END_ACCEPT.equals(end)) everyLayerAccepts = false;
        }
        Map<String, Boolean> inlineCatchAll = new HashMap<>();
        Map<String, Boolean> inlinePresent = new HashMap<>();
        for (ScopedRule sr : scopedRules) {
            if ("CP".equals(vendor) && "Apply Layer".equals(sr.rule().action())) {
                String parentId = sr.rule().id();
                boolean hasFailure = snapshot.failures().stream().anyMatch(f ->
                        !PolicySnapshot.ADVISORY_REASONS.contains(f.reason()) && !PolicySnapshot.unknownPart(f));
                List<Rule> children = inlineLayerRulesByParent.get(parentId);
                boolean present = children != null && !Boolean.TRUE.equals(inlineLayerBroken.get(parentId));
                inlinePresent.put(parentId, present);
                boolean catchAll = present && !hasFailure && endsWithUniversalCatchAll(snapshot, children, sr.rule());
                // A read drop accounts for the rest like an explicit catch-all; a read accept is decided by the evaluator.
                boolean dropsRest = !hasFailure && !Boolean.TRUE.equals(inlineLayerBroken.get(parentId))
                        && PolicySnapshot.LAYER_END_DROP.equals(snapshot.layerEndAction(inlineSections(snapshot, parentId)));
                inlineCatchAll.put(parentId, catchAll || dropsRest);
            }
        }

        // 4. Extract NAT dual-view candidates (§5.6).
        List<NatRuleBound> natRules = ZoneMatrixNatBounds.extractNatRules(snapshot, vendor);

        // 5. Run PolicyHygiene within its snapshot budget to obtain proven CONFLICT deny covers & INLINE_LAYER_COVER (§5.5, ZM-25).
        long hStart = System.nanoTime();
        Map<String, HygieneCover> hygieneCovers = new HashMap<>();
        boolean hygieneBudgetReached = false;
        if ("CP".equals(vendor) || "PAN".equals(vendor)) {
            PolicyHygiene.Result hygiene = PolicyHygiene.analyze(snapshot, 90, now, HYGIENE_WORK_BUDGET);
            hygieneBudgetReached = hygiene.budgetReached();
            Map<String, Rule> rulesById = new HashMap<>();
            for (Section s : snapshot.sections()) for (Rule r : s.rules()) rulesById.put(r.id(), r);
            hygiene.rules().forEach((ruleId, assessment) -> {
                String coveringId = assessment.coveringRuleId();
                if (coveringId == null) return;
                boolean inlineCover = assessment.findings().stream()
                        .anyMatch(f -> PolicyHygiene.INLINE_LAYER_COVER.equals(f.evidence()));
                Rule coveringRule = rulesById.get(coveringId);
                boolean conflictByDeny = "CONFLICT".equals(assessment.shadowStatus())
                        && coveringRule != null && DENY_ACTIONS.contains(coveringRule.action());
                if (conflictByDeny || inlineCover) {
                    hygieneCovers.put(ruleId, new HygieneCover(conflictByDeny, inlineCover, coveringId));
                }
            });
        }
        long hygieneMillis = (System.nanoTime() - hStart) / 1_000_000L;

        ZoneMatrixOrderedLayerLookup lookup = "CP".equals(vendor) && orderedLayers.size() > 1
                ? ZoneMatrixOrderedLayerLookup.build(snapshot, orderedLayers, memberBounds)
                : null;

        return new PreparedPolicy(
                snapshot,
                vendor,
                panoramaSourced,
                hasPanIntrazoneNonAllowOverride,
                orderedLayers.size(),
                allOrderedEndKnown,
                everyLayerAccepts,
                Map.copyOf(inlineCatchAll),
                Map.copyOf(inlinePresent),
                List.copyOf(scopedRules),
                Collections.unmodifiableMap(ruleBounds),
                List.copyOf(natRules),
                Map.copyOf(hygieneCovers),
                hygieneBudgetReached,
                hygieneMillis,
                lookup,
                ASA.equals(vendor) && hasAsaOutAccessGroup(snapshot));
    }

    /** The sections of the inline layer under one rule. */
    public static List<Section> inlineSections(PolicySnapshot snapshot, String parentRuleId) {
        return snapshot.sections().stream().filter(s -> parentRuleId.equals(s.parentRuleId())).toList();
    }

    /** The sections of each ordered layer by its number, as {@link PolicyNormalization.CpLayers} numbers them. */
    static Map<Integer, List<Section>> cpOrderedSections(PolicySnapshot snapshot) {
        var order = new PolicyNormalization.CpLayers();
        Map<Integer, List<Section>> out = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)
                    || !"CP access layer".equals(section.source()) || section.rules().isEmpty()) continue;
            try {
                int layer = order.advance(section, new PolicyNormalization.Budget(Integer.MAX_VALUE));
                if (section.parentRuleId() == null) out.computeIfAbsent(layer, k -> new ArrayList<>()).add(section);
            } catch (PolicyNormalization.Unknown unproven) {
                return out;
            }
        }
        return out;
    }

    /** Vendor code of a stored Cisco ASA policy (contract Amendment 2026-11-30, delivery step AFD-1). */
    public static final String ASA = "ASA";
    /** Section source of an ASA {@code access-group} rulebase: the only ASA sections the zone matrix evaluates (A.4, 5.2). */
    public static final String ASA_ACCESS_GROUP_SOURCE = "ASA access-group";

    /**
     * A.4 5.2: the evaluated ASA rulebase is the {@code access-group} sections. The NAT, implicit and not-evaluated
     * sections are not analysed; each of their rules is counted as outside the security rulebase.
     */
    private static void classifyAsaSections(PolicySnapshot snapshot, List<ScopedRule> out) {
        for (Section section : snapshot.sections()) {
            boolean evaluated = ASA_ACCESS_GROUP_SOURCE.equals(section.source())
                    && !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section);
            for (Rule r : section.rules()) {
                out.add(new ScopedRule(section, r, !evaluated, false, false, -1, List.of()));
            }
        }
    }

    /** Vendor code of a stored FortiGate policy (contract Amendment 2026-11-30, delivery step AFD-2). */
    public static final String FGT = "FGT";
    /** Section source of the FortiGate firewall policy table of one VDOM: the only FortiGate section the zone matrix evaluates (A.4, 5.2). */
    public static final String FGT_POLICY_SOURCE = "FGT firewall policy";

    /**
     * A.4 5.2: the evaluated FortiGate rulebase is the firewall policy section of the VDOM in printed order. The VIP
     * (NAT), implicit and not-evaluated sections are not analysed; each of their rules is counted as outside the
     * security rulebase. Placement by interface, zone, SD-WAN zone or VDOM name is never read (Q1).
     */
    private static void classifyFgtSections(PolicySnapshot snapshot, List<ScopedRule> out) {
        for (Section section : snapshot.sections()) {
            boolean evaluated = FGT_POLICY_SOURCE.equals(section.source())
                    && !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section);
            for (Rule r : section.rules()) {
                out.add(new ScopedRule(section, r, !evaluated, false, false, -1, List.of()));
            }
        }
    }

    /** True when the device binds any ACL with {@code access-group ... out} (the section name is {@code <nameif> out}). */
    private static boolean hasAsaOutAccessGroup(PolicySnapshot snapshot) {
        for (Section s : snapshot.sections()) {
            if (ASA_ACCESS_GROUP_SOURCE.equals(s.source()) && s.name() != null && s.name().endsWith(" out")) return true;
        }
        return false;
    }

    private static boolean hasPanNonAllowIntrazoneOverride(PolicySnapshot snapshot) {
        for (Section s : snapshot.sections()) {
            if (!PAN_LOCAL_DEFAULT.equals(s.name())) continue;
            for (Rule r : s.rules()) {
                if (Boolean.FALSE.equals(r.enabled()) || r.enabled() == null) continue;
                if (List.of("intrazone").equals(r.extras().get("rule-type")) && DENY_ACTIONS.contains(r.action())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void classifyCheckPointSections(
            PolicySnapshot snapshot,
            List<ScopedRule> out,
            Set<Integer> orderedLayers,
            Map<Integer, List<Rule>> orderedLayerRules,
            Map<String, List<Rule>> inlineLayerRulesByParent,
            Map<String, Boolean> inlineLayerBroken) {
        record LayerFrame(int layer, String parentRuleId, List<String> path, boolean unproven) {}
        CpLayers cpLayers = new CpLayers();
        Set<Integer> layersSeen = new HashSet<>();
        Set<String> sectionIds = new HashSet<>();
        Set<String> ruleIds = new HashSet<>();
        Deque<LayerFrame> open = new ArrayDeque<>();
        Section previousAccess = null;
        boolean broken = false;

        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) {
                for (Rule r : section.rules()) {
                    out.add(new ScopedRule(section, r, true, false, false, -1, List.of()));
                }
                continue;
            }
            if (!"CP access layer".equals(section.source())) {
                broken = true;
                for (Rule r : section.rules()) {
                    out.add(new ScopedRule(section, r, false, false, true, -1, List.of()));
                }
                continue;
            }
            if (section.rules().isEmpty()) continue;

            int layer = -1;
            boolean sectionUnproven = broken;
            List<String> parentPath = List.of();
            int rootOrderedLayer = -1;

            if (!sectionUnproven) {
                try {
                    layer = cpLayers.advance(section, new Budget(Integer.MAX_VALUE));
                } catch (Unknown u) {
                    sectionUnproven = true;
                    broken = true;
                    open.clear();
                }
            }
            if (!sectionUnproven) {
                LayerFrame existing = null;
                for (LayerFrame candidate : open) {
                    if (candidate.layer == layer) { existing = candidate; break; }
                }
                if (existing != null) {
                    while (open.peek() != existing) open.pop();
                    if (!sectionIds.add(section.id())) {
                        sectionUnproven = true;
                    } else {
                        sectionUnproven = existing.unproven;
                    }
                } else {
                    boolean entered = section.parentRuleId() != null && entersInline(previousAccess, section.parentRuleId());
                    boolean seen = !layersSeen.add(layer);
                    boolean dupSection = !sectionIds.add(section.id());
                    if (seen || dupSection || (section.parentRuleId() != null && !entered)) {
                        sectionUnproven = true;
                        if (section.parentRuleId() != null) inlineLayerBroken.put(section.parentRuleId(), true);
                        open.clear();
                        broken = true;
                    } else {
                        if (!entered) {
                            open.clear();
                            LayerFrame frame = new LayerFrame(layer, null, List.of(), false);
                            open.push(frame);
                            orderedLayers.add(layer);
                        } else {
                            LayerFrame parentFrame = open.peek();
                            List<String> nextPath = new ArrayList<>(parentFrame == null ? List.of() : parentFrame.path);
                            nextPath.add(section.parentRuleId());
                            LayerFrame frame = new LayerFrame(layer, section.parentRuleId(), List.copyOf(nextPath),
                                    parentFrame != null && parentFrame.unproven);
                            open.push(frame);
                        }
                    }
                }
                if (!open.isEmpty() && !sectionUnproven) {
                    parentPath = open.peek().path;
                    rootOrderedLayer = open.descendingIterator().next().layer;
                }
            }

            previousAccess = section;
            for (Rule r : section.rules()) {
                boolean dupRule = !ruleIds.add(r.id());
                boolean ruleUnproven = sectionUnproven || dupRule;
                if (ruleUnproven && section.parentRuleId() != null) {
                    inlineLayerBroken.put(section.parentRuleId(), true);
                }
                out.add(new ScopedRule(section, r, false, false, ruleUnproven, rootOrderedLayer, parentPath));
                if (!ruleUnproven) {
                    if (section.parentRuleId() == null && rootOrderedLayer >= 0) {
                        orderedLayerRules.computeIfAbsent(rootOrderedLayer, k -> new ArrayList<>()).add(r);
                    } else if (section.parentRuleId() != null) {
                        inlineLayerRulesByParent.computeIfAbsent(section.parentRuleId(), k -> new ArrayList<>()).add(r);
                    }
                }
            }
        }
    }

    private static boolean entersInline(Section previous, String parentRuleId) {
        if (previous == null || !"CP access layer".equals(previous.source()) || previous.rules().isEmpty()) return false;
        Rule last = previous.rules().get(previous.rules().size() - 1);
        return parentRuleId.equals(last.id()) && "Apply Layer".equals(last.action())
                && last.extras().getOrDefault("inline-layer", List.of()).size() == 1;
    }

    private static void classifyPaloAltoSections(PolicySnapshot snapshot, List<ScopedRule> out) {
        EvaluationScope<Object> scope = new EvaluationScope<>(snapshot.metadata(), Object::new);
        Set<String> sectionIds = new HashSet<>();
        Set<String> ruleIds = new HashSet<>();
        boolean broken = false;

        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) {
                boolean defaultSection = PAN_DEFAULT_SECTIONS.contains(section.name());
                for (Rule r : section.rules()) {
                    out.add(new ScopedRule(section, r, true, defaultSection, false, -1, List.of()));
                }
                continue;
            }
            if (section.rules().isEmpty()) continue;
            boolean sectionUnproven = broken;
            if (!sectionUnproven) {
                boolean localSection = PAN_LOCAL_RULES.equals(section.name()) && section.parentRuleId() == null;
                if (!localSection && scope.panPhase(section) < 0) {
                    sectionUnproven = true;
                    broken = true;
                } else if (localSection) {
                    if (!sectionIds.add(section.id())) {
                        sectionUnproven = true;
                        broken = true;
                    }
                } else {
                    scope.advance(section);
                    if (scope.unproven) {
                        sectionUnproven = true;
                        broken = true;
                    }
                }
            }
            for (Rule r : section.rules()) {
                boolean dupRule = !ruleIds.add(r.id());
                out.add(new ScopedRule(section, r, false, false, sectionUnproven || dupRule, -1, List.of()));
            }
        }
    }

    private static RuleUpperBound evaluatePanDefaultRule(PolicySnapshot snapshot, Rule rule) {
        List<String> targets = resolveTargets(snapshot, rule, false);
        if (Boolean.FALSE.equals(rule.enabled())) {
            return new RuleUpperBound("NOT_APPLICABLE", "disabled", null, null, null,
                    null, null, null, Set.of(), targets, Set.of());
        }
        if (rule.enabled() == null) {
            return new RuleUpperBound("NOT_EVALUABLE", null, null, null, "enabled state is unknown",
                    null, null, null, Set.of("DEFAULT_RULE"), targets, Set.of());
        }
        if (DENY_ACTIONS.contains(rule.action())) {
            return new RuleUpperBound("NOT_APPLICABLE", "deny", null, null, null,
                    null, null, null, Set.of(), targets, Set.of());
        }
        if ("allow".equals(rule.action())) {
            AddressBound anyAddr = new AddressBound(
                    List.of(new IpRange(0, IPV4_MAX_LONG)),
                    List.of(new IpRange(0, IPV4_MAX_LONG)),
                    List.of(),
                    List.of(),
                    true,
                    false,
                    false,
                    null);
            ServiceBound anySvc = new ServiceBound(
                    true,
                    true,
                    false,
                    false,
                    allPorts(),
                    allPorts(),
                    null);
            return new RuleUpperBound("EVALUATE", null, null, null, null,
                    anyAddr, anyAddr, anySvc, Set.of("DEFAULT_RULE"), targets, Set.of());
        }
        return new RuleUpperBound("NOT_EVALUABLE", null, null, null, "action semantics not modelled",
                null, null, null, Set.of("DEFAULT_RULE"), targets, Set.of());
    }

    private static RuleUpperBound computeUpperBound(PolicySnapshot snapshot, Rule rule, Instant now,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        Budget budget = new Budget(RULE_WORK_BUDGET);
        String vendor = snapshot.metadata().vendor();
        boolean cp = "CP".equals(vendor);
        try {
            Set<String> flags = new LinkedHashSet<>();
            InstallOnResolution installOn = cp ? resolveCpInstallOn(snapshot, rule, budget)
                    : new InstallOnResolution(resolveTargets(snapshot, rule, false), false, Set.of());
            if (installOn.unresolved()) flags.add("INSTALL_ON_UNRESOLVED");

            if (Boolean.FALSE.equals(rule.enabled())) {
                return new RuleUpperBound("NOT_APPLICABLE", "disabled", null, null, null,
                        null, null, null, Set.of(), installOn.targetDeviceIds(), installOn.rawRefs());
            }
            boolean asa = ASA.equals(vendor);
            boolean fgt = FGT.equals(vendor);
            if (rule.enabled() == null) {
                // A.4 5.4: a FortiGate status that is absent without a cited default is "default setting unproven".
                String unknownEnabled = fgt && rule.extras().containsKey("fgt-missing-default")
                        ? FGT_DEFAULT_UNPROVEN : "enabled state is unknown";
                return new RuleUpperBound("NOT_EVALUABLE", null, null, null, unknownEnabled,
                        null, null, null, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
            }
            if (asa && rule.extras().containsKey("asa-unparsed") || fgt && rule.extras().containsKey("fgt-unparsed")) {
                // A rule the parser did not read can be an allow or a deny: never decided from its action.
                return new RuleUpperBound("NOT_EVALUABLE", null, null, null, "unresolved object",
                        null, null, null, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
            }
            if (DENY_ACTIONS.contains(rule.action())) {
                return new RuleUpperBound("NOT_APPLICABLE", "deny", null, null, null,
                        null, null, null, Set.of(), installOn.targetDeviceIds(), installOn.rawRefs());
            }
            if (fgt && rule.extras().containsKey("fgt-missing-default")) {
                // A.4 5.4, AF-12: a setting absent without a cited default is never filled in.
                return new RuleUpperBound("NOT_EVALUABLE", null, null, null, FGT_DEFAULT_UNPROVEN,
                        null, null, null, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
            }

            // Schedule / time check (§5.3, §5.4, ZM-24): ended one-time schedule -> NOT_APPLICABLE "schedule ended <date>".
            ScheduleCheck sched = checkSchedule(snapshot, rule, vendor, now, budget);
            if (sched.endedDate() != null) {
                return new RuleUpperBound("NOT_APPLICABLE", "schedule_ended",
                        "schedule ended " + sched.endedDate(), null, null,
                        null, null, null, Set.of(), installOn.targetDeviceIds(), installOn.rawRefs());
            }
            if (sched.timeConstraintPresent()) {
                flags.add("TIME_IGNORED");
            }

            // Action classification (§5.2, ZM-17).
            String kind;
            if (cp && "Apply Layer".equals(rule.action())) {
                kind = "APPLY_LAYER";
            } else if (cp && ASK_INFORM_ACTIONS.contains(rule.action())) {
                kind = "ASK_INFORM";
            } else if (ALLOW_ACTIONS.contains(rule.action()) || asa && "permit".equals(rule.action())
                    || fgt && "accept".equals(rule.action())) {
                kind = "EVALUATE";
            } else {
                return new RuleUpperBound("NOT_EVALUABLE", null, null, null, "action semantics not modelled",
                        null, null, null, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
            }

            // Narrowing extras (§5.3, §5.4).
            String unknownExtra = inspectExtrasAndFlags(snapshot, rule, vendor, flags, budget);
            if (unknownExtra != null) {
                return new RuleUpperBound("NOT_EVALUABLE", null, null, null, unknownExtra,
                        null, null, null, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
            }

            // A port-forward VIP matches only its external port, which the policy's own service cell does not say: the
            // service evaluated is wider than the match, a dropped condition (A.4 5.3; Q11 keeps the VIP match UNKNOWN).
            if (fgt && referencesPortForwardVip(snapshot.objects(), rule.destination().refs(), 0)) flags.add("CONDITION_IGNORED");

            AddressBound source = resolveAddressCell(snapshot, rule.source(), cp, budget, memberBounds);
            AddressBound destination = resolveAddressCell(snapshot, rule.destination(), false, budget, memberBounds);
            ServiceBound service = resolveServiceAndApplication(snapshot, rule.service(), rule.application(), vendor, budget);

            return new RuleUpperBound(kind, null, null, null, null,
                    source, destination, service, Set.copyOf(flags), installOn.targetDeviceIds(), installOn.rawRefs());
        } catch (Unknown exhausted) {
            if ("analysis budget".equals(exhausted.getMessage())) {
                return new RuleUpperBound("UNKNOWN", null, null, "analysis budget", null,
                        null, null, null, Set.of(), resolveTargets(snapshot, rule, false), Set.of());
            }
            return new RuleUpperBound("NOT_EVALUABLE", null, null, null, mapReason(exhausted.getMessage()),
                    null, null, null, Set.of(), resolveTargets(snapshot, rule, false), Set.of());
        }
    }

    private record InstallOnResolution(List<String> targetDeviceIds, boolean unresolved, Set<String> rawRefs) {}

    private static InstallOnResolution resolveCpInstallOn(PolicySnapshot snapshot, Rule rule, Budget budget) {
        List<String> allTargets = snapshot.metadata().targets().stream().map(Target::deviceId).distinct().toList();
        List<String> refs = rule.extras().getOrDefault("install-on", List.of());
        if (refs.isEmpty()) {
            return new InstallOnResolution(allTargets, !allTargets.isEmpty(), Set.of());
        }
        Set<String> enrolledIds = new LinkedHashSet<>(allTargets);
        List<String> narrowed = new ArrayList<>();
        boolean universal = false;
        boolean unresolved = false;
        for (String id : refs) {
            budget.spend();
            PolicyObject obj = snapshot.objects().get(id);
            if (obj != null && ("any".equals(obj.type()) && "RESOLVED".equals(obj.status())
                    || HopPolicyEvaluator.policyTargets(obj))) {
                universal = true;
            } else if (enrolledIds.contains(id)) {
                if (!narrowed.contains(id)) narrowed.add(id);
            } else {
                unresolved = true;
            }
        }
        if (universal) {
            return new InstallOnResolution(allTargets, false, Set.copyOf(refs));
        }
        if (!unresolved && !narrowed.isEmpty()) {
            return new InstallOnResolution(List.copyOf(narrowed), false, Set.copyOf(refs));
        }
        return new InstallOnResolution(allTargets, true, Set.copyOf(refs));
    }

    private static List<String> resolveTargets(PolicySnapshot snapshot, Rule rule, boolean ignored) {
        return snapshot.metadata().targets().stream().map(Target::deviceId).distinct().toList();
    }

    private record ScheduleCheck(boolean timeConstraintPresent, String endedDate) {}

    private static ScheduleCheck checkSchedule(PolicySnapshot snapshot, Rule rule, String vendor, Instant now, Budget budget) {
        // Check Point, ASA and FortiGate carry the constraint under "time"; Palo Alto under "schedule" (Amendment 2026-11-30, 5.3).
        // The FortiGate mapper writes "time" only for a schedule other than "always" (an absent one is a missing default).
        String key = "CP".equals(vendor) || ASA.equals(vendor) || FGT.equals(vendor) ? "time" : "schedule";
        List<String> refs = rule.extras().getOrDefault(key, List.of());
        if (refs.isEmpty()) return new ScheduleCheck(false, null);
        // An ASA ACE names a time-range; the range is not collected, so it is a dropped constraint, never an ended one.
        // The same holds for a FortiGate schedule name: its recurrence and end are not collected.
        if (ASA.equals(vendor) || FGT.equals(vendor)) return new ScheduleCheck(true, null);

        boolean anyNonAny = false;
        boolean allEndedOneTime = true;
        LocalDate latestEndDate = null;

        for (String refId : refs) {
            budget.spend();
            if ("any".equals(refId)) {
                allEndedOneTime = false;
                continue;
            }
            PolicyObject obj = snapshot.objects().get(refId);
            if (obj != null && "RESOLVED".equals(obj.status()) && "any".equals(obj.type())) {
                allEndedOneTime = false;
                continue;
            }
            anyNonAny = true;
            // The same proof as lookup, Trace and Hygiene (PolicySchedule.status), whatever the schedule kind: a Check Point
            // one-time object with hours-ranges is stored as "recurring" with bounds and is ended just the same. A group, an
            // unresolved object, a recurring schedule without an end and a start after the end are never ended.
            if (obj == null || !"RESOLVED".equals(obj.status()) || "time-group".equals(obj.type()) || obj.schedule() == null) {
                allEndedOneTime = false;
                continue;
            }
            // A zone claimed as known but blank or UNKNOWN is no zone: it is read as unknown (nominal UTC offset, 26 h margin),
            // never as UTC with a zero margin (PolicySchedule itself fails closed on it).
            PolicySchedule sched = obj.schedule();
            boolean zoneKnown = sched.timezoneKnown() && !(sched.timezone() == null || sched.timezone().isBlank()
                    || PolicySchedule.UNKNOWN_ZONE.equals(sched.timezone()));
            if (sched.timezoneKnown() && !zoneKnown) {
                sched = new PolicySchedule(sched.kind(), sched.start(), sched.end(), sched.windows(), PolicySchedule.UNKNOWN_ZONE, false);
            }
            Instant endInstant = sched.endInstant();
            if (endInstant == null || !"expired".equals(sched.status(now))) {
                allEndedOneTime = false;
                continue;
            }
            LocalDate endDate;
            try {
                endDate = endInstant.atZone(zoneKnown ? ZoneId.of(sched.timezone()) : ZoneOffset.UTC).toLocalDate();
            } catch (RuntimeException unreadableZone) {
                allEndedOneTime = false;
                continue;
            }
            if (latestEndDate == null || endDate.isAfter(latestEndDate)) latestEndDate = endDate;
        }
        if (anyNonAny && allEndedOneTime && latestEndDate != null) {
            return new ScheduleCheck(true, latestEndDate.format(DateTimeFormatter.ISO_LOCAL_DATE));
        }
        return new ScheduleCheck(anyNonAny, null);
    }

    private static String inspectExtrasAndFlags(
            PolicySnapshot snapshot, Rule rule, String vendor, Set<String> flags, Budget budget) {
        for (var entry : rule.extras().entrySet()) {
            budget.spend();
            String key = entry.getKey();
            List<String> values = entry.getValue();
            if (Set.of("from", "to", "install-on", "time", "schedule", "inline-layer",
                    "tag", "layer-name", "last-modified", "last-modifier", "log-setting", "time-uncollected").contains(key)
                    || key.startsWith("track-") || key.startsWith("profile-setting/")) {
                continue;
            }
            if (FGT.equals(vendor)) {
                switch (key) {
                    // Q7 (not decided): a FortiGate policy with users, groups or FSSO groups is never read as IDENTITY_IGNORED.
                    case "user" -> { if (!values.isEmpty()) return "depends on user identity"; continue; }
                    // Application and UTM criteria: what they narrow is not stated by the cited sources.
                    case "fgt-application" -> { if (!values.isEmpty()) return "application constraint"; continue; }
                    // match-vip-only narrows the match to packets a VIP changed: a dropped constraint (A0-FG-20).
                    case "fgt-match-vip-only" -> { if (!values.isEmpty()) flags.add("CONDITION_IGNORED"); continue; }
                    // Markers and facts that never change what an accept policy matches (cells decide the rest):
                    // policy-mode SNAT happens after the lookup (A0-FG-17, A0-FG-22), ISDB is a DYNAMIC cell (A0-FG-8).
                    // time-schedule is the resolved view of the "time" name: the time constraint is already a dropped
                    // constraint (TIME_IGNORED) through "time"; the resolved form adds no further criterion.
                    case "time-schedule" -> { continue; }
                    case "fgt-match-vip", "fgt-vip", "fgt-action", "fgt-internet-service", "fgt-internet-service-src",
                         "fgt-missing-default", "source-translation-type", "translated-source" -> { continue; }
                    default -> { }
                }
            }
            if (ASA.equals(vendor)) {
                if (Set.of("asa-direction", "asa-acl").contains(key)) continue;
                if (Set.of("user", "security-group").contains(key)) {
                    // A.4 5.3: user, user-group and security-group are dropped constraints.
                    if (!values.isEmpty()) flags.add("IDENTITY_IGNORED");
                    continue;
                }
            }
            if ("source-user".equals(key)) {
                if (!values.isEmpty() && !values.equals(List.of("any"))) flags.add("IDENTITY_IGNORED");
                continue;
            }
            if ("category".equals(key)) {
                if (!values.isEmpty() && !values.equals(List.of("any"))) flags.add("CONDITION_IGNORED");
                continue;
            }
            if (Set.of("vpn", "content").contains(key)) {
                for (String id : values) {
                    budget.spend();
                    PolicyObject o = snapshot.objects().get(id);
                    if (o == null || !"RESOLVED".equals(o.status()) || !"any".equals(o.type())) {
                        flags.add("CONDITION_IGNORED");
                    }
                }
                continue;
            }
            if ("rule-type".equals(key)) {
                // Palo Alto universal / intrazone / interzone only narrows placement by firewall zone (§5.2).
                if (Set.of(List.of("universal"), List.of("intrazone"), List.of("interzone")).contains(values)) continue;
                return "dynamic or unsupported object type";
            }
            if ("PAN".equals(vendor) && (PolicyNormalization.untargeted(snapshot, rule, key)
                    || PolicyNormalization.targetNarrows(snapshot, rule, key))) {
                continue;
            }
            return "dynamic or unsupported object type";
        }
        return null;
    }

    // ---- Address cell resolution (§5.3, §5.4, §5.7, ZM-15, ZM-19, ZM-27) ----------------------------------------------

    static AddressBound resolveAddressCell(
            PolicySnapshot snapshot, Cell cell, boolean allowAccessRole, Budget budget) {
        return resolveAddressCell(snapshot, cell, allowAccessRole, budget, Map.of());
    }

    /** As above; a negated cell takes no member bound. */
    static AddressBound resolveAddressCell(PolicySnapshot snapshot, Cell cell, boolean allowAccessRole, Budget budget,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        if (cell.negated()) {
            return resolveNegatedAddressCell(snapshot, cell, budget);
        }
        if (cell.refs().isEmpty()) {
            return new AddressBound(List.of(), List.of(), List.of(), List.of(), false, false, false, "unresolved object");
        }

        List<UlaRange> ulaRanges = new ArrayList<>();
        ZoneMatrixUlaRanges.collectUlaRanges(snapshot.objects(), cell.refs(), new HashSet<>(), ulaRanges, budget);

        List<IpRange> upper = new ArrayList<>();
        List<IpRange> lower = new ArrayList<>();
        List<IpRange> explicit = new ArrayList<>();
        boolean hasIpv6 = false;
        boolean accessRole = false;
        boolean dynamicAddr = false;
        boolean membersOnly = false;
        String hardProblem = null;

        boolean asaPolicy = snapshot.metadata() != null && ASA.equals(snapshot.metadata().vendor());
        FgtContext fgt = FgtContext.of(snapshot);
        for (String id : cell.refs()) {
            budget.spend();
            AddressPart part = asaPolicy && isAsaAny6(snapshot, id)
                    // A.4 5.7 step 2: any6 is IPv6 only, so it adds no IPv4 range and only raises the IPv6 flag.
                    ? new AddressPart(List.of(), List.of(), List.of(), true, false, false, null)
                    : resolveAddressObject(snapshot.objects(), id, allowAccessRole, new HashSet<>(), budget, fgt, memberBounds);
            if (part.problem != null) {
                if (hardProblem == null) hardProblem = part.problem;
                continue;
            }
            upper.addAll(part.upper);
            lower.addAll(part.lower);
            explicit.addAll(part.explicit);
            hasIpv6 |= part.hasIpv6;
            accessRole |= part.accessRole;
            dynamicAddr |= part.dynamicAddress;
            membersOnly |= part.membersOnly;
        }

        if (hardProblem != null) {
            return new AddressBound(List.of(), List.of(), mergeIpRanges(explicit, budget), List.copyOf(ulaRanges),
                    false, false, false, hardProblem);
        }

        String candidateReason = accessRole ? "depends on user identity"
                : dynamicAddr ? "dynamic or unsupported object type"
                : membersOnly ? PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE
                : null;
        return new AddressBound(
                mergeIpRanges(upper, budget),
                mergeIpRanges(lower, budget),
                mergeIpRanges(explicit, budget),
                List.copyOf(ulaRanges),
                hasIpv6,
                accessRole,
                dynamicAddr || membersOnly,
                candidateReason);
    }

    /**
     * Delivery step 7c ({@code docs/design/ZONE_MATRIX_CONTRACT.md} §§5.3, 5.4, 5.7 step 2, §10.1 item 7;
     * {@code PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_13.md} {@code A0-N1}, {@code A0-N2}): evaluates a negated
     * source or destination cell by exact IPv4 complement when every referenced member resolves to a pure static IPv4
     * address or group, while setting {@code hasIpv6 = true} because negating IPv4 objects still matches all IPv6
     * packets on an unsegmented rule. Everything else fails closed to {@code "negated selector"}.
     */
    /** The object the ASA mapper makes of the keyword {@code any6} (AsaPolicyMapper: one literal address, UNSUPPORTED). */
    private static boolean isAsaAny6(PolicySnapshot snapshot, String id) {
        if (!id.equals(PolicySnapshot.ref(snapshot.metadata().id(), "literal", "any6"))) return false;
        PolicyObject o = snapshot.objects().get(id);
        return o != null && "address".equals(o.type()) && "any6".equals(o.name()) && o.values().isEmpty();
    }

    private static AddressBound resolveNegatedAddressCell(PolicySnapshot snapshot, Cell cell, Budget budget) {
        if (cell.refs().isEmpty()) {
            return negatedSelectorFailure();
        }
        List<IpRange> upper = new ArrayList<>();
        for (String id : cell.refs()) {
            budget.spend();
            AddressPart part = resolveAddressObject(snapshot.objects(), id, false, new HashSet<>(), budget);
            if (part.problem != null || part.accessRole || part.dynamicAddress || part.hasIpv6) {
                return negatedSelectorFailure();
            }
            upper.addAll(part.upper);
        }
        List<IpRange> mergedPositive = mergeIpRanges(upper, budget);
        if (mergedPositive.isEmpty()) {
            return negatedSelectorFailure();
        }
        List<IpRange> comp = complementMergedIpv4(mergedPositive, budget);
        if (comp.isEmpty()) {
            return negatedSelectorFailure();
        }
        return new AddressBound(comp, comp, List.of(), List.of(), true, false, false, null);
    }

    private static AddressBound negatedSelectorFailure() {
        return new AddressBound(List.of(), List.of(), List.of(), List.of(), false, false, false, "negated selector");
    }

    private record AddressPart(
            List<IpRange> upper,
            List<IpRange> lower,
            List<IpRange> explicit,
            boolean hasIpv6,
            boolean accessRole,
            boolean dynamicAddress,
            String problem,
            boolean membersOnly) {
        AddressPart(List<IpRange> upper, List<IpRange> lower, List<IpRange> explicit, boolean hasIpv6, boolean accessRole,
                boolean dynamicAddress, String problem) {
            this(upper, lower, explicit, hasIpv6, accessRole, dynamicAddress, problem, false);
        }
        static AddressPart fail(String problem) {
            return new AddressPart(List.of(), List.of(), List.of(), false, false, false, problem);
        }
    }

    private static AddressPart resolveAddressObject(
            Map<String, PolicyObject> objects,
            String id,
            boolean allowAccessRole,
            Set<String> path,
            Budget budget) {
        return resolveAddressObject(objects, id, allowAccessRole, path, budget, null, Map.of());
    }

    /**
     * What reading a stored FortiGate snapshot's address objects needs beyond the object itself (Amendment 2026-11-30,
     * A.4 5.6 and 5.7, Q11). {@code null} for every other vendor, so their resolution is unchanged byte for byte.
     *
     * @param snapshotId   the snapshot id the mapper used to build object ids
     * @param interfaceCidrs the {@code ip-netmask} values of the VDOM's interfaces, for the interface-subnet reading
     */
    private record FgtContext(String snapshotId, Set<String> interfaceCidrs) {
        static FgtContext of(PolicySnapshot snapshot) {
            if (snapshot.metadata() == null || !FGT.equals(snapshot.metadata().vendor())) return null;
            String snapshotId = snapshot.metadata().id();
            Set<String> cidrs = new HashSet<>();
            PolicyObject interfaces = snapshot.objects().get(ref(snapshotId, "fgt-interfaces", "interfaces"));
            if (interfaces != null) {
                for (String v : interfaces.values()) if (v.startsWith("ip-netmask: ")) cidrs.add(v);
            }
            return new FgtContext(snapshotId, Set.copyOf(cidrs));
        }

        /** An IPv6 address object or group of the FortiGate mapper (A0-FG-16: kept UNSUPPORTED in the IPv4 engine). */
        boolean isIpv6Object(PolicyObject o) {
            return "UNSUPPORTED".equals(o.status())
                    && o.id().equals(ref(snapshotId, "address6", o.name()))
                    && ("address".equals(o.type()) && o.values().isEmpty() || "address-group".equals(o.type()));
        }
    }

    private static final String FGT_VIP_MAPPED = "vip-mapped: ";
    private static final String FGT_VIP_EXTPORT = "vip-extport: ";

    private static boolean referencesPortForwardVip(Map<String, PolicyObject> objects, List<String> refs, int depth) {
        if (depth > 8) return true; // too deep to prove there is none: the dropped condition is assumed
        for (String id : refs) {
            PolicyObject o = objects.get(id);
            if (o == null) continue;
            if (o.values().stream().anyMatch(v -> v.startsWith(FGT_VIP_EXTPORT))) return true;
            if (!o.members().isEmpty() && referencesPortForwardVip(objects, o.members(), depth + 1)) return true;
        }
        return false;
    }

    private static boolean isFgtVipValue(String v) {
        return v.startsWith(FGT_VIP_MAPPED) || v.startsWith(FGT_VIP_EXTPORT) || v.startsWith("vip-mappedport: ");
    }

    private static AddressPart resolveAddressObject(
            Map<String, PolicyObject> objects,
            String id,
            boolean allowAccessRole,
            Set<String> path,
            Budget budget,
            FgtContext fgt,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        budget.spend();
        PolicyObject o = objects.get(id);
        if (o == null) return AddressPart.fail("unresolved object");
        if ("CYCLE".equals(o.status()) || "LIMIT".equals(o.status()) || !path.add(id) || path.size() > 32) {
            return AddressPart.fail("group cycle or depth limit");
        }
        try {
            if ("UNRESOLVED".equals(o.status()) || "UNKNOWN".equals(o.status())) {
                return AddressPart.fail("unresolved object");
            }
            if (fgt != null && fgt.isIpv6Object(o)) {
                // A.4 5.7 step 2: FortiGate IPv4 and IPv6 are separate cells. An IPv6 name adds no IPv4 range and only
                // raises the IPv6 flag, so the IPv4 part keeps its verdict while the rule is never COMPLIANT (AF-14).
                for (String member : o.members()) {
                    AddressPart child = resolveAddressObject(objects, member, allowAccessRole, path, budget, fgt, memberBounds);
                    if (child.problem != null) return child;
                }
                return new AddressPart(List.of(), List.of(), List.of(), true, false, false, null);
            }
            if (allowAccessRole && "access-role".equals(o.type()) && "DYNAMIC".equals(o.status())) {
                List<IpRange> roleNets = resolveAccessRoleNetworks(objects, o, budget);
                return new AddressPart(
                        List.of(new IpRange(0, IPV4_MAX_LONG)),
                        roleNets,
                        roleNets,
                        true,
                        true,
                        false,
                        null);
            }
            if (isDynamicAddressObject(o)) {
                return new AddressPart(
                        List.of(new IpRange(0, IPV4_MAX_LONG)),
                        List.of(),
                        List.of(),
                        true,
                        false,
                        true,
                        null);
            }
            if (!"RESOLVED".equals(o.status())) {
                return AddressPart.fail("dynamic or unsupported object type");
            }
            var read = memberBounds.get(id);
            if (read != null && PolicyNormalization.Resolver.gatewayAddressListNotComplete(o)) {
                // Amendment G1 second source: an upper bound only (no lower range, so nothing is proven by it), any IPv6.
                List<IpRange> upper = new ArrayList<>();
                for (String address : read.addresses()) {
                    var parsed = Intervals.address(address);
                    if (parsed.isEmpty()) return AddressPart.fail(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE);
                    upper.add(new IpRange(parsed.get(), parsed.get()));
                }
                return new AddressPart(upper, List.of(), List.of(), true, false, false, null, true);
            }
            if (PolicyNormalization.Resolver.gatewayAddressListNotComplete(o)) {
                // Amendment 2026-12-09 (gateway object reason): the address list is not proven complete; the object is
                // not dynamic. Same sentence as the policy side; the outcome stays NOT_EVALUABLE.
                return AddressPart.fail(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE);
            }
            if ("any".equals(o.type())) {
                return new AddressPart(
                        List.of(new IpRange(0, IPV4_MAX_LONG)),
                        List.of(new IpRange(0, IPV4_MAX_LONG)),
                        List.of(),
                        true,
                        false,
                        false,
                        null);
            }
            if (Set.of("group", "address-group").contains(o.type())) {
                List<String> nonColorValues = stripCosmeticValues(o.values());
                if (!nonColorValues.isEmpty()) {
                    // Palo Alto dynamic address group (match filter stored in values).
                    return new AddressPart(
                            List.of(new IpRange(0, IPV4_MAX_LONG)),
                            List.of(),
                            List.of(),
                            true,
                            false,
                            true,
                            null);
                }
                if (o.members().isEmpty()) {
                    return AddressPart.fail("empty or dynamic group");
                }
                List<IpRange> upper = new ArrayList<>(), lower = new ArrayList<>(), explicit = new ArrayList<>();
                boolean ipv6 = false, role = false, dyn = false, members = false;
                String groupProblem = null;
                for (String member : o.members()) {
                    AddressPart child = resolveAddressObject(objects, member, allowAccessRole, path, budget, fgt, memberBounds);
                    if (child.problem != null) {
                        if (groupProblem == null) groupProblem = child.problem;
                    } else {
                        upper.addAll(child.upper);
                        lower.addAll(child.lower);
                        explicit.addAll(child.explicit);
                        ipv6 |= child.hasIpv6;
                        role |= child.accessRole;
                        dyn |= child.dynamicAddress;
                        members |= child.membersOnly;
                    }
                }
                if (groupProblem != null) return AddressPart.fail(groupProblem);
                return new AddressPart(upper, lower, explicit, ipv6, role, dyn, null, members);
            }
            if (Set.of("address", "host", "network", "address-range").contains(o.type())) {
                if (hasFqdnValue(o)) {
                    return new AddressPart(
                            List.of(new IpRange(0, IPV4_MAX_LONG)),
                            List.of(),
                            List.of(),
                            true,
                            false,
                            true,
                            null);
                }
                // §5.7 step 2, ZM-19, §10.1 item 7: per-family resolution. The IPv4 values are resolved and kept; the
                // IPv6 values are not evaluated and only raise hasIpv6, so a mixed object keeps its IPv4 verdict while
                // the rule can never read as COMPLIANT. An IPv6-only object has no IPv4 range and only the flag. An
                // IPv4 value that cannot be resolved is a real failure and keeps its own reason.
                // FortiGate VIP (A.4 5.6): the object reads as its external address, the "original" view; the mapped
                // address is the other view, carried by the NAT bound built from the VIP section (ZoneMatrixNatBounds).
                boolean vip = fgt != null && o.values().stream().anyMatch(v -> v.startsWith(FGT_VIP_MAPPED));
                PolicyObject subject = vip ? withoutVipValues(o) : o;
                boolean ipv6 = hasIpv6Value(subject);
                PolicyObject cleaned = ipv6 ? ipv4OnlyObject(subject) : stripCosmeticObject(subject);
                if (ipv6 && cleaned.values().isEmpty()) {
                    return new AddressPart(List.of(), List.of(), List.of(), true, false, false, null);
                }
                Resolver plain = new Resolver(Map.of(o.id(), cleaned), budget);
                Selector sel = plain.address(cleaned);
                List<IpRange> ranges = toIpRanges(sel.ranges().getOrDefault("ipv4", List.of()));
                // Q11: a FortiGate interface-subnet resolution is not proven. An address that equals an interface
                // address/prefix is read as one: it may support a VIOLATION through its range, never a COMPLIANT.
                if (!vip && fgt != null && o.values().size() == 1 && fgt.interfaceCidrs().contains(o.values().get(0))) {
                    return new AddressPart(List.of(new IpRange(0, IPV4_MAX_LONG)), ranges, ranges, ipv6, false, true, null);
                }
                return new AddressPart(ranges, ranges, ranges, ipv6, false, false, null);
            }
            return AddressPart.fail("dynamic or unsupported object type");
        } catch (Unknown u) {
            if ("analysis budget".equals(u.getMessage())) throw u;
            return AddressPart.fail(mapReason(u.getMessage()));
        } finally {
            path.remove(id);
        }
    }

    private static List<IpRange> resolveAccessRoleNetworks(
            Map<String, PolicyObject> objects, PolicyObject roleObj, Budget budget) {
        if (!roleObj.members().isEmpty() || roleObj.values().isEmpty()) return List.of();
        List<IpRange> ranges = new ArrayList<>();
        for (String value : roleObj.values()) {
            budget.spend();
            if (!value.startsWith("networks: ")) return List.of();
            String target = value.substring("networks: ".length()).trim();
            if ("any".equals(target)) {
                ranges.add(new IpRange(0, IPV4_MAX_LONG));
                continue;
            }
            AddressPart net = resolveAddressObject(objects, target, false, new HashSet<>(), budget);
            if (net.problem != null || net.dynamicAddress || net.accessRole) return List.of();
            ranges.addAll(net.lower);
        }
        return mergeIpRanges(ranges, budget);
    }

    private static boolean isDynamicAddressObject(PolicyObject o) {
        if ("DYNAMIC".equals(o.status())) {
            return Set.of("dynamic-object", "updatable-object", "dns-domain", "security-zone",
                    "address-group", "external-list", "region").contains(o.type());
        }
        return Set.of("dynamic-object", "updatable-object", "dns-domain", "security-zone", "external-list").contains(o.type());
    }

    private static boolean hasFqdnValue(PolicyObject o) {
        for (String v : o.values()) {
            if (v.startsWith("fqdn: ")) return true;
        }
        return false;
    }

    private static boolean hasIpv6Value(PolicyObject o) {
        if (o == null) return false;
        for (String v : o.values()) {
            if (isIpv6Value(v)) return true;
        }
        return false;
    }

    /** One stored object value that names an IPv6 part (cosmetic {@code color:} values are never IPv6). */
    private static boolean isIpv6Value(String v) {
        if (v.startsWith("color: ")) return false;
        if (v.startsWith("ipv6-address: ") || v.startsWith("subnet6: ") || v.startsWith("mask-length6: ")
                || v.startsWith("ipv6-address-first: ") || v.startsWith("ipv6-address-last: ")) {
            return true;
        }
        int split = v.indexOf(": ");
        String key = split < 0 ? "literal" : v.substring(0, split);
        String val = split < 0 ? v : v.substring(split + 2);
        return Set.of("ip-netmask", "ip-range", "literal", "ip-address-first", "ip-address-last").contains(key)
                && val.indexOf(':') >= 0;
    }

    /** A FortiGate VIP object without its mapped-address and port-forward values (kept for the NAT bound, not for the address). */
    private static PolicyObject withoutVipValues(PolicyObject o) {
        List<String> kept = new ArrayList<>(o.values().size());
        for (String v : o.values()) if (!isFgtVipValue(v)) kept.add(v);
        return new PolicyObject(o.id(), o.name(), o.type(), o.members(), kept, o.status(), o.schedule());
    }

    /** The object without its cosmetic and IPv6 values: the part per-family resolution evaluates as IPv4. */
    private static PolicyObject ipv4OnlyObject(PolicyObject o) {
        List<String> kept = new ArrayList<>(o.values().size());
        for (String v : stripCosmeticValues(o.values())) {
            if (!isIpv6Value(v)) kept.add(v);
        }
        return new PolicyObject(o.id(), o.name(), o.type(), o.members(), kept, o.status(), o.schedule());
    }

    // ---- Service & application resolution (§4.2, §4.3, §5.4, ZM-5) ----------------------------------------------------

    static ServiceBound resolveServiceAndApplication(
            PolicySnapshot snapshot, Cell serviceCell, Cell appCell, String vendor, Budget budget) {
        if (serviceCell.negated() || appCell.negated()) {
            return new ServiceBound(false, false, false, false, Map.of(), Map.of(), "negated selector");
        }
        if (serviceCell.refs().isEmpty()) {
            return new ServiceBound(false, false, false, false, Map.of(), Map.of(), "unresolved object");
        }

        // Palo Alto built-in application-default service: the rule's application names decide it by identity (§4.3).
        if ("PAN".equals(vendor) && isPanApplicationDefault(snapshot, serviceCell)) {
            budget.spend();
            ZoneMatrixPanApplications.Names apps = ZoneMatrixPanApplications.resolve(snapshot, appCell, budget);
            return new ServiceBound(false, false, true, false, Map.of(), Map.of(), null,
                    apps.names(), apps.known(), apps.problem());
        }

        // Check Point application column (§4.3): application-site / application-group narrows rule match;
        // upper-bound port set equals the service column.
        boolean cpAppInAppColumn = false;
        if ("CP".equals(vendor) && !appCell.refs().isEmpty()) {
            String appCheck = inspectCpApplicationColumn(snapshot.objects(), appCell.refs(), new HashSet<>(), budget);
            if ("CP_APP".equals(appCheck)) {
                cpAppInAppColumn = true;
            } else if (appCheck != null) {
                return new ServiceBound(false, false, false, false, Map.of(), Map.of(), appCheck);
            }
        }

        boolean upperAny = false;
        boolean lowerAny = false;
        boolean cpAppInServiceColumn = false;
        Map<String, List<PortRange>> upperMap = new TreeMap<>();
        Map<String, List<PortRange>> lowerMap = new TreeMap<>();

        for (String id : serviceCell.refs()) {
            budget.spend();
            ServicePart part = resolveServiceObject(snapshot.objects(), id, "CP".equals(vendor), new HashSet<>(), budget);
            if (part.problem != null) {
                // A FortiGate service name with no stored definition is a predefined service this product does not read
                // (A0-FG-27): the fixed reason is "unsupported service constraint", not a guess at its ports.
                String problem = FGT.equals(vendor) && "unresolved object".equals(part.problem)
                        ? "unsupported service constraint" : part.problem;
                return new ServiceBound(false, false, false, false, Map.of(), Map.of(), problem);
            }
            upperAny |= part.upperAny;
            lowerAny |= part.lowerAny;
            cpAppInServiceColumn |= part.cpApp;
            mergePortMaps(upperMap, part.upperPorts);
            mergePortMaps(lowerMap, part.lowerPorts);
        }

        boolean cpApp = cpAppInAppColumn || cpAppInServiceColumn;
        Map<String, List<PortRange>> normUpper = upperAny ? allPorts() : normalizePortMap(upperMap, budget);
        Map<String, List<PortRange>> normLower = cpAppInAppColumn
                ? Map.of()
                : (lowerAny ? allPorts() : normalizePortMap(lowerMap, budget));
        boolean effectiveLowerAny = !cpAppInAppColumn && lowerAny;

        return new ServiceBound(upperAny, effectiveLowerAny, false, cpApp, normUpper, normLower, null);
    }

    private static String inspectCpApplicationColumn(
            Map<String, PolicyObject> objects, List<String> refs, Set<String> path, Budget budget) {
        boolean hasAppConstraint = false;
        for (String id : refs) {
            budget.spend();
            if (!path.add(id) || path.size() > 32) return "group cycle or depth limit";
            try {
                PolicyObject o = objects.get(id);
                if (o == null || "UNRESOLVED".equals(o.status()) || "UNKNOWN".equals(o.status())) return "unresolved object";
                if ("CYCLE".equals(o.status()) || "LIMIT".equals(o.status())) return "group cycle or depth limit";
                if ("any".equals(o.type()) && "RESOLVED".equals(o.status())) continue;
                if (isCpApplicationObject(o)) {
                    if ("application-group".equals(o.type()) && o.members().isEmpty() && "RESOLVED".equals(o.status())) {
                        return "empty or dynamic group";
                    }
                    hasAppConstraint = true;
                } else {
                    return "application constraint";
                }
            } finally {
                path.remove(id);
            }
        }
        return hasAppConstraint ? "CP_APP" : null;
    }

    private record ServicePart(
            boolean upperAny,
            boolean lowerAny,
            boolean cpApp,
            Map<String, List<PortRange>> upperPorts,
            Map<String, List<PortRange>> lowerPorts,
            String problem) {
        static ServicePart fail(String problem) {
            return new ServicePart(false, false, false, Map.of(), Map.of(), problem);
        }
    }

    private static ServicePart resolveServiceObject(
            Map<String, PolicyObject> objects, String id, boolean cp, Set<String> path, Budget budget) {
        budget.spend();
        PolicyObject o = objects.get(id);
        if (o == null) return ServicePart.fail("unresolved object");
        if ("CYCLE".equals(o.status()) || "LIMIT".equals(o.status()) || !path.add(id) || path.size() > 32) {
            return ServicePart.fail("group cycle or depth limit");
        }
        try {
            if ("UNRESOLVED".equals(o.status()) || "UNKNOWN".equals(o.status())) {
                return ServicePart.fail("unresolved object");
            }
            if (cp && isCpApplicationObject(o)) {
                if ("application-group".equals(o.type()) && o.members().isEmpty() && "RESOLVED".equals(o.status())) {
                    return ServicePart.fail("empty or dynamic group");
                }
                // §4.3: Check Point application-site / application-group in the service column has port upper bound = any.
                return new ServicePart(true, false, true, allPorts(), Map.of(), null);
            }
            if (!"RESOLVED".equals(o.status())) {
                return ServicePart.fail("unsupported service constraint");
            }
            if ("any".equals(o.type())) {
                return new ServicePart(true, true, false, allPorts(), allPorts(), null);
            }
            if ("service-group".equals(o.type()) || (cp && "group".equals(o.type()))) {
                List<String> nonColor = stripCosmeticValues(o.values());
                if (o.members().isEmpty() || !nonColor.isEmpty()) {
                    return ServicePart.fail("empty or dynamic group");
                }
                boolean uAny = false, lAny = false, cpApp = false;
                Map<String, List<PortRange>> uMap = new TreeMap<>(), lMap = new TreeMap<>();
                for (String member : o.members()) {
                    ServicePart child = resolveServiceObject(objects, member, cp, path, budget);
                    if (child.problem != null) return child;
                    uAny |= child.upperAny;
                    lAny |= child.lowerAny;
                    cpApp |= child.cpApp;
                    mergePortMaps(uMap, child.upperPorts);
                    mergePortMaps(lMap, child.lowerPorts);
                }
                return new ServicePart(uAny, lAny, cpApp, uMap, lMap, null);
            }
            if (cp && "service-icmp".equals(o.type())) {
                return resolveCpServiceIcmp(o, budget);
            }
            if (Set.of("service", "service-tcp", "service-udp").contains(o.type())) {
                PolicyObject cleaned = stripCosmeticObject(o);
                if (cp && "service".equals(o.type()) && hasIcmpProtocolValue(cleaned)) {
                    return resolveCpServiceIcmp(cleaned, budget);
                }
                Resolver plain = new Resolver(Map.of(o.id(), cleaned), budget, cp);
                Selector sel = plain.service(cleaned);
                Map<String, List<PortRange>> ports = new TreeMap<>();
                for (var entry : sel.ranges().entrySet()) {
                    if (!Set.of("tcp", "udp").contains(entry.getKey())) {
                        return ServicePart.fail("unsupported service constraint");
                    }
                    ports.put(entry.getKey(), toPortRanges(entry.getValue()));
                }
                return new ServicePart(false, false, false, ports, ports, null);
            }
            if (o.type().startsWith("service-")) {
                return ServicePart.fail("unsupported service constraint");
            }
            return ServicePart.fail("dynamic or unsupported object type");
        } catch (Unknown u) {
            if ("analysis budget".equals(u.getMessage())) throw u;
            return ServicePart.fail(mapServiceReason(u.getMessage()));
        } finally {
            path.remove(id);
        }
    }

    /**
     * Delivery step 7d ({@code docs/design/ZONE_MATRIX_CONTRACT.md} §§4.2, 5.4, 10.1 item 7;
     * {@code PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_13.md} {@code A0-I1}): resolves a Check Point
     * {@code service-icmp} object (native {@code service-icmp} or snapshot-mapped {@code service} carrying
     * {@code protocol: icmp}) iff both {@code icmp-type} and {@code icmp-code} are explicitly stored in {@code 0..255}
     * with no unmodelled fields, matching {@link PolicyNormalization.Resolver} hygiene model R1.
     */
    private static ServicePart resolveCpServiceIcmp(PolicyObject o, Budget budget) {
        PolicyObject cleaned = stripCosmeticObject(o);
        if (!cleaned.members().isEmpty()) {
            return ServicePart.fail("unsupported service constraint");
        }
        Map<String, String> fields = new LinkedHashMap<>();
        for (String value : cleaned.values()) {
            budget.spend();
            int split = value.indexOf(": ");
            String key = split < 0 ? "literal" : value.substring(0, split);
            String val = split < 0 ? value : value.substring(split + 2);
            if (!Set.of("protocol", "icmp-type", "icmp-code").contains(key)) {
                return ServicePart.fail("unsupported service constraint");
            }
            if (fields.put(key, val) != null) {
                return ServicePart.fail("unsupported service constraint");
            }
        }
        if (!"icmp".equals(fields.get("protocol"))) {
            return ServicePart.fail("unsupported service constraint");
        }
        String rawType = fields.get("icmp-type");
        String rawCode = fields.get("icmp-code");
        if (rawType == null || rawCode == null) {
            return ServicePart.fail("unsupported service constraint");
        }
        budget.spend();
        try {
            int type = Integer.parseInt(rawType.trim());
            int code = Integer.parseInt(rawCode.trim());
            if (type < 0 || type > 255 || code < 0 || code > 255) {
                return ServicePart.fail("unsupported service constraint");
            }
            int encoded = type * 256 + code;
            Map<String, List<PortRange>> ports = Map.of("icmp", List.of(new PortRange(encoded, encoded)));
            return new ServicePart(false, false, false, ports, ports, null);
        } catch (NumberFormatException invalid) {
            return ServicePart.fail("unsupported service constraint");
        }
    }

    private static boolean hasIcmpProtocolValue(PolicyObject o) {
        for (String v : o.values()) {
            if ("protocol: icmp".equals(v)) return true;
        }
        return false;
    }

    private static boolean isCpApplicationObject(PolicyObject o) {
        if (Set.of("application", "application-site", "application-group").contains(o.type())) return true;
        for (String v : o.values()) {
            if (v.startsWith("native-type: application-site")) return true;
        }
        return false;
    }

    private static boolean isPanApplicationDefault(PolicySnapshot snapshot, Cell serviceCell) {
        if (serviceCell.negated() || serviceCell.refs().size() != 1) return false;
        String id = serviceCell.refs().get(0);
        PolicyObject o = snapshot.objects().get(id);
        if (o == null || !"RESOLVED".equals(o.status()) || !"service".equals(o.type())
                || !o.values().isEmpty() || !o.members().isEmpty()) {
            return false;
        }
        String metaId = snapshot.metadata().id();
        return metaId != null && !metaId.isBlank() && id.equals(ref(metaId, "service", "application-default"));
    }

    // ---- Explicit universal catch-all check (§5.2, ZM-17) --------------------------------------------------------------

    private static boolean endsWithUniversalCatchAll(PolicySnapshot snapshot, List<Rule> rules, Rule inlineParent) {
        if (rules == null || rules.isEmpty()) return false;
        for (Rule r : rules) {
            if (!Boolean.TRUE.equals(r.enabled())) continue;
            if (!CATCH_ALL_TERMINAL_ACTIONS.contains(r.action())) continue;
            if (isUniversalCatchAllMatch(snapshot, r, inlineParent)) return true;
        }
        return false;
    }

    private static boolean isUniversalCatchAllMatch(PolicySnapshot snapshot, Rule r, Rule inlineParent) {
        if (r.source().negated() || r.destination().negated() || r.service().negated() || r.application().negated()) {
            return false;
        }
        if (!cellIsAny(snapshot.objects(), r.source()) || !cellIsAny(snapshot.objects(), r.destination())
                || !cellIsAny(snapshot.objects(), r.service())) {
            return false;
        }
        if (!r.application().refs().isEmpty() && !cellIsAny(snapshot.objects(), r.application())) {
            return false;
        }
        for (String key : List.of("time", "vpn", "content")) {
            for (String id : r.extras().getOrDefault(key, List.of())) {
                if ("any".equals(id)) continue;
                PolicyObject o = snapshot.objects().get(id);
                if (o == null || !"RESOLVED".equals(o.status()) || !"any".equals(o.type())) return false;
            }
        }
        List<String> installOn = r.extras().getOrDefault("install-on", List.of());
        if (installOn.isEmpty()) return false;
        boolean universalInstall = installOn.stream().anyMatch(id -> {
            PolicyObject o = snapshot.objects().get(id);
            return o != null && ("any".equals(o.type()) && "RESOLVED".equals(o.status())
                    || HopPolicyEvaluator.policyTargets(o));
        });
        if (!universalInstall) {
            if (inlineParent == null) return false;
            Set<String> parentInstall = Set.copyOf(inlineParent.extras().getOrDefault("install-on", List.of()));
            if (parentInstall.isEmpty() || !Set.copyOf(installOn).containsAll(parentInstall)) return false;
        }
        return true;
    }

    private static boolean cellIsAny(Map<String, PolicyObject> objects, Cell cell) {
        if (cell.negated() || cell.refs().isEmpty()) return false;
        for (String id : cell.refs()) {
            PolicyObject o = objects.get(id);
            if (o != null && "RESOLVED".equals(o.status()) && "any".equals(o.type())) return true;
        }
        return false;
    }

    // ---- NAT dual-view extraction moved to ZoneMatrixNatBounds (§5.6, ZM-14) --------------------------------------------

    // ---- Check Point multiple ordered-layers witness check (§5.5, ZM-16) -----------------------------------------------

    public static OtherLayersVerdict checkOtherOrderedLayers(
            PreparedPolicy prepared,
            int violatingLayer,
            List<String> targetDeviceIds,
            Set<String> rawInstallOnRefs,
            boolean installOnUnresolved,
            long witnessSrcIp,
            long witnessDstIp,
            String witnessService) {
        if (prepared.orderedLayerLookup() == null || violatingLayer < 0) {
            return OtherLayersVerdict.ALL_ALLOWED;
        }
        return prepared.orderedLayerLookup().check(
                violatingLayer, targetDeviceIds, rawInstallOnRefs, installOnUnresolved,
                witnessSrcIp, witnessDstIp, witnessService);
    }

    // ---- Interval & object helpers -------------------------------------------------------------------------------------

    private static PolicyObject stripCosmeticObject(PolicyObject o) {
        List<String> cleaned = stripCosmeticValues(o.values());
        return cleaned.size() == o.values().size()
                ? o : new PolicyObject(o.id(), o.name(), o.type(), o.members(), cleaned, o.status(), o.schedule());
    }

    private static List<String> stripCosmeticValues(List<String> values) {
        List<String> out = new ArrayList<>(values.size());
        for (String v : values) {
            if (v.startsWith("color: ")) continue;
            out.add(v);
        }
        return out;
    }

    private static String mapReason(String raw) {
        if (raw == null) return "dynamic or unsupported object type";
        return switch (raw) {
            case "negated selector" -> "negated selector";
            case "missing selector", "unresolved object" -> "unresolved object";
            case "group cycle or depth limit" -> "group cycle or depth limit";
            case "empty or dynamic group" -> "empty or dynamic group";
            case PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE -> PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE;
            case "unsupported service constraint", "missing service values" -> "unsupported service constraint";
            case "unsupported port expression", "invalid port range" -> "unsupported port expression";
            case "IPv6 not evaluated" -> "IPv6 not evaluated";
            default -> "dynamic or unsupported object type";
        };
    }

    private static String mapServiceReason(String raw) {
        if (raw == null) return "unsupported service constraint";
        return switch (raw) {
            case "negated selector" -> "negated selector";
            case "missing selector", "unresolved object" -> "unresolved object";
            case "group cycle or depth limit" -> "group cycle or depth limit";
            case "empty or dynamic group" -> "empty or dynamic group";
            case PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE -> PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE;
            case "unsupported port expression", "invalid port range" -> "unsupported port expression";
            case "dynamic or unsupported object type" -> "dynamic or unsupported object type";
            default -> "unsupported service constraint";
        };
    }

    private static List<IpRange> toIpRanges(List<Range> ranges) {
        List<IpRange> out = new ArrayList<>(ranges.size());
        for (Range r : ranges) out.add(new IpRange(r.start(), r.end()));
        return List.copyOf(out);
    }

    private static List<PortRange> toPortRanges(List<Range> ranges) {
        List<PortRange> out = new ArrayList<>(ranges.size());
        for (Range r : ranges) out.add(new PortRange((int) r.start(), (int) r.end()));
        return List.copyOf(out);
    }

    public static List<IpRange> mergeIpRanges(List<IpRange> input) {
        return mergeIpRanges(input, new Budget(Integer.MAX_VALUE));
    }

    private static List<IpRange> mergeIpRanges(List<IpRange> input, Budget budget) {
        if (input.isEmpty()) return List.of();
        List<IpRange> sorted = new ArrayList<>(input);
        sorted.sort(Comparator.comparingLong(IpRange::start));
        List<IpRange> out = new ArrayList<>(sorted.size());
        for (IpRange r : sorted) {
            budget.spend();
            if (!out.isEmpty()) {
                IpRange last = out.get(out.size() - 1);
                if (last.end() == IPV4_MAX_LONG || last.end() + 1 >= r.start()) {
                    out.set(out.size() - 1, new IpRange(last.start(), Math.max(last.end(), r.end())));
                    continue;
                }
            }
            out.add(r);
        }
        return List.copyOf(out);
    }

    /** Exact IPv4 complement {@code [0, 0xFFFF_FFFFL] \ excluded} (sorts and merges {@code excluded} first). */
    public static List<IpRange> complementIpv4(List<IpRange> excluded) {
        Budget budget = new Budget(Integer.MAX_VALUE);
        return complementMergedIpv4(mergeIpRanges(excluded, budget), budget);
    }

    private static List<IpRange> complementMergedIpv4(List<IpRange> mergedExcluded, Budget budget) {
        List<IpRange> out = new ArrayList<>(mergedExcluded.size() + 1);
        long cursor = 0L;
        for (IpRange r : mergedExcluded) {
            budget.spend();
            if (r.start() > cursor) {
                out.add(new IpRange(cursor, r.start() - 1));
            }
            if (r.end() == IPV4_MAX_LONG) {
                return List.copyOf(out);
            }
            cursor = r.end() + 1;
        }
        if (cursor <= IPV4_MAX_LONG) {
            out.add(new IpRange(cursor, IPV4_MAX_LONG));
        }
        return List.copyOf(out);
    }

    public static List<IpRange> intersectIpRanges(List<IpRange> a, List<IpRange> b) {
        if (a.isEmpty() || b.isEmpty()) return List.of();
        List<IpRange> out = new ArrayList<>();
        int i = 0, j = 0;
        while (i < a.size() && j < b.size()) {
            IpRange x = a.get(i), y = b.get(j);
            long start = Math.max(x.start(), y.start());
            long end = Math.min(x.end(), y.end());
            if (start <= end) out.add(new IpRange(start, end));
            if (x.end() <= y.end()) i++;
            if (y.end() <= x.end()) j++;
        }
        return List.copyOf(out);
    }

    public static List<PortRange> mergePortRanges(List<PortRange> input) {
        if (input.isEmpty()) return List.of();
        List<PortRange> sorted = new ArrayList<>(input);
        sorted.sort(Comparator.comparingInt(PortRange::low));
        List<PortRange> out = new ArrayList<>(sorted.size());
        for (PortRange r : sorted) {
            if (!out.isEmpty() && out.get(out.size() - 1).high() + 1 >= r.low()) {
                PortRange last = out.get(out.size() - 1);
                out.set(out.size() - 1, new PortRange(last.low(), Math.max(last.high(), r.high())));
            } else {
                out.add(r);
            }
        }
        return List.copyOf(out);
    }

    public static List<PortRange> intersectPortRanges(List<PortRange> a, List<PortRange> b) {
        if (a.isEmpty() || b.isEmpty()) return List.of();
        List<PortRange> out = new ArrayList<>();
        int i = 0, j = 0;
        while (i < a.size() && j < b.size()) {
            PortRange x = a.get(i), y = b.get(j);
            int low = Math.max(x.low(), y.low());
            int high = Math.min(x.high(), y.high());
            if (low <= high) out.add(new PortRange(low, high));
            if (x.high() <= y.high()) i++;
            if (y.high() <= x.high()) j++;
        }
        return List.copyOf(out);
    }

    /** Exact interval difference {@code required \ allowed} for sorted, merged port ranges. */
    public static List<PortRange> subtractPortRanges(List<PortRange> required, List<PortRange> allowed) {
        if (required.isEmpty()) return List.of();
        if (allowed.isEmpty()) return required;
        List<PortRange> out = new ArrayList<>();
        int j = 0;
        for (PortRange req : required) {
            int cursor = req.low();
            while (j < allowed.size() && allowed.get(j).high() < cursor) j++;
            int k = j;
            while (k < allowed.size() && allowed.get(k).low() <= req.high()) {
                PortRange alw = allowed.get(k);
                if (alw.low() > cursor) {
                    out.add(new PortRange(cursor, alw.low() - 1));
                }
                if (alw.high() >= req.high()) {
                    cursor = req.high() + 1;
                    break;
                }
                cursor = alw.high() + 1;
                k++;
            }
            if (cursor <= req.high()) {
                out.add(new PortRange(cursor, req.high()));
            }
        }
        return List.copyOf(out);
    }

    private static void mergePortMaps(Map<String, List<PortRange>> target, Map<String, List<PortRange>> add) {
        add.forEach((proto, list) -> target.computeIfAbsent(proto, k -> new ArrayList<>()).addAll(list));
    }

    private static Map<String, List<PortRange>> normalizePortMap(Map<String, List<PortRange>> raw, Budget budget) {
        Map<String, List<PortRange>> out = new TreeMap<>();
        for (String proto : PORT_PROTOCOLS) {
            List<PortRange> list = raw.get(proto);
            if (list == null || list.isEmpty()) continue;
            budget.spend();
            List<PortRange> merged = mergePortRanges(list);
            if (!merged.isEmpty()) out.put(proto, merged);
        }
        return Collections.unmodifiableMap(out);
    }

    public static Map<String, List<PortRange>> allPorts() {
        return ALL_PORTS;
    }
}
