package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/** Bounded management-intent lookup. Never represents observed reachability. */
public final class PolicyLookup {
    private PolicyLookup() {}
    public static final String LIMITATIONS = "Policy intent only. NAT, routing and anti-spoofing are not evaluated; IPv6 is unsupported.";
    private static final String CP_CLEANUP = "implicit cleanup action not collected";
    /** No rule matched and the layer's read setting decides; the layer is named apart, in {@code endLayerName}. */
    static final String CP_END_DROPS = "no rule matched; the end of the layer drops it";
    static final String CP_END_ACCEPTS = "no rule matched; the end of the layer accepts it";
    private static final String PAN_INTRAZONE = "no rule matched; intrazone-default applies (allow by default, override not collected)";
    private static final String PAN_INTERZONE = "no rule matched; interzone-default applies (deny by default, override not collected)";
    /**
     * PO decision 2026-12-28: rules before the certain match are undecided, and they and the certain match (or the layer's
     * read end) all allow. The packet is allowed whichever matches; which rule decides stays unknown.
     */
    static final String EVERY_POSSIBLE_RULE_ALLOWS = "every rule that could match allows";
    // Cisco ASA (A0-ASA-1..5, PO_DECISION_RECORD_2026_11_14_ASA_FORTIGATE_POLICY_MODEL.md item 4)
    static final String ASA_IMPLICIT_DENY = "no rule matched; implicit deny of the access list";
    static final String ASA_LEVEL_ALLOW = "no access list applies; higher to lower security level is allowed by default";
    static final String ASA_LEVEL_UNPROVEN = "no access list applies; security-level default unproven";
    static final String ASA_SAME_INTER = "same security level; same-security-traffic inter-interface is not permitted";
    static final String ASA_SAME_INTRA = "same interface; same-security-traffic intra-interface is not permitted";
    static final String ASA_INTERFACE_UNKNOWN = "interface or security level not in the policy";
    static final String ASA_RESULTS = "access list results";
    // FortiGate (A0-FG-3, A0-FG-10)
    static final String FGT_IMPLICIT_DENY = "no rule matched; implicit deny";
    static final String FGT_INTRAZONE_UNKNOWN = "no rule matched; zone intrazone setting not evaluated";
    /** A0-FG-18: an earlier ordinary policy and a later VIP policy both match; whether VIP policies take priority is unproven. */
    static final String FGT_VIP_PRIORITY_UNPROVEN = "FGT_VIP_PRIORITY_UNPROVEN";
    /** A0-FG-20: a deny policy with the default match-vip may also match the packet after the VIP changed its destination. */
    static final String FGT_MATCH_VIP_UNPROVEN = "FGT_MATCH_VIP_UNPROVEN";
    /** A0-FG-19: the VIP destination read as the external address and read as the mapped address gave the same verdict. */
    static final String FGT_VIP_EXTIP_MAPPED_AGREE = "FGT_VIP_EXTIP_MAPPED_AGREE";
    /** A0-FG-19: the VIP destination read as the external address and read as the mapped address gave differing verdicts. */
    static final String FGT_VIP_EXTIP_MAPPED_UNPROVEN = "FGT_VIP_EXTIP_MAPPED_UNPROVEN";
    public static final Set<String> REASONS = Set.of(ASA_IMPLICIT_DENY, ASA_LEVEL_ALLOW, ASA_LEVEL_UNPROVEN, ASA_SAME_INTER, ASA_SAME_INTRA,
        ASA_INTERFACE_UNKNOWN, ASA_RESULTS, FGT_IMPLICIT_DENY, FGT_INTRAZONE_UNKNOWN, FGT_VIP_PRIORITY_UNPROVEN, FGT_MATCH_VIP_UNPROVEN,
        FGT_VIP_EXTIP_MAPPED_AGREE, FGT_VIP_EXTIP_MAPPED_UNPROVEN, CP_CLEANUP, CP_END_DROPS, CP_END_ACCEPTS, PAN_INTRAZONE, PAN_INTERZONE,
        "multiple ordered layers not evaluated", "ordered layer results", "all ordered layers allowed", "first matching rule", "earlier rule could match",
        EVERY_POSSIBLE_RULE_ALLOWS, "partial query coverage", "analysis budget", "snapshot collection incomplete", "unsupported evaluation scope",
        "inline layer evaluation unsupported", "zone or target required", "target context unproven", "application constraint",
        "service-wide query requires partitioning", "unsupported rule constraint");
    /** Compiled once: a query is built for every row of an uploaded log. */
    private static final Pattern QUERY_SERVICE = Pattern.compile("any|(?:tcp|udp)/(?:0|[1-9][0-9]{0,4})"),
        QUERY_ADDRESS = Pattern.compile("[0-9.]+(?:/(?:[0-9]|[12][0-9]|3[0-2]))?");
    /**
     * The caller's explicit choice (PO decision 2026-12-28, docs/design/PO_DECISION_RECORD_2026_12_28_ALLOWED_EITHER_WAY.md).
     * {@code FIRST_MATCH}: an undecided earlier rule keeps the answer UNKNOWN, and the work limit is one pool for preparing
     * and answering; the offline analysis and the cutover assessment read this way. {@code EVERY_POSSIBLE_RULE}: the path
     * analysis and the Policy lookup -- a Check Point layer or Palo Alto rule list whose every possible rule allows is
     * ALLOWED with {@link #EVERY_POSSIBLE_RULE_ALLOWS} and no deciding rule, and the work follows the policy's size
     * ({@link #sizedWork}), preparing and each question having their own. ASA and FortiGate answer the same either way.
     */
    public enum Reading { FIRST_MATCH, EVERY_POSSIBLE_RULE }
    /**
     * The largest work limit a policy's size can give: one step keeps at most one list reference, so it also bounds what a
     * prepared policy holds (tens of MB), and it is the order of the three ASA lists a question may already read
     * ({@link #ASA_LIST_WORK} each). A policy that needs more answers "analysis budget".
     */
    static final int MAX_SIZED_WORK = 8_000_000;
    /** Work per rule, per object reference in a rule's source, destination and service, and per object member or value. */
    static final int WORK_PER_RULE = 32, WORK_PER_REFERENCE = 8, WORK_PER_OBJECT_ENTRY = 16;
    /** The work limit this policy's size gives, at least {@link HopPolicyEvaluator#DEFAULT_WORK}, at most {@link #MAX_SIZED_WORK}. */
    static int sizedWork(PolicySnapshot snapshot) {
        long work = 0;
        for (Section section : snapshot.sections()) for (Rule rule : section.rules())
            work += WORK_PER_RULE + (long) WORK_PER_REFERENCE * (rule.source().refs().size() + rule.destination().refs().size() + rule.service().refs().size());
        for (PolicyObject object : snapshot.objects().values()) work += (long) WORK_PER_OBJECT_ENTRY * (object.members().size() + object.values().size());
        return (int) Math.min(MAX_SIZED_WORK, Math.max(HopPolicyEvaluator.DEFAULT_WORK, work));
    }
    public record Query(String source, String destination, String service, String sourceZone, String destinationZone, String target, String context) {
        public Query {
            address(source); address(destination);
            if (service == null || !QUERY_SERVICE.matcher(service).matches()) throw invalid();
            if (!service.equals("any") && Integer.parseInt(service.substring(4)) > 65535) throw invalid();
            sourceZone = optional(sourceZone); destinationZone = optional(destinationZone);
            target = optional(target); context = optional(context);
        }
        public Map<String, Object> view() {
            return Map.of("querySource", source, "queryDestination", destination, "queryService", service,
                "sourceZone", sourceZone, "destinationZone", destinationZone, "target", target, "context", context);
        }
    }
    /**
     * {@code prior}: for an ASA rule without a full match, what of it did resolve; for a Check Point rule without one, the
     * bound of a cluster object it names ({@link PolicyNormalization#clusterPrior}). Null when nothing may be relied on.
     */
    private record Entry(Section section, Rule rule, Match match, int layer, Partial prior) {
        Entry(Section section, Rule rule, Match match, int layer) { this(section, rule, match, layer, null); }
    }
    /** Rules left out of the evaluation because every schedule they reference is proven expired: up to {@link #EXPIRED_LISTED} rows and the full count. */
    private record Expired(List<Map<String, Object>> rows, int total) {
        static final Expired NONE = new Expired(List.of(), 0);
    }
    /** At most this many skipped-expired rule rows are listed in a result; the count is always complete. */
    static final int EXPIRED_LISTED = 50;
    /**
     * {@code mapped}: only a FortiGate list holding a VIP-destination policy (A0-FG-19) carries it: the same entries in the same
     * order, each VIP policy matched with its VIP cells read as the mapped address(es) instead of the external address (null: none).
     */
    private record Evaluation(List<Entry> entries, List<Integer> layers, Asa asa, Expired expired, List<Entry> mapped) {
        Evaluation(List<Entry> entries, List<Integer> layers) { this(entries, layers, null, Expired.NONE, null); }
        Evaluation(List<Entry> entries, List<Integer> layers, Asa asa) { this(entries, layers, asa, Expired.NONE, null); }
        Evaluation(List<Entry> entries, List<Integer> layers, Asa asa, Expired expired) { this(entries, layers, asa, expired, null); }
    }
    /**
     * Normalization work for one ASA access list, spent once per list and prepared lookup. An ASA policy can hold tens of
     * thousands of access rules (one measured unit: about 26,000), far more than the query budget could normalize up
     * front, while one packet meets at most three lists (ingress "in", global, egress "out"): those are normalized when
     * a query first needs them, each with this budget, and kept for the following rows of a streamed sample.
     */
    static final int ASA_LIST_WORK = 2_000_000;
    /**
     * An ASA snapshot's access lists by binding ("in:IF", "out:IF", "global", each a layer number) and its interface
     * table (nameif to security level; null level = unknown) with the same-security-traffic flags, all as the mapper stored
     * them (section identity verified by its opaque id, never by display name).
     */
    private record Asa(Map<String, Integer> lists, Map<String, Integer> levels, Set<String> interfaces, boolean inter, boolean intra, boolean known,
            Map<Integer, Section> sections, Map<Integer, List<Entry>> normalized) {}
    /** {@code later}: for {@link #EVERY_POSSIBLE_RULE_ALLOWS}, the rules that surely match; never shown as deciding. */
    private record Decision(String verdict, String reason, Map<String, Object> rule, List<Map<String, Object>> undecidable,
            List<Map<String, Object>> layers, String endLayerName, List<Map<String, Object>> later) {
        Decision(String verdict, String reason, Map<String, Object> rule, List<Map<String, Object>> undecidable,
                List<Map<String, Object>> layers, String endLayerName) {
            this(verdict, reason, rule, undecidable, layers, endLayerName, List.of());
        }
        Decision(String verdict, String reason, Map<String, Object> rule, List<Map<String, Object>> undecidable) {
            this(verdict, reason, rule, undecidable, List.of(), null);
        }
        Decision(String verdict, String reason, Map<String, Object> rule, List<Map<String, Object>> undecidable,
                List<Map<String, Object>> layers) {
            this(verdict, reason, rule, undecidable, layers, null);
        }
        /** What the answer says, for comparing the parts of a query range. */
        Decision said() { return new Decision(verdict, reason, rule, undecidable, layers, endLayerName); }
    }
    /** A lookup body and the surely matching rules behind {@link #EVERY_POSSIBLE_RULE_ALLOWS}, for the path analysis' caveats. */
    record Answer(PolicyResponse response, List<Map<String, Object>> surelyMatching) {}
    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid lookup query"); }
    private static String optional(String value) {
        if (value == null) return "";
        if (value.length() > 200 || value.chars().anyMatch(Character::isISOControl)) throw invalid();
        return value;
    }
    private static Range address(String value) {
        if (value == null || value.length() > 18 || !QUERY_ADDRESS.matcher(value).matches()) throw invalid();
        long[] range = PolicyRuleQuery.interval(value); return new Range(range[0], range[1]);
    }
    /** {@code asOf}: the instant a rule's schedule is judged at (a rule whose schedules are all proven expired then is skipped). */
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, Instant asOf) {
        return evaluate(snapshot, query, workLimit, ExpirySkip.at(asOf), null);
    }
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, ExpirySkip skip) {
        return evaluate(snapshot, query, workLimit, skip, null);
    }
    /**
     * {@code scheduleObjects}: the object map a rule's schedules are read from (for Check Point the snapshot objects joined with
     * the domain inventory, as the rule viewer reads them); {@code null} reads the snapshot's own objects. It decides only
     * whether a rule is skipped as expired and never reaches the result.
     */
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, Instant asOf, Map<String, PolicyObject> scheduleObjects) {
        return evaluate(snapshot, query, workLimit, ExpirySkip.at(asOf), scheduleObjects);
    }
    /** As above with the request's expiring horizon (the stored setting): the rows judge "expiring" with it and the answer states it. */
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, Instant asOf, Map<String, PolicyObject> scheduleObjects,
            java.time.Duration horizon) {
        return evaluate(snapshot, query, workLimit, ExpirySkip.at(asOf, horizon), scheduleObjects);
    }
    /** As above with the cluster members' address bounds, see {@link #prepare(PolicySnapshot, int, ExpirySkip, Map, Map)}. */
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, Instant asOf, Map<String, PolicyObject> scheduleObjects,
            java.time.Duration horizon, Map<String, ClusterMemberBounds.Bound> memberBounds) {
        return prepare(snapshot, workLimit, ExpirySkip.at(asOf, horizon), scheduleObjects, memberBounds).evaluate(query);
    }
    /** As above with the caller's {@link Reading}. */
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, Instant asOf, Map<String, PolicyObject> scheduleObjects,
            java.time.Duration horizon, Map<String, ClusterMemberBounds.Bound> memberBounds, Reading reading) {
        return prepare(snapshot, workLimit, ExpirySkip.at(asOf, horizon), scheduleObjects, memberBounds, reading).evaluate(query);
    }
    public static PolicyResponse evaluate(PolicySnapshot snapshot, Query query, int workLimit, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects) {
        return prepare(snapshot, workLimit, skip, scheduleObjects).evaluate(query);
    }
    /** Normalize once for a streamed sample; every row still uses the same first-match evaluator and budget. An expired schedule stays expired, so the prepared lookup keeps its instant for every row. */
    public static Prepared prepare(PolicySnapshot snapshot, int workLimit, Instant asOf) { return prepare(snapshot, workLimit, ExpirySkip.at(asOf), null); }
    public static Prepared prepare(PolicySnapshot snapshot, int workLimit, ExpirySkip skip) { return prepare(snapshot, workLimit, skip, null); }
    public static Prepared prepare(PolicySnapshot snapshot, int workLimit, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects) {
        return prepare(snapshot, workLimit, skip, scheduleObjects, Map.of());
    }
    /**
     * {@code memberBounds}: what a cluster's members read of the Check Point cluster objects without a complete address set
     * ({@link ClusterMemberBounds#of}). A rule naming one is passed over for traffic outside that bound and stays undecided
     * for traffic inside it; the bound never matches a rule.
     */
    public static Prepared prepare(PolicySnapshot snapshot, int workLimit, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        return prepare(snapshot, workLimit, skip, scheduleObjects, memberBounds, Reading.FIRST_MATCH);
    }
    /** As above with the caller's {@link Reading}; with {@code EVERY_POSSIBLE_RULE} {@code workLimit} is the least a policy gets. */
    public static Prepared prepare(PolicySnapshot snapshot, int workLimit, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects,
            Map<String, ClusterMemberBounds.Bound> memberBounds, Reading reading) {
        return new Prepared(snapshot, workLimit, skip, scheduleObjects == null ? snapshot.objects() : scheduleObjects, memberBounds,
            Objects.requireNonNull(reading, "reading"));
    }
    public static final class Prepared {
        private final PolicySnapshot snapshot;
        private final int workLimit;
        private final Evaluation evaluation;
        private final String problem;
        private final ExpirySkip skip;
        private final Map<String, PolicyObject> scheduleObjects;
        private final boolean everyRule;
        private Prepared(PolicySnapshot snapshot, int workLimit, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects,
                Map<String, ClusterMemberBounds.Bound> memberBounds, Reading reading) {
            if (workLimit < 0 || skip == null) throw invalid();
            this.snapshot = snapshot; this.skip = skip; this.scheduleObjects = scheduleObjects;
            String vendor = snapshot.metadata().vendor();
            // Only Check Point layers and Palo Alto rule lists are read the new way; ASA keeps its own list budget too.
            this.everyRule = reading == Reading.EVERY_POSSIBLE_RULE && (vendor.equals("CP") || vendor.equals("PAN"));
            boolean sized = reading == Reading.EVERY_POSSIBLE_RULE && !vendor.equals("ASA");
            int work = sized ? Math.max(workLimit, sizedWork(snapshot)) : workLimit;
            var budget = new Budget(work);
            Evaluation parsed = null; String failure = null;
            try { parsed = entries(snapshot, budget, skip, scheduleObjects, memberBounds, everyRule); }
            catch (Unknown unknown) { failure = unknown.getMessage(); }
            // A sized question has its own share: preparing a large policy never leaves a question without work.
            evaluation = parsed; problem = failure; this.workLimit = sized ? work : Math.max(0, budget.left[0]);
        }
        public PolicyResponse evaluate(Query query) { return answer(query).response(); }
        Answer answer(Query query) {
            return PolicyLookup.evaluate(snapshot, query, workLimit, evaluation, problem, skip, scheduleObjects, everyRule);
        }
    }
    private static Answer evaluate(PolicySnapshot snapshot, Query query, int workLimit, Evaluation evaluation, String problem, ExpirySkip skip,
            Map<String, PolicyObject> scheduleObjects, boolean everyRule) {
        List<Map<String, Object>> surelyMatching = new ArrayList<>();
        var budget = new Budget(workLimit);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("policyId", snapshot.metadata().id()); result.put("collectedAt", snapshot.metadata().collectedAt());
        result.put("query", query.view()); result.put("limitations", LIMITATIONS);
        result.put("layers", List.of()); result.put("decidingRule", null); result.put("undecidableRules", List.of()); result.put("parts", List.of());
        // The instant schedules were judged at, and the rules skipped as proven expired (capped; the total is complete).
        // An evaluation that skips nothing (historical traffic) carries none of these fields: its result is what it always was.
        // Filled only once the snapshot is complete and evaluation runs, so a partial list is never shown as the total.
        if (skip.active()) {
            result.put("schedulesAsOf", skip.asOf().toString());
            result.put("expiringHorizonDays", skip.horizon().toDays());
            result.put("skippedExpiredRules", List.of());
            result.put("skippedExpiredTotal", 0);
        }
        try {
            if (!snapshot.failures().isEmpty()) throw new Unknown("snapshot collection incomplete");
            if ((!query.context().isEmpty() || snapshot.metadata().vendor().equals("PAN") && !query.target().isEmpty()) && snapshot.metadata().targets().stream().noneMatch(t ->
                    (query.context().isEmpty() || t.context().equals(query.context())) && (query.target().isEmpty() || t.deviceId().equals(query.target()))))
                throw new Unknown("target context unproven");
            if (problem != null) throw new Unknown(problem);
            if (skip.active()) {
                result.put("skippedExpiredRules", evaluation.expired().rows());
                result.put("skippedExpiredTotal", evaluation.expired().total());
            }
            if (evaluation.asa() != null) {
                evaluation = asaLists(snapshot, evaluation, query);
                // An ASA list holds up to thousands of rules with large object groups; the query's own first-match pass over
                // its (at most three) lists gets the list budget, still a bounded, request-sized amount of work.
                budget = new Budget(Math.max(workLimit, ASA_LIST_WORK));
            }
            List<Entry> entries = evaluation.entries();
            Range source = address(query.source()), destination = address(query.destination());
            // A0-FG-19: a VIP policy is cut at its external ranges (in entries) and at its mapped ranges.
            List<Entry> cuts = entries;
            if (evaluation.mapped() != null) {
                cuts = new ArrayList<>(entries);
                for (Entry entry : evaluation.mapped()) if (entry.rule().extras().containsKey("fgt-vip")) cuts.add(entry);
            }
            var sources = partitions(source, cuts, 0, budget, everyRule); var destinations = partitions(destination, cuts, 1, budget, everyRule);
            if ((long) sources.size() * destinations.size() > 128) throw new Unknown("analysis budget");
            List<Map<String, Object>> parts = new ArrayList<>(); List<Decision> decisions = new ArrayList<>();
            // The time state of every rule row is read at the same instant that decided the skip (schedulesAsOf), never from a second clock.
            var times = skip.active() ? new RuleTimes(snapshot, scheduleObjects, skip.asOf(), skip.horizon()) : null;
            for (Range s : sources) for (Range d : destinations) {
                Decision decision = decide(snapshot, evaluation, query, s, d, budget, everyRule);
                if (times != null) decision = times.stamp(decision);
                decisions.add(decision);
                var part = new LinkedHashMap<String, Object>();
                part.put("querySource", rangeText(s)); part.put("queryDestination", rangeText(d));
                part.put("verdict", decision.verdict()); part.put("lookupReason", decision.reason());
                part.put("layers", decision.layers()); part.put("decidingRule", decision.rule()); part.put("undecidableRules", decision.undecidable()); parts.add(part);
                if (decision.endLayerName() != null) part.put("endLayerName", decision.endLayerName());
            }
            Decision first = decisions.get(0);
            boolean same = decisions.stream().allMatch(d -> d.said().equals(first.said()));
            for (Decision decision : decisions) for (var row : decision.later()) if (!surelyMatching.contains(row)) surelyMatching.add(row);
            boolean unknown = decisions.stream().anyMatch(d -> d.verdict().equals("UNKNOWN"));
            result.put("verdict", unknown ? "UNKNOWN" : same ? first.verdict() : "PARTIAL");
            result.put("lookupReason", same ? first.reason() : "partial query coverage");
            result.put("decidingRule", same ? first.rule() : null);
            if (same) result.put("layers", first.layers());
            if (same && first.endLayerName() != null) result.put("endLayerName", first.endLayerName());
            result.put("undecidableRules", decisions.stream().flatMap(d -> d.undecidable().stream()).distinct().toList());
            if (!same) result.put("parts", parts);
        } catch (Unknown unknown) {
            result.put("verdict", "UNKNOWN"); result.put("lookupReason", unknown.getMessage());
        }
        return new Answer(new PolicyResponse(result), List.copyOf(surelyMatching));
    }
    private static Evaluation entries(PolicySnapshot snapshot, Budget budget, ExpirySkip skip, Map<String, PolicyObject> scheduleObjects,
            Map<String, ClusterMemberBounds.Bound> memberBounds, boolean frugal) {
        var resolver = new Resolver(snapshot.objects(), budget); List<Entry> entries = new ArrayList<>();
        if (frugal) resolver.frugal();
        // A separate pool: passing a rule over never takes work another rule's answer needs.
        var priorResolver = new Resolver(snapshot.objects(), budget.side()).bounded(memberBounds);
        var scope = new EvaluationScope<Object>(snapshot.metadata(), () -> null); Set<String> sectionIds = new HashSet<>();
        Set<String> ruleIds = new HashSet<>(); var cpLayers = new CpLayers();
        List<Map<String, Object>> expiredRows = new ArrayList<>(); int expiredTotal = 0;
        Set<Integer> layers = new LinkedHashSet<>();
        Set<String> inlineParents = new HashSet<>();
        Map<String, Integer> asaLists = new LinkedHashMap<>();
        Map<Integer, Section> asaSections = new HashMap<>();
        Set<String> unreachableParents = new HashSet<>();
        VipReadings vipReadings = null; Map<Integer, Match> mappedMatches = new HashMap<>();
        for (Section section : snapshot.sections()) {
            budget.spend();
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            if (!sectionIds.add(section.id())) throw new Unknown("unsupported evaluation scope");
            int layer = -1;
            if (snapshot.metadata().vendor().equals("PAN")) {
                if (scope.panPhase(section) < 0) throw new Unknown("unsupported evaluation scope");
                scope.advance(section); if (scope.unproven) throw new Unknown("unsupported evaluation scope");
            } else if (snapshot.metadata().vendor().equals("CP") && section.source().equals("CP access layer")) {
                if (section.parentRuleId() != null && !inlineParents.contains(section.parentRuleId())) throw new Unknown("unsupported evaluation scope");
                layer = cpLayers.advance(section, budget);
                if (section.parentRuleId() == null) layers.add(layer);
            } else if (snapshot.metadata().vendor().equals("FGT") && section.source().equals("FGT firewall policy")) {
                // One policy table per VDOM snapshot, in printed (sequence) order (A0-FG-1/2).
                if (sectionIds.size() > 1) throw new Unknown("unsupported evaluation scope");
            } else if (snapshot.metadata().vendor().equals("ASA") && section.source().equals("ASA access-group")) {
                String binding = asaBinding(snapshot, section);
                if (binding == null || asaLists.containsKey(binding)) throw new Unknown("unsupported evaluation scope");
                layer = asaLists.size(); asaLists.put(binding, layer);
            } else throw new Unknown("unsupported evaluation scope");
            if (layer >= 0 && snapshot.metadata().vendor().equals("ASA")) {
                asaSections.put(layer, section);
                for (Rule rule : section.rules()) { budget.spend(); if (!ruleIds.add(rule.id())) throw new Unknown("unsupported evaluation scope"); }
                continue;
            }
            // An inline layer under a disabled or skipped parent rule (or under one itself unreachable) is never reached.
            boolean reachable = section.parentRuleId() == null || !unreachableParents.contains(section.parentRuleId());
            for (Rule rule : section.rules()) {
                budget.spend();
                if (!ruleIds.add(rule.id())) throw new Unknown("unsupported evaluation scope");
                boolean applyLayer = rule.action().equals("Apply Layer");
                if (applyLayer) inlineParents.add(rule.id());
                if (Boolean.FALSE.equals(rule.enabled())) { if (applyLayer) unreachableParents.add(rule.id()); continue; }
                // Only a rule whose every schedule is proven past its end cannot match; any other schedule keeps the rule's own answer.
                if (skip.active() && PolicyScheduleExpiry.provenExpired(scheduleObjects, rule, skip.asOf(), budget)) {
                    if (applyLayer) unreachableParents.add(rule.id());
                    if (reachable) {
                        expiredTotal++;
                        if (expiredRows.size() < EXPIRED_LISTED) expiredRows.add(Map.of("ruleId", rule.id(), "number", rule.number(), "name", rule.name()));
                    }
                    continue;
                }
                if (applyLayer && !reachable) unreachableParents.add(rule.id());
                if (snapshot.metadata().vendor().equals("FGT") && rule.extras().containsKey("fgt-vip")) {
                    // A0-FG-19: the same policy read twice, its VIP cells as the external address and as the mapped address.
                    if (vipReadings == null) vipReadings = new VipReadings(snapshot, budget);
                    Match[] readings = vipReadings.match(snapshot, section, rule);
                    mappedMatches.put(entries.size(), readings[1]);
                    entries.add(new Entry(section, rule, readings[0], layer));
                } else {
                    Match match = normalize(snapshot, section, rule, resolver, true);
                    entries.add(new Entry(section, rule, match, layer,
                        match.problem() == null ? null : clusterPrior(snapshot, section, rule, priorResolver)));
                }
            }
        }
        if (snapshot.metadata().vendor().equals("ASA")) return new Evaluation(entries, List.of(), asaInterfaces(snapshot, asaLists, asaSections), new Expired(List.copyOf(expiredRows), expiredTotal));
        if (sectionIds.isEmpty()) throw new Unknown("unsupported evaluation scope");
        List<Entry> mapped = null;
        if (!mappedMatches.isEmpty()) {
            mapped = new ArrayList<>(entries.size());
            for (int i = 0; i < entries.size(); i++) {
                Entry entry = entries.get(i); Match match = mappedMatches.get(i);
                mapped.add(match == null ? entry : new Entry(entry.section(), entry.rule(), match, entry.layer()));
            }
            mapped = List.copyOf(mapped);
        }
        return new Evaluation(entries, List.copyOf(layers), null, new Expired(List.copyOf(expiredRows), expiredTotal), mapped);
    }
    private static List<Range> partitions(Range query, List<Entry> entries, int index, Budget budget, boolean frugal) {
        // One address cannot be cut: walking every rule's ranges for it was work without a result.
        if (frugal && query.start() == query.end()) return List.of(query);
        TreeSet<Long> cuts = new TreeSet<>(List.of(query.start(), query.end() + 1));
        Set<Selector> read = frugal ? Collections.newSetFromMap(new IdentityHashMap<>()) : null;
        for (Entry entry : entries) {
            budget.spend(); if (entry.match().problem() != null) continue;
            Selector selector = entry.match().selectors().get(index);
            // A selector shared by many rules cuts the same way each time.
            if (read != null && !read.add(selector)) continue;
            var ranges = selector.ranges() instanceof Parts cell ? cell.merge(budget) : selector.ranges();
            for (Range r : ranges.getOrDefault("ipv4", List.of())) {
                budget.spend();
                if (r.start() > query.start() && r.start() <= query.end()) cuts.add(r.start());
                if (r.end() >= query.start() && r.end() < query.end()) cuts.add(r.end() + 1);
                if (cuts.size() > 129) throw new Unknown("analysis budget");
            }
        }
        List<Range> parts = new ArrayList<>(); Long previous = null;
        for (long cut : cuts) { if (previous != null) parts.add(new Range(previous, cut - 1)); previous = cut; }
        return parts;
    }
    private static Decision decide(PolicySnapshot snapshot, Evaluation evaluation, Query query, Range source, Range destination, Budget budget,
            boolean everyRule) {
        if (snapshot.metadata().vendor().equals("ASA")) return asa(snapshot, evaluation, query, source, destination, budget);
        if (!snapshot.metadata().vendor().equals("CP")) {
            Decision external = decide(snapshot, evaluation.entries(), query, source, destination, budget, null, -1, 0, everyRule);
            if (evaluation.mapped() == null) return external;
            return vipReadings(external, decide(snapshot, evaluation.mapped(), query, source, destination, budget, null, -1, 0, everyRule));
        }
        if (evaluation.layers().isEmpty()) throw new Unknown("multiple ordered layers not evaluated");
        List<Map<String, Object>> results = new ArrayList<>(), undecidable = new ArrayList<>();
        List<Map<String, Object>> later = new ArrayList<>();
        boolean unknown = false, uncertainRule = false;
        for (int layer : evaluation.layers()) {
            // Each ordered layer is judged on its own; the packet is allowed only when every layer allows.
            Decision decision = decide(snapshot, evaluation.entries(), query, source, destination, budget, null, layer, 0, everyRule);
            if (evaluation.layers().size() == 1) return decision;
            var result = new LinkedHashMap<String, Object>();
            result.put("number", results.size() + 1); result.put("verdict", decision.verdict());
            result.put("lookupReason", decision.reason()); result.put("decidingRule", decision.rule());
            result.put("undecidableRules", decision.undecidable()); results.add(result);
            if (decision.endLayerName() != null) result.put("endLayerName", decision.endLayerName());
            undecidable.addAll(decision.undecidable());
            if (undecidable.size() > 128) throw new Unknown("analysis budget");
            if (decision.verdict().equals("DENIED"))
                return new Decision("DENIED", decision.reason(), decision.rule(), List.copyOf(undecidable), List.copyOf(results), decision.endLayerName());
            unknown |= decision.verdict().equals("UNKNOWN");
            uncertainRule |= decision.reason().equals(EVERY_POSSIBLE_RULE_ALLOWS);
            later.addAll(decision.later());
        }
        return new Decision(unknown ? "UNKNOWN" : "ALLOWED",
            unknown ? "ordered layer results" : uncertainRule ? EVERY_POSSIBLE_RULE_ALLOWS : "all ordered layers allowed",
            null, List.copyOf(undecidable), List.copyOf(results), null, unknown ? List.of() : List.copyOf(later));
    }
    private static Decision decide(PolicySnapshot snapshot, List<Entry> entries, Query query, Range source, Range destination, Budget budget,
            String parent, int layer, int depth, boolean everyRule) {
        return decide(snapshot, entries, query, source, destination, budget, parent, l -> l == layer, depth, everyRule);
    }
    /** Every listed rule has an action that lets the traffic through: none of them can be what stops the packet. */
    private static boolean allAllow(List<Map<String, Object>> rows) {
        return rows.stream().allMatch(row -> row.get("action") instanceof String action && ALLOWING_ACTIONS.contains(action));
    }
    private static Decision allowedEitherWay(List<Map<String, Object>> undecided, List<Map<String, Object>> surelyMatching) {
        return new Decision("ALLOWED", EVERY_POSSIBLE_RULE_ALLOWS, null, List.copyOf(undecided), List.of(), null, surelyMatching);
    }
    private static Decision decide(PolicySnapshot snapshot, List<Entry> entries, Query query, Range source, Range destination, Budget budget, String parent,
            java.util.function.IntPredicate layers, int depth, boolean everyRule) {
        if (depth > 32) throw new Unknown("analysis budget");
        List<Map<String, Object>> unknown = new ArrayList<>();
        boolean fgt = snapshot.metadata().vendor().equals("FGT");
        List<VipTarget> vips = null;
        for (int index = 0; index < entries.size(); index++) {
            Entry entry = entries.get(index);
            budget.spend();
            if (!Objects.equals(entry.section().parentRuleId(), parent) || parent == null && !layers.test(entry.layer())) continue;
            String problem = entry.match().problem();
            if (problem == null) {
                var selectors = entry.match().selectors();
                if (!covers(selectors.get(0), "ipv4", source, budget, everyRule)) continue;
                if (!covers(selectors.get(1), "ipv4", destination, budget, everyRule)) {
                    // A0-FG-20: a deny policy whose destination misses the queried (pre-DNAT) address may still match the
                    // address a VIP maps it to; that is not decided here, so the policy stays an earlier unknown.
                    if (fgt) {
                        if (vips == null) vips = vipTargets(snapshot, budget);
                        if (matchVipMayMatch(entry, query, source, destination, vips, budget)) {
                            if (unknown.size() >= 128) throw new Unknown("analysis budget");
                            var row = new LinkedHashMap<>(rule(entry)); row.put("lookupReason", FGT_MATCH_VIP_UNPROVEN); unknown.add(row);
                        }
                    }
                    continue;
                }
                var service = selectors.get(2);
                if (query.service().equals("any")) { if (!service.any()) problem = "service-wide query requires partitioning"; }
                else {
                    String protocol = query.service().substring(0, 3); long port = Long.parseLong(query.service().substring(4));
                    if (!covers(service, protocol, new Range(port, port), budget, everyRule)) continue;
                }
                if (!selectors.get(3).any()) problem = "application constraint";
                for (String key : List.of("from", "to", "install-on")) {
                    Set<String> placements = entry.match().placements().get(key);
                    if (placements.isEmpty()) continue;
                    boolean any = key.equals("install-on") ? placements.stream().anyMatch(id -> snapshot.objects().get(id).type().equals("any")) : placements.contains("any");
                    if (any) continue;
                    String chosen = key.equals("from") ? query.sourceZone() : key.equals("to") ? query.destinationZone() : query.target();
                    if (chosen.isEmpty()) problem = "zone or target required";
                    else if (key.equals("install-on")) {
                        // Inventory device IDs and object IDs have no proven join; equality is the only supported binding.
                        if (!placements.contains(chosen)) problem = "target context unproven";
                    } else if (!placements.contains(chosen)) { problem = "NO_MATCH"; break; }
                }
            }
            if ("NO_MATCH".equals(problem)) continue;
            // An ASA rule the lookup cannot fully evaluate still cannot match a packet outside what did resolve of it
            // (PolicyNormalization#partial: its other conditions only narrow). Disjoint from this query: pass over it.
            if (problem != null && entry.prior() != null && disjoint(entry.prior(), source, destination, query)) continue;
            if (problem == null && entry.rule().action().equals("Apply Layer")) {
                boolean hasChild = false;
                for (Section section : snapshot.sections()) {
                    budget.spend();
                    if (entry.rule().id().equals(section.parentRuleId())) hasChild = true;
                }
                if (!hasChild) problem = "inline layer evaluation unsupported";
                else {
                    Decision child = decide(snapshot, entries, query, source, destination, budget, entry.rule().id(), -1, depth + 1, everyRule);
                    unknown.addAll(child.undecidable());
                    if (unknown.size() > 128) throw new Unknown("analysis budget");
                    // The inline layer is the certain match only by its own verdict; both lists' undecided rules must allow.
                    if (everyRule && !unknown.isEmpty() && child.verdict().equals("ALLOWED") && allAllow(unknown))
                        return allowedEitherWay(unknown, child.rule() == null ? child.later() : List.of(child.rule()));
                    Map<String, Object> shown = child.rule() == null && !child.later().isEmpty() ? child.later().get(0) : child.rule();
                    return new Decision(unknown.isEmpty() ? child.verdict() : "UNKNOWN", unknown.isEmpty() ? child.reason() : "earlier rule could match", shown, List.copyOf(unknown),
                        List.of(), unknown.isEmpty() ? child.endLayerName() : null);
                }
            }
            if (problem != null) {
                if (unknown.size() >= 128) throw new Unknown("analysis budget");
                var row = new LinkedHashMap<>(rule(entry)); row.put("lookupReason", problem); unknown.add(row); continue;
            }
            if (fgt && unknown.isEmpty() && !entry.rule().extras().containsKey("fgt-vip")) {
                // A0-FG-18: a later VIP policy that may match the packet too: which of the two wins is not proven.
                // (A matched VIP policy itself is first by list order: VIP priority can only move VIP policies earlier.)
                List<Map<String, Object>> later = laterVipPolicies(snapshot, entries, index, query, source, destination, budget);
                if (!later.isEmpty()) return new Decision("UNKNOWN", FGT_VIP_PRIORITY_UNPROVEN, rule(entry), List.copyOf(later));
            }
            if (everyRule && !unknown.isEmpty() && ALLOWING_ACTIONS.contains(entry.rule().action()) && allAllow(unknown))
                return allowedEitherWay(unknown, List.of(rule(entry)));
            return new Decision(unknown.isEmpty() ? (ALLOWING_ACTIONS.contains(entry.rule().action()) ? "ALLOWED" : "DENIED") : "UNKNOWN",
                unknown.isEmpty() ? "first matching rule" : "earlier rule could match", rule(entry), List.copyOf(unknown));
        }
        if (snapshot.metadata().vendor().equals("FGT")) {
            String fallThrough = fgtFallThrough(snapshot, budget);
            if (fallThrough.equals(FGT_IMPLICIT_DENY) && unknown.isEmpty()) return new Decision("DENIED", FGT_IMPLICIT_DENY, null, List.of());
            return new Decision("UNKNOWN", unknown.isEmpty() ? fallThrough : "earlier rule could match", null, List.copyOf(unknown));
        }
        if (snapshot.metadata().vendor().equals("CP") && (unknown.isEmpty() || everyRule && allAllow(unknown))) {
            List<Section> layer = layerSections(snapshot, parent, layers, budget);
            String end = snapshot.layerEndAction(layer);
            if (end != null) {
                boolean accepts = end.equals(PolicySnapshot.LAYER_END_ACCEPT);
                if (unknown.isEmpty())
                    return new Decision(accepts ? "ALLOWED" : "DENIED", accepts ? CP_END_ACCEPTS : CP_END_DROPS, null, List.of(), List.of(),
                        PolicySnapshot.layerName(layer));
                if (accepts) return allowedEitherWay(unknown, List.of());
            }
        }
        String reason = snapshot.metadata().vendor().equals("CP") ? CP_CLEANUP
            : query.sourceZone().isEmpty() || query.destinationZone().isEmpty() ? "zone or target required"
            : query.sourceZone().equals(query.destinationZone()) ? PAN_INTRAZONE : PAN_INTERZONE;
        return new Decision("UNKNOWN", unknown.isEmpty() ? reason : "earlier rule could match", null, List.copyOf(unknown));
    }
    /** The sections of one Check Point layer: the inline layer of {@code parent}, else the ordered layer {@code layers} accepts. */
    private static List<Section> layerSections(PolicySnapshot snapshot, String parent, java.util.function.IntPredicate layers, Budget budget) {
        var order = new CpLayers(); List<Section> out = new ArrayList<>();
        for (Section section : snapshot.sections()) {
            budget.spend();
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section) || !"CP access layer".equals(section.source())) continue;
            int index = order.advance(section, budget);
            if (parent == null ? section.parentRuleId() == null && layers.test(index) : parent.equals(section.parentRuleId())) out.add(section);
        }
        return out;
    }
    /**
     * A0-FG-18 (MEDIUM: "Policies with VIPs applied have priority over typical firewall policies", the effect on order is
     * not stated): the policies after {@code matched} that carry a VIP and that the packet may also match. A VIP policy is
     * never a full match here (its destination is a VIP object), so what bounds it is what resolves of it: source and
     * service, and the ingress interface; its destination is never used (a VIP policy may match the extip or the mapped
     * address, A0-FG-19). A VIP policy no resolved dimension rules out is listed, and the caller answers UNKNOWN.
     */
    private static List<Map<String, Object>> laterVipPolicies(PolicySnapshot snapshot, List<Entry> entries, int matched, Query query, Range source,
            Range destination, Budget budget) {
        List<Map<String, Object>> found = new ArrayList<>(); Resolver resolver = null;
        Entry first = entries.get(matched);
        for (int i = matched + 1; i < entries.size(); i++) {
            Entry later = entries.get(i); budget.spend();
            if (later.layer() != first.layer() || !Objects.equals(later.section().parentRuleId(), first.section().parentRuleId())) continue;
            if (!later.rule().extras().containsKey("fgt-vip")) continue;
            if (resolver == null) resolver = new Resolver(snapshot.objects(), budget);
            if (!vipPolicyMayMatch(snapshot, later, query, source, destination, resolver)) continue;
            if (found.size() >= 128) throw new Unknown("analysis budget");
            var row = new LinkedHashMap<>(rule(later)); row.put("lookupReason", FGT_VIP_PRIORITY_UNPROVEN); found.add(row);
        }
        return found;
    }
    private static boolean vipPolicyMayMatch(PolicySnapshot snapshot, Entry vip, Query query, Range source, Range destination, Resolver resolver) {
        Partial prior = partial(snapshot, vip.section(), withoutVip(vip.rule()), resolver);
        if (prior == null) return true;
        var selectors = new ArrayList<>(prior.selectors()); selectors.set(1, null);
        if (disjoint(new Partial(prior.rule(), selectors, prior.placements()), source, destination, query)) return false;
        Set<String> from = prior.placements().getOrDefault("from", Set.of());
        return from.isEmpty() || from.contains("any") || query.sourceZone().isEmpty() || from.contains(query.sourceZone());
    }
    private static Rule withoutVip(Rule rule) {
        var extras = new LinkedHashMap<>(rule.extras()); extras.remove("fgt-vip");
        return new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), rule.enabled(), rule.source(), rule.destination(), rule.service(),
            rule.application(), rule.action(), rule.log(), rule.comment(), extras);
    }
    /**
     * A0-FG-19 ("A policy whose dstaddr is a VIP matches traffic to the VIP's external address (pre-DNAT)", UNKNOWN: "lookup
     * evaluates the VIP cell as its extip (pre-DNAT) and the mapped address in parallel; differing verdicts -> UNKNOWN").
     * The VIP objects of the snapshot read two ways, each by the ordinary resolver so negation, groups and limits behave
     * as for any address cell: as the external address only, and as the mapped address(es) only. A VIP that is a port
     * forward (its service port is translated too), whose status is not resolved, or whose external or mapped value did not
     * parse is left as the mapper stored it, which the resolver refuses: the policy stays an undecidable rule.
     */
    private static final class VipReadings {
        private final Resolver external, mapped;
        VipReadings(PolicySnapshot snapshot, Budget budget) {
            Map<String, PolicyObject> ext = new HashMap<>(), map = new HashMap<>();
            for (var entry : snapshot.objects().entrySet()) {
                budget.spend(); PolicyObject object = entry.getValue();
                if (object.values().stream().noneMatch(v -> v.startsWith("vip-mapped: "))) continue;
                if (!object.status().equals("RESOLVED") || !object.members().isEmpty()
                        || object.values().stream().anyMatch(v -> v.startsWith("vip-extport: ") || v.startsWith("vip-mappedport: "))) continue;
                List<String> externalValues = new ArrayList<>(), mappedParts = new ArrayList<>(); boolean parsed = true;
                for (String value : object.values()) {
                    try {
                        if (value.startsWith("vip-mapped: ")) for (String part : value.substring(12).split(",", -1)) { PolicyRuleQuery.interval(part); mappedParts.add(part.trim()); }
                        else { externalValues.add(value); }
                    } catch (IllegalArgumentException invalid) { parsed = false; }
                }
                if (!parsed || externalValues.isEmpty() || mappedParts.isEmpty()) continue;
                String id = entry.getKey();
                ext.put(id, new PolicyObject(id, object.name(), object.type(), List.of(), List.copyOf(externalValues), object.status()));
                List<String> members = new ArrayList<>();
                for (int i = 0; i < mappedParts.size(); i++) {
                    String memberId = id + "#vip-mapped#" + i; members.add(memberId);
                    map.put(memberId, new PolicyObject(memberId, mappedParts.get(i), "address", List.of(), List.of("ipv4-address: " + mappedParts.get(i)), "RESOLVED"));
                }
                map.put(id, new PolicyObject(id, object.name(), "address-group", List.copyOf(members), List.of(), object.status()));
            }
            external = new Resolver(overlay(snapshot.objects(), ext), budget); mapped = new Resolver(overlay(snapshot.objects(), map), budget);
        }
        /** The VIP policy matched with its VIP cells read as the external address (index 0) and as the mapped address (index 1). */
        Match[] match(PolicySnapshot snapshot, Section section, Rule rule) {
            Rule plain = withoutVip(rule);
            return new Match[] {normalize(snapshot, section, plain, external, true), normalize(snapshot, section, plain, mapped, true)};
        }
        private static Map<String, PolicyObject> overlay(Map<String, PolicyObject> base, Map<String, PolicyObject> over) {
            return new AbstractMap<>() {
                @Override public Set<Map.Entry<String, PolicyObject>> entrySet() { return base.entrySet(); }
                @Override public PolicyObject get(Object key) { return over.containsKey(key) ? over.get(key) : base.get(key); }
                @Override public boolean containsKey(Object key) { return over.containsKey(key) || base.containsKey(key); }
            };
        }
    }
    private static boolean definite(Decision decision) { return decision.verdict().equals("ALLOWED") || decision.verdict().equals("DENIED"); }
    /**
     * A0-FG-19: the answer of the two readings of a list holding VIP policies. Identical decisions: that decision (no VIP policy
     * made a difference). Two definite and equal verdicts: that verdict, with no deciding rule unless both readings name the
     * same one. Two definite and differing verdicts: UNKNOWN, the deciding rule of each reading listed as undecidable. An
     * UNKNOWN in either reading stays UNKNOWN; a definite reading never overrides it.
     */
    private static Decision vipReadings(Decision external, Decision mapped) {
        if (external.equals(mapped)) return external;
        boolean extDefinite = definite(external), mapDefinite = definite(mapped);
        if (extDefinite && mapDefinite) {
            if (external.verdict().equals(mapped.verdict()))
                return new Decision(external.verdict(), FGT_VIP_EXTIP_MAPPED_AGREE, Objects.equals(external.rule(), mapped.rule()) ? external.rule() : null, List.of());
            List<Map<String, Object>> rows = new ArrayList<>();
            for (Decision decision : List.of(external, mapped)) {
                if (decision.rule() == null) continue;
                var row = new LinkedHashMap<>(decision.rule()); row.put("lookupReason", FGT_VIP_EXTIP_MAPPED_UNPROVEN);
                if (!rows.contains(row)) rows.add(row);
            }
            return new Decision("UNKNOWN", FGT_VIP_EXTIP_MAPPED_UNPROVEN, null, List.copyOf(rows));
        }
        if (extDefinite || mapDefinite) return extDefinite ? mapped : external;
        List<Map<String, Object>> rows = new ArrayList<>(external.undecidable());
        for (var row : mapped.undecidable()) if (!rows.contains(row)) rows.add(row);
        if (rows.size() > 128) throw new Unknown("analysis budget");
        String reason = external.reason().equals(mapped.reason()) || rows.isEmpty() ? external.reason() : "earlier rule could match";
        return new Decision("UNKNOWN", reason, Objects.equals(external.rule(), mapped.rule()) ? external.rule() : null, List.copyOf(rows));
    }
    /** A static VIP of the VDOM: the external address range(s) and the mapped range(s); {@code null} where a value did not parse. */
    private record VipTarget(List<long[]> external, List<long[]> mapped, boolean portForward) {}
    private static List<VipTarget> vipTargets(PolicySnapshot snapshot, Budget budget) {
        List<VipTarget> out = new ArrayList<>();
        for (PolicyObject object : snapshot.objects().values()) {
            budget.spend();
            if (object.values().stream().noneMatch(v -> v.startsWith("vip-mapped: "))) continue;
            List<long[]> external = new ArrayList<>(), mapped = new ArrayList<>(); boolean portForward = false;
            for (String value : object.values()) {
                try {
                    if (value.startsWith("ip-netmask: ")) external.add(PolicyRuleQuery.interval(value.substring(12)));
                    else if (value.startsWith("ip-range: ")) external.add(PolicyRuleQuery.interval(value.substring(10)));
                    else if (value.startsWith("vip-mapped: ")) for (String part : value.substring(12).split(",")) mapped.add(PolicyRuleQuery.interval(part));
                    else if (value.startsWith("vip-mappedport: ")) portForward = true;
                } catch (IllegalArgumentException invalid) { external = null; break; }
            }
            // A VIP whose addresses did not parse may translate anything: no range is known.
            out.add(external == null || external.isEmpty() || mapped.isEmpty() ? new VipTarget(null, null, true) : new VipTarget(external, mapped, portForward));
        }
        return out;
    }
    /**
     * A0-FG-20 (the default {@code match-vip enable} is HIGH, 7.4 CLI table; "a deny policy also matches the VIP's mapped
     * address" is MEDIUM): whether a deny policy that does not cover the queried address may still match the address a
     * VIP translates it to. An accept policy's {@code match-vip} is not used. A policy carrying an explicit match-vip or
     * match-vip-only option is already an unsupported rule constraint, so only the default reaches here. Source and
     * ingress interface are not changed by destination NAT and may rule the policy out; the destination interface is
     * routed on the mapped address and the service port may be translated, so those are used only where no port is mapped.
     */
    private static boolean matchVipMayMatch(Entry entry, Query query, Range source, Range destination, List<VipTarget> vips, Budget budget) {
        if (ALLOWING_ACTIONS.contains(entry.rule().action()) || entry.rule().extras().containsKey("fgt-vip")) return false;
        var selectors = entry.match().selectors(); boolean portForward = false, relevant = false, mappedOverlap = false;
        for (VipTarget vip : vips) {
            budget.spend();
            if (vip.external() == null) { relevant = true; mappedOverlap = true; portForward = true; continue; }
            boolean hit = false;
            for (long[] e : vip.external()) hit |= e[0] <= destination.end() && e[1] >= destination.start();
            if (!hit) continue;
            relevant = true; portForward |= vip.portForward();
            for (long[] m : vip.mapped()) mappedOverlap |= overlaps(selectors.get(1), "ipv4", new Range(m[0], m[1]));
        }
        if (!relevant || !mappedOverlap) return false;
        if (!portForward && !query.service().equals("any")) {
            String protocol = query.service().substring(0, 3); long port = Long.parseLong(query.service().substring(4));
            if (!covers(selectors.get(2), protocol, new Range(port, port), budget)) return false;
        }
        Set<String> from = entry.match().placements().getOrDefault("from", Set.of());
        return from.isEmpty() || from.contains("any") || query.sourceZone().isEmpty() || from.contains(query.sourceZone());
    }
    /**
     * FortiGate after the last policy (A0-FG-3, A0-FG-10): the mapper's implicit section holds a synthetic intrazone
     * allow per zone with {@code intrazone allow}, then the implicit deny. With only the implicit deny, a packet no policy
     * matched is denied; a zone's intrazone allow is not evaluated here (zone membership is not compared by name), so it
     * makes the fall-through UNKNOWN. A missing or ambiguous implicit section is UNKNOWN as well.
     */
    private static String fgtFallThrough(PolicySnapshot snapshot, Budget budget) {
        int sections = 0; boolean denyOnly = false;
        for (Section section : snapshot.sections()) {
            budget.spend();
            if (!"FGT implicit".equals(section.source())) continue;
            sections++;
            denyOnly = section.rules().size() == 1 && "deny".equals(section.rules().get(0).action())
                && Boolean.TRUE.equals(section.rules().get(0).enabled())
                && List.of("any").equals(section.rules().get(0).extras().get("from")) && List.of("any").equals(section.rules().get(0).extras().get("to"));
        }
        return sections == 1 && denyOnly ? FGT_IMPLICIT_DENY : FGT_INTRAZONE_UNKNOWN;
    }
    /**
     * The evaluation a query needs on an ASA policy: the ingress "in" list, then the global list, then the egress "out"
     * list, each normalized once (with {@link #ASA_LIST_WORK}) and reused. A list too large for that budget makes the
     * query UNKNOWN ("analysis budget"), never a partial answer.
     */
    private static Evaluation asaLists(PolicySnapshot snapshot, Evaluation evaluation, Query query) {
        Asa asa = evaluation.asa(); List<Entry> entries = new ArrayList<>();
        for (String key : List.of("in:" + query.sourceZone(), "global", "out:" + query.destinationZone())) {
            Integer layer = asa.lists().get(key);
            if (layer == null) continue;
            List<Entry> list = asa.normalized().computeIfAbsent(layer, l -> {
                var budget = new Budget(ASA_LIST_WORK); var resolver = new Resolver(snapshot.objects(), budget); Section section = asa.sections().get(l);
                List<Entry> out = new ArrayList<>();
                try {
                    for (Rule rule : section.rules()) {
                        budget.spend();
                        if (Boolean.FALSE.equals(rule.enabled())) continue;
                        Match match = normalize(snapshot, section, rule, resolver, true);
                        out.add(new Entry(section, rule, match, l, match.problem() == null ? null : partial(snapshot, section, rule, resolver)));
                    }
                } catch (Unknown exhausted) { return null; }
                return List.copyOf(out);
            });
            if (list == null) throw new Unknown("analysis budget");
            entries.addAll(list);
        }
        return new Evaluation(entries, List.of(), asa, evaluation.expired());
    }
    /** The binding an ASA access-group section stands for, proven by the mapper's opaque section id, or null. */
    private static String asaBinding(PolicySnapshot snapshot, Section section) {
        String id = snapshot.metadata().id(), name = section.name();
        if (id == null || id.isBlank() || name == null || section.parentRuleId() != null) return null;
        if (name.equals("global") && ref(id, "global").equals(section.id())) return "global";
        for (String direction : List.of("in", "out")) {
            String suffix = " " + direction;
            if (name.endsWith(suffix)) {
                String nameif = name.substring(0, name.length() - suffix.length());
                if (!nameif.isEmpty() && ref(id, direction, nameif).equals(section.id())) return direction + ":" + nameif;
            }
        }
        return null;
    }
    /** The mapper's interface table object ("asa-interfaces": nameif / security-level pairs and the same-security flags). */
    private static Asa asaInterfaces(PolicySnapshot snapshot, Map<String, Integer> lists, Map<Integer, Section> sections) {
        Map<String, Integer> levels = new HashMap<>(); Set<String> interfaces = new HashSet<>();
        boolean inter = false, intra = false, known = false; int found = 0;
        for (var object : snapshot.objects().values()) {
            if (!"asa-interfaces".equals(object.type())) continue;
            found++; known = "RESOLVED".equals(object.status());
            String nameif = null;
            for (String value : object.values()) {
                int split = value.indexOf(": "); if (split < 0) { known = false; continue; }
                String key = value.substring(0, split), v = value.substring(split + 2);
                switch (key) {
                    case "nameif" -> { nameif = v; interfaces.add(v); }
                    case "physical" -> { if (nameif == null) known = false; }
                    case "security-level" -> {
                        if (nameif == null) { known = false; break; }
                        try { levels.put(nameif, Integer.parseInt(v)); } catch (NumberFormatException unknown) { levels.put(nameif, null); }
                        nameif = null;
                    }
                    case "same-security-inter" -> inter = v.equals("true");
                    case "same-security-intra" -> intra = v.equals("true");
                    default -> known = false;
                }
            }
        }
        return new Asa(Map.copyOf(lists), Collections.unmodifiableMap(levels), Set.copyOf(interfaces), inter, intra, known && found == 1,
            Map.copyOf(sections), Collections.synchronizedMap(new HashMap<>()));
    }
    /**
     * Cisco ASA, one packet from ingress interface {@code sourceZone} to egress interface {@code destinationZone} (nameif):
     * <ol>
     * <li>Same security level: denied before any access rule unless same-security-traffic permits it (A0-ASA-5).</li>
     * <li>Inbound: the ingress interface's "in" list, then the global list, then the implicit deny (A0-ASA-1, A0-ASA-3).
     * With neither list, higher to lower security level is allowed (A0-ASA-4a); anything else is UNKNOWN (A0-ASA-4b/4c
     * stay UNKNOWN by the PO decision record 2026-11-14 item 4).</li>
     * <li>Outbound: the egress interface's "out" list, then its implicit deny (A0-ASA-1, A0-ASA-2).</li>
     * </ol>
     * Both directions must allow: a DENIED step decides, otherwise any UNKNOWN step makes the answer UNKNOWN. Addresses are
     * the real (untranslated) ones (A0-ASA-6); NAT and routing are not evaluated.
     */
    private static Decision asa(PolicySnapshot snapshot, Evaluation evaluation, Query query, Range source, Range destination, Budget budget) {
        String in = query.sourceZone(), out = query.destinationZone(); Asa asa = evaluation.asa();
        if (in.isEmpty() || out.isEmpty()) return new Decision("UNKNOWN", "zone or target required", null, List.of());
        if (asa == null || !asa.known() || !asa.interfaces().contains(in) || !asa.interfaces().contains(out)
                || asa.levels().get(in) == null || asa.levels().get(out) == null)
            return new Decision("UNKNOWN", ASA_INTERFACE_UNKNOWN, null, List.of());
        int levelIn = asa.levels().get(in), levelOut = asa.levels().get(out);
        if (in.equals(out) && !asa.intra()) return new Decision("DENIED", ASA_SAME_INTRA, null, List.of());
        if (!in.equals(out) && levelIn == levelOut && !asa.inter()) return new Decision("DENIED", ASA_SAME_INTER, null, List.of());
        List<Map<String, Object>> steps = new ArrayList<>(); List<Map<String, Object>> undecidable = new ArrayList<>();
        Integer inbound = asa.lists().get("in:" + in), global = asa.lists().get("global"), outbound = asa.lists().get("out:" + out);
        Decision first;
        if (inbound == null && global == null)
            first = levelIn > levelOut ? new Decision("ALLOWED", ASA_LEVEL_ALLOW, null, List.of()) : new Decision("UNKNOWN", ASA_LEVEL_UNPROVEN, null, List.of());
        else first = list(snapshot, evaluation, query, source, destination, budget, l -> Objects.equals(l, inbound) || Objects.equals(l, global));
        Decision second = outbound == null ? null : list(snapshot, evaluation, query, source, destination, budget, l -> l == outbound);
        for (Decision step : second == null ? List.of(first) : List.of(first, second)) {
            var row = new LinkedHashMap<String, Object>();
            row.put("number", steps.size() + 1); row.put("verdict", step.verdict()); row.put("lookupReason", step.reason());
            row.put("decidingRule", step.rule()); row.put("undecidableRules", step.undecidable()); steps.add(row);
            undecidable.addAll(step.undecidable());
            if (undecidable.size() > 128) throw new Unknown("analysis budget");
        }
        if (second == null) return new Decision(first.verdict(), first.reason(), first.rule(), first.undecidable(), List.copyOf(steps));
        for (Decision step : List.of(first, second))
            if (step.verdict().equals("DENIED")) return new Decision("DENIED", step.reason(), step.rule(), step.undecidable(), List.copyOf(steps));
        boolean unknown = first.verdict().equals("UNKNOWN") || second.verdict().equals("UNKNOWN");
        return new Decision(unknown ? "UNKNOWN" : "ALLOWED", ASA_RESULTS, null, List.copyOf(undecidable), List.copyOf(steps));
    }
    /** First match over the given access lists in stored order; no match and nothing undecidable is the implicit deny. */
    private static Decision list(PolicySnapshot snapshot, Evaluation evaluation, Query query, Range source, Range destination, Budget budget,
            java.util.function.IntPredicate layers) {
        Decision decision = decide(snapshot, evaluation.entries(), query, source, destination, budget, null, layers, 0, false);
        if (decision.rule() == null && decision.undecidable().isEmpty()) return new Decision("DENIED", ASA_IMPLICIT_DENY, null, List.of());
        return decision;
    }
    private static boolean disjoint(Partial prior, Range source, Range destination, Query query) {
        var selectors = prior.selectors();
        if (selectors.get(0) != null && !overlaps(selectors.get(0), "ipv4", source)) return true;
        if (selectors.get(1) != null && !overlaps(selectors.get(1), "ipv4", destination)) return true;
        if (selectors.get(2) != null && !query.service().equals("any")) {
            long port = Long.parseLong(query.service().substring(4));
            if (!overlaps(selectors.get(2), query.service().substring(0, 3), new Range(port, port))) return true;
        }
        return false;
    }
    /** Some address or port of {@code range} lies in the selector (an any selector overlaps everything). */
    private static boolean overlaps(Selector selector, String family, Range range) {
        if (selector.any()) return true;
        for (Range r : selector.ranges().getOrDefault(family, List.of())) if (r.start() <= range.end() && r.end() >= range.start()) return true;
        return false;
    }
    private static boolean covers(Selector selector, String family, Range range, Budget budget) {
        return contains(selector, new Selector(false, Map.of(family, List.of(range))), budget);
    }
    /**
     * As above; {@code frugal}: a cell of several parts holds one address when one of its parts does, and merged ranges are
     * searched instead of walked, so a question costs a step per rule dimension, not one per address range before the match.
     */
    private static boolean covers(Selector selector, String family, Range range, Budget budget, boolean frugal) {
        if (!frugal) return covers(selector, family, range, budget);
        if (selector.any()) return true;
        var ranges = selector.ranges();
        if (ranges instanceof Parts cell) {
            if (range.start() == range.end()) {
                for (Selector part : cell.parts) {
                    budget.spend();
                    if (covers(part, family, range, budget, true)) return true;
                }
                return false;
            }
            ranges = cell.merge(budget);
        }
        budget.spend();
        // Sorted and disjoint: only the last range starting at or before the queried one can hold it.
        List<Range> merged = ranges.getOrDefault(family, List.of());
        int low = 0, high = merged.size() - 1; Range candidate = null;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (merged.get(middle).start() <= range.start()) { candidate = merged.get(middle); low = middle + 1; }
            else high = middle - 1;
        }
        return candidate != null && candidate.end() >= range.end();
    }
    /**
     * The time state of the rules a result names, judged at the one instant of the lookup ({@code asOf}, the instant behind
     * {@code schedulesAsOf}). A rule row with a time restriction gains {@code timeStatus}, {@code expiring}, {@code timeStatusReason}
     * (only the closed zone word), {@code schedules} and {@code scheduleStates}, the same projection the rules list sends; a rule with no time limit
     * ("always") gains nothing. An unreadable state is "unknown", never "always" ({@link PolicyRuleMetrics#time}). The state never
     * changes which rule decides, and a verdict is never turned into a definite one by it.
     */
    private static final class RuleTimes {
        private static final com.fasterxml.jackson.databind.ObjectMapper JSON = new com.fasterxml.jackson.databind.ObjectMapper();
        private final Map<String, Rule> rules = new HashMap<>();
        private final Map<String, Map<String, Object>> fields = new HashMap<>();
        private final Map<String, PolicyObject> objects; private final Instant asOf; private final java.time.Duration horizon; private final String vendor;
        RuleTimes(PolicySnapshot snapshot, Map<String, PolicyObject> objects, Instant asOf, java.time.Duration horizon) {
            this.objects = objects == null ? snapshot.objects() : objects; this.asOf = asOf; this.horizon = horizon; this.vendor = snapshot.metadata().vendor();
            for (Section section : snapshot.sections()) for (Rule rule : section.rules()) rules.putIfAbsent(rule.id(), rule);
        }
        Decision stamp(Decision decision) {
            return new Decision(decision.verdict(), decision.reason(), row(decision.rule()), decision.undecidable().stream().map(this::row).toList(),
                decision.layers().stream().map(this::layer).toList(), decision.endLayerName(), decision.later());
        }
        private Map<String, Object> layer(Map<String, Object> layer) {
            var out = new LinkedHashMap<>(layer);
            if (layer.get("decidingRule") instanceof Map<?, ?> rule) out.put("decidingRule", row(cast(rule)));
            if (layer.get("undecidableRules") instanceof List<?> rows)
                out.put("undecidableRules", rows.stream().map(r -> r instanceof Map<?, ?> m ? row(cast(m)) : r).toList());
            return out;
        }
        @SuppressWarnings("unchecked") private static Map<String, Object> cast(Map<?, ?> map) { return (Map<String, Object>) map; }
        private Map<String, Object> row(Map<String, Object> row) {
            if (row == null || !(row.get("ruleId") instanceof String id) || !rules.containsKey(id)) return row;
            var time = fields.computeIfAbsent(id, key -> {
                var t = PolicyRuleMetrics.time(rules.get(key), objects, asOf, vendor, horizon);
                if (t.status().equals("always")) return Map.of();
                var out = new LinkedHashMap<String, Object>();
                out.put("timeStatus", t.status()); out.put("expiring", t.expiring());
                if (t.status().equals("unknown") && t.zoneUnknown()) out.put("timeStatusReason", PolicyQueryService.TIME_STATUS_REASON_ZONE);
                out.put("schedules", t.schedules().stream().map(schedule -> (Object) JSON.convertValue(schedule, Map.class)).toList());
                // One judgement per alternative at the lookup's one instant (the list's own projection): the line says "recurring" from the server's flag, never from a client reading.
                out.put("scheduleStates", t.schedules().stream().map(schedule -> (Object) PolicyScheduleState.of(schedule, asOf, horizon)).toList());
                return out;
            });
            if (time.isEmpty()) return row;
            var out = new LinkedHashMap<>(row); out.putAll(time); return out;
        }
    }
    private static Map<String, Object> rule(Entry entry) {
        return Map.of("ruleId", entry.rule().id(), "number", entry.rule().number(), "name", entry.rule().name(),
            "sectionId", entry.section().id(), "sectionName", entry.section().name(), "action", entry.rule().action());
    }
    private static String rangeText(Range range) { return ip(range.start()) + (range.start() == range.end() ? "" : "-" + ip(range.end())); }
    private static String ip(long value) { return (value >>> 24) + "." + ((value >>> 16) & 255) + "." + ((value >>> 8) & 255) + "." + (value & 255); }
}
