package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.CpObjectTypes;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One decision per rule (PO 2026-12-26; method in {@code docs/design/PO_DECISION_RECORD_2026_12_26_RULE_DECISIONS.md}): each
 * enabled accept rule of a security rulebase gets the answer of the first line of the method that applies, with the reasons,
 * the cautions, the rules it depends on and how much it opens. A decision is a proposal for a person: nothing here reads a
 * device, changes anything or proves that a rule is unused. The class does no I/O.
 *
 * <p>An access role in the source cell (amendment 2026-12-27) holds an unknown number of addresses: the rule is still
 * decided, from the rest, its open space is unknown and each of its answers carries {@link #SOURCE_IS_USER_GROUP}.</p>
 *
 * <p>Non-use (amendment 2026-12-27): a rule is disabled for it only when Policy Insights offers it as a removal candidate
 * ({@link PolicyInsights#unusedRemovalCandidate}); any other rule with an unused counter waits.</p>
 *
 * <p>The open space is a size (source addresses x destination addresses x protocol and port pairs), never a risk score.</p>
 */
final class PolicyRuleDecisions {
    private PolicyRuleDecisions() {}

    static final String DISABLE = "DISABLE", NARROW = "NARROW", CHANGE_SERVICE = "CHANGE_SERVICE", TURN_ON_LOG = "TURN_ON_LOG",
        WAIT = "WAIT", KEEP_PROTECTED = "KEEP_PROTECTED", KEEP = "KEEP", CANNOT_TELL = "CANNOT_TELL";
    /** The decisions in screen order. */
    static final List<String> CODES = List.of(DISABLE, NARROW, CHANGE_SERVICE, TURN_ON_LOG, WAIT, KEEP_PROTECTED, KEEP, CANNOT_TELL);

    static final String NO_HIT_RECORDED = "NO_HIT_RECORDED", LAST_HIT_OLD = "LAST_HIT_OLD",
        COVERED_BY_EARLIER_RULE = "COVERED_BY_EARLIER_RULE", WIDE_SOURCE = "WIDE_SOURCE", WIDE_DESTINATION = "WIDE_DESTINATION",
        WIDE_SERVICE = "WIDE_SERVICE", DYNAMIC_PORT_RANGE = "DYNAMIC_PORT_RANGE", NOT_LOGGED = "NOT_LOGGED",
        CHANGED_RECENTLY = "CHANGED_RECENTLY", UNUSED_NOT_PROVEN_YET = "UNUSED_NOT_PROVEN_YET",
        COVERING_RULE_WILL_CHANGE = "COVERING_RULE_WILL_CHANGE",
        PROTECTED_SITE = "PROTECTED_SITE", FIREWALL_OWN_RULE = "FIREWALL_OWN_RULE", NOTHING_TO_DO = "NOTHING_TO_DO",
        HITS_UNKNOWN = "HITS_UNKNOWN", CELL_UNREADABLE = "CELL_UNREADABLE";
    static final List<String> REASONS = List.of(NO_HIT_RECORDED, LAST_HIT_OLD, COVERED_BY_EARLIER_RULE, WIDE_SOURCE,
        WIDE_DESTINATION, WIDE_SERVICE, DYNAMIC_PORT_RANGE, NOT_LOGGED, CHANGED_RECENTLY, UNUSED_NOT_PROVEN_YET,
        COVERING_RULE_WILL_CHANGE, PROTECTED_SITE, FIREWALL_OWN_RULE, NOTHING_TO_DO, HITS_UNKNOWN, CELL_UNREADABLE);

    static final String PROTECTED_SIDE_STAYS = "PROTECTED_SIDE_STAYS", HIDES_LOWER_RULES = "HIDES_LOWER_RULES",
        USED_NEAR_THRESHOLD = "USED_NEAR_THRESHOLD", NOT_USED = "NOT_USED", CONFIRM_IN_LOGS = "CONFIRM_IN_LOGS",
        SOURCE_IS_USER_GROUP = "SOURCE_IS_USER_GROUP";
    static final List<String> CAUTIONS = List.of(PROTECTED_SIDE_STAYS, HIDES_LOWER_RULES, USED_NEAR_THRESHOLD, NOT_USED, CONFIRM_IN_LOGS,
        SOURCE_IS_USER_GROUP);
    /** The CSV says this caution as the screen does, not as its code. */
    static final String SOURCE_IS_USER_GROUP_WORDS =
        "Source is a user group: its addresses are not known here, so the decision rests on use, destination and service.";

    static final String SOURCE = "source", DESTINATION = "destination", SERVICE = "service";
    static final List<String> FIELDS = List.of(SOURCE, DESTINATION, SERVICE);

    /** The row orders: the largest open space first (the default), or the policy's own order. */
    static final String ORDER_OPEN_SPACE = "open-space", ORDER_RULE = "rule";
    static final List<String> ORDERS = List.of(ORDER_OPEN_SPACE, ORDER_RULE);

    /** The other vendors carry no hit data. */
    static final Set<String> VENDORS = Set.of("CP", "PAN");
    static final int PAGE_SIZE = 100, RECENT_DAYS = 60, NEAR_DAYS = 30, MAX_RELATED = 20;
    static final long WIDE_ADDRESSES = 65_536, WIDE_PORTS = 100;
    private static final long DYNAMIC_LOW = 1024, DYNAMIC_SIZE = 10_000, DYNAMIC_HIGH = 65_000;
    private static final long ALL_ADDRESSES = 1L << 32, ALL_PORTS = 65_536;
    /** A covering rule with one of these answers is going to change, so what it covers has to wait. */
    private static final Set<String> WILL_CHANGE = Set.of(NARROW, CHANGE_SERVICE, TURN_ON_LOG, DISABLE);
    private static final Set<String> NARROWING = Set.of(NARROW, CHANGE_SERVICE, TURN_ON_LOG);
    private static final Set<String> CP_LOGGED = Set.of("Log", "Detailed Log", "Extended Log");
    private static final Set<String> GATEWAY_TYPES;
    static {
        var types = new HashSet<>(CpObjectTypes.GATEWAY_TYPES);
        types.addAll(List.of("gateway", "cluster", "vsx-cluster", "vsx-gateway", "vsx-cluster-member"));
        GATEWAY_TYPES = Set.copyOf(types);
    }

    record Related(String ruleId, int number) {}

    /** One assessed rule. {@code openSpace} null is UNKNOWN; {@code logged} null is UNKNOWN. */
    record Entry(Rule rule, String sectionName, String decision, List<String> reasons, List<String> cautions,
            List<Related> related, List<String> wideFields, BigInteger openSpace, Boolean logged) {
        private Entry with(String decision, List<String> reasons, List<String> cautions, List<Related> related) {
            return new Entry(rule, sectionName, decision, reasons, cautions, related, wideFields, openSpace, logged);
        }
    }

    /**
     * {@code entries} are in the default order: largest open space first, unknown last, then rule number. {@code inRuleOrder} are
     * the same entries in the policy's own order, across sections.
     */
    record Result(List<Entry> entries, List<Entry> inRuleOrder, int assessed, int notAssessed) {
        /** The rules of one decision; every assessed rule for an empty code. */
        List<Entry> list(String decision) {
            return list(decision, ORDER_OPEN_SPACE);
        }
        /** The same rules in the asked order, one of {@link #ORDERS}. */
        List<Entry> list(String decision, String order) {
            var all = ORDER_RULE.equals(order) ? inRuleOrder : entries;
            return decision.isEmpty() ? all : all.stream().filter(e -> e.decision().equals(decision)).toList();
        }
        List<Map<String, Object>> counts() {
            return CODES.stream().map(code -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", code);
                var rules = list(code);
                m.put("count", rules.size());
                // By the first reason only, so that these add up to the decision's count.
                m.put("reasons", REASONS.stream().<Map<String, Object>>mapMulti((reason, out) -> {
                    long count = rules.stream().filter(e -> e.reasons().get(0).equals(reason)).count();
                    if (count == 0) return;
                    Map<String, Object> split = new LinkedHashMap<>();
                    split.put("id", reason);
                    split.put("count", count);
                    out.accept(split);
                }).toList());
                return m;
            }).toList();
        }
    }

    /**
     * Reads every rule of {@code snapshot} once. {@code snapshot} carries the joined objects; {@code assessments} are the
     * hygiene verdicts of the same {@code unusedDays} (the unused finding and the earlier covering rule are read from them);
     * {@code dates} the reference dates of {@link RuleReferenceDates}; {@code observation} how long the package and its
     * unused-counter rules have been observed, as the I10 list reads it.
     */
    static Result evaluate(PolicySnapshot snapshot, Map<String, PolicyHygiene.Assessment> assessments,
            Map<String, RuleReferenceDates.Dates> dates, ProtectedSites sites, int unusedDays,
            PolicyObservationFacts.Result observation) {
        var reader = new CellReader(snapshot, sites);
        Map<String, Entry> first = new LinkedHashMap<>();
        Map<String, String> covers = new HashMap<>();
        Map<String, Integer> numbers = new HashMap<>();
        List<Entry> order = new ArrayList<>();
        int notAssessed = 0;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                numbers.putIfAbsent(rule.id(), rule.number());
                if (Boolean.FALSE.equals(rule.enabled())) continue;
                String action = rule.action();
                boolean unknownAction = action == null || action.isBlank() || "UNKNOWN".equals(action);
                if (!unknownAction && !PolicyNormalization.ALLOWING_ACTIONS.contains(action)) continue;
                if (unknownAction || rule.enabled() == null) { notAssessed++; continue; }
                var assessment = assessments.get(rule.id());
                String cover = PolicyInsights.provenRedundantCover(snapshot, assessment);
                if (cover != null) covers.put(rule.id(), cover);
                Entry entry = decide(snapshot, reader, numbers, section, rule, assessment, cover,
                    dates.getOrDefault(rule.id(), RuleReferenceDates.Dates.UNKNOWN), unusedDays, observation);
                first.putIfAbsent(rule.id(), entry);
                order.add(entry);
            }
        }
        // Second pass, over the first answers only (no recursion): what a changing rule covers waits for it.
        Map<String, List<Related>> hides = new HashMap<>();
        List<Entry> entries = new ArrayList<>(order.size());
        for (Entry entry : order) {
            String cover = covers.get(entry.rule().id());
            Entry earlier = cover == null ? null : first.get(cover);
            // Waiting for proof of non-use does not end the wait for the covering rule: that rule still hides this one.
            boolean follows = entry.decision().equals(DISABLE) || entry.reasons().contains(UNUSED_NOT_PROVEN_YET);
            if (earlier == null || !follows || !WILL_CHANGE.contains(earlier.decision())) {
                entries.add(entry);
                continue;
            }
            entries.add(entry.with(WAIT, List.of(COVERING_RULE_WILL_CHANGE),
                entry.cautions().contains(SOURCE_IS_USER_GROUP) ? List.of(SOURCE_IS_USER_GROUP) : List.of(),
                List.of(new Related(cover, numbers.getOrDefault(cover, 0)))));
            if (NARROWING.contains(earlier.decision()))
                hides.computeIfAbsent(cover, k -> new ArrayList<>()).add(new Related(entry.rule().id(), entry.rule().number()));
        }
        entries.replaceAll(entry -> {
            var lower = hides.get(entry.rule().id());
            if (lower == null) return entry;
            List<String> cautions = new ArrayList<>(entry.cautions());
            cautions.add(HIDES_LOWER_RULES);
            return entry.with(entry.decision(), entry.reasons(), List.copyOf(cautions),
                List.copyOf(lower.subList(0, Math.min(MAX_RELATED, lower.size()))));
        });
        List<Entry> inRuleOrder = List.copyOf(entries);
        // A stable sort: rules that tie keep the policy's own order.
        entries.sort(Comparator.<Entry, BigInteger>comparing(Entry::openSpace, Comparator.nullsLast(Comparator.reverseOrder()))
            .thenComparingInt(e -> e.rule().number()));
        return new Result(List.copyOf(entries), inRuleOrder, entries.size(), notAssessed);
    }

    /** The first line of the method that applies to one rule, without the "covering rule will change" test. */
    private static Entry decide(PolicySnapshot snapshot, CellReader reader, Map<String, Integer> numbers, Section section, Rule rule,
            PolicyHygiene.Assessment assessment, String cover, RuleReferenceDates.Dates dates, int unusedDays,
            PolicyObservationFacts.Result observation) {
        Addresses source = reader.addresses(rule.source()), destination = reader.addresses(rule.destination());
        Ports service = reader.ports(rule.service());
        Boolean logged = logged(snapshot.metadata().vendor(), rule);
        // A user group can be read as a source only; as a destination it is one more object that cannot be resolved.
        if (source.unreadable || destination.unreadable || destination.userGroup || service.unreadable)
            return new Entry(rule, section.name(), CANNOT_TELL, List.of(CELL_UNREADABLE), List.of(), List.of(), List.of(), null, logged);
        Entry entry = decideRead(snapshot, numbers, section, rule, assessment, cover, dates, unusedDays, observation, source,
            destination, service, logged);
        if (!source.userGroup) return entry;
        List<String> cautions = new ArrayList<>(entry.cautions());
        cautions.add(SOURCE_IS_USER_GROUP);
        return entry.with(entry.decision(), entry.reasons(), List.copyOf(cautions), entry.related());
    }

    /** Lines 1 to 7, for a rule whose cells could be read. */
    private static Entry decideRead(PolicySnapshot snapshot, Map<String, Integer> numbers, Section section, Rule rule,
            PolicyHygiene.Assessment assessment, String cover, RuleReferenceDates.Dates dates, int unusedDays,
            PolicyObservationFacts.Result observation, Addresses source, Addresses destination, Ports service, Boolean logged) {

        List<String> wide = new ArrayList<>();
        if (source.wide()) wide.add(SOURCE);
        if (destination.wide()) wide.add(DESTINATION);
        if (service.wide()) wide.add(SERVICE);
        BigInteger pairs = service.pairs();
        BigInteger openSpace = source.sizeUnknown || destination.sizeUnknown || pairs == null ? null
            : BigInteger.valueOf(size(source.ranges)).multiply(BigInteger.valueOf(size(destination.ranges))).multiply(pairs);
        Entry base = new Entry(rule, section.name(), KEEP, List.of(), List.of(), List.of(), List.copyOf(wide), openSpace, logged);

        if (source.gatewaysOnly && destination.gatewaysOnly)
            return base.with(KEEP, List.of(FIREWALL_OWN_RULE), List.of(), List.of());

        var hits = rule.hitCounts();
        Instant counted = hits == null ? null : instant(hits.collectedAt());
        Instant anchor = counted != null ? counted : instant(snapshot.metadata().collectedAt());
        if (dates.at() != null && anchor != null && Duration.between(dates.at(), anchor).compareTo(Duration.ofDays(RECENT_DAYS)) <= 0)
            return base.with(WAIT, List.of(CHANGED_RECENTLY), List.of(), List.of());

        boolean unused = assessment != null && assessment.findings().stream().anyMatch(f -> f.findingClass().equals("unused"));
        boolean unknownHits = !unused && PolicyUnusedRules.gap(snapshot, hits) != null;
        boolean isProtected = source.isProtected || destination.isProtected;
        if (isProtected && (wide.isEmpty() || unused))
            return base.with(KEEP_PROTECTED, List.of(PROTECTED_SITE), unused ? List.of(NOT_USED) : List.of(), List.of());

        if (unused) {
            if (!PolicyInsights.unusedRemovalCandidate(snapshot.metadata(), rule, unusedDays, observation, dates))
                return base.with(WAIT, List.of(UNUSED_NOT_PROVEN_YET), List.of(), List.of());
            Instant last = instant(hits.lastHit());
            List<String> cautions = new ArrayList<>(List.of(CONFIRM_IN_LOGS));
            if (last != null && counted != null && !last.isBefore(counted.minus(Duration.ofDays((long) unusedDays + NEAR_DAYS))))
                cautions.add(USED_NEAR_THRESHOLD);
            return base.with(DISABLE, List.of(last == null ? NO_HIT_RECORDED : LAST_HIT_OLD), List.copyOf(cautions), List.of());
        }
        // The covering rule is earlier, so its number is already read.
        if (cover != null) return base.with(DISABLE, List.of(COVERED_BY_EARLIER_RULE), List.of(),
            List.of(new Related(cover, numbers.getOrDefault(cover, 0))));
        if (!wide.isEmpty()) {
            List<String> cautions = isProtected ? List.of(PROTECTED_SIDE_STAYS) : List.of();
            if (Boolean.FALSE.equals(logged)) return base.with(TURN_ON_LOG, List.of(NOT_LOGGED), cautions, List.of());
            if (wide.equals(List.of(SERVICE)) && service.wideOnlyDynamic())
                return base.with(CHANGE_SERVICE, List.of(DYNAMIC_PORT_RANGE), cautions, List.of());
            return base.with(NARROW, wide.stream().map(field -> field.equals(SOURCE) ? WIDE_SOURCE
                : field.equals(DESTINATION) ? WIDE_DESTINATION : WIDE_SERVICE).toList(), cautions, List.of());
        }
        return base.with(KEEP, unknownHits ? List.of(NOTHING_TO_DO, HITS_UNKNOWN) : List.of(NOTHING_TO_DO), List.of(), List.of());
    }

    /** Whether the rule logs what it accepts, or null when the stored word does not say. Only a proven "off" asks for logging. */
    static Boolean logged(String vendor, Rule rule) {
        String log = rule.log();
        if (log == null) return null;
        if ("CP".equals(vendor)) return "None".equals(log) ? Boolean.FALSE : CP_LOGGED.contains(log) ? Boolean.TRUE : null;
        if ("PAN".equals(vendor) && log.matches("start=(yes|no|UNKNOWN), end=(yes|no|UNKNOWN)"))
            return log.contains("=yes") ? Boolean.TRUE : "start=no, end=no".equals(log) ? Boolean.FALSE : null;
        return null;
    }

    private static Instant instant(String value) {
        if (value == null) return null;
        try { return Instant.parse(value); } catch (RuntimeException unreadable) { return null; }
    }

    /** Sorted ranges in which overlapping and adjacent ones are one. */
    private static List<long[]> merge(Collection<long[]> ranges) {
        List<long[]> sorted = new ArrayList<>(ranges);
        sorted.sort(Comparator.comparingLong(r -> r[0]));
        List<long[]> out = new ArrayList<>();
        for (long[] range : sorted) {
            long[] last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && range[0] <= last[1] + 1) last[1] = Math.max(last[1], range[1]);
            else out.add(new long[]{range[0], range[1]});
        }
        return out;
    }

    private static long size(List<long[]> merged) {
        long total = 0;
        for (long[] range : merged) total += range[1] - range[0] + 1;
        return total;
    }

    private static boolean longRange(List<long[]> merged, long atLeast) {
        return merged.stream().anyMatch(r -> r[1] - r[0] + 1 >= atLeast);
    }

    /** What one address reference or cell holds. {@code ranges} are merged. */
    private static final class Addresses {
        boolean unreadable, sizeUnknown, isProtected, userGroup, gatewaysOnly = true;
        List<long[]> ranges = List.of();
        boolean wide() { return longRange(ranges, WIDE_ADDRESSES); }
    }

    /** What one service reference or cell holds. {@code portless}: something in it has no tcp or udp ports to count. */
    private static final class Ports {
        boolean unreadable, any, portless;
        List<long[]> tcp = List.of(), udp = List.of();
        boolean wide() { return any || longRange(tcp, WIDE_PORTS) || longRange(udp, WIDE_PORTS); }
        boolean wideOnlyDynamic() {
            return !any && java.util.stream.Stream.concat(tcp.stream(), udp.stream()).filter(r -> r[1] - r[0] + 1 >= WIDE_PORTS)
                .allMatch(r -> r[0] >= DYNAMIC_LOW && r[1] - r[0] + 1 >= DYNAMIC_SIZE && r[1] >= DYNAMIC_HIGH);
        }
        /** The (protocol, port) pairs, or null when they cannot be counted. */
        BigInteger pairs() {
            if (any) return BigInteger.valueOf(2 * ALL_PORTS);
            if (portless || tcp.isEmpty() && udp.isEmpty()) return null;
            return BigInteger.valueOf(size(tcp) + size(udp));
        }
    }

    /**
     * Reads the cells of one snapshot, each object once. An address or service object is read by the same resolver the Zone
     * Matrix uses; only groups are walked here, and a firewall or management object is taken with the addresses it lists
     * (that resolver reads it as unsupported).
     */
    private static final class CellReader {
        private final PolicySnapshot snapshot;
        private final ProtectedSites sites;
        private final Map<String, Addresses> addressMemo = new HashMap<>();
        private final Map<String, Ports> portMemo = new HashMap<>();
        private static final int MAX_DEPTH = 32;
        private final Set<String> path = new HashSet<>();
        private int depthCuts;

        CellReader(PolicySnapshot snapshot, ProtectedSites sites) {
            this.snapshot = snapshot;
            this.sites = sites;
        }

        Addresses addresses(Cell cell) {
            if (cell.negated() || cell.refs().isEmpty()) {
                var out = new Addresses();
                out.unreadable = true;
                return out;
            }
            return combine(cell.refs().stream().map(this::address).toList());
        }

        private static Addresses combine(List<Addresses> parts) {
            var out = new Addresses();
            List<long[]> ranges = new ArrayList<>();
            for (var part : parts) {
                out.unreadable |= part.unreadable;
                out.sizeUnknown |= part.sizeUnknown;
                out.isProtected |= part.isProtected;
                out.gatewaysOnly &= part.gatewaysOnly;
                out.userGroup |= part.userGroup;
                ranges.addAll(part.ranges);
            }
            out.ranges = merge(ranges);
            return out;
        }

        private Addresses address(String id) {
            var known = addressMemo.get(id);
            if (known != null) return known;
            var o = snapshot.objects().get(id);
            Addresses out;
            if (o != null && group(o)) {
                boolean tooDeep = path.size() >= MAX_DEPTH;
                if (tooDeep || !path.add(id)) {
                    if (tooDeep) depthCuts++;
                    out = new Addresses();
                    out.unreadable = true;
                    return out;
                }
                int before = depthCuts;
                out = combine(o.members().stream().map(this::address).toList());
                path.remove(id);
                // A result cut by the depth limit depends on where the walk started: it is read again elsewhere.
                if (depthCuts != before) return out;
            } else out = addressLeaf(id, o);
            addressMemo.put(id, out);
            return out;
        }

        private Addresses addressLeaf(String id, PolicyObject o) {
            var out = new Addresses();
            out.gatewaysOnly = false;
            if (o == null) { out.unreadable = true; return out; }
            // An access role: who it is is decided when the rule is enforced. It adds no range, so it is never wide,
            // protected or a firewall object.
            if ("access-role".equals(o.type()) && "DYNAMIC".equals(o.status())) {
                out.userGroup = true;
                out.sizeUnknown = true;
                return out;
            }
            List<long[]> ranges = new ArrayList<>();
            try {
                if (GATEWAY_TYPES.contains(o.type())) {
                    if (!"RESOLVED".equals(o.status())) { out.unreadable = true; return out; }
                    out.gatewaysOnly = true;
                    for (String value : o.values())
                        if ((value.startsWith("gateway-ipv4: ") || value.startsWith("ipv4-address: ")) && !value.endsWith(": "))
                            ranges.add(PolicyRuleQuery.interval(value.substring(value.indexOf(": ") + 2)));
                    out.sizeUnknown = ranges.isEmpty();
                } else {
                    var bound = ZoneMatrixPolicyBridge.resolveAddressCell(snapshot, new Cell(List.of(id), false), false,
                        new PolicyNormalization.Budget(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET));
                    if (bound.notEvaluableReason() != null || bound.lowerIpv4().isEmpty()) { out.unreadable = true; return out; }
                    for (var range : bound.lowerIpv4()) ranges.add(new long[]{range.start(), range.end()});
                }
            } catch (RuntimeException unreadable) {
                out.unreadable = true;
                return out;
            }
            out.ranges = merge(ranges);
            out.isProtected = !out.ranges.isEmpty() && out.ranges.stream().allMatch(r -> sites.covers(r[0], r[1]));
            return out;
        }

        Ports ports(Cell cell) {
            if (cell.negated() || cell.refs().isEmpty()) {
                var out = new Ports();
                out.unreadable = true;
                return out;
            }
            return combinePorts(cell.refs().stream().map(this::port).toList());
        }

        private static Ports combinePorts(List<Ports> parts) {
            var out = new Ports();
            List<long[]> tcp = new ArrayList<>(), udp = new ArrayList<>();
            for (var part : parts) {
                out.unreadable |= part.unreadable;
                out.any |= part.any;
                out.portless |= part.portless;
                tcp.addAll(part.tcp);
                udp.addAll(part.udp);
            }
            out.tcp = merge(tcp);
            out.udp = merge(udp);
            // Both protocols complete is the same opening as Any.
            out.any |= size(out.tcp) == ALL_PORTS && size(out.udp) == ALL_PORTS;
            return out;
        }

        private Ports port(String id) {
            var known = portMemo.get(id);
            if (known != null) return known;
            var o = snapshot.objects().get(id);
            Ports out;
            if (o != null && group(o)) {
                boolean tooDeep = path.size() >= MAX_DEPTH;
                if (tooDeep || !path.add(id)) {
                    if (tooDeep) depthCuts++;
                    out = new Ports();
                    out.unreadable = true;
                    return out;
                }
                int before = depthCuts;
                out = combinePorts(o.members().stream().map(this::port).toList());
                path.remove(id);
                // A result cut by the depth limit depends on where the walk started: it is read again elsewhere.
                if (depthCuts != before) return out;
            } else out = portLeaf(id, o);
            portMemo.put(id, out);
            return out;
        }

        private Ports portLeaf(String id, PolicyObject o) {
            var out = new Ports();
            if (o == null) { out.unreadable = true; return out; }
            String vendor = snapshot.metadata().vendor();
            boolean resolved = "RESOLVED".equals(o.status());
            if (resolved && "any".equals(o.type())) { out.any = true; return out; }
            // The ports of application-default, of an application and of a protocol without ports are not stored.
            if (resolved && ("PAN".equals(vendor) && id.equals(PolicySnapshot.ref(snapshot.metadata().id(), "service", "application-default"))
                    || ZoneMatrixPolicyBridge.isCpApplicationObject(o) && !"application-group".equals(o.type())
                    || portless(o))) {
                out.portless = true;
                return out;
            }
            try {
                var bound = ZoneMatrixPolicyBridge.resolveServiceAndApplication(snapshot, new Cell(List.of(id), false),
                    new Cell(List.of(), false), vendor, new PolicyNormalization.Budget(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET));
                if (bound.notEvaluableReason() != null) { out.unreadable = true; return out; }
                if (bound.lowerAny()) { out.any = true; return out; }
                List<long[]> tcp = new ArrayList<>(), udp = new ArrayList<>();
                bound.lowerPorts().forEach((protocol, ranges) -> {
                    var into = "tcp".equals(protocol) ? tcp : "udp".equals(protocol) ? udp : null;
                    if (into == null) out.portless = true;
                    else for (var range : ranges) into.add(new long[]{range.low(), range.high()});
                });
                out.tcp = merge(tcp);
                out.udp = merge(udp);
                out.portless |= tcp.isEmpty() && udp.isEmpty();
            } catch (RuntimeException unreadable) {
                out.unreadable = true;
            }
            return out;
        }

        private static boolean portless(PolicyObject o) {
            return o.type().matches("service-(icmp6?|other|sctp|dce-rpc|rpc)")
                || o.values().stream().anyMatch(v -> v.startsWith("protocol: ") && !v.equals("protocol: tcp") && !v.equals("protocol: udp"));
        }

        /** A group with stored members; an empty or dynamic one is read (and refused) by the resolver. */
        private static boolean group(PolicyObject o) {
            return "RESOLVED".equals(o.status()) && !o.members().isEmpty()
                && Set.of("group", "address-group", "service-group", "application-group").contains(o.type())
                && o.values().stream().allMatch(v -> v.startsWith("color: "));
        }
    }

    /** The wire row of one rule, unmasked; names leave only through the AIView projection of the response. */
    static Map<String, Object> row(Entry entry) {
        Rule rule = entry.rule();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleId", rule.id());
        // The manager's own identifier of the rule, opaque; never derived when the manager stored none.
        m.put("ruleUid", rule.uuid() == null || rule.uuid().isEmpty() ? null : rule.uuid());
        m.put("number", rule.number());
        m.put("name", rule.name());
        m.put("sectionName", entry.sectionName());
        m.put(SOURCE, PolicyRiskyRules.cell(rule.source()));
        m.put(DESTINATION, PolicyRiskyRules.cell(rule.destination()));
        m.put(SERVICE, PolicyRiskyRules.cell(rule.service()));
        m.put("application", PolicyRiskyRules.cell(rule.application()));
        // The wire key is the Palo Alto field name for every vendor, so one masking rule covers the identities.
        m.put("source-user", PolicyRiskyRules.identities(rule));
        m.put("ruleDecision", entry.decision());
        m.put("decisionReasons", entry.reasons());
        m.put("decisionCautions", entry.cautions());
        m.put("relatedRules", entry.related().stream().map(r -> {
            Map<String, Object> ref = new LinkedHashMap<>();
            ref.put("ruleId", r.ruleId());
            ref.put("number", r.number());
            return ref;
        }).toList());
        m.put("wideFields", entry.wideFields());
        m.put("openSpace", entry.openSpace() == null ? null : entry.openSpace().toString());
        m.put("openSpaceKnown", entry.openSpace() != null);
        var hits = rule.hitCounts();
        m.put("hits", hits == null ? null : hits.hits());
        m.put("lastHit", hits == null ? null : hits.lastHit());
        m.put("logged", entry.logged());
        return m;
    }

    static final String CSV_HEADER = "Rule number,Section,Rule name,Decision,Reasons,Cautions,Related rules,Wide fields,"
        + "Open space,Source,Destination,Service,Application,Users,Logged,Hits,Last hit,Rule id,Rule UID\r\n";

    /**
     * The CSV of rows already projected for the caller ({@link #row} maps and object views, masked for AIView).
     * {@code oldestFirstHit} is the policy fact a zero-hit rule's "Last hit" cell is worded with ({@link PolicyZeroHits}).
     */
    static byte[] csv(List<?> rows, List<?> objects, String oldestFirstHit) {
        Map<Object, Object> names = new HashMap<>();
        for (Object item : objects) if (item instanceof Map<?, ?> o) names.put(o.get("id"), o.get("name"));
        StringBuilder csv = new StringBuilder(CSV_HEADER);
        for (Object item : rows) {
            Map<?, ?> row = (Map<?, ?>) item;
            var related = row.get("relatedRules") instanceof List<?> list ? list.stream()
                .map(ref -> ref instanceof Map<?, ?> r ? String.valueOf(r.get("number")) : "UNKNOWN").toList() : List.of();
            var fields = java.util.Arrays.asList(row.get("number"), row.get("sectionName"), row.get("name"),
                row.get("ruleDecision"), PolicyRiskyRules.joined(row.get("decisionReasons")),
                cautionText(row.get("decisionCautions")), PolicyRiskyRules.joined(related),
                PolicyRiskyRules.joined(row.get("wideFields")),
                row.get("openSpace") == null ? "UNKNOWN" : row.get("openSpace"),
                PolicyRiskyRules.cellText(row.get(SOURCE), names), PolicyRiskyRules.cellText(row.get(DESTINATION), names),
                PolicyRiskyRules.cellText(row.get(SERVICE), names), PolicyRiskyRules.cellText(row.get("application"), names),
                PolicyRiskyRules.joined(row.get("source-user")),
                Boolean.TRUE.equals(row.get("logged")) ? "yes" : Boolean.FALSE.equals(row.get("logged")) ? "no" : "UNKNOWN",
                row.get("hits"),
                PolicyZeroHits.applies(row.get("hits"), row.get("lastHit")) ? PolicyZeroHits.sentence(oldestFirstHit) : row.get("lastHit"),
                row.get("ruleId"), row.get("ruleUid") == null ? "UNKNOWN" : row.get("ruleUid"));
            csv.append(fields.stream().map(PolicyQueryService::csvCell).collect(java.util.stream.Collectors.joining(","))).append("\r\n");
        }
        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static Object cautionText(Object cautions) {
        return PolicyRiskyRules.joined(cautions instanceof List<?> list
            ? list.stream().map(code -> SOURCE_IS_USER_GROUP.equals(code) ? SOURCE_IS_USER_GROUP_WORDS : code).toList() : cautions);
    }
}
