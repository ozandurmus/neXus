package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysis.Seen;
import com.securityexpert.nexus.ui2.service.search.IpInventorySearch;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CancellationException;
import java.util.function.Function;
import java.util.function.LongFunction;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The practical proposal beside the exact one (docs/design/PO_DECISION_RECORD_2026_12_26_PRACTICAL_NARROWING_FROM_A_LOG.md):
 * named findings that leave traffic out, write a network instead of changing addresses, or merge similar rules. Each can be switched
 * off. A rule may open combinations nobody was seen using, never anything the broad rule does not allow; both are checked on the
 * result, and a failed check gives no rules. Used only by {@link RuleTighteningAnalysis}; nothing is stored.
 *
 * <p>Two further levels stand beside it in {@code levels}. {@link #EXACT_CLEAN}: the exact synthesis of what is left after the findings
 * that leave traffic out. {@link #FEWEST}: the practical rules, with several addresses of one known network written as that network,
 * merged within wider bounds; it therefore allows everything the practical rules allow. Each level is checked from its written entries
 * ({@link RuleTighteningValidator}) and has its own work budget, so a level that fails leaves the others standing.
 */
final class RuleTighteningPractical {
    private RuleTighteningPractical() {}

    static final String FIREWALL_OWN_ADDRESS = "FIREWALL_OWN_ADDRESS", PORT_SWEEP = "PORT_SWEEP", CLIENT_SOURCE = "CLIENT_SOURCE",
        RARE_FLOW = "RARE_FLOW", STOPPED_SOURCE = "STOPPED_SOURCE", CHANGING_ADDRESSES = "CHANGING_ADDRESSES", SIMILAR_RULES = "SIMILAR_RULES",
        SCANNING_SOURCE = "SCANNING_SOURCE";
    private static final Set<String> KINDS = Set.of(FIREWALL_OWN_ADDRESS, PORT_SWEEP, SCANNING_SOURCE, CLIENT_SOURCE, RARE_FLOW, STOPPED_SOURCE, CHANGING_ADDRESSES, SIMILAR_RULES);
    static final String RULE_LIMIT = "RULE_LIMIT_EXCEEDED", ENTRY_LIMIT = "ENTRY_LIMIT_EXCEEDED", NOTHING_LEFT = "ONLY_LEFT_OUT_FLOWS",
        CHECK_FAILED = "PRACTICAL_CHECK_FAILED", BUDGET = "ANALYSIS_BUDGET_EXCEEDED", LEVEL_CHECK_FAILED = "LEVEL_CHECK_FAILED";
    static final String EXACT_CLEAN = "EXACT_CLEAN", FEWEST = "FEWEST";

    /** The thresholds of the decision record. */
    static final int SWEEP_PORTS = 10, SWEEP_MOST_ALLOWED_PORTS = 1000, CLIENT_MOST_DAYS = 3, RARE_MOST_COUNT = 10, RARE_LOG_DAYS = 30,
        STOPPED_GAP_DAYS = 14, STOPPED_LOG_DAYS = 45, STOPPED_LEAST_DAYS = 5, CHANGING_ADDRESS_COUNT = 5, CHANGING_EDGE_COUNT = 2,
        LAST_WEEK_DAYS = 7, SHORTEST_PREFIX = 16, MERGE_PERCENT = 25, MERGE_SMALL = 50, REPLAY_LOG_DAYS = 45, MOST_VALUES = 50;
    /** A source is scanning on a day when it reached this many distinct destinations, or this many distinct ports, on that day. */
    static final int SCAN_DESTINATIONS = 50, SCAN_PORTS = 50;
    /** The thresholds of the fewest-rules level (amendments of the same record): /16 is the largest network it writes itself. */
    static final int FEWEST_ADDRESS_COUNT = 3, FEWEST_SHORTEST_PREFIX = 16;
    /** When two rules may be merged: at most {@code percent} unobserved, or at most {@code few} while no more than {@code fewPercent}. */
    record Bounds(int percent, int few, int fewPercent) {}
    static final Bounds SIMILAR = new Bounds(MERGE_PERCENT, MERGE_SMALL, 50), WIDE = new Bounds(75, 500, 75);
    private static final long TOKEN = 1L << 32;
    private static final int WORK = 20_000_000;

    /** The smallest IPAM network that holds an address. {@code client}: its role is Client. */
    record Network(long start, int prefix, boolean client, String name) {
        long end() { return start + (1L << (32 - prefix)) - 1; }
        String text() { return RouObservedValueSets.dotted(start) + "/" + prefix; }
        @Override public String toString() { return "Network[redacted]"; }
    }
    /** Stored facts about addresses; an address without a fact is simply absent. */
    interface Facts {
        Facts NONE = new Facts() {
            @Override public Set<Long> firewallAddresses(Set<Long> among) { return Set.of(); }
            @Override public Map<Long, Network> networksOf(Set<Long> addresses) { return Map.of(); }
        };
        /** Those of {@code among} that are an address of a firewall interface in the stored inventory. */
        Set<Long> firewallAddresses(Set<Long> among);
        Map<Long, Network> networksOf(Set<Long> addresses);
    }
    /** What the operator asked for. {@code levelWork} is the work one level may take for its proof and its count. */
    record Options(Facts facts, Set<String> off, int levelWork) {
        Options(Facts facts, Set<String> off) { this(facts, off, WORK); }
    }
    /** The rows of one relation per day index, for the replay. */
    static final class Daily {
        int[] day = new int[1]; long[] count = new long[1]; int size;
        void add(int index, long n) {
            for (int i = size - 1; i >= 0; i--) if (day[i] == index) { count[i] += n; return; }
            if (size == day.length) { day = Arrays.copyOf(day, size * 2); count = Arrays.copyOf(count, size * 2); }
            day[size] = index; count[size++] = n;
        }
    }

    private static final Pattern OFF_ID = Pattern.compile(CHANGING_ADDRESSES + ":([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}|(?:"
        + PORT_SWEEP + "|" + SCANNING_SOURCE + "):([0-9]{1,3}\\.){3}[0-9]{1,3}");

    /** Takes {@code practical} and {@code practicalOff} out of {@code mapping}; null when the practical proposal was not asked for. */
    static Options take(Map<String, String> mapping, Facts facts) {
        boolean asked = mapping.containsKey("practical"), switched = mapping.containsKey("practicalOff");
        String practical = mapping.remove("practical"), list = mapping.remove("practicalOff");
        if (asked && !"true".equals(practical)) throw new IllegalArgumentException("CSV_MAPPING: practical must be true or absent");
        if (switched && !asked) throw new IllegalArgumentException("CSV_MAPPING: practicalOff needs practical");
        var off = new HashSet<String>();
        if (list != null && !list.isBlank()) for (String id : list.split(",", -1)) {
            String trimmed = id.trim();
            if (!KINDS.contains(trimmed) && !OFF_ID.matcher(trimmed).matches()) throw new IllegalArgumentException("CSV_MAPPING: practicalOff holds an unknown finding id");
            off.add(trimmed);
        }
        return asked ? new Options(facts, off) : null;
    }

    /** The stored inventory and IPAM list; a missing store gives no fact. Each is read once per call. */
    static Facts stored(TransactionBoundary transactions, IpamNetworkRepository ipam) {
        return new Facts() {
            @Override public Set<Long> firewallAddresses(Set<Long> among) {
                if (transactions == null) return Set.of();
                List<String> addresses = transactions.inTransaction(db -> db.fetch(IpInventorySearch.LATEST + """
                    select distinct host(search_inet(a.address)) as address
                    from device_interface_address a join device_interface i using (interface_id)
                    join latest l on i.run_id = l.run_id and i.context = l.context
                    where a.family = 'ipv4'
                    """).map(record -> record.get("address", String.class)));
                var out = new HashSet<Long>();
                for (String address : addresses) {
                    Long value = address(address);
                    if (value != null && among.contains(value)) out.add(value);
                }
                return out;
            }
            @Override public Map<Long, Network> networksOf(Set<Long> addresses) {
                return ipam == null ? Map.of() : smallest(ipam.all(), addresses);
            }
        };
    }

    /** The smallest active IPv4 block per address. Views that disagree on the role of one block make it no client network. */
    static Map<Long, Network> smallest(List<IpamNetworkRepository.Network> rows, Set<Long> addresses) {
        List<Map<Long, Network>> byPrefix = new ArrayList<>();
        for (int i = 0; i <= 32; i++) byPrefix.add(new HashMap<>());
        var sorted = new ArrayList<>(rows);
        sorted.sort(Comparator.comparing((IpamNetworkRepository.Network n) -> n.row().view(), Comparator.nullsFirst(Comparator.naturalOrder()))
            .thenComparing(IpamNetworkRepository.Network::id));
        for (var row : sorted) {
            if (!IpamNetworkRepository.ACTIVE.equals(row.state())) continue;
            String block = row.row().block(); int slash = block.indexOf('/');
            Long start = slash < 0 ? null : address(block.substring(0, slash));
            if (start == null || !block.substring(slash + 1).matches("[0-9]{1,2}")) continue;
            int prefix = Integer.parseInt(block.substring(slash + 1));
            if (prefix > 32) continue;
            String comment = row.row().comment();
            var network = new Network(start, prefix, "client".equalsIgnoreCase(row.effectiveRole()), comment == null || comment.isBlank() ? null : comment);
            byPrefix.get(prefix).merge(start, network, (a, b) -> new Network(a.start(), a.prefix(), a.client() && b.client(), a.name()));
        }
        var out = new HashMap<Long, Network>();
        for (long address : addresses) for (int prefix = 32; prefix >= 0; prefix--) {
            Network found = byPrefix.get(prefix).get(address & (0xffffffffL << (32 - prefix)) & 0xffffffffL);
            if (found != null) { out.put(address, found); break; }
        }
        return out;
    }

    private static Long address(String text) {
        if (text == null) return null;
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) return null;
        long value = 0;
        for (String octet : octets) {
            if (!octet.matches("[0-9]{1,3}") || Integer.parseInt(octet) > 255) return null;
            value = value * 256 + Integer.parseInt(octet);
        }
        return value;
    }

    /** One kept or left-out relation; {@code days} counts from the first day of the log. */
    private record Item(Flow flow, long count, BitSet days, Instant first, Instant last) {}
    private record Stored(Set<Long> firewall, Map<Long, Network> networks) {}
    /** What the whole log says, the same for every computation. */
    private record Context(Stored facts, Set<String> off, boolean timed, long firstDay, int span, Box original, BigInteger portsAllowed, Limits limits) {}
    private static final class Finding {
        final String id, kind, effect; final boolean applied; Network network;
        /** Only for a scanning source: its busiest scan day. */
        ScanDay scan;
        List<String> values = new ArrayList<>(); List<Item> items = new ArrayList<>();
        Finding(String id, String kind, String effect, boolean applied) { this.id = id; this.kind = kind; this.effect = effect; this.applied = applied; }
    }
    /** What a source reached on one day; {@code day} counts from the first day of the log. */
    private record ScanDay(int day, int destinations, int ports) {}
    /** The scan days of one source and the busiest of them: most destinations and ports together, the earliest on a tie. */
    private record Scan(BitSet days, ScanDay busiest) {}
    /** One practical rule as ranges over real addresses, and as it is written. */
    private record Shape(List<Range> source, List<Range> destination, List<Range> service, RuleTightening.Proposed written) {}
    /** {@code base} is what the fewest-rules level builds on; null when the computation ended before it. */
    private record Computed(List<Finding> findings, Set<Flow> leftOut, List<Shape> rules, String reason, Base base) {}
    /** What remains: the relations with written networks as tokens, and the rules before the entry and rule limits. */
    private record Base(Set<Flow> relations, List<Network> written, List<List<List<Long>>> rules) {}
    /** One level: its written rules as ranges over real addresses, or the closed reason there are none. */
    private record Level(List<Shape> rules, String reason) {
        static Level none(String reason) { return new Level(List.of(), reason); }
    }

    /**
     * The {@code practical} part of the answer. {@code days} maps the day index of {@link Seen#days} to a date; {@code timed} says
     * that every row of every relation has a time.
     */
    static Map<String, Object> evaluate(Options options, Map<Flow, Seen> flows, Map<Flow, Daily> daily, List<LocalDate> days, boolean timed,
            Box original, BigInteger portsAllowed, Limits limits, int rulesExact) {
        long start = Long.MAX_VALUE, end = Long.MIN_VALUE;
        for (Seen seen : flows.values()) if (seen.days != null) for (int i = seen.days.nextSetBit(0); i >= 0; i = seen.days.nextSetBit(i + 1)) {
            start = Math.min(start, days.get(i).toEpochDay()); end = Math.max(end, days.get(i).toEpochDay());
        }
        int span = start > end ? 0 : (int) Math.min(Integer.MAX_VALUE / 4, end - start + 1);
        var items = new ArrayList<Item>(flows.size()); var sources = new HashSet<Long>(); var destinations = new HashSet<Long>();
        for (var entry : flows.entrySet()) {
            Seen seen = entry.getValue(); var offsets = new BitSet();
            if (seen.days != null) for (int i = seen.days.nextSetBit(0); i >= 0; i = seen.days.nextSetBit(i + 1)) offsets.set((int) (days.get(i).toEpochDay() - start));
            items.add(new Item(entry.getKey(), seen.count, offsets, seen.first, seen.last));
            sources.add(entry.getKey().source()); destinations.add(entry.getKey().destination());
        }
        items.sort(Comparator.comparing(Item::flow));
        var both = new HashSet<>(sources); both.addAll(destinations);
        var facts = new Stored(options.facts().firewallAddresses(destinations), options.facts().networksOf(both));
        var context = new Context(facts, options.off(), timed, start, span, original, portsAllowed, limits);
        Computed full = compute(items, context);
        List<Item> kept = items.stream().filter(i -> !full.leftOut().contains(i.flow())).toList();

        var reasons = new ArrayList<String>();
        Described described = Described.NONE;
        if (full.reason() != null) reasons.add(full.reason());
        else {
            var matcher = new Matcher(full.rules());
            boolean lost = kept.stream().anyMatch(item -> matcher.rules(item.flow()).isEmpty());
            BigInteger union = union(full.rules(), original, WORK);
            if (lost || !inside(full.rules(), original)) reasons.add(CHECK_FAILED);
            else if (union == null) reasons.add(BUDGET);
            else described = describe(full.rules(), items, full.leftOut(), union);
        }
        var rules = described.rules(); var positions = described.positions();
        BigInteger unobserved = described.unobserved(); long coveredCount = described.coveredCount();

        var findings = new ArrayList<Map<String, Object>>();
        for (Finding finding : full.findings()) {
            if (finding.kind.equals(SIMILAR_RULES)) {
                // The values are positions among the rules shown: the merged ones, or those that would be merged.
                if (rules.isEmpty()) continue;
                for (String position : finding.values) finding.items.addAll(positions.get(Integer.parseInt(position) - 1));
            }
            var view = new LinkedHashMap<String, Object>();
            view.put("id", finding.id); view.put("kind", finding.kind); view.put("applied", finding.applied); view.put("effect", finding.effect);
            view.put("values", List.copyOf(finding.values.subList(0, Math.min(MOST_VALUES, finding.values.size())))); view.put("valuesTotal", finding.values.size());
            if (finding.network != null) {
                view.put("network", finding.network.text()); view.put("networkName", finding.network.name());
                view.put("networkAddresses", 1L << (32 - finding.network.prefix()));
            }
            if (finding.scan != null) {
                view.put("scanDay", LocalDate.ofEpochDay(start + finding.scan.day()).toString());
                view.put("scanDestinations", finding.scan.destinations()); view.put("scanPorts", finding.scan.ports());
            }
            basis(view, finding.items);
            findings.add(view);
        }
        var out = new LinkedHashMap<String, Object>();
        out.put("findings", findings); out.put("rules", rules); out.put("rulesExact", rulesExact); out.put("rulesPractical", rules.size());
        long leftCount = 0;
        for (Item item : items) if (full.leftOut().contains(item.flow())) leftCount += item.count();
        out.put("coveredFlows", rules.isEmpty() ? 0 : kept.size()); out.put("coveredCount", coveredCount);
        out.put("leftOutFlows", full.leftOut().size()); out.put("leftOutCount", leftCount);
        out.put("unobservedCombinations", unobserved.toString());
        boolean replayable = timed && span >= REPLAY_LOG_DAYS;
        Learned learned = replayable ? learn(items, daily, days, start, context) : null;
        out.put("replay", rules.isEmpty() || learned == null ? null : replay(learned, kept, daily, days, start));
        out.put("reasons", reasons);
        out.put("levels", levels(full, kept, items, learned, daily, days, start, context, options.levelWork()));
        return out;
    }

    /** The rules as shown, the kept relations of each and what they open together. */
    private record Described(List<Map<String, Object>> rules, List<List<Item>> positions, BigInteger unobserved, long coveredCount) {
        static final Described NONE = new Described(List.of(), List.of(), BigInteger.ZERO, 0);
    }

    /**
     * Call only with proven rules. A relation counts in the first rule that holds it; a left-out one that a rule holds is not unobserved.
     * {@code union} is what the rules allow together, or null when every rule allows only what was observed.
     */
    private static Described describe(List<Shape> shapes, List<Item> items, Set<Flow> leftOut, BigInteger union) {
        var matcher = new Matcher(shapes);
        var observed = new long[shapes.size()]; long inAny = 0;
        var positions = new ArrayList<List<Item>>();
        for (int r = 0; r < shapes.size(); r++) positions.add(new ArrayList<>());
        for (Item item : items) {
            BitSet held = matcher.rules(item.flow());
            for (int r = held.nextSetBit(0); r >= 0; r = held.nextSetBit(r + 1)) observed[r]++;
            if (!held.isEmpty()) inAny++;
            if (!held.isEmpty() && !leftOut.contains(item.flow())) positions.get(held.nextSetBit(0)).add(item);
        }
        var rules = new ArrayList<Map<String, Object>>(shapes.size()); long coveredCount = 0;
        for (int r = 0; r < shapes.size(); r++) {
            Shape shape = shapes.get(r);
            var view = new LinkedHashMap<String, Object>();
            view.put("position", r + 1); view.put("source", shape.written().source()); view.put("destination", shape.written().destination());
            view.put("service", shape.written().service());
            basis(view, positions.get(r));
            view.put("unobservedCombinations", union == null ? "0" : size(shape.source()).multiply(size(shape.destination())).multiply(size(shape.service()))
                .subtract(BigInteger.valueOf(observed[r])).toString());
            rules.add(view);
            for (Item item : positions.get(r)) coveredCount += item.count();
        }
        return new Described(rules, positions, union == null ? BigInteger.ZERO : union.subtract(BigInteger.valueOf(inAny)), coveredCount);
    }

    private static Map<String, Object> levelView(String id, Level level, List<Item> kept, List<Item> all, Set<Flow> leftOut, Box original, int work) {
        String reason = level.reason();
        Described described = Described.NONE;
        if (reason == null) {
            // The exact rules were proven to allow only observed relations, so there is nothing to count.
            BigInteger union = id.equals(EXACT_CLEAN) ? null : union(level.rules(), original, work);
            if (union == null && !id.equals(EXACT_CLEAN)) reason = BUDGET;
            else described = describe(level.rules(), all, leftOut, union);
        }
        long keptCount = 0, leftCount = 0;
        for (Item item : all) if (leftOut.contains(item.flow())) leftCount += item.count();
        for (Item item : kept) keptCount += item.count();
        var out = new LinkedHashMap<String, Object>();
        out.put("id", id); out.put("rules", described.rules()); out.put("ruleCount", described.rules().size());
        out.put("unobservedCombinations", described.unobserved().toString());
        out.put("coveredFlows", reason == null ? kept.size() : 0); out.put("coveredCount", reason == null ? keptCount : 0);
        out.put("leftOutFlows", leftOut.size()); out.put("leftOutCount", leftCount);
        out.put("reasons", reason == null ? List.of() : List.of(reason));
        return out;
    }

    private static String failed(List<RuleTighteningValidator.Check> checks) {
        if (checks.stream().anyMatch(c -> c.result().equals(RuleTighteningValidator.FAIL))) return LEVEL_CHECK_FAILED;
        if (checks.stream().allMatch(c -> c.result().equals(RuleTighteningValidator.PASS))) return null;
        // Undecided for a numbered rule is the work limit; without a number the entries could not be read.
        return checks.stream().anyMatch(c -> c.rule() > 0) ? BUDGET : LEVEL_CHECK_FAILED;
    }

    private static List<Range> parsed(int cell, List<String> entries) {
        var dimension = PolicyInsightsObservedNarrower.Dimension.values()[cell];
        return entries.stream().map(e -> PolicyInsightsObservedNarrowerFacts.parse(dimension, e)).map(r -> new Range(r.start(), r.end())).toList();
    }

    /**
     * Side, network, opposite value and service of a relation whose address on that side could be written as its network: a known
     * network of at most /16, not switched off, and wholly inside the broad rule. Null otherwise.
     */
    private static List<Long> group(Flow flow, int side, Context context, Map<List<Long>, Boolean> usable) {
        long value = side == 0 ? flow.source() : flow.destination();
        Network network = value < TOKEN ? context.facts().networks().get(value) : null;
        if (network == null || network.prefix() < FEWEST_SHORTEST_PREFIX || context.off().contains(CHANGING_ADDRESSES)
                || context.off().contains(CHANGING_ADDRESSES + ":" + network.text())) return null;
        if (!usable.computeIfAbsent(List.of((long) side, network.start(), (long) network.prefix()), k -> within(network, side, context.original()))) return null;
        return List.of((long) side, network.start(), (long) network.prefix(), side == 0 ? flow.destination() : flow.source(), flow.service());
    }

    private static boolean within(Network network, int cell, Box original) {
        var dims = new ArrayList<>(original.dims());
        dims.set(cell, new Dim(false, Map.of("ipv4", List.of(new Range(network.start(), network.end())))));
        return PolicyRegion.residual(new Box(dims), List.of(original), new Budget(WORK)).covered();
    }

    private static boolean tooLong(Shape shape, int maxEntries) {
        return Math.max(shape.written().source().size(), Math.max(shape.written().destination().size(), shape.written().service().size())) > maxEntries;
    }

    private static void basis(Map<String, Object> view, List<Item> items) {
        var total = new Seen(); var days = new BitSet();
        for (Item item : items) {
            total.add(item.count(), item.first());
            if (item.last() != null) total.add(0, item.last());
            days.or(item.days());
        }
        RuleTighteningAnalysis.basis(view, items.size(), total);
        view.put("daysSeen", days.cardinality());
    }

    /** The first two thirds of the days: what is in them, and what each proposal makes of it. */
    private record Learned(int cut, int span, Context context, List<Item> items, Set<Flow> known, Computed computed) {}

    private static Learned learn(List<Item> all, Map<Flow, Daily> daily, List<LocalDate> days, long start, Context whole) {
        int cut = whole.span() * 2 / 3;
        var learned = new ArrayList<Item>(); var known = new HashSet<Flow>();
        for (Item item : all) {
            var early = item.days().get(0, cut);
            if (early.isEmpty()) continue;
            Daily of = daily.get(item.flow()); long count = 0;
            for (int i = 0; i < of.size; i++) if (days.get(of.day[i]).toEpochDay() - start < cut) count += of.count[i];
            learned.add(new Item(item.flow(), count, early, null, null));
            known.add(item.flow());
        }
        if (learned.isEmpty()) return null;
        var context = new Context(whole.facts(), whole.off(), true, whole.firstDay(), cut, whole.original(), whole.portsAllowed(), whole.limits());
        return new Learned(cut, whole.span(), context, learned, known, compute(learned, context));
    }

    /** The rows of the later days of the kept relations, and those of them that {@code allowed} does not hold. */
    private record Cut(long replayed, long cut) {}
    private static Cut cut(Learned learned, List<Item> kept, Map<Flow, Daily> daily, List<LocalDate> days, long start, Predicate<Flow> allowed) {
        long replayed = 0, lost = 0;
        for (Item item : kept) {
            Daily of = daily.get(item.flow()); long count = 0;
            for (int i = 0; i < of.size; i++) if (days.get(of.day[i]).toEpochDay() - start >= learned.cut()) count += of.count[i];
            if (count == 0) continue;
            replayed += count;
            if (!allowed.test(item.flow())) lost += count;
        }
        return new Cut(replayed, lost);
    }

    private static Map<String, Object> replayWindow(Learned learned, long replayed) {
        var out = new LinkedHashMap<String, Object>();
        out.put("learnedDays", learned.cut()); out.put("replayedDays", learned.span() - learned.cut()); out.put("replayedCount", replayed);
        return out;
    }

    /**
     * Both proposals learned from the first part, the rest replayed against them. The exact rules are the learned relations themselves,
     * so they need no synthesis here. Null when no practical rules come out of the first part.
     */
    private static Map<String, Object> replay(Learned learned, List<Item> kept, Map<Flow, Daily> daily, List<LocalDate> days, long start) {
        if (learned.computed().reason() != null) return null;
        var matcher = new Matcher(learned.computed().rules());
        Cut exact = cut(learned, kept, daily, days, start, learned.known()::contains);
        Cut practical = cut(learned, kept, daily, days, start, flow -> !matcher.rules(flow).isEmpty());
        var out = replayWindow(learned, exact.replayed());
        out.put("exactCut", exact.cut()); out.put("practicalCut", practical.cut());
        return out;
    }

    private static List<Map<String, Object>> levels(Computed full, List<Item> kept, List<Item> all, Learned learned, Map<Flow, Daily> daily,
            List<LocalDate> days, long start, Context context, int work) {
        var out = new ArrayList<Map<String, Object>>(2);
        for (String id : new String[]{EXACT_CLEAN, FEWEST}) {
            interrupted();
            Level level = id.equals(EXACT_CLEAN) ? exactClean(kept, context) : fewest(full, all, context);
            var view = levelView(id, level, kept, all, full.leftOut(), context.original(), work);
            Map<String, Object> replay = null;
            if (learned != null && !((List<?>) view.get("rules")).isEmpty()) {
                Predicate<Flow> allowed = learnedRules(id, learned);
                if (allowed != null) {
                    Cut cut = cut(learned, kept, daily, days, start, allowed);
                    replay = replayWindow(learned, cut.replayed()); replay.put("cut", cut.cut());
                }
            }
            view.put("replay", replay);
            out.add(view);
        }
        return out;
    }

    /** What the level learned from the first part allows; null when the level gives no rules there. */
    private static Predicate<Flow> learnedRules(String id, Learned learned) {
        if (id.equals(EXACT_CLEAN)) {
            // The exact rules of the learned relations allow exactly those of them that no finding left out.
            return flow -> learned.known().contains(flow) && !learned.computed().leftOut().contains(flow);
        }
        Level level = fewest(learned.computed(), learned.items(), learned.context());
        if (level.reason() != null) return null;
        var matcher = new Matcher(level.rules());
        return flow -> !matcher.rules(flow).isEmpty();
    }

    /** The exact rules of what is left after the leaving findings: no network, no merging, no unobserved combination. */
    private static Level exactClean(List<Item> kept, Context context) {
        if (kept.isEmpty()) return Level.none(NOTHING_LEFT);
        var relations = new HashSet<Flow>();
        for (Item item : kept) relations.add(item.flow());
        var synthesis = RuleTightening.synthesize(relations, context.limits());
        if (!synthesis.withinLimits()) return Level.none(synthesis.rulesNeeded() > context.limits().maxRules() ? RULE_LIMIT : ENTRY_LIMIT);
        var checks = RuleTighteningValidator.validate(synthesis.rules(), relations, context.original());
        String failed = failed(checks);
        if (failed != null) return Level.none(failed);
        var shapes = new ArrayList<Shape>(synthesis.rules().size());
        for (var rule : synthesis.rules()) shapes.add(new Shape(parsed(0, rule.source()), parsed(1, rule.destination()), parsed(2, rule.service()), rule));
        return new Level(shapes, null);
    }

    /**
     * The practical rules before their limits, widened: where at least {@link #FEWEST_ADDRESS_COUNT} addresses of one known network
     * were observed with the same service and the same opposite address, the rules that hold those relations write the network; then
     * the same merging with wider bounds. Every step only widens a rule, so the result allows all the practical rules allow. A switch
     * that is off for a network, or for merging, is off here too.
     */
    private static Level fewest(Computed practical, List<Item> items, Context context) {
        Base base = practical.base();
        if (base == null) return Level.none(practical.reason() == null ? NOTHING_LEFT : practical.reason());
        var usable = new HashMap<List<Long>, Boolean>();
        var groups = new HashMap<List<Long>, Set<Long>>();
        for (Flow flow : base.relations()) {
            interrupted();
            for (int side = 0; side < 2; side++) {
                List<Long> group = group(flow, side, context, usable);
                if (group != null) groups.computeIfAbsent(group, k -> new HashSet<>(4)).add(side == 0 ? flow.source() : flow.destination());
            }
        }
        // The networks each rule writes, per address side.
        var marked = new ArrayList<List<Set<List<Long>>>>(base.rules().size());
        for (int r = 0; r < base.rules().size(); r++) marked.add(List.of(new HashSet<>(), new HashSet<>()));
        var holding = new Holding(base.rules());
        for (Flow flow : base.relations()) for (int side = 0; side < 2; side++) {
            List<Long> group = group(flow, side, context, usable);
            if (group != null && groups.get(group).size() >= FEWEST_ADDRESS_COUNT) marked.get(holding.first(flow)).get(side).add(group.subList(1, 3));
        }

        var written = new ArrayList<>(base.written());
        var tokens = new HashMap<List<Long>, Long>();
        var rules = new ArrayList<List<List<Long>>>(base.rules().size());
        // Which replacements each rule made: source address to token, destination address to token.
        var replaced = new ArrayList<List<Map<Long, Long>>>(base.rules().size());
        for (int r = 0; r < base.rules().size(); r++) {
            var cells = new ArrayList<>(base.rules().get(r));
            var made = new ArrayList<Map<Long, Long>>(2);
            for (int side = 0; side < 2; side++) {
                var changed = new HashMap<Long, Long>();
                var values = new TreeSet<Long>();
                for (long value : cells.get(side)) {
                    Network network = value < TOKEN ? context.facts().networks().get(value) : null;
                    List<Long> key = network == null ? null : List.of(network.start(), (long) network.prefix());
                    if (key != null && marked.get(r).get(side).contains(key)) {
                        long token = tokens.computeIfAbsent(key, k -> { written.add(network); return TOKEN + 2L * (written.size() - 1); });
                        changed.put(value, token);
                    }
                    values.add(changed.getOrDefault(value, value));
                }
                cells.set(side, List.copyOf(values));
                made.add(changed);
            }
            rules.add(cells);
            replaced.add(made);
        }
        // Each relation in the words of the first rule that holds it, so that a written network counts as one address.
        var relations = new HashSet<Flow>();
        for (Flow flow : base.relations()) {
            var made = replaced.get(holding.first(flow));
            relations.add(new Flow(made.get(0).getOrDefault(flow.source(), flow.source()), made.get(1).getOrDefault(flow.destination(), flow.destination()), flow.service()));
        }
        List<List<List<Long>>> result = rules;
        if (!context.off().contains(SIMILAR_RULES)) {
            var observed = RuleTightening.blocks(relations);
            var merge = new Merge(rules, observed, relations.size(), written, context.limits().maxEntries(), WIDE);
            merge.run();
            result = merge.rules;
        }
        if (result.size() > context.limits().maxRules()) return Level.none(RULE_LIMIT);
        var shapes = new ArrayList<Shape>(result.size());
        for (var block : result) {
            Shape shape = shape(block, written);
            if (tooLong(shape, context.limits().maxEntries())) return Level.none(ENTRY_LIMIT);
            shapes.add(shape);
        }
        var real = new HashSet<Flow>();
        for (Item item : items) if (!practical.leftOut().contains(item.flow())) real.add(item.flow());
        String failed = failed(RuleTighteningValidator.validateOpening(shapes.stream().map(Shape::written).toList(), real, context.original()));
        return failed == null ? new Level(shapes, null) : Level.none(failed);
    }

    /** Findings in their order, then synthesis and merging of what remains. {@code items} are in flow order. */
    private static Computed compute(List<Item> items, Context context) {
        var findings = new ArrayList<Finding>(); var leftOut = new HashSet<Flow>();
        List<Item> remaining = items;

        remaining = leave(FIREWALL_OWN_ADDRESS, remaining, i -> context.facts().firewall().contains(i.flow().destination()),
            i -> i.flow().destination(), RouObservedValueSets::dotted, context, findings, leftOut);

        if (context.portsAllowed().compareTo(BigInteger.valueOf(SWEEP_MOST_ALLOWED_PORTS)) <= 0) {
            var ports = new HashMap<List<Long>, Integer>();
            for (Item item : remaining) ports.merge(List.of(item.flow().source(), item.flow().destination()), 1, Integer::sum);
            long allowed = context.portsAllowed().longValue();
            remaining = leavePerSource(PORT_SWEEP, remaining, i -> {
                int reached = ports.get(List.of(i.flow().source(), i.flow().destination()));
                return reached >= SWEEP_PORTS && 2L * reached >= allowed;
            }, context, findings, leftOut);
        }
        if (context.timed()) {
            var scans = scans(remaining);
            int before = findings.size();
            remaining = leavePerSource(SCANNING_SOURCE, remaining, i -> {
                Scan scan = scans.get(i.flow().source());
                if (scan == null) return false;
                var elsewhere = (BitSet) i.days().clone();
                elsewhere.andNot(scan.days());
                return elsewhere.isEmpty();
            }, context, findings, leftOut);
            for (Finding finding : findings.subList(before, findings.size())) finding.scan = scans.get(finding.items.get(0).flow().source()).busiest();

            var sourceDays = sourceDays(remaining);
            remaining = leave(CLIENT_SOURCE, remaining, i -> {
                Network network = context.facts().networks().get(i.flow().source());
                return network != null && network.client() && sourceDays.get(i.flow().source()).cardinality() <= CLIENT_MOST_DAYS;
            }, i -> i.flow().source(), RouObservedValueSets::dotted, context, findings, leftOut);

            if (context.span() >= RARE_LOG_DAYS) remaining = leaveRare(remaining, context, findings, leftOut);

            if (context.span() >= STOPPED_LOG_DAYS) {
                var later = sourceDays(remaining);
                remaining = leave(STOPPED_SOURCE, remaining, i -> {
                    BitSet of = later.get(i.flow().source());
                    return context.span() - of.length() > STOPPED_GAP_DAYS && of.cardinality() >= STOPPED_LEAST_DAYS;
                }, i -> i.flow().source(), RouObservedValueSets::dotted, context, findings, leftOut);
            }
        }

        var written = new ArrayList<Network>(); var replaced = new HashMap<Flow, Long>();
        if (context.timed()) changing(remaining, context, findings, written, replaced);
        var relations = new HashSet<Flow>();
        for (Item item : remaining) {
            Flow flow = item.flow(); Long token = replaced.get(flow);
            relations.add(token == null ? flow : new Flow(flow.source(), token, flow.service()));
        }
        if (relations.isEmpty()) return new Computed(findings, leftOut, List.of(), NOTHING_LEFT, null);

        List<List<List<Long>>> blocks = RuleTightening.blocks(relations);
        if (blocks.size() > Limits.MOST_RULES) return new Computed(findings, leftOut, List.of(), RULE_LIMIT, null);
        var merge = new Merge(blocks, blocks, relations.size(), written, context.limits().maxEntries(), SIMILAR);
        merge.run();
        boolean apply = !context.off().contains(SIMILAR_RULES);
        List<List<List<Long>>> result = apply ? merge.rules : blocks;
        if (merge.rules.size() < blocks.size()) {
            var similar = new Finding(SIMILAR_RULES, SIMILAR_RULES, "MERGED", apply);
            for (int i = 0; i < result.size(); i++) if (merge.joined(apply, i)) similar.values.add(Integer.toString(i + 1));
            findings.add(similar);
        }
        var base = new Base(relations, written, result);
        if (result.size() > context.limits().maxRules()) return new Computed(findings, leftOut, List.of(), RULE_LIMIT, base);
        var shapes = new ArrayList<Shape>(result.size());
        for (var block : result) {
            Shape shape = shape(block, written);
            if (tooLong(shape, context.limits().maxEntries())) return new Computed(findings, leftOut, List.of(), ENTRY_LIMIT, base);
            shapes.add(shape);
        }
        return new Computed(findings, leftOut, shapes, null, base);
    }

    private static Map<Long, BitSet> sourceDays(List<Item> items) {
        var out = new HashMap<Long, BitSet>();
        for (Item item : items) out.computeIfAbsent(item.flow().source(), k -> new BitSet()).or(item.days());
        return out;
    }

    /** One leaving-out finding: what matches is listed, and removed unless the finding is switched off. */
    private static List<Item> leave(String kind, List<Item> items, Predicate<Item> matches, Function<Item, Long> key, LongFunction<String> text,
            Context context, List<Finding> findings, Set<Flow> leftOut) {
        var matched = new ArrayList<Item>(); var rest = new ArrayList<Item>();
        for (Item item : items) (matches.test(item) ? matched : rest).add(item);
        if (matched.isEmpty()) return items;
        var finding = new Finding(kind, kind, "LEFT_OUT", !context.off().contains(kind));
        var values = new TreeSet<Long>();
        for (Item item : matched) values.add(key.apply(item));
        for (long value : values) finding.values.add(text.apply(value));
        finding.items = matched;
        findings.add(finding);
        if (!finding.applied) return items;
        for (Item item : matched) leftOut.add(item.flow());
        return rest;
    }

    /** As {@link #leave}, but one finding per source, which the kind or its own id switches off. */
    private static List<Item> leavePerSource(String kind, List<Item> items, Predicate<Item> matches, Context context, List<Finding> findings,
            Set<Flow> leftOut) {
        var bySource = new TreeMap<Long, List<Item>>();
        for (Item item : items) if (matches.test(item)) bySource.computeIfAbsent(item.flow().source(), k -> new ArrayList<>()).add(item);
        if (bySource.isEmpty()) return items;
        var removed = new HashSet<Flow>();
        bySource.forEach((source, matched) -> {
            String text = RouObservedValueSets.dotted(source), id = kind + ":" + text;
            var finding = new Finding(id, kind, "LEFT_OUT", !context.off().contains(kind) && !context.off().contains(id));
            finding.values.add(text);
            finding.items = matched;
            findings.add(finding);
            if (finding.applied) for (Item item : matched) removed.add(item.flow());
        });
        if (removed.isEmpty()) return items;
        leftOut.addAll(removed);
        return items.stream().filter(i -> !removed.contains(i.flow())).toList();
    }

    /** The sources that scanned on at least one day, each day counted on its own over all destinations of the source. */
    private static Map<Long, Scan> scans(List<Item> items) {
        var bySource = new HashMap<Long, List<Item>>();
        for (Item item : items) bySource.computeIfAbsent(item.flow().source(), k -> new ArrayList<>()).add(item);
        var out = new HashMap<Long, Scan>();
        bySource.forEach((source, of) -> {
            interrupted();
            // No day can reach a threshold with fewer relations than it.
            if (of.size() < Math.min(SCAN_DESTINATIONS, SCAN_PORTS)) return;
            var destinations = new TreeMap<Integer, Set<Long>>(); var ports = new HashMap<Integer, Set<Long>>();
            for (Item item : of) for (int day = item.days().nextSetBit(0); day >= 0; day = item.days().nextSetBit(day + 1)) {
                destinations.computeIfAbsent(day, k -> new HashSet<>()).add(item.flow().destination());
                ports.computeIfAbsent(day, k -> new HashSet<>()).add(item.flow().service());
            }
            var days = new BitSet(); ScanDay busiest = null;
            for (var entry : destinations.entrySet()) {
                int day = entry.getKey(), reached = entry.getValue().size(), used = ports.get(day).size();
                if (reached < SCAN_DESTINATIONS && used < SCAN_PORTS) continue;
                days.set(day);
                if (busiest == null || reached + used > busiest.destinations() + busiest.ports()) busiest = new ScanDay(day, reached, used);
            }
            if (busiest != null) out.put(source, new Scan(days, busiest));
        });
        return out;
    }

    /** A relation is its own value here: {@code source > destination service}. */
    private static List<Item> leaveRare(List<Item> items, Context context, List<Finding> findings, Set<Flow> leftOut) {
        Predicate<Item> rare = i -> i.days().cardinality() == 1 && i.count() <= RARE_MOST_COUNT;
        var matched = items.stream().filter(rare).toList();
        if (matched.isEmpty()) return items;
        var finding = new Finding(RARE_FLOW, RARE_FLOW, "LEFT_OUT", !context.off().contains(RARE_FLOW));
        for (Item item : matched) {
            Flow flow = item.flow(); boolean udp = flow.service() >= RuleTightening.UDP_OFFSET;
            finding.values.add(RouObservedValueSets.dotted(flow.source()) + " > " + RouObservedValueSets.dotted(flow.destination()) + " "
                + (udp ? "udp/" + (flow.service() - RuleTightening.UDP_OFFSET) : "tcp/" + flow.service()));
        }
        finding.items = new ArrayList<>(matched);
        findings.add(finding);
        if (!finding.applied) return items;
        for (Item item : matched) leftOut.add(item.flow());
        return items.stream().filter(rare.negate()).toList();
    }

    private record Group(long start, int prefix, long service) {}

    /** Destinations of one network and service that come and go: the network is written instead. */
    private static void changing(List<Item> items, Context context, List<Finding> findings, List<Network> written, Map<Flow, Long> replaced) {
        var groups = new TreeMap<Group, List<Item>>(Comparator.comparingLong(Group::start).thenComparingInt(Group::prefix).thenComparingLong(Group::service));
        for (Item item : items) {
            Network network = context.facts().networks().get(item.flow().destination());
            if (network != null && network.prefix() >= SHORTEST_PREFIX)
                groups.computeIfAbsent(new Group(network.start(), network.prefix(), item.flow().service()), k -> new ArrayList<>()).add(item);
        }
        var byNetwork = new LinkedHashMap<String, Finding>(); var addresses = new HashMap<String, TreeSet<Long>>(); var tokens = new HashMap<String, Long>();
        for (var group : groups.values()) {
            var destinations = new HashMap<Long, BitSet>();
            for (Item item : group) destinations.computeIfAbsent(item.flow().destination(), k -> new BitSet()).or(item.days());
            if (destinations.size() < CHANGING_ADDRESS_COUNT) continue;
            long appeared = destinations.values().stream().filter(d -> 3L * d.nextSetBit(0) >= context.span()).count();
            long gone = destinations.values().stream().filter(d -> d.length() - 1 < context.span() - LAST_WEEK_DAYS).count();
            if (appeared < CHANGING_EDGE_COUNT || gone < CHANGING_EDGE_COUNT) continue;
            Network network = context.facts().networks().get(group.get(0).flow().destination());
            var dims = new ArrayList<>(context.original().dims());
            dims.set(1, new Dim(false, Map.of("ipv4", List.of(new Range(network.start(), network.end())))));
            if (!PolicyRegion.residual(new Box(dims), List.of(context.original()), new Budget(WORK)).covered()) continue;
            String id = CHANGING_ADDRESSES + ":" + network.text();
            Finding finding = byNetwork.computeIfAbsent(id, k -> {
                var made = new Finding(k, CHANGING_ADDRESSES, "NETWORK", !context.off().contains(k) && !context.off().contains(CHANGING_ADDRESSES));
                made.network = network;
                return made;
            });
            finding.items.addAll(group);
            addresses.computeIfAbsent(id, k -> new TreeSet<>()).addAll(destinations.keySet());
            if (!finding.applied) continue;
            long token = tokens.computeIfAbsent(id, k -> { written.add(network); return TOKEN + 2L * (written.size() - 1); });
            for (Item item : group) replaced.put(item.flow(), token);
        }
        byNetwork.forEach((id, finding) -> {
            for (long address : addresses.get(id)) finding.values.add(RouObservedValueSets.dotted(address));
            findings.add(finding);
        });
    }

    /** A block of values and network tokens as a rule. An address or network inside another written network is not written again. */
    private static Shape shape(List<List<Long>> block, List<Network> written) {
        Side source = side(block.get(0), written), destination = side(block.get(1), written);
        var services = PolicyInsightsObservedNarrower.entries(PolicyInsightsObservedNarrower.Dimension.SERVICE,
            PolicyInsightsObservedNarrower.merge(block.get(2).stream().map(v -> new PolicyInsightsObservedNarrower.Range(v, v)).toList()));
        return new Shape(source.ranges(), destination.ranges(), ranges(block.get(2)),
            new RuleTightening.Proposed(source.entries(), destination.entries(), services));
    }
    private record Side(List<Range> ranges, List<String> entries) {}
    private static Side side(List<Long> values, List<Network> written) {
        var networks = new ArrayList<Network>();
        for (long value : values) if (value >= TOKEN) networks.add(written.get((int) ((value - TOKEN) / 2)));
        networks.sort(Comparator.comparingLong(Network::start).thenComparingInt(Network::prefix));
        var outer = new ArrayList<Network>();
        for (Network n : networks) if (outer.isEmpty() || n.start() > outer.get(outer.size() - 1).end()) outer.add(n);
        var plain = new ArrayList<Long>();
        for (long value : values) if (value < TOKEN && outer.stream().noneMatch(n -> value >= n.start() && value <= n.end())) plain.add(value);
        List<Range> single = ranges(plain), all = new ArrayList<>(single);
        for (Network n : outer) all.add(new Range(n.start(), n.end()));
        all.sort(Comparator.comparingLong(Range::start));
        var entries = new ArrayList<String>();
        for (Range r : all) {
            Network network = outer.stream().filter(n -> n.start() == r.start() && n.end() == r.end()).findFirst().orElse(null);
            entries.add(network != null && !single.contains(r) ? network.text() : text(r));
        }
        return new Side(all, entries);
    }
    private static String text(Range r) {
        return r.start() == r.end() ? RouObservedValueSets.dotted(r.start()) : RouObservedValueSets.dotted(r.start()) + "-" + RouObservedValueSets.dotted(r.end());
    }
    /** Ascending values as runs of consecutive ones. */
    private static List<Range> ranges(List<Long> values) {
        var out = new ArrayList<Range>();
        for (long value : values) {
            if (!out.isEmpty() && out.get(out.size() - 1).end() + 1 == value) out.set(out.size() - 1, new Range(out.get(out.size() - 1).start(), value));
            else out.add(new Range(value, value));
        }
        return out;
    }
    private static BigInteger size(List<Range> ranges) {
        BigInteger total = BigInteger.ZERO;
        for (Range r : ranges) total = total.add(BigInteger.valueOf(r.end() - r.start() + 1));
        return total;
    }

    /** Greedy merging, the pair that opens least first and then the earliest; only the pairs of a merged rule are looked at again. */
    private static final class Merge {
        private final List<Long>[] values;
        private final long[][][] bits, observed;
        private final long total;
        private final List<Network> written;
        private final int maxEntries;
        private final Bounds bounds;
        final List<List<List<Long>>> rules = new ArrayList<>();
        /** Which of the starting rules went into one with another, and which results hold more than one. */
        private final BitSet starting = new BitSet(), merged = new BitSet();

        /**
         * {@code blocks} are the rules to merge; {@code seen} are blocks that hold the {@code relations} observed relations, each once.
         * At the first merging both are the same.
         */
        @SuppressWarnings("unchecked")
        Merge(List<List<List<Long>>> blocks, List<List<List<Long>>> seen, int relations, List<Network> written, int maxEntries, Bounds bounds) {
            this.total = relations; this.written = written; this.maxEntries = maxEntries; this.bounds = bounds;
            values = new List[3];
            var index = new ArrayList<Map<Long, Integer>>();
            for (int c = 0; c < 3; c++) {
                var all = new TreeSet<Long>();
                for (var block : blocks) all.addAll(block.get(c));
                for (var block : seen) all.addAll(block.get(c));
                values[c] = new ArrayList<>(all);
                var of = new HashMap<Long, Integer>();
                for (int i = 0; i < values[c].size(); i++) of.put(values[c].get(i), i);
                index.add(of);
            }
            bits = bits(blocks, index);
            observed = bits(seen, index);
        }

        private long[][][] bits(List<List<List<Long>>> blocks, List<Map<Long, Integer>> index) {
            var out = new long[blocks.size()][3][];
            for (int b = 0; b < blocks.size(); b++) for (int c = 0; c < 3; c++) {
                out[b][c] = new long[(values[c].size() + 63) / 64];
                for (long value : blocks.get(b).get(c)) { int i = index.get(c).get(value); out[b][c][i >> 6] |= 1L << i; }
            }
            return out;
        }

        void run() {
            int n = bits.length;
            var cost = new long[n][n];
            var alive = new boolean[n];
            var parts = new BitSet[n];
            for (int i = 0; i < n; i++) { alive[i] = true; parts[i] = new BitSet(); parts[i].set(i); }
            for (int i = 0; i < n; i++) {
                interrupted();
                for (int j = i + 1; j < n; j++) cost[i][j] = cost(i, j);
            }
            while (true) {
                interrupted();
                int first = -1, second = -1;
                for (int i = 0; i < n; i++) if (alive[i]) for (int j = i + 1; j < n; j++)
                    if (alive[j] && cost[i][j] >= 0 && (first < 0 || cost[i][j] < cost[first][second])) { first = i; second = j; }
                if (first < 0) break;
                bits[first] = or(bits[first], bits[second]);
                parts[first].or(parts[second]);
                alive[second] = false;
                for (int k = 0; k < n; k++) if (alive[k] && k != first) cost[Math.min(k, first)][Math.max(k, first)] = cost(first, k);
            }
            for (int i = 0; i < n; i++) if (alive[i]) {
                if (parts[i].cardinality() > 1) { merged.set(rules.size()); starting.or(parts[i]); }
                rules.add(block(bits[i]));
            }
        }

        boolean joined(boolean applied, int position) { return applied ? merged.get(position) : starting.get(position); }

        /** The unobserved combinations of the union, or -1 when the two may not be merged. A written network is one address. */
        private long cost(int a, int b) {
            long[][] union = or(bits[a], bits[b]);
            double estimate = (double) count(union[0]) * count(union[1]) * count(union[2]);
            // So many more combinations than relations that even the widest share allowed is passed.
            if (estimate * (100 - Math.max(bounds.percent(), bounds.fewPercent())) > 100.0 * total) return -1;
            long combinations = (long) estimate, seen = 0;
            for (long[][] block : observed) {
                long services = common(union[2], block[2]);
                if (services == 0) continue;
                long sources = common(union[0], block[0]);
                if (sources == 0) continue;
                seen += services * sources * common(union[1], block[1]);
            }
            long open = combinations - seen;
            if (!(open * 100 <= combinations * bounds.percent() || open <= bounds.few() && open * 100 <= combinations * bounds.fewPercent())) return -1;
            var written = shape(block(union), this.written).written();
            return Math.max(written.source().size(), Math.max(written.destination().size(), written.service().size())) > maxEntries ? -1 : open;
        }

        private List<List<Long>> block(long[][] cells) {
            var out = new ArrayList<List<Long>>(3);
            for (int c = 0; c < 3; c++) {
                var list = new ArrayList<Long>();
                for (int w = 0; w < cells[c].length; w++) for (long rest = cells[c][w]; rest != 0; rest &= rest - 1) list.add(values[c].get(w * 64 + Long.numberOfTrailingZeros(rest)));
                out.add(list);
            }
            return out;
        }
        private static long[][] or(long[][] a, long[][] b) {
            var out = new long[3][];
            for (int c = 0; c < 3; c++) {
                out[c] = a[c].clone();
                for (int w = 0; w < out[c].length; w++) out[c][w] |= b[c][w];
            }
            return out;
        }
        private static long count(long[] a) {
            long n = 0;
            for (long word : a) n += Long.bitCount(word);
            return n;
        }
        private static long common(long[] a, long[] b) {
            long n = 0;
            for (int w = 0; w < a.length; w++) n += Long.bitCount(a[w] & b[w]);
            return n;
        }
    }

    /** The first of the blocks that holds a relation written with tokens; each value is looked up once. */
    private static final class Holding {
        private final List<Map<Long, BitSet>> cells = List.of(new HashMap<>(), new HashMap<>(), new HashMap<>());
        Holding(List<List<List<Long>>> blocks) {
            for (int b = 0; b < blocks.size(); b++) for (int c = 0; c < 3; c++)
                for (long value : blocks.get(b).get(c)) cells.get(c).computeIfAbsent(value, k -> new BitSet()).set(b);
        }
        int first(Flow flow) {
            var out = (BitSet) cells.get(0).get(flow.source()).clone();
            out.and(cells.get(1).get(flow.destination()));
            out.and(cells.get(2).get(flow.service()));
            return out.nextSetBit(0);
        }
    }

    /** Which rules hold a real relation; each value is looked up once. */
    private static final class Matcher {
        private final List<Shape> rules;
        private final List<Map<Long, BitSet>> cache = List.of(new HashMap<>(), new HashMap<>(), new HashMap<>());
        Matcher(List<Shape> rules) { this.rules = rules; }
        BitSet rules(Flow flow) {
            var out = (BitSet) holding(0, flow.source()).clone();
            out.and(holding(1, flow.destination()));
            out.and(holding(2, flow.service()));
            return out;
        }
        private BitSet holding(int cell, long value) {
            return cache.get(cell).computeIfAbsent(value, v -> {
                var out = new BitSet();
                for (int r = 0; r < rules.size(); r++) {
                    Shape shape = rules.get(r);
                    for (Range range : cell == 0 ? shape.source() : cell == 1 ? shape.destination() : shape.service())
                        if (v >= range.start() && v <= range.end()) { out.set(r); break; }
                }
                return out;
            });
        }
    }

    private static Box box(Shape shape, Box original) {
        var services = new TreeMap<String, List<Range>>();
        for (Range r : shape.service()) {
            // A run may pass from the last tcp port into udp.
            if (r.start() < RuleTightening.UDP_OFFSET) services.computeIfAbsent("tcp", k -> new ArrayList<>())
                .add(new Range(r.start(), Math.min(r.end(), RuleTightening.UDP_OFFSET - 1)));
            if (r.end() >= RuleTightening.UDP_OFFSET) services.computeIfAbsent("udp", k -> new ArrayList<>())
                .add(new Range(Math.max(r.start(), RuleTightening.UDP_OFFSET) - RuleTightening.UDP_OFFSET, r.end() - RuleTightening.UDP_OFFSET));
        }
        return new Box(List.of(new Dim(false, Map.of("ipv4", shape.source())), new Dim(false, Map.of("ipv4", shape.destination())),
            new Dim(false, services), original.dims().get(3)));
    }
    private static boolean inside(List<Shape> rules, Box original) {
        for (Shape shape : rules) if (!PolicyRegion.residual(box(shape, original), List.of(original), new Budget(WORK)).covered()) return false;
        return true;
    }
    /** The combinations the rules allow together, each counted once; null when the work limit is reached. */
    private static BigInteger union(List<Shape> rules, Box original, int work) {
        var budget = new Budget(work); var earlier = new ArrayList<Box>(); BigInteger total = BigInteger.ZERO;
        for (Shape shape : rules) {
            interrupted();
            Box box = box(shape, original);
            var rest = PolicyRegion.residual(box, earlier, budget);
            if (rest.status() != PolicyRegion.Status.PROVEN) return null;
            for (Box piece : rest.boxes()) {
                BigInteger product = BigInteger.ONE;
                for (int i = 0; i < 3; i++) {
                    BigInteger cell = BigInteger.ZERO;
                    for (var family : piece.dims().get(i).ranges().values()) cell = cell.add(size(family));
                    product = product.multiply(cell);
                }
                total = total.add(product);
            }
            earlier.add(box);
        }
        return total;
    }
    private static void interrupted() {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("ANALYSIS_INTERRUPTED");
    }
}
