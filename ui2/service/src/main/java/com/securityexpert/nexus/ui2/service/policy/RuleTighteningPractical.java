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
 */
final class RuleTighteningPractical {
    private RuleTighteningPractical() {}

    static final String FIREWALL_OWN_ADDRESS = "FIREWALL_OWN_ADDRESS", PORT_SWEEP = "PORT_SWEEP", CLIENT_SOURCE = "CLIENT_SOURCE",
        RARE_FLOW = "RARE_FLOW", STOPPED_SOURCE = "STOPPED_SOURCE", CHANGING_ADDRESSES = "CHANGING_ADDRESSES", SIMILAR_RULES = "SIMILAR_RULES";
    private static final Set<String> KINDS = Set.of(FIREWALL_OWN_ADDRESS, PORT_SWEEP, CLIENT_SOURCE, RARE_FLOW, STOPPED_SOURCE, CHANGING_ADDRESSES, SIMILAR_RULES);
    static final String RULE_LIMIT = "RULE_LIMIT_EXCEEDED", ENTRY_LIMIT = "ENTRY_LIMIT_EXCEEDED", NOTHING_LEFT = "ONLY_LEFT_OUT_FLOWS",
        CHECK_FAILED = "PRACTICAL_CHECK_FAILED", BUDGET = "ANALYSIS_BUDGET_EXCEEDED";

    /** The thresholds of the decision record. */
    static final int SWEEP_PORTS = 10, SWEEP_MOST_ALLOWED_PORTS = 1000, CLIENT_MOST_DAYS = 3, RARE_MOST_COUNT = 10, RARE_LOG_DAYS = 30,
        STOPPED_GAP_DAYS = 14, STOPPED_LOG_DAYS = 45, STOPPED_LEAST_DAYS = 5, CHANGING_ADDRESS_COUNT = 5, CHANGING_EDGE_COUNT = 2,
        LAST_WEEK_DAYS = 7, SHORTEST_PREFIX = 16, MERGE_PERCENT = 25, MERGE_SMALL = 50, REPLAY_LOG_DAYS = 45, MOST_VALUES = 50;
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
    /** What the operator asked for. */
    record Options(Facts facts, Set<String> off) {}
    /** The rows of one relation per day index, for the replay. */
    static final class Daily {
        int[] day = new int[1]; long[] count = new long[1]; int size;
        void add(int index, long n) {
            for (int i = size - 1; i >= 0; i--) if (day[i] == index) { count[i] += n; return; }
            if (size == day.length) { day = Arrays.copyOf(day, size * 2); count = Arrays.copyOf(count, size * 2); }
            day[size] = index; count[size++] = n;
        }
    }

    private static final Pattern OFF_ID = Pattern.compile(CHANGING_ADDRESSES + ":([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}");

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
    private record Context(Stored facts, Set<String> off, boolean timed, int span, Box original, BigInteger portsAllowed, Limits limits) {}
    private static final class Finding {
        final String id, kind, effect; final boolean applied; Network network;
        List<String> values = new ArrayList<>(); List<Item> items = new ArrayList<>();
        Finding(String id, String kind, String effect, boolean applied) { this.id = id; this.kind = kind; this.effect = effect; this.applied = applied; }
    }
    /** One practical rule as ranges over real addresses, and as it is written. */
    private record Shape(List<Range> source, List<Range> destination, List<Range> service, RuleTightening.Proposed written) {}
    private record Computed(List<Finding> findings, Set<Flow> leftOut, List<Shape> rules, String reason) {}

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
        var context = new Context(facts, options.off(), timed, span, original, portsAllowed, limits);
        Computed full = compute(items, context);
        List<Item> kept = items.stream().filter(i -> !full.leftOut().contains(i.flow())).toList();

        var rules = new ArrayList<Map<String, Object>>(); var reasons = new ArrayList<String>();
        var positions = new ArrayList<List<Item>>();
        BigInteger unobserved = BigInteger.ZERO; long coveredCount = 0;
        if (full.reason() != null) reasons.add(full.reason());
        else {
            var matcher = new Matcher(full.rules());
            var observed = new long[full.rules().size()]; long inAny = 0;
            for (int r = 0; r < full.rules().size(); r++) positions.add(new ArrayList<>());
            boolean lost = false;
            for (Item item : items) {
                BitSet held = matcher.rules(item.flow());
                for (int r = held.nextSetBit(0); r >= 0; r = held.nextSetBit(r + 1)) observed[r]++;
                if (!held.isEmpty()) inAny++;
                if (full.leftOut().contains(item.flow())) continue;
                if (held.isEmpty()) lost = true;
                else positions.get(held.nextSetBit(0)).add(item);
            }
            BigInteger union = union(full.rules(), original);
            if (lost || !inside(full.rules(), original)) reasons.add(CHECK_FAILED);
            else if (union == null) reasons.add(BUDGET);
            else {
                unobserved = union.subtract(BigInteger.valueOf(inAny));
                for (int r = 0; r < full.rules().size(); r++) {
                    Shape shape = full.rules().get(r);
                    var view = new LinkedHashMap<String, Object>();
                    view.put("position", r + 1); view.put("source", shape.written().source()); view.put("destination", shape.written().destination());
                    view.put("service", shape.written().service());
                    basis(view, positions.get(r));
                    view.put("unobservedCombinations", size(shape.source()).multiply(size(shape.destination())).multiply(size(shape.service()))
                        .subtract(BigInteger.valueOf(observed[r])).toString());
                    rules.add(view);
                    for (Item item : positions.get(r)) coveredCount += item.count();
                }
            }
        }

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
        out.put("replay", rules.isEmpty() || !timed || span < REPLAY_LOG_DAYS ? null : replay(kept, items, daily, days, start, context));
        out.put("reasons", reasons);
        return out;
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

    /**
     * Both proposals learned from the first two thirds of the days, the rest replayed against them. The exact rules are the learned
     * relations themselves, so they need no synthesis here. Null when no practical rules come out of the first part.
     */
    private static Map<String, Object> replay(List<Item> kept, List<Item> all, Map<Flow, Daily> daily, List<LocalDate> days, long start, Context whole) {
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
        Computed computed = compute(learned, new Context(whole.facts(), whole.off(), true, cut, whole.original(), whole.portsAllowed(), whole.limits()));
        if (computed.reason() != null) return null;
        var matcher = new Matcher(computed.rules());
        long replayed = 0, exactCut = 0, practicalCut = 0;
        for (Item item : kept) {
            Daily of = daily.get(item.flow()); long count = 0;
            for (int i = 0; i < of.size; i++) if (days.get(of.day[i]).toEpochDay() - start >= cut) count += of.count[i];
            if (count == 0) continue;
            replayed += count;
            if (!known.contains(item.flow())) exactCut += count;
            if (matcher.rules(item.flow()).isEmpty()) practicalCut += count;
        }
        var out = new LinkedHashMap<String, Object>();
        out.put("learnedDays", cut); out.put("replayedDays", whole.span() - cut); out.put("replayedCount", replayed);
        out.put("exactCut", exactCut); out.put("practicalCut", practicalCut);
        return out;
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
            remaining = leave(PORT_SWEEP, remaining, i -> {
                int reached = ports.get(List.of(i.flow().source(), i.flow().destination()));
                return reached >= SWEEP_PORTS && 2L * reached >= allowed;
            }, i -> i.flow().source(), RouObservedValueSets::dotted, context, findings, leftOut);
        }
        if (context.timed()) {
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
        if (relations.isEmpty()) return new Computed(findings, leftOut, List.of(), NOTHING_LEFT);

        List<List<List<Long>>> blocks = RuleTightening.blocks(relations);
        if (blocks.size() > Limits.MOST_RULES) return new Computed(findings, leftOut, List.of(), RULE_LIMIT);
        var merge = new Merge(blocks, relations.size(), written, context.limits().maxEntries());
        merge.run();
        boolean apply = !context.off().contains(SIMILAR_RULES);
        List<List<List<Long>>> result = apply ? merge.rules : blocks;
        if (merge.rules.size() < blocks.size()) {
            var similar = new Finding(SIMILAR_RULES, SIMILAR_RULES, "MERGED", apply);
            for (int i = 0; i < result.size(); i++) if (merge.joined(apply, i)) similar.values.add(Integer.toString(i + 1));
            findings.add(similar);
        }
        if (result.size() > context.limits().maxRules()) return new Computed(findings, leftOut, List.of(), RULE_LIMIT);
        var shapes = new ArrayList<Shape>(result.size());
        for (var block : result) {
            Shape shape = shape(block, written);
            if (Math.max(shape.written().source().size(), Math.max(shape.written().destination().size(), shape.written().service().size())) > context.limits().maxEntries())
                return new Computed(findings, leftOut, List.of(), ENTRY_LIMIT);
            shapes.add(shape);
        }
        return new Computed(findings, leftOut, shapes, null);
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
        var networks = new ArrayList<Network>();
        for (long value : block.get(1)) if (value >= TOKEN) networks.add(written.get((int) ((value - TOKEN) / 2)));
        networks.sort(Comparator.comparingLong(Network::start).thenComparingInt(Network::prefix));
        var outer = new ArrayList<Network>();
        for (Network n : networks) if (outer.isEmpty() || n.start() > outer.get(outer.size() - 1).end()) outer.add(n);
        var plain = new ArrayList<Long>();
        for (long value : block.get(1)) if (value < TOKEN && outer.stream().noneMatch(n -> value >= n.start() && value <= n.end())) plain.add(value);
        List<Range> source = ranges(block.get(0)), service = ranges(block.get(2)), single = ranges(plain), destination = new ArrayList<>(single);
        for (Network n : outer) destination.add(new Range(n.start(), n.end()));
        destination.sort(Comparator.comparingLong(Range::start));
        var destinations = new ArrayList<String>();
        for (Range r : destination) {
            Network network = outer.stream().filter(n -> n.start() == r.start() && n.end() == r.end()).findFirst().orElse(null);
            destinations.add(network != null && !single.contains(r) ? network.text() : text(r));
        }
        var services = PolicyInsightsObservedNarrower.entries(PolicyInsightsObservedNarrower.Dimension.SERVICE,
            PolicyInsightsObservedNarrower.merge(block.get(2).stream().map(v -> new PolicyInsightsObservedNarrower.Range(v, v)).toList()));
        return new Shape(source, destination, service, new RuleTightening.Proposed(source.stream().map(RuleTighteningPractical::text).toList(), destinations, services));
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
        final List<List<List<Long>>> rules = new ArrayList<>();
        /** Which of the starting rules went into one with another, and which results hold more than one. */
        private final BitSet starting = new BitSet(), merged = new BitSet();

        @SuppressWarnings("unchecked")
        Merge(List<List<List<Long>>> blocks, int relations, List<Network> written, int maxEntries) {
            this.total = relations; this.written = written; this.maxEntries = maxEntries;
            values = new List[3];
            var index = new ArrayList<Map<Long, Integer>>();
            for (int c = 0; c < 3; c++) {
                var all = new TreeSet<Long>();
                for (var block : blocks) all.addAll(block.get(c));
                values[c] = new ArrayList<>(all);
                var of = new HashMap<Long, Integer>();
                for (int i = 0; i < values[c].size(); i++) of.put(values[c].get(i), i);
                index.add(of);
            }
            bits = new long[blocks.size()][3][];
            for (int b = 0; b < blocks.size(); b++) for (int c = 0; c < 3; c++) {
                bits[b][c] = new long[(values[c].size() + 63) / 64];
                for (long value : blocks.get(b).get(c)) { int i = index.get(c).get(value); bits[b][c][i >> 6] |= 1L << i; }
            }
            observed = bits.clone();
            for (int b = 0; b < observed.length; b++) observed[b] = bits[b].clone();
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
            // More than twice the relations means more than half unobserved.
            if (estimate > 2.0 * total) return -1;
            long combinations = (long) estimate, seen = 0;
            for (long[][] block : observed) {
                long services = common(union[2], block[2]);
                if (services == 0) continue;
                long sources = common(union[0], block[0]);
                if (sources == 0) continue;
                seen += services * sources * common(union[1], block[1]);
            }
            long open = combinations - seen;
            if (!(open * 100 <= combinations * MERGE_PERCENT || open <= MERGE_SMALL && open * 2 <= combinations)) return -1;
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
    private static BigInteger union(List<Shape> rules, Box original) {
        var budget = new Budget(WORK); var earlier = new ArrayList<Box>(); BigInteger total = BigInteger.ZERO;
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
