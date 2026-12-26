package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredUpload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredValueSet;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.CellFacts;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Candidate;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Dimension;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.LedgerState;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.RuleFacts;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberFacts.RuleKeys;

/**
 * Builds the I14 inputs of {@link PolicyInsightsObservedNarrower} from the usage ledger (amendment sections 3, 10, 12; rules ROU-L9,
 * ROU-L11; D15) for the High-permissiveness rules of one snapshot. Read only: it reads the ledger's coverage, upload-day and value
 * set rows and nothing else, contacts no device and stores nothing.
 *
 * <p>The plain value sets exist only inside {@link #build}: a stored set is opened here and nowhere else, turned into ranges, merged
 * into the cell facts and dropped; no value reaches a log line, an error text or a closed reason. Per rule: the ledger rule key comes
 * from {@link RuleKeys} (a rule without a key gives the named reason, as I13); the latest coverage word decides the log state
 * ({@code NOT_LOGGED} and {@code LOG_UNKNOWN} give no I14); a cell's days are the days of the last
 * {@value PolicyInsightsObservedNarrower#WINDOW_DAYS} on which the rule is {@code COVERED} and a value set was stored (a partial day
 * never counts toward the minimum, but its values still widen the observed set: a wider set only makes the proposal safer). The
 * result of the evaluator is counted per closed reason, so under observation, too diverse, too diverse to replace, an unresolved
 * cell, an unopenable value set and an unreadable ledger are named, never an empty list that reads as "nothing found".
 */
final class PolicyInsightsObservedNarrowerFacts {
    private PolicyInsightsObservedNarrowerFacts() {}

    /** Existing objects a proposal may reuse, per family; the first this many (by object id) are read. */
    static final int MAX_CANDIDATES = 5_000;
    /** The work a snapshot's candidate expansion and one rule's cells may spend (the resolver's unit: one object or range step). */
    private static final int CANDIDATE_WORK = 2_000_000, CELL_WORK = 200_000;

    /** The ledger reads this builder uses. */
    interface Ledger {
        /** The rule-day coverage rows of one rule. */
        List<CoverageRow> coverage(String scope, String ruleKey);

        /** The stored value set rows of one rule (ciphertext). */
        List<StoredValueSet> valueSets(String scope, String ruleKey);

        /** The day of each upload of the scope whose day is {@code from} or later, by upload id. */
        Map<String, LocalDate> uploadDays(String scope, LocalDate from);

        static Ledger of(RouLedgerRepository repository) {
            return new Ledger() {
                @Override public List<CoverageRow> coverage(String scope, String ruleKey) { return repository.coverage(scope, ruleKey); }
                @Override public List<StoredValueSet> valueSets(String scope, String ruleKey) { return repository.valueSets(scope, ruleKey); }
                @Override public Map<String, LocalDate> uploadDays(String scope, LocalDate from) {
                    Map<String, LocalDate> days = new HashMap<>();
                    for (StoredUpload upload : repository.uploadsSince(scope, from)) days.put(upload.uploadId(), upload.day());
                    return days;
                }
            };
        }
    }

    /** One I14 finding with the rule it belongs to. */
    record Item(String ruleId, PolicyInsightsObservedNarrower.Finding finding) {}

    /**
     * The findings; whether the ledger could not be read (then no item is returned); and the closed reasons I14 is not evaluated
     * for some rules, each with the number of rules it holds (ordered). An empty item list alone means "evaluated, nothing found".
     */
    record Result(List<Item> items, boolean unreadable, Map<String, Integer> notEvaluable, int minValueSetDays) {
        static final Result NONE = new Result(List.of(), false, Map.of());
        /** A result at the default minimum days. */
        Result(List<Item> items, boolean unreadable, Map<String, Integer> notEvaluable) {
            this(items, unreadable, notEvaluable, PolicyInsightsObservedNarrower.MIN_VALUE_SET_DAYS);
        }
        Result {
            items = List.copyOf(items);
            notEvaluable = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(notEvaluable));
        }
    }

    /**
     * @param highRuleIds the ids of the enabled rules whose stored permissiveness verdict is High (I6): only these are judged
     * @param sealers the artefact-cipher sealer that opens the stored sets; empty when the pod has no key
     */
    static Result build(PolicySnapshot snapshot, Set<String> highRuleIds, Ledger ledger, Supplier<Optional<ObservedValueSetSealer>> sealers,
            RuleKeys keys, LocalDate today) {
        return build(snapshot, highRuleIds, ledger, sealers, keys, today, PolicyInsightsObservedNarrower.MIN_VALUE_SET_DAYS);
    }

    /** {@link #build(PolicySnapshot, Set, Ledger, Supplier, RuleKeys, LocalDate)} with the minimum covered days of the operator setting. */
    static Result build(PolicySnapshot snapshot, Set<String> highRuleIds, Ledger ledger, Supplier<Optional<ObservedValueSetSealer>> sealers,
            RuleKeys keys, LocalDate today, int minValueSetDays) {
        var meta = snapshot.metadata();
        if (!PolicyInsights.VENDORS.contains(meta.vendor()) || highRuleIds.isEmpty()) return Result.NONE;
        record Keyed(PolicySnapshot.Rule rule, String key) {}
        List<Keyed> keyed = new ArrayList<>();
        Map<String, Integer> occurrences = new HashMap<>();
        int keyless = 0;
        for (var section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section)) continue;
            for (var rule : section.rules()) {
                var key = keys.keyOf(snapshot, section, rule);
                key.ifPresent(k -> occurrences.merge(k, 1, Integer::sum));
                if (Boolean.FALSE.equals(rule.enabled()) || !highRuleIds.contains(rule.id())) continue;
                if (key.isEmpty()) keyless++;
                else keyed.add(new Keyed(rule, key.get()));
            }
        }
        Map<String, Integer> reasons = new TreeMap<>();
        List<Item> items = new ArrayList<>();
        try {
            LocalDate from = today.minusDays(PolicyInsightsObservedNarrower.WINDOW_DAYS - 1L);
            // The upload days are read once, and only when a rule gets as far as needing them.
            Supplier<Map<String, LocalDate>> uploadDays = new Supplier<>() {
                private Map<String, LocalDate> days;
                @Override public Map<String, LocalDate> get() { if (days == null) days = ledger.uploadDays(meta.id(), from); return days; }
            };
            Expansion expansion = new Expansion(snapshot);
            for (Keyed k : keyed) {
                // A key two rules of the snapshot share cannot be told apart: neither rule gives an I14 (the writer drops it from both).
                if (occurrences.get(k.key()) > 1) continue;
                judge(snapshot, k.rule(), k.key(), ledger, sealers, uploadDays, from, today, expansion, items, reasons, minValueSetDays);
            }
        } catch (RuntimeException unreadable) {
            // A failed read gives no findings at all: partial items next to a failure would read as a complete answer.
            return new Result(List.of(), true, Map.of(), minValueSetDays);
        }
        if (keyless > 0) reasons.merge(PolicyInsightsObservedNarrower.RULE_KEY_MISSING, keyless, Integer::sum);
        return new Result(items, false, ordered(reasons), minValueSetDays);
    }

    private static final List<String> ORDER = List.of(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, PolicyInsightsObservedNarrower.TOO_DIVERSE_REASON,
        PolicyInsightsObservedNarrower.TOO_DIVERSE_TO_REPLACE_REASON, PolicyInsightsObservedNarrower.CELL_NOT_RESOLVED_REASON,
        PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE, PolicyInsightsObservedNarrower.RULE_KEY_MISSING);

    private static Map<String, Integer> ordered(Map<String, Integer> reasons) {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (String reason : ORDER) if (reasons.containsKey(reason)) out.put(reason, reasons.get(reason));
        return out;
    }

    private static void judge(PolicySnapshot snapshot, PolicySnapshot.Rule rule, String key, Ledger ledger,
            Supplier<Optional<ObservedValueSetSealer>> sealers, Supplier<Map<String, LocalDate>> uploadDays, LocalDate from, LocalDate today,
            Expansion expansion, List<Item> items, Map<String, Integer> reasons, int minValueSetDays) {
        String scope = snapshot.metadata().id();
        List<CoverageRow> coverage = ledger.coverage(scope, key);
        if (coverage == null || coverage.isEmpty()) { count(reasons, PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON); return; }
        CoverageRow latest = null;
        Set<LocalDate> coveredDays = new HashSet<>();
        for (CoverageRow row : coverage) {
            if (row.word() == CoverageWord.COVERED && !row.day().isBefore(from) && !row.day().isAfter(today)) coveredDays.add(row.day());
            if (latest == null || row.day().isAfter(latest.day())) latest = row;
        }
        // NOT_LOGGED and LOG_UNKNOWN never produce I14 (ROU-L5, ROU-L9): nothing is proposed from a log that may not exist.
        if (latest.word() == CoverageWord.NOT_LOGGED || latest.word() == CoverageWord.LOG_UNKNOWN) return;
        if (coveredDays.size() < minValueSetDays) { count(reasons, PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON); return; }
        List<StoredValueSet> stored = ledger.valueSets(scope, key);
        Opened opened;
        try {
            opened = open(stored, uploadDays.get(), coveredDays, sealers);
        } catch (RuntimeException unopenable) {
            count(reasons, PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE);
            return;
        }
        List<CellFacts> cells = new ArrayList<>();
        for (Dimension dimension : Dimension.values()) cells.add(cell(snapshot, rule, dimension, opened, expansion));
        var result = PolicyInsightsObservedNarrower.evaluate(new RuleFacts(key, "High", LedgerState.LOGGED, cells), minValueSetDays);
        switch (result.kind()) {
            case FINDING -> items.add(new Item(rule.id(), result.finding()));
            case UNDER_OBSERVATION -> count(reasons, PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON);
            case TOO_DIVERSE -> count(reasons, PolicyInsightsObservedNarrower.TOO_DIVERSE_REASON);
            case TOO_DIVERSE_TO_REPLACE -> count(reasons, PolicyInsightsObservedNarrower.TOO_DIVERSE_TO_REPLACE_REASON);
            case CELL_NOT_RESOLVED -> count(reasons, PolicyInsightsObservedNarrower.CELL_NOT_RESOLVED_REASON);
            case NONE -> { }
        }
    }

    private static void count(Map<String, Integer> reasons, String reason) { reasons.merge(reason, 1, Integer::sum); }

    /** The window's stored sets of one rule, opened: per cell the observed ranges, the covered days and whether a set was not kept. */
    private record Opened(Map<Dimension, List<Range>> ranges, Map<Dimension, Set<LocalDate>> days, Set<Dimension> tooDiverse) {}

    private static Opened open(List<StoredValueSet> stored, Map<String, LocalDate> uploadDays, Set<LocalDate> coveredDays,
            Supplier<Optional<ObservedValueSetSealer>> sealers) {
        Map<Dimension, List<Range>> ranges = new java.util.EnumMap<>(Dimension.class);
        Map<Dimension, Set<LocalDate>> days = new java.util.EnumMap<>(Dimension.class);
        Set<Dimension> tooDiverse = java.util.EnumSet.noneOf(Dimension.class);
        ObservedValueSetSealer sealer = null;
        for (StoredValueSet set : stored) {
            LocalDate day = uploadDays.get(set.uploadId());
            if (day == null) continue; // outside the window (or its upload is gone)
            Dimension dimension = dimension(set.cell());
            if (dimension == null) continue; // the application cell is not part of I14
            if (coveredDays.contains(day)) days.computeIfAbsent(dimension, d -> new HashSet<>()).add(day);
            if (set.tooDiverse() || set.sealed() == null) { tooDiverse.add(dimension); continue; }
            if (sealer == null) sealer = sealers.get().orElseThrow(() -> new IllegalStateException("no artefact key"));
            List<String> entries = RouObservedValueSets.parse(sealer.open(set.sealed()));
            List<Range> parsed = ranges.computeIfAbsent(dimension, d -> new ArrayList<>());
            for (String entry : entries) parsed.add(parse(dimension, entry));
        }
        return new Opened(ranges, days, tooDiverse);
    }

    private static Dimension dimension(Cell cell) {
        return switch (cell) { case SOURCE -> Dimension.SOURCE; case DESTINATION -> Dimension.DESTINATION; case SERVICE -> Dimension.SERVICE; case APPLICATION -> null; };
    }

    /**
     * One entry as a range: an address as {@code a.b.c.d/n} (the stored value sets), {@code a.b.c.d-e.f.g.h} or {@code a.b.c.d} (the
     * proposals of an uploaded log), a service as {@code tcp/80-90} or {@code udp/53}; anything else is an
     * {@link IllegalArgumentException}.
     */
    static Range parse(Dimension dimension, String entry) {
        if (dimension == Dimension.SERVICE) {
            String[] part = entry.split("/", -1);
            if (part.length != 2 || !(part[0].equals("tcp") || part[0].equals("udp"))) throw new IllegalArgumentException("service entry");
            String[] ports = part[1].split("-", -1);
            long from = port(ports[0]), to = ports.length == 1 ? from : ports.length == 2 ? port(ports[1]) : -1;
            if (to < from) throw new IllegalArgumentException("service entry");
            long offset = part[0].equals("udp") ? PolicyInsightsObservedNarrower.UDP_OFFSET : 0;
            return new Range(offset + from, offset + to);
        }
        if (entry.indexOf('/') < 0) {
            String[] ends = entry.split("-", -1);
            if (ends.length > 2) throw new IllegalArgumentException("address entry");
            long first = address(ends[0]);
            // An end before the start is refused by the range itself.
            return new Range(first, ends.length == 1 ? first : address(ends[1]));
        }
        String[] part = entry.split("/", -1);
        if (part.length != 2) throw new IllegalArgumentException("address entry");
        long address = address(part[0]);
        int prefix = Integer.parseInt(part[1]);
        if (prefix < 0 || prefix > 32) throw new IllegalArgumentException("address entry");
        long size = 1L << (32 - prefix);
        if (address % size != 0) throw new IllegalArgumentException("address entry");
        return new Range(address, address + size - 1);
    }

    private static long address(String text) {
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException("address entry");
        long address = 0;
        for (String octet : octets) {
            int value = Integer.parseInt(octet);
            if (value < 0 || value > 255) throw new IllegalArgumentException("address entry");
            address = (address << 8) | value;
        }
        return address;
    }

    private static long port(String text) {
        long port = Long.parseLong(text);
        if (port < 0 || port > 65535) throw new IllegalArgumentException("port");
        return port;
    }

    private static CellFacts cell(PolicySnapshot snapshot, PolicySnapshot.Rule rule, Dimension dimension, Opened opened, Expansion expansion) {
        PolicySnapshot.Cell stored = switch (dimension) { case SOURCE -> rule.source(); case DESTINATION -> rule.destination(); case SERVICE -> rule.service(); };
        List<Range> observed = opened.ranges().getOrDefault(dimension, List.of());
        int days = opened.days().getOrDefault(dimension, Set.of()).size();
        boolean tooDiverse = opened.tooDiverse().contains(dimension);
        try {
            var resolver = new PolicyNormalization.Resolver(snapshot.objects(), new PolicyNormalization.Budget(CELL_WORK));
            var selector = resolver.cell(stored, dimension == Dimension.SERVICE ? "service" : "address");
            if (!selector.tokens().isEmpty()) throw new PolicyNormalization.Unknown("opaque token");
            List<Range> content = selector.any() ? List.of() : expansion.rangesOf(selector, dimension);
            return new CellFacts(dimension, true, selector.any(), content, stored.refs().size(), observed, days, tooDiverse,
                expansion.candidates(dimension));
        } catch (RuntimeException notResolved) {
            return new CellFacts(dimension, false, false, List.of(), stored.refs().size(), observed, days, tooDiverse, List.of());
        }
    }

    /** The ranges of one stored cell in the key space of the value sets; empty when it is {@code any} or cannot be resolved. */
    static Optional<List<Range>> cellRanges(PolicySnapshot snapshot, PolicySnapshot.Cell stored, Dimension dimension) {
        try {
            var resolver = new PolicyNormalization.Resolver(snapshot.objects(), new PolicyNormalization.Budget(CELL_WORK));
            var selector = resolver.cell(stored, dimension == Dimension.SERVICE ? "service" : "address");
            if (stored.negated() || selector.any() || !selector.tokens().isEmpty()) return Optional.empty();
            return Optional.of(PolicyInsightsObservedNarrower.merge(new Expansion(snapshot).rangesOf(selector, dimension)));
        } catch (RuntimeException notResolved) {
            return Optional.empty();
        }
    }

    /**
     * The snapshot's existing objects expanded to ranges, once per family and snapshot (the reuse candidates of design 6.2 step 2),
     * and the conversion of a resolved selector to the key space of the value sets.
     */
    private static final class Expansion {
        private final PolicySnapshot snapshot;
        private final Map<Dimension, List<Candidate>> cache = new java.util.EnumMap<>(Dimension.class);
        Expansion(PolicySnapshot snapshot) { this.snapshot = snapshot; }

        List<Range> rangesOf(PolicyNormalization.Selector selector, Dimension dimension) {
            List<Range> out = new ArrayList<>();
            if (dimension == Dimension.SERVICE) {
                for (var entry : selector.ranges().entrySet()) {
                    long offset = switch (entry.getKey()) { case "tcp" -> 0L; case "udp" -> PolicyInsightsObservedNarrower.UDP_OFFSET; default -> -1L; };
                    if (offset < 0) throw new PolicyNormalization.Unknown("service family");
                    for (var r : entry.getValue()) out.add(new Range(offset + r.start(), offset + r.end()));
                }
            } else {
                for (var entry : selector.ranges().entrySet()) {
                    if (!entry.getKey().equals("ipv4")) throw new PolicyNormalization.Unknown("address family");
                    for (var r : entry.getValue()) out.add(new Range(r.start(), r.end()));
                }
            }
            return out;
        }

        List<Candidate> candidates(Dimension dimension) {
            // Source and destination share the address family: one expansion serves both.
            return cache.computeIfAbsent(dimension == Dimension.SERVICE ? Dimension.SERVICE : Dimension.SOURCE, this::expand);
        }

        private List<Candidate> expand(Dimension dimension) {
            boolean service = dimension == Dimension.SERVICE;
            Set<String> types = service ? Set.of("service", "service-tcp", "service-udp", "service-group")
                : Set.of("address", "host", "network", "address-range", "group", "address-group");
            var resolver = new PolicyNormalization.Resolver(snapshot.objects(), new PolicyNormalization.Budget(CANDIDATE_WORK));
            List<Candidate> out = new ArrayList<>();
            for (String id : new TreeSet<>(snapshot.objects().keySet())) {
                if (out.size() >= MAX_CANDIDATES) break;
                var object = snapshot.objects().get(id);
                if (object == null || !types.contains(object.type()) || !"RESOLVED".equals(object.status())) continue;
                try {
                    var selector = resolver.object(id, service ? "service" : "address", new HashSet<>());
                    if (selector.any() || !selector.tokens().isEmpty()) continue;
                    List<Range> ranges = rangesOf(selector, dimension);
                    if (!ranges.isEmpty()) out.add(new Candidate(id, ranges));
                } catch (RuntimeException skipped) {
                    // An object that cannot be expanded is not offered for reuse; it never fails the insight.
                }
            }
            return List.copyOf(out);
        }
    }
}
