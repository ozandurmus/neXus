package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.FleetPackage;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.NotCovered;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.NotCoveredPackage;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * The S5 fleet overview of stored insight counts per package (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md,
 * FROZEN -- PO APPROVED 2026-12-17, section 10 "S5 -- fleet overview" steps 1-6, answers Q9, Q10 and Q14):
 * {@code GET /api/v2/policy/insight-fleet} under {@code POLICY_READ}. One row per Check Point and Palo Alto package, ranked by the stored
 * count of one queue card, so an operator sees where to start without any package being analysed on request.
 *
 * <p>Performance guard (contract section 5, S4-14, fleet half): the read takes five statements however many packages exist (the package list
 * from {@code policy_snapshot} {@code policy_id}, {@code collected_at} and {@code metadata} only; the newest header per package; the newest
 * COUNTED header per package; the count rows of those headers; the stored packages of other vendors) and the two threshold settings. It holds
 * no {@link PolicyQueryService}, so it cannot run {@link PolicyHygiene} or {@link PolicyInsights} or parse a snapshot document.</p>
 *
 * <p>Honesty rules: a count is a number or UNKNOWN with a closed reason, never zero for something not counted (a package without a counted
 * header, a card the stored evidence cannot decide). Every row carries the collection time its counts belong to ({@code snapshotCollectedAt})
 * and the package's current collection time ({@code collectedAt}); an age is the reader's to print, from those. No fleet or container sum is
 * produced (Q10: a shared Check Point layer or an inherited Palo Alto rule is counted once per package). Other vendors are listed as
 * {@link PolicyInsightCountReader#NOT_COVERED}, not as zeros (Q9).</p>
 *
 * <p>Masking (contract section 8): the answer holds opaque ids, closed words, numbers, evidence times and the three display names of a package
 * (package, container, source), which {@link PolicyPrivacy} projects through the pseudonymizer for the aiview role.</p>
 */
@Service
public class PolicyInsightFleetReader {
    public static final int DEFAULT_PAGE_SIZE = 50, MAX_PAGE_SIZE = 200;
    /** The queue the overview ranks by when none is asked for: the first card of the queue order. */
    public static final String DEFAULT_QUEUE = PolicyInsightCounts.QUEUES.get(0);
    /** Why a count is UNKNOWN: no counted collection exists (the status says which) or the card cannot be decided for the package. */
    public static final String NOT_COUNTED_YET = "NOT_COUNTED_YET", COLLECTION_INCOMPLETE = PolicyInsightCountRepository.COLLECTION_INCOMPLETE,
        ENGINE_FAILED = PolicyInsightCountRepository.ENGINE_FAILED, NOT_EVALUABLE_FOR_PACKAGE = "NOT_EVALUABLE_FOR_PACKAGE",
        NO_COUNTER_RETURNED = "NO_COUNTER_RETURNED";
    public static final List<String> UNKNOWN_REASONS = List.of(NOT_COUNTED_YET, COLLECTION_INCOMPLETE, ENGINE_FAILED, NOT_EVALUABLE_FOR_PACKAGE, NO_COUNTER_RETURNED);
    /** What the overview counts, printed beside it (every count says what it counts; every time is the evidence time). */
    public static final String NOTE = "Insight counts per package from its newest counted collection, as of that collection; one row per package, ranked by the "
        + "count of the chosen queue. Each count is the number of rows that queue lists for the package, counted once per package: a shared layer or an "
        + "inherited rule appears in every package that holds it, so the rows are never summed. A package with no counted collection, or a queue the stored "
        + "evidence cannot decide, is UNKNOWN, never zero. Cisco ASA and FortiGate are not covered here.";

    /** The stored rows the read needs: the five statements of the performance guard, nothing else (a seam for tests). */
    interface Store {
        List<FleetPackage> fleetPackages();
        Map<String, Header> fleetNewest(int definitionVersion, int unusedDays, int expiringHorizonDays, boolean countedOnly);
        Map<Long, List<CountRow>> rows(Collection<Long> headerIds);
        List<NotCovered> fleetNotCovered();
        List<NotCoveredPackage> fleetNotCoveredPackages();

        static Store of(PolicyInsightCountRepository repository) {
            return new Store() {
                @Override public List<FleetPackage> fleetPackages() { return repository.fleetPackages(); }
                @Override public Map<String, Header> fleetNewest(int version, int unusedDays, int horizonDays, boolean countedOnly) {
                    return repository.fleetNewest(version, unusedDays, horizonDays, countedOnly);
                }
                @Override public Map<Long, List<CountRow>> rows(Collection<Long> headerIds) { return repository.rows(headerIds); }
                @Override public List<NotCovered> fleetNotCovered() { return repository.fleetNotCovered(); }
                @Override public List<NotCoveredPackage> fleetNotCoveredPackages() { return repository.fleetNotCoveredPackages(); }
            };
        }
    }

    private final Store repository;
    private final PolicyInsightCountReader.Settings settings;

    @Autowired
    public PolicyInsightFleetReader(TransactionBoundary transactions, PolicyQueryService policies) {
        this(new PolicyInsightCountRepository(transactions), PolicyInsightCountReader.Settings.of(policies));
    }

    PolicyInsightFleetReader(PolicyInsightCountRepository repository, PolicyInsightCountReader.Settings settings) {
        this(Store.of(Objects.requireNonNull(repository, "repository")), settings);
    }

    PolicyInsightFleetReader(Store store, PolicyInsightCountReader.Settings settings) {
        this.repository = Objects.requireNonNull(store, "store");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    /** One package of the fleet with the header its numbers come from (null when it has no counted collection) and its status word. */
    private record Entry(FleetPackage pkg, String status, String unknownReason, Header counted, Map<String, PolicyInsightCounts.Card> cards,
        List<CountRow> countRows) {}

    /**
     * The overview ranked by {@code queue} (one of {@link PolicyInsightCounts#QUEUES}), page {@code page} (from 0) of {@code pageSize} rows
     * ({@code pageSize} is capped at {@link #MAX_PAGE_SIZE}; below 1 it reads as the default).
     */
    public PolicyResponse read(String queue, int page, int pageSize) {
        return read(queue, page, pageSize, null);
    }

    /**
     * The same overview narrowed by a label filter ({@code labels} null: not narrowed). Rows, totals, status counts, paging and
     * the not-covered package numbers are of the matching packages only, and the answer echoes the filter in {@code labelFilter}.
     */
    public PolicyResponse read(String queue, int page, int pageSize, PolicyLabelFilter.Chosen labels) {
        String chosen = queue == null || queue.isEmpty() ? DEFAULT_QUEUE : queue;
        if (!PolicyInsightCounts.QUEUES.contains(chosen)) throw new IllegalArgumentException("unknown queue");
        int size = pageSize < 1 ? DEFAULT_PAGE_SIZE : Math.min(pageSize, MAX_PAGE_SIZE);
        long from = Math.max(0, (long) page) * size;
        int unusedDays = settings.unusedDays(), horizonDays = settings.expiringHorizonDays();
        int version = PolicyInsightCounts.DEFINITION_VERSION;

        List<FleetPackage> packages = repository.fleetPackages();
        Map<String, Header> newest = repository.fleetNewest(version, unusedDays, horizonDays, false);
        Map<String, Header> newestCounted = repository.fleetNewest(version, unusedDays, horizonDays, true);
        List<NotCoveredPackage> others = labels == null ? List.of() : repository.fleetNotCoveredPackages();
        Set<String> matched = null;
        if (labels != null) {
            List<String> population = new ArrayList<>(packages.stream().map(FleetPackage::policyId).toList());
            others.forEach(other -> population.add(other.policyId()));
            Set<String> keep = labels.matching(population);
            matched = keep;
            packages = packages.stream().filter(pkg -> keep.contains(pkg.policyId())).toList();
        }
        Set<String> keep = matched;
        List<Long> countedIds = newestCounted.values().stream().filter(header -> keep == null || keep.contains(header.policyId()))
            .map(Header::id).toList();
        var rows = repository.rows(countedIds);
        List<NotCovered> notCovered;
        if (keep == null) notCovered = repository.fleetNotCovered();
        else {
            Map<String, Long> byVendor = new LinkedHashMap<>();
            for (var other : others) if (keep.contains(other.policyId())) byVendor.merge(other.vendor(), 1L, Long::sum);
            notCovered = byVendor.entrySet().stream().map(e -> new NotCovered(e.getKey(), e.getValue())).toList();
        }

        List<Entry> entries = new ArrayList<>(packages.size());
        for (var pkg : packages) {
            Header latest = newest.get(pkg.policyId()), counted = newestCounted.get(pkg.policyId());
            String status = status(latest, pkg);
            Map<String, PolicyInsightCounts.Card> cards = new LinkedHashMap<>();
            if (counted != null && counted.facts() != null) {
                for (var card : PolicyInsightCounts.cards(rows.getOrDefault(counted.id(), List.of()), counted.facts())) cards.put(card.queue(), card);
            }
            entries.add(new Entry(pkg, status, counted == null ? noCountReason(status) : null, counted, cards,
                counted == null ? List.of() : rows.getOrDefault(counted.id(), List.of())));
        }
        entries.sort(order(chosen));

        Map<String, Integer> statusCounts = new LinkedHashMap<>();
        for (var status : PolicyInsightCountReader.STATUSES) if (!PolicyInsightCountReader.NOT_COVERED.equals(status)) statusCounts.put(status, 0);
        for (var entry : entries) statusCounts.merge(entry.status(), 1, Integer::sum);

        int total = entries.size();
        int start = (int) Math.min(from, total), end = Math.min(total, start + size);
        List<Map<String, Object>> listed = new ArrayList<>();
        for (var entry : entries.subList(start, end)) listed.add(row(entry));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("insightFleetNote", NOTE);
        body.put("findingQueue", chosen);
        body.put("definitionVersion", version);
        body.put("unusedDays", unusedDays);
        body.put("expiringHorizonDays", horizonDays);
        body.put("page", Math.max(0, page));
        body.put("pageSize", size);
        body.put("total", total);
        body.put("listed", listed.size());
        body.put("moreCount", total - end);
        body.put("statusCounts", statusCounts);
        if (labels != null) body.put("labelFilter", Map.of("values", labels.values()));
        body.put("packages", listed);
        List<Map<String, Object>> uncovered = new ArrayList<>();
        for (var other : notCovered) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("vendor", other.vendor());
            one.put("packages", other.packages());
            one.put("countStatus", PolicyInsightCountReader.NOT_COVERED);
            uncovered.add(one);
        }
        body.put("notCovered", uncovered);
        return new PolicyResponse(body);
    }

    /** The package's state relative to its stored counts under the current settings (contract section 10, S5 step 5). */
    static String status(Header newest, FleetPackage pkg) {
        if (newest == null) return PolicyInsightCountReader.NOT_COUNTED_YET;
        if (PolicyInsightCountRepository.NOT_COUNTED.equals(newest.countState())) {
            return PolicyInsightCountRepository.ENGINE_FAILED.equals(newest.notCountedReason())
                ? PolicyInsightCountReader.COUNT_FAILED : PolicyInsightCountReader.LAST_COLLECTION_INCOMPLETE;
        }
        return newest.snapshotCollectedAt().equals(pkg.collectedAt()) ? PolicyInsightCountReader.CURRENT : PolicyInsightCountReader.OLDER_COLLECTION;
    }

    /** The closed reason a package without any counted header has no numbers. */
    private static String noCountReason(String status) {
        return switch (status) {
            case PolicyInsightCountReader.LAST_COLLECTION_INCOMPLETE -> COLLECTION_INCOMPLETE;
            case PolicyInsightCountReader.COUNT_FAILED -> ENGINE_FAILED;
            default -> NOT_COUNTED_YET;
        };
    }

    /**
     * Contract section 10, S5 step 6: the requested queue's count descending; a package whose card is null, or that has no counted header,
     * sorts after every counted one (never as zero); ties by policy id so every role sees one order.
     */
    private static Comparator<Entry> order(String queue) {
        return (a, b) -> {
            Integer x = count(a, queue), y = count(b, queue);
            if (x != null && y != null && !x.equals(y)) return Integer.compare(y, x);
            if ((x == null) != (y == null)) return x == null ? 1 : -1;
            return a.pkg().policyId().compareTo(b.pkg().policyId());
        };
    }

    private static Integer count(Entry entry, String queue) {
        var card = entry.cards().get(queue);
        return card == null ? null : card.count();
    }

    private static Map<String, Object> row(Entry entry) {
        var pkg = entry.pkg();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policyId", pkg.policyId());
        out.put("policyName", pkg.packageName());
        out.put("vendor", pkg.vendor());
        out.put("sourceId", pkg.sourceId());
        out.put("sourceName", pkg.sourceName());
        out.put("containerId", pkg.containerId());
        out.put("containerName", pkg.containerName());
        out.put("countStatus", entry.status());
        out.put("unknownReason", entry.unknownReason());
        out.put("collectedAt", pkg.collectedAt() == null ? null : pkg.collectedAt().toString());
        out.put("snapshotCollectedAt", entry.counted() == null ? null : entry.counted().snapshotCollectedAt().toString());
        List<Map<String, Object>> cards = new ArrayList<>();
        for (var slug : PolicyInsightCounts.QUEUES) {
            var card = entry.cards().get(slug);
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("findingQueue", slug);
            one.put("count", card == null ? null : card.count());
            one.put("notEvaluableCount", card == null ? null : card.notEvaluable());
            one.put("notEvaluableRows", card == null ? null : PolicyInsightCounts.listableNotEvaluable(entry.countRows(), slug));
            one.put("unknownReason", card == null ? entry.unknownReason() : card.count() == null ? cardReason(slug) : null);
            cards.add(one);
        }
        out.put("cards", cards);
        return out;
    }

    /**
     * Why a stored card has no number: Unused is UNKNOWN when no hit counter was returned for the package (the card function nulls it only
     * then); every other card only when the whole package is not evaluable for it.
     */
    private static String cardReason(String queue) {
        return "unused".equals(queue) ? NO_COUNTER_RETURNED : NOT_EVALUABLE_FOR_PACKAGE;
    }
}
