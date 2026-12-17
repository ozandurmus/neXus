package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import java.time.Instant;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * The S4 read of one package's stored insight counts (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO
 * APPROVED 2026-12-17, section 10 "S4 read", ratified answers Q13 and Q14): {@code GET /api/v2/policy/policies/{id}/insight-counts}
 * under {@code POLICY_READ}, so the stored counts can be compared with the live Insights tab before S5 exists.
 *
 * <p>Performance guard (contract section 5, S4-14): reads the two count tables, the threshold settings and {@code policy_snapshot}
 * metadata only; it never runs {@link PolicyHygiene} or {@link PolicyInsights} and never reads a snapshot document. Newest header first;
 * headers of another definition version are counted, never joined. A missing count is UNKNOWN (no row, null), never zero.</p>
 *
 * <p>S6 (contract section 10, "S6 -- trend of one package"): the same answer carries a {@code trend} object built by
 * {@link PolicyInsightTrend} from the page it already read, oldest first, one point per collection; no further analysis.</p>
 *
 * <p>Masking (contract section 8): the answer holds no name: opaque ids, closed words, numbers and evidence times; the aiview projection
 * ({@link PolicyPrivacy}) passes exactly those keys. No age is computed here: every time is the collection's own time.</p>
 */
@Service
public class PolicyInsightCountReader {
    public static final int DEFAULT_LIMIT = 50, MAX_LIMIT = 400;
    /** The package's state relative to its stored counts (contract section 10, S5 step 5); NOT_COVERED for a vendor S4 does not count. */
    public static final String CURRENT = "CURRENT", OLDER_COLLECTION = "OLDER_COLLECTION", LAST_COLLECTION_INCOMPLETE = "LAST_COLLECTION_INCOMPLETE",
        COUNT_FAILED = "COUNT_FAILED", NOT_COUNTED_YET = "NOT_COUNTED_YET", NOT_COVERED = "NOT_COVERED";
    public static final List<String> STATUSES = List.of(CURRENT, OLDER_COLLECTION, LAST_COLLECTION_INCOMPLETE, COUNT_FAILED, NOT_COUNTED_YET, NOT_COVERED);
    /** What the counts count, printed beside them (every count says what it counts; every time is the evidence time). */
    public static final String NOTE = "Insight counts of each stored collection of this package, as of that collection: one row per insight type, "
        + "evidence grade and sub-kind; not-evaluable rows count rules or objects left out; rule counts are by rulebase, never one total. "
        + "A missing count is UNKNOWN, never zero.";

    /**
     * The only things the read needs besides the count tables: the current thresholds and whether a package outside
     * {@code policy_snapshot} exists. The read holds no {@link PolicyQueryService}, so it cannot run an analysis or parse a snapshot
     * document (the performance guard of contract section 5, S4-14, by construction).
     */
    interface Settings {
        int unusedDays();
        int expiringHorizonDays();
        boolean exists(String policyId);

        static Settings of(PolicyQueryService policies) {
            return new Settings() {
                @Override public int unusedDays() { return policies.unusedDays(); }
                @Override public int expiringHorizonDays() { return policies.expiringHorizonDays(); }
                @Override public boolean exists(String policyId) { return policies.exists(policyId); }
            };
        }
    }

    /** The five reads of the count tables the answer needs (a seam for the unit test; the repository is the only implementation in production). */
    interface Store {
        Optional<PolicyInsightCountRepository.PackageRef> packageRef(String policyId);
        List<Header> headers(String policyId, int definitionVersion, Instant before, int limit);
        Map<Long, List<CountRow>> rows(Collection<Long> headerIds);
        long headersOfOtherVersions(String policyId, int definitionVersion);
        Optional<Header> newest(String policyId, int definitionVersion, int unusedDays, int expiringHorizonDays, boolean countedOnly);

        static Store of(PolicyInsightCountRepository repository) {
            return new Store() {
                @Override public Optional<PolicyInsightCountRepository.PackageRef> packageRef(String policyId) { return repository.packageRef(policyId); }
                @Override public List<Header> headers(String policyId, int definitionVersion, Instant before, int limit) {
                    return repository.headers(policyId, definitionVersion, before, limit);
                }
                @Override public Map<Long, List<CountRow>> rows(Collection<Long> headerIds) { return repository.rows(headerIds); }
                @Override public long headersOfOtherVersions(String policyId, int definitionVersion) { return repository.headersOfOtherVersions(policyId, definitionVersion); }
                @Override public Optional<Header> newest(String policyId, int definitionVersion, int unusedDays, int expiringHorizonDays, boolean countedOnly) {
                    return repository.newest(policyId, definitionVersion, unusedDays, expiringHorizonDays, countedOnly);
                }
            };
        }
    }

    private final Store repository;
    private final Settings policies;

    @Autowired
    public PolicyInsightCountReader(TransactionBoundary transactions, PolicyQueryService policies) {
        this(new PolicyInsightCountRepository(transactions), Settings.of(policies));
    }

    PolicyInsightCountReader(PolicyInsightCountRepository repository, Settings settings) {
        this(Store.of(Objects.requireNonNull(repository, "repository")), settings);
    }

    PolicyInsightCountReader(Store store, Settings settings) {
        this.repository = Objects.requireNonNull(store, "store");
        this.policies = Objects.requireNonNull(settings, "settings");
    }

    /** The answer, or empty when the package is not stored at all (404). {@code limit} is already validated (1 to {@link #MAX_LIMIT}). */
    public Optional<PolicyResponse> read(String policyId, Instant before, int limit) {
        var ref = repository.packageRef(policyId);
        if (ref.isEmpty()) {
            // A local firewall policy (ASA, FortiGate) lives outside policy_snapshot: covered by the fleet hygiene view, not counted here.
            if (!policies.exists(policyId)) return Optional.empty();
            return Optional.of(new PolicyResponse(notCovered(policyId, null)));
        }
        var pkg = ref.get();
        if (!PolicyInsightCountRepository.VENDORS.contains(pkg.vendor())) return Optional.of(new PolicyResponse(notCovered(policyId, pkg.vendor())));
        int unusedDays = policies.unusedDays(), horizonDays = policies.expiringHorizonDays();
        int version = PolicyInsightCounts.DEFINITION_VERSION;
        var cut = PolicyInsightTrend.page(repository.headers(policyId, version, before, limit + 1), limit);
        var page = cut.headers();
        List<Long> counted = page.stream().filter(h -> PolicyInsightCountRepository.COUNTED.equals(h.countState())).map(Header::id).toList();
        Map<Long, List<CountRow>> rows = repository.rows(counted);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("policyId", policyId);
        body.put("vendor", pkg.vendor());
        body.put("supported", true);
        body.put("insightCountsNote", NOTE);
        body.put("collectedAt", pkg.collectedAt() == null ? null : pkg.collectedAt().toString());
        body.put("definitionVersion", version);
        body.put("unusedDays", unusedDays);
        body.put("expiringHorizonDays", horizonDays);
        body.put("countStatus", status(policyId, version, unusedDays, horizonDays, pkg.collectedAt()));
        long otherVersions = repository.headersOfOtherVersions(policyId, version);
        body.put("otherDefinitionVersions", otherVersions);
        List<Map<String, Object>> collections = new ArrayList<>();
        Map<Long, List<PolicyInsightCounts.Card>> cards = new HashMap<>();
        for (var h : page) {
            var rowsOfHeader = rows.getOrDefault(h.id(), List.of());
            var cardsOfHeader = h.facts() == null ? List.<PolicyInsightCounts.Card>of() : PolicyInsightCounts.cards(rowsOfHeader, h.facts());
            cards.put(h.id(), cardsOfHeader);
            collections.add(collection(h, rowsOfHeader, cardsOfHeader, unusedDays, horizonDays));
        }
        body.put("collections", collections);
        body.put("listed", collections.size());
        body.put("moreEarlier", cut.moreEarlier());
        body.put("nextBefore", cut.nextBefore() == null ? null : cut.nextBefore().toString());
        // S6 (contract section 10): the trend of this page, oldest first. "+N earlier" is the number of earlier collections (at most MAX_LIMIT counted).
        var earlier = !cut.moreEarlier() ? PolicyInsightTrend.Earlier.NONE
            : PolicyInsightTrend.earlier(repository.headers(policyId, version, cut.nextBefore(), MAX_LIMIT + 1), MAX_LIMIT);
        body.put("trend", PolicyInsightTrend.build(cut, h -> cards.getOrDefault(h.id(), List.of()), unusedDays, horizonDays, earlier,
            otherVersions));
        return Optional.of(new PolicyResponse(body));
    }

    private Map<String, Object> notCovered(String policyId, String vendor) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("policyId", policyId);
        body.put("vendor", vendor);
        body.put("supported", false);
        body.put("countStatus", NOT_COVERED);
        body.put("collections", List.of());
        return body;
    }

    /** CURRENT, OLDER_COLLECTION, LAST_COLLECTION_INCOMPLETE, COUNT_FAILED or NOT_COUNTED_YET, under the current settings. */
    private String status(String policyId, int version, int unusedDays, int horizonDays, Instant packageCollectedAt) {
        var newest = repository.newest(policyId, version, unusedDays, horizonDays, false);
        if (newest.isEmpty()) return NOT_COUNTED_YET;
        var h = newest.get();
        if (PolicyInsightCountRepository.NOT_COUNTED.equals(h.countState())) {
            return PolicyInsightCountRepository.ENGINE_FAILED.equals(h.notCountedReason()) ? COUNT_FAILED : LAST_COLLECTION_INCOMPLETE;
        }
        return h.snapshotCollectedAt().equals(packageCollectedAt) ? CURRENT : OLDER_COLLECTION;
    }

    private static Map<String, Object> collection(Header h, List<CountRow> rows, List<PolicyInsightCounts.Card> cards, int unusedDays, int horizonDays) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshotCollectedAt", h.snapshotCollectedAt().toString());
        out.put("countState", h.countState());
        out.put("notCountedReason", h.notCountedReason());
        out.put("unusedDays", h.unusedDays());
        out.put("expiringHorizonDays", h.expiringHorizonDays());
        out.put("underCurrentSettings", h.unusedDays() == unusedDays && h.expiringHorizonDays() == horizonDays);
        out.put("ledgerDay", h.ledgerDay() == null ? null : h.ledgerDay().toString());
        var f = h.facts();
        if (f == null) return out;
        Map<String, Object> ruleCounts = new LinkedHashMap<>();
        ruleCounts.put("accessRules", f.rulesAccess()); ruleCounts.put("inlineLayerRules", f.rulesInlineLayer());
        ruleCounts.put("natRules", f.rulesNat()); ruleCounts.put("otherRules", f.rulesOther());
        ruleCounts.put("inheritedAccessRules", f.rulesInheritedAccess()); ruleCounts.put("inheritedNatRules", f.rulesInheritedNat());
        out.put("ruleCounts", ruleCounts);
        Map<String, Object> denominators = new LinkedHashMap<>();
        denominators.put("securityRulesEnabled", f.securityRulesEnabled()); denominators.put("disabledRules", f.disabledRules());
        denominators.put("outsideSecurityRules", f.outsideSecurityRules()); denominators.put("hitsCollected", f.hitsCollected());
        denominators.put("hitsMissing", f.hitsMissing());
        out.put("denominators", denominators);
        List<Map<String, Object>> counts = new ArrayList<>();
        for (var r : rows) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("rowKind", r.rowKind()); row.put("countType", r.insightType()); row.put("countGrade", r.evidenceGrade());
            row.put("subKind", r.subKind()); row.put("countReason", r.reason()); row.put("countScope", r.scope()); row.put("itemCount", r.itemCount());
            counts.add(row);
        }
        out.put("counts", counts);
        List<Map<String, Object>> cardViews = new ArrayList<>();
        for (var c : cards) {
            Map<String, Object> card = new LinkedHashMap<>();
            card.put("findingQueue", c.queue()); card.put("count", c.count()); card.put("rowCount", c.rowCount());
            card.put("notEvaluableCount", c.notEvaluable()); card.put("wholePackage", c.wholePackage());
            card.put("breakdown", new TreeMap<>(c.breakdown()));
            cardViews.add(card);
        }
        out.put("cards", cardViews);
        var extra = PolicyInsightCounts.extra(rows, cards);
        out.put("objectFindings", extra.objects());
        out.put("notEvaluableFindings", extra.notEvaluable());
        out.put("allInsights", extra.all());
        return out;
    }
}
