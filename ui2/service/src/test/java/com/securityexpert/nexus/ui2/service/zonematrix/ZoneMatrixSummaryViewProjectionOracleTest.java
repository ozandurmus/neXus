package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Version;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Counts;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Finding;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ResolvedByVersionFinding;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Run;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Witness;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ZoneDefinitionGap;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.CellCount;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.NotEvaluatedPolicy;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.PolicyCoverage;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredHeadline;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredZoneDefinitionGap;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.CountHeadline;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.PolicyStaleness;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Reason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.StalenessThreshold;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Verdict;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * Seeded generative oracle for {@link ZoneMatrixSummaryView#project} (docs/design/ZONE_MATRIX_CONTRACT.md sections 3.4,
 * 7.1, 7.2, ZM-26, ZM-33, ZM-34, ZM-35 and the 2026-11-23 interim staleness threshold amendment), the read model behind
 * {@code GET /api/v2/zone-matrix/summary}. Backlog item zone_matrix_delivery.
 *
 * <p>{@link ZoneMatrixSummaryViewTest} pins each rule with one example over the real run service. This class builds
 * {@link StoredSummary} values directly (0 to 60 policies, up to 400 findings, planted raw names, witness tuples and NAT
 * views) and compares the projection with an independent reference written here from the contract text and the class
 * javadoc: its own sort, filter and count, its own table of the query grammar, its own headline exactness rule. Nothing
 * in the expectation calls {@link ZoneMatrixSummaryView}.</p>
 *
 * <p>Properties, each failing with the seed and summary index: (1) masking: no planted policy, source, container, rule,
 * section or (for the masked persona) zone name in a masked body; no witness tuple, address, block or NAT view in any
 * body; (2) UNKNOWN stays UNKNOWN: a null age, a missing complete run, an unreadable zone or a threshold that is not a
 * whole number of hours is null or {@code "UNKNOWN"}; (3) the query grammar; (4) findings: sorted, filtered, then capped,
 * with the counts that say what was left out, byte-identical under input shuffles; (5) the headline is exact only when
 * the contract allows it (every covered policy CURRENT and COMPLETE, nothing undecided), a lower bound otherwise, and
 * never a bare 0 (ZM-26); (6) the input is never mutated and two projections are equal.</p>
 *
 * <p>Names starting {@code OBSERVED_} pin today's answer where the contract is silent; each is a question for the
 * Product Owner, not a decision.</p>
 */
class ZoneMatrixSummaryViewProjectionOracleTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-11-29T08:00:00Z");
    private static final long[] SEEDS = {26112901L, 26112902L, 26112903L};
    private static final int SUMMARIES_PER_SEED = 330;

    private static final String UNKNOWN = "UNKNOWN";
    private static final String UNASSIGNED = "UNASSIGNED";
    private static final List<String> SEVERITIES = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
    private static final List<String> OUTCOMES = List.of("VIOLATION", "UNKNOWN", "NOT_EVALUABLE");
    private static final String NO_PROVEN = "no proven violations in evaluated rules";

    // ================================================================ generated world

    /** What the generator planted, so a test can look for it in the body. */
    private static final class World {
        final Set<String> policySideNames = new LinkedHashSet<>();
        final Set<String> zoneNames = new LinkedHashSet<>();
        final Set<String> witnessStrings = new LinkedHashSet<>();
        final Map<String, String> zoneTable = new HashMap<>();
        final Map<String, List<String>> readableZones = new LinkedHashMap<>();
        int seq;
        boolean tampered;
        int tamperMode;

        String policySide(String kind) {
            String n = "PLT-" + kind + "-" + String.format("%05d", ++seq) + "-fw-tango-04";
            policySideNames.add(n);
            return n;
        }

        String witness(String text) {
            witnessStrings.add(text);
            return text;
        }
    }

    /** Name projection of the caller's view over the generated world; independent of {@link ZoneMatrixService}. */
    private static final class FakeLabels implements ZoneMatrixSummaryView.Labels {
        final boolean masked;
        final boolean policyMasked;
        final Map<String, String> zoneTable;
        final Map<String, Integer> pseudonym = new HashMap<>();

        FakeLabels(boolean masked, boolean policyMasked, Map<String, String> zoneTable) {
            this.masked = masked;
            this.policyMasked = policyMasked;
            this.zoneTable = zoneTable;
        }

        private String pseudo(String prefix, String raw) {
            Integer n = pseudonym.computeIfAbsent(prefix + "|" + raw, k -> pseudonym.size() + 1);
            return prefix + "-" + n;
        }

        @Override public boolean masked() { return masked; }
        @Override public boolean policyNamesMasked() { return policyMasked; }
        @Override public String policyName(String raw) { return policyMasked && raw != null ? pseudo("POLICY", raw) : raw; }
        @Override public String sourceName(String raw, String sourceId) {
            return policyMasked && raw != null ? pseudo("SOURCE", raw) : raw;
        }
        @Override public String containerName(String raw) { return policyMasked && raw != null ? pseudo("DOMAIN", raw) : raw; }
        @Override public String ruleName(String raw, Integer ruleNumber) {
            return policyMasked && raw != null ? "RULE-" + (ruleNumber == null ? 0 : ruleNumber) : raw;
        }
        @Override public String zoneName(String versionId, String zoneId) {
            if (versionId == null || zoneId == null) return UNKNOWN;
            String raw = zoneTable.get(versionId + "|" + zoneId);
            if (raw == null) return UNKNOWN;
            return masked ? pseudo("ZONE", versionId + "|" + zoneId) : raw;
        }
    }

    private record Case(long seed, int index, StoredSummary summary, FakeLabels labels, World world,
            ZoneMatrixSummaryView.Query query) {
        String tag() { return "seed=" + seed + " index=" + index; }
    }

    private static Case generate(long seed, int index) {
        Random r = new Random(seed * 7919L + index * 104729L + 17);
        World w = new World();

        // ---- versions and zones
        int av = r.nextInt(100);
        String activeId = "V-ACT-" + index;
        Version active = av < 6 ? null : version(activeId, av < 10 ? null : 1 + r.nextInt(9), r);
        boolean hasActive = active != null && active.number() != null;
        List<String> versionPool = new ArrayList<>();
        if (active != null) versionPool.add(activeId);
        versionPool.add("V-OLD-1");
        versionPool.add("V-OLD-2");
        for (String v : new ArrayList<>(versionPool)) {
            int zones = 2 + r.nextInt(5);
            List<String> ids = new ArrayList<>();
            for (int k = 0; k < zones; k++) {
                String id = "ZN-" + v + "-" + k;
                ids.add(id);
                String name = "PLT-ZONE-" + String.format("%05d", ++w.seq) + "-z-alpha";
                w.zoneNames.add(name);
                w.zoneTable.put(v + "|" + id, name);
            }
            w.readableZones.put(v, ids);
        }
        versionPool.add("V-MISSING"); // a run version whose content cannot be read: every zone UNKNOWN

        // ---- threshold
        StalenessThreshold threshold = switch (r.nextInt(7)) {
            case 0 -> new StalenessThreshold(Duration.ofHours(24), "bank statement 2026-12-01");
            case 1 -> new StalenessThreshold(Duration.ofMinutes(90), "bank statement 2026-12-01");
            case 2 -> new StalenessThreshold(Duration.ofSeconds(45), "test");
            case 3 -> new StalenessThreshold(Duration.ofHours(36), "test");
            default -> ZoneMatrixStaleness.INTERIM_PO_2026_11_23;
        };

        // ---- policies
        int nPolicies = r.nextInt(12) == 0 ? 0 : 1 + (int) (Math.pow(r.nextDouble(), 1.4) * 60);
        List<Integer> idPool = new ArrayList<>();
        for (int i = 1; i <= 80; i++) idPool.add(i);
        Collections.shuffle(idPool, r);
        List<PolicyCoverage> policies = new ArrayList<>();
        for (int k = 0; k < nPolicies; k++) {
            policies.add(policy(w, r, String.format("P-%04d", idPool.get(k)), hasActive ? activeId : null, versionPool,
                    threshold, index % 4 == 1 && k == 0));
        }
        List<NotEvaluatedPolicy> notEvaluated = new ArrayList<>();
        int nNe = r.nextInt(4) == 0 ? 1 + r.nextInt(5) : 0;
        for (int k = 0; k < nNe; k++) {
            String id = String.format("N-%04d", k);
            notEvaluated.add(new NotEvaluatedPolicy(id, w.policySide("NEPOLICY"), r.nextBoolean() ? "ASA" : "FGT",
                    "NSRC-" + k, w.policySide("NESOURCE"), "not evaluated: policy not collected"));
        }

        // ---- findings
        List<StoredFinding> findings = new ArrayList<>();
        List<PolicyCoverage> withRun = policies.stream().filter(p -> p.latestCompleteRun() != null).toList();
        int bucket = r.nextInt(10);
        int target = bucket < 2 ? r.nextInt(11) : bucket < 6 ? 11 + r.nextInt(110) : 121 + r.nextInt(280);
        if (withRun.isEmpty() && r.nextInt(5) != 0) target = 0;
        Map<String, Integer> perPolicy = new HashMap<>();
        long findingId = 1000L + index;
        for (int k = 0; k < target; k++) {
            PolicyCoverage p = null;
            String policyId;
            Run run;
            if (withRun.isEmpty() || r.nextInt(25) == 0) {
                policyId = "P-9999"; // a finding of a policy outside the coverage list
                run = null;
            } else {
                p = withRun.get(r.nextInt(withRun.size()));
                policyId = p.policyId();
                run = p.latestCompleteRun();
            }
            int uid = perPolicy.merge(policyId, 1, Integer::sum);
            Finding f = finding(w, r, policyId, "RU-" + String.format("%05d", uid), run == null ? "V-OLD-1" : run.versionId());
            findings.add(new StoredFinding(run == null ? "RUN-ORPHAN" : run.runId(),
                    run == null ? "V-OLD-1" : run.versionId(), run == null ? 1 : run.versionNumber(),
                    run == null ? "sha-orphan" : run.contentSha256(),
                    p == null ? Verdict.STALE : p.staleness().verdict(),
                    p == null || r.nextInt(8) == 0 ? null : p.staleness().snapshotAge(), f,
                    r.nextInt(5) == 0 ? null : findingId++,
                    PAIR_WORDS[k % PAIR_WORDS.length], k % PAIR_WORDS.length == PAIR_WORDS.length - 1));
        }

        // ---- headline
        StoredHeadline headline = hasActive ? headline(w, r, active, policies, notEvaluated, findings) : null;

        // ---- resolved by version change
        List<ResolvedByVersionFinding> resolved = new ArrayList<>();
        int nResolved = r.nextInt(3) == 0 ? 0 : r.nextInt(31);
        int[] uidCounter = {0};
        for (int k = 0; k < nResolved; k++) {
            String policyId = policies.isEmpty() || r.nextInt(10) == 0 ? "P-9999" : policies.get(r.nextInt(policies.size())).policyId();
            String from = versionPool.get(r.nextInt(versionPool.size()));
            Finding f = finding(w, r, policyId, "RV-" + String.format("%05d", ++uidCounter[0]), from);
            Integer inNumber = r.nextInt(4) == 0 ? null : 2 + r.nextInt(8);
            resolved.add(new ResolvedByVersionFinding(from, 1 + r.nextInt(5), "V-RES-" + r.nextInt(3), inNumber,
                    NOW.minus(Duration.ofHours(r.nextInt(5) * 7L)).minusSeconds(r.nextInt(3)), f));
        }
        Map<String, List<ResolvedByVersionFinding>> byVersion = new LinkedHashMap<>();
        for (ResolvedByVersionFinding x : resolved) {
            byVersion.computeIfAbsent(x.resolvedInVersionId(), k -> new ArrayList<>()).add(x);
        }
        if (r.nextInt(6) == 0) byVersion.put("V-RES-EMPTY", List.of());

        // ---- cell counts
        List<CellCount> cells = null;
        if (hasActive ? r.nextInt(6) != 0 : r.nextInt(5) == 0) {
            cells = new ArrayList<>();
            List<String> zones = new ArrayList<>(w.readableZones.get(active == null ? "V-OLD-1" : activeId));
            zones.add(UNASSIGNED);
            zones.add("ZN-GONE-1");
            Set<String> seen = new HashSet<>();
            int nCells = r.nextInt(4) == 0 ? 0 : r.nextInt(120);
            for (int k = 0; k < nCells; k++) {
                String src = zones.get(r.nextInt(zones.size()));
                String dst = r.nextInt(12) == 0 ? null : zones.get(r.nextInt(zones.size()));
                if (!seen.add(src + "->" + dst)) continue;
                cells.add(new CellCount(src, dst, r.nextInt(30), r.nextInt(9), severity(r)));
            }
        }

        // ---- zone definition gaps
        List<StoredZoneDefinitionGap> gaps = new ArrayList<>();
        int nGaps = r.nextInt(3) == 0 ? 0 : r.nextInt(41);
        int gapSeq = 0;
        for (int k = 0; k < nGaps && !policies.isEmpty(); k++) {
            String policyId = policies.get(r.nextInt(policies.size())).policyId();
            String ranges1 = w.witness("192.0.2." + r.nextInt(250) + "/32");
            ZoneDefinitionGap g = new ZoneDefinitionGap("GAP-" + String.format("%05d", ++gapSeq),
                    r.nextInt(6) == 0 ? null : 1 + r.nextInt(30), w.policySide("GAPRULE"),
                    r.nextInt(5) == 0 ? "" : w.policySide("SECTION"), List.of(ranges1, w.witness("198.51.100.0/24")));
            gaps.add(new StoredZoneDefinitionGap(policyId, "RUN-G", hasActive ? activeId : "V-OLD-1", 1, g));
        }

        StoredSummary summary = new StoredSummary(NOW, threshold, active, policies, notEvaluated, findings, headline,
                resolved, byVersion, cells, gaps);

        // ---- the caller's view: three production combinations, cycled so the floors hold by construction
        FakeLabels labels = switch (index % 3) {
            case 0 -> new FakeLabels(true, true, w.zoneTable);
            case 1 -> new FakeLabels(false, true, w.zoneTable);
            default -> new FakeLabels(false, false, w.zoneTable);
        };

        // ---- the query
        List<String> known = new ArrayList<>();
        policies.forEach(p -> known.add(p.policyId()));
        notEvaluated.forEach(p -> known.add(p.id()));
        String policyId = null;
        int pq = r.nextInt(20);
        if (pq >= 9 && !known.isEmpty()) policyId = known.get(r.nextInt(known.size()));
        if (pq == 19 || (pq >= 9 && known.isEmpty())) policyId = pq == 19 ? "P-9999" : "P-NOPE";
        String outcome = r.nextInt(2) == 0 ? null : OUTCOMES.get(r.nextInt(3));
        int[] limits = {1, 2, 3, 5, 10, 25, 50, 100, ZoneMatrixSummaryView.DEFAULT_LIMIT, 500, ZoneMatrixSummaryView.MAX_LIMIT};
        int limit = index % 2 == 0 ? limits[r.nextInt(5)] : limits[r.nextInt(limits.length)];
        return new Case(seed, index, summary, labels, w, new ZoneMatrixSummaryView.Query(policyId, outcome, limit));
    }

    private static Version version(String id, Integer number, Random r) {
        return new Version(id, number, "ACTIVE", 3L, "{}", "sha-" + id, null, "author", NOW, "author", NOW, "publisher",
                r.nextInt(5) == 0 ? null : NOW.minus(Duration.ofDays(1 + r.nextInt(30))));
    }

    private static String severity(Random r) {
        int x = r.nextInt(100);
        if (x < 15) return "CRITICAL";
        if (x < 30) return "HIGH";
        if (x < 45) return "MEDIUM";
        if (x < 60) return "LOW";
        if (x < 85) return null;
        return x < 90 ? "SEVERE" : x < 95 ? "UNRATED" : "";
    }

    private static PolicyCoverage policy(World w, Random r, String id, String activeId, List<String> versionPool,
            StalenessThreshold threshold, boolean forceNullAge) {
        // snapshot time: ISO, missing, unreadable or in the future
        String collectedAt;
        Duration age = null;
        int c = r.nextInt(100);
        if (forceNullAge || c < 12) collectedAt = null;
        else if (c < 20) collectedAt = "not-a-time";
        else if (c < 24) collectedAt = NOW.plus(Duration.ofHours(3)).toString();
        else {
            age = Duration.ofMinutes(r.nextInt(60 * 60));
            collectedAt = NOW.minus(age).toString();
        }
        boolean hasComplete = r.nextInt(100) < 80;
        String runVersion = hasComplete ? (activeId != null && r.nextInt(100) < 70 ? activeId
                : versionPool.get(r.nextInt(versionPool.size()))) : null;
        boolean incomplete = r.nextInt(100) < 22;
        String coverage = incomplete ? "INCOMPLETE" : "COMPLETE";
        List<String> coverageItems = incomplete ? List.of("RULEBASE_TRUNCATED") : List.of();
        int failures = r.nextInt(4);
        Run complete = hasComplete ? run(id, runVersion, "COMPLETE", r, coverage, coverageItems, failures, true) : null;
        Run latest;
        int lr = r.nextInt(10);
        if (hasComplete) {
            latest = lr < 6 ? complete : lr < 8 ? run(id, runVersion, "FAILED", r, null, List.of(), null, false)
                    : run(id, runVersion, "RUNNING", r, null, List.of(), null, false);
        } else {
            latest = lr < 6 ? run(id, "V-OLD-1", "FAILED", r, null, List.of(), null, false) : null;
        }
        // independent staleness: contract ZM-35
        List<Reason> reasons = new ArrayList<>();
        if (age == null) reasons.add(Reason.SNAPSHOT_TIME_UNKNOWN);
        else if (age.compareTo(threshold.value()) > 0) reasons.add(Reason.SNAPSHOT_OLDER_THAN_THRESHOLD);
        if (latest != null && "FAILED".equals(latest.state())) reasons.add(Reason.LAST_RUN_FAILED);
        if (complete == null || activeId == null || !activeId.equals(complete.versionId())) reasons.add(Reason.VERSION_NOT_ACTIVE);
        PolicyStaleness staleness = new PolicyStaleness(id, reasons.isEmpty() ? Verdict.CURRENT : Verdict.STALE, reasons, age,
                threshold);
        int nameKind = r.nextInt(25);
        String policyName = nameKind == 0 ? null : nameKind == 1 ? "" : w.policySide("POLICY");
        // The split is derived from the id, not drawn, so the random stream of the world stays as it was: every third
        // policy was not counted by rulebase (UNKNOWN), one in three has a zero count (a real 0 is not UNKNOWN).
        int splitKind = Math.floorMod(id.hashCode(), 3);
        ZoneMatrixRuleCountSplit split = splitKind == 0 ? ZoneMatrixRuleCountSplit.UNKNOWN
                : splitKind == 1 ? new ZoneMatrixRuleCountSplit(3000 + id.length(), 200, 0)
                : new ZoneMatrixRuleCountSplit(0, 0, 7);
        return new PolicyCoverage(id, policyName, r.nextBoolean() ? "CP" : "PAN", "SRC-" + id,
                w.policySide("SOURCE"), "CTR-" + id, w.policySide("CONTAINER"), collectedAt, r.nextInt(5000), staleness,
                coverage, coverageItems, failures, complete, latest, false, split);
    }

    private static Run run(String policyId, String versionId, String state, Random r, String coverage, List<String> items,
            Integer failures, boolean withCounts) {
        Counts counts = withCounts
                ? new Counts(r.nextInt(50), r.nextInt(500), r.nextInt(20), r.nextInt(20), r.nextInt(20), r.nextInt(90))
                : null;
        int nGaps = r.nextInt(3);
        List<ZoneDefinitionGap> gaps = !withCounts || r.nextInt(4) == 0 ? null : new ArrayList<>();
        if (gaps != null) {
            for (int g = 0; g < nGaps; g++) gaps.add(new ZoneDefinitionGap("RG-" + g, g, "n", "s", List.of()));
        }
        return new Run("RUN-" + policyId + "-" + state, versionId, 1 + versionId.length() % 7, "sha-" + versionId, policyId,
                "engine-1", state, "FAILED".equals(state) ? "TIME_LIMIT" : null, NOW.minus(Duration.ofMinutes(20)),
                "RUNNING".equals(state) ? null : NOW.minus(Duration.ofMinutes(10)),
                r.nextInt(5) == 0 ? null : NOW.minus(Duration.ofHours(1)), 100, "CP", true, coverage, items, failures, counts,
                1500L, gaps);
    }

    private static Finding finding(World w, Random r, String policyId, String ruleUid, String versionId) {
        int o = r.nextInt(100);
        String outcome = o < 55 ? "VIOLATION" : o < 77 ? "UNKNOWN" : "NOT_EVALUABLE";
        List<String> zones = new ArrayList<>(w.readableZones.getOrDefault(versionId, List.of("ZN-X-0")));
        zones.add(UNASSIGNED);
        zones.add("ZN-GONE-" + r.nextInt(3));
        List<String> pairs = new ArrayList<>();
        List<Cell> cells = new ArrayList<>();
        if (outcome.equals("VIOLATION") || r.nextInt(5) == 0) {
            int nPairs = 1 + r.nextInt(3);
            for (int k = 0; k < nPairs; k++) {
                String src = zones.get(r.nextInt(zones.size()));
                String dst = zones.get(r.nextInt(zones.size()));
                int shape = r.nextInt(20);
                pairs.add(shape == 0 ? src : shape == 1 ? src + "->" : src + "->" + dst);
                if (r.nextInt(10) < 7) {
                    String cellSrc = r.nextInt(20) == 0 ? null : src;
                    String cellDst = r.nextInt(20) == 0 ? null : dst;
                    cells.add(new Cell(cellSrc, cellDst, r.nextBoolean() ? "DENY_ALL" : "ALLOW_SELECTED", severity(r),
                            List.of("tcp/22", "udp/53"), w.witness("translated to 198.51.100." + r.nextInt(250)),
                            new Witness(w.witness("192.0.2." + r.nextInt(250) + "/32"),
                                    w.witness("198.51.100." + r.nextInt(250) + "/32"), "tcp/22",
                                    3221225000L + w.seq * 7L + k + r.nextInt(1000) * 1000L,
                                    3325256000L + w.seq * 11L + k)));
                }
            }
        }
        List<String> flagPool = List.of("COVERED_BY_EARLIER_DENY", "BECAME_UNDECIDED", "DENIED_BY_OTHER_ORDERED_LAYER",
                "OTHER_ORDERED_LAYERS_UNKNOWN", "IDENTITY_IGNORED", "TIME_IGNORED", "CONDITION_IGNORED", "INLINE_LAYER_COVER");
        List<String> flags = new ArrayList<>();
        for (String f : flagPool) if (r.nextInt(10) == 0) flags.add(f);
        List<String> path = r.nextInt(10) < 7 ? List.of() : r.nextBoolean() ? List.of("SEC-1") : List.of("SEC-1", "INL-" + r.nextInt(4));
        Instant first = NOW.minus(Duration.ofDays(1 + r.nextInt(20)));
        int nameKind = r.nextInt(25);
        return new Finding(policyId, ruleUid, path, pairs, "rule-id-" + ruleUid, r.nextInt(5) == 0 ? null : 1 + r.nextInt(40),
                nameKind == 0 ? null : w.policySide("RULE"), "sec-" + r.nextInt(3), w.policySide("FSECTION"),
                List.of("dev-" + r.nextInt(5)), outcome, outcome.equals("VIOLATION") ? "statement DENY_ALL" : "IPv6 not evaluated",
                severity(r), flags, r.nextInt(8) == 0 ? "cover-1" : null, cells,
                outcome.equals("VIOLATION") ? List.of() : List.of("IPv6 not evaluated"),
                w.witness("translated to 198.51.100." + r.nextInt(250)), first, first.minus(Duration.ofDays(2)),
                NOW.minus(Duration.ofMinutes(5)), null, null);
    }

    /** Pair outcome words in rotation: no pairing, SAME (representative), divergent, unknown, SAME (same content). */
    private static final String[] PAIR_WORDS = {null, "SAME", "HA_POLICY_DIVERGENT", "UNKNOWN", "SAME"};

    private static boolean undecided(Finding f) {
        return f.outcome().equals("UNKNOWN") || f.outcome().equals("NOT_EVALUABLE") || f.flags().contains("BECAME_UNDECIDED");
    }

    /** Independent aggregate of section 7.2, optionally tampered into a headline the contract forbids. */
    private static StoredHeadline headline(World w, Random r, Version active, List<PolicyCoverage> policies,
            List<NotEvaluatedPolicy> notEvaluated, List<StoredFinding> findings) {
        Set<String> rules = new LinkedHashSet<>();
        Set<String> outside = new LinkedHashSet<>();
        Set<String> pairs = new LinkedHashSet<>();
        Set<String> critical = new LinkedHashSet<>();
        Set<String> covered = new LinkedHashSet<>();
        Set<String> conditional = new LinkedHashSet<>();
        int ne = 0, unk = 0, became = 0;
        for (StoredFinding sf : findings) {
            Finding f = sf.finding();
            if (f.outcome().equals("NOT_EVALUABLE")) ne++;
            else if (f.outcome().equals("UNKNOWN")) unk++;
            if (f.flags().contains("BECAME_UNDECIDED")) became++;
            if (!f.outcome().equals("VIOLATION") || !active.versionId().equals(sf.versionId())) continue;
            String key = f.policySourceId() + "|" + f.ruleUid();
            if (f.flags().contains("DENIED_BY_OTHER_ORDERED_LAYER") || f.flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN")) {
                outside.add(key);
                continue;
            }
            rules.add(key);
            if (f.violatedCells().isEmpty()) pairs.addAll(f.violatedPairs());
            else for (Cell c : f.violatedCells()) pairs.add(c.sourceZone() + "->" + c.destinationZone());
            if ("CRITICAL".equals(f.highestSeverity())) critical.add(key);
            if (f.flags().contains("COVERED_BY_EARLIER_DENY") || f.flags().contains("INLINE_LAYER_COVER")) covered.add(key);
            if (f.flags().contains("IDENTITY_IGNORED") || f.flags().contains("TIME_IGNORED")
                    || f.flags().contains("CONDITION_IGNORED")) conditional.add(key);
        }
        outside.removeAll(rules);
        int stale = (int) policies.stream().filter(p -> p.staleness().verdict() == Verdict.STALE).count();
        int incomplete = (int) policies.stream().filter(p -> !"COMPLETE".equals(p.coverage())).count();
        int older = (int) policies.stream()
                .filter(p -> p.latestCompleteRun() != null && !active.versionId().equals(p.latestCompleteRun().versionId())).count();
        boolean exact = !policies.isEmpty() && stale == 0 && incomplete == 0 && ne + unk + became == 0;
        int n = rules.size();
        int p = pairs.size();
        int vn = active.number();
        // the stored (run service) form
        boolean storedExact = exact;
        int sNe = ne, sUnk = unk, sBecame = became, sStale = stale, sIncomplete = incomplete, sOlder = older;
        CountHeadline staleness = new CountHeadline(n, exact, exact ? Integer.toString(n) : "at least " + n);
        int mode = 0;
        if (!exact) {
            int pick = r.nextInt(100);
            if (pick < 14) mode = 1; // exact stored although the evidence forbids it, counters honest
            else if (pick < 24) mode = 2; // only the staleness headline is defective (the existing guard)
            else if (pick < 34) mode = 3; // exact stored and the counters zeroed; the lists still show it
            else if (pick < 42) mode = 4; // exact false but the count text a bare number
        }
        if (mode == 1 || mode == 3) storedExact = true;
        if (mode == 3) { sNe = 0; sUnk = 0; sBecame = 0; sStale = 0; sIncomplete = 0; sOlder = 0; }
        if (mode >= 1 && mode <= 4) staleness = new CountHeadline(n, true, Integer.toString(n));
        String countText = storedExact || mode == 4 ? Integer.toString(n) : "at least " + n;
        boolean textExact = storedExact || mode == 4;
        String text;
        if (n == 0) {
            text = textExact ? "0 rules violate the zone matrix (v" + vn + ")" : NO_PROVEN;
        } else {
            text = countText + " " + (n == 1 ? "rule violates" : "rules violate") + " the zone matrix (v" + vn + ") across " + p
                    + " " + (p == 1 ? "zone pair" : "zone pairs") + "; " + critical.size() + " critical, of which "
                    + covered.size() + " covered by an earlier rule and " + conditional.size()
                    + " conditional (identity / time)";
        }
        if (mode != 0) {
            w.tampered = true;
            w.tamperMode = mode;
        }
        return new StoredHeadline(active.versionId(), vn, n, p, critical.size(), covered.size(), conditional.size(),
                outside.size(), sNe, sUnk, sBecame, sStale, sIncomplete, sOlder, notEvaluated.size(), staleness, storedExact,
                countText, text, outside.isEmpty() ? null : "+" + outside.size() + " outside the headline (other ordered layer denies or unknown)");
    }

    // ================================================================ the reference

    private static int sevRank(String s) {
        int i = s == null ? -1 : SEVERITIES.indexOf(s);
        return i < 0 ? 4 : i;
    }

    private static int outRank(String o) {
        int i = OUTCOMES.indexOf(o);
        return i < 0 ? 3 : i;
    }

    private static int cmpNullsLast(Integer a, Integer b) {
        if (a == null) return b == null ? 0 : 1;
        if (b == null) return -1;
        return Integer.compare(a, b);
    }

    private static int cmpNullsLast(String a, String b) {
        if (a == null) return b == null ? 0 : 1;
        if (b == null) return -1;
        return a.compareTo(b);
    }

    private static int cmpIdentity(Finding a, Finding b) {
        int c = a.policySourceId().compareTo(b.policySourceId());
        if (c != 0) return c;
        c = cmpNullsLast(a.ruleNumber(), b.ruleNumber());
        if (c != 0) return c;
        c = a.ruleUid().compareTo(b.ruleUid());
        if (c != 0) return c;
        c = String.join("/", a.inlineParentPath()).compareTo(String.join("/", b.inlineParentPath()));
        if (c != 0) return c;
        return String.join(",", a.violatedPairs()).compareTo(String.join(",", b.violatedPairs()));
    }

    private static List<StoredFinding> sortedFindings(List<StoredFinding> in) {
        List<StoredFinding> out = new ArrayList<>(in);
        out.sort((a, b) -> {
            int c = Integer.compare(sevRank(a.finding().highestSeverity()), sevRank(b.finding().highestSeverity()));
            if (c != 0) return c;
            c = Integer.compare(outRank(a.finding().outcome()), outRank(b.finding().outcome()));
            if (c != 0) return c;
            c = cmpIdentity(a.finding(), b.finding());
            if (c != 0) return c;
            return a.runId().compareTo(b.runId());
        });
        return out;
    }

    private static String fid(StoredFinding f) { return f.finding().policySourceId() + "|" + f.finding().ruleUid(); }

    private static String text(Instant i) { return i == null ? null : i.toString(); }

    private static Long secs(Duration d) { return d == null ? null : d.toSeconds(); }

    private static boolean hasActive(StoredSummary s) { return s.activeVersion() != null && s.activeVersion().number() != null; }

    /** Is the stored headline allowed to read as exact? Contract 7.2 / ZM-26 / ZM-35, from the evidence, not the flags. */
    private static boolean exactAllowed(StoredSummary s) {
        StoredHeadline h = s.headline();
        if (h == null || !h.exact()) return false;
        if (s.policies().isEmpty()) return false;
        if (!s.notEvaluated().isEmpty()) return false;
        for (PolicyCoverage p : s.policies()) {
            if (p.staleness().verdict() != Verdict.CURRENT || !"COMPLETE".equals(p.coverage())) return false;
        }
        if (h.notEvaluableFindings() + h.unknownFindings() + h.becameUndecidedFindings() > 0) return false;
        if (h.stalePolicies() > 0 || h.incompletePolicies() > 0 || h.olderVersionPolicies() > 0) return false;
        for (StoredFinding f : s.findings()) if (undecided(f.finding())) return false;
        return true;
    }

    private static Map<String, Object> expPair(String src, String dst, String versionId, ZoneMatrixSummaryView.Labels labels) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source_zone_id", src);
        m.put("destination_zone_id", dst);
        m.put("source_name", zoneName(src, versionId, labels));
        m.put("destination_name", zoneName(dst, versionId, labels));
        return m;
    }

    private static String zoneName(String id, String versionId, ZoneMatrixSummaryView.Labels labels) {
        if (id == null) return UNKNOWN;
        if (UNASSIGNED.equals(id)) return UNASSIGNED;
        return labels.zoneName(versionId, id);
    }

    private static List<Object> expViolatedPairs(Finding f, String versionId, ZoneMatrixSummaryView.Labels labels) {
        List<Object> rows = new ArrayList<>();
        if (!f.violatedCells().isEmpty()) {
            for (Cell c : f.violatedCells()) {
                Map<String, Object> m = expPair(c.sourceZone(), c.destinationZone(), versionId, labels);
                m.put("statement", c.statement());
                m.put("severity", c.severity());
                m.put("not_allowed_services", c.notAllowedServices());
                rows.add(m);
            }
            return rows;
        }
        for (String p : f.violatedPairs()) {
            int at = p.indexOf("->");
            Map<String, Object> m = at < 0 ? expPair(p, null, versionId, labels)
                    : expPair(p.substring(0, at), p.substring(at + 2), versionId, labels);
            m.put("statement", null);
            m.put("severity", null);
            m.put("not_allowed_services", List.of());
            rows.add(m);
        }
        return rows;
    }

    private static Map<String, Object> expFindingCore(Finding f, String versionId, Map<String, String> policyNames,
            ZoneMatrixSummaryView.Labels labels) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("policy_source_id", f.policySourceId());
        m.put("policy_name", policyNames.getOrDefault(f.policySourceId(), UNKNOWN));
        m.put("rule_uid", f.ruleUid());
        m.put("inline_parent_path", f.inlineParentPath());
        m.put("rule_id", f.ruleId());
        m.put("rule_number", f.ruleNumber());
        m.put("rule_name", labels.ruleName(f.ruleName(), f.ruleNumber()));
        m.put("target_device_ids", f.targetDeviceIds());
        m.put("outcome", f.outcome());
        m.put("reason", f.reason());
        m.put("highest_severity", f.highestSeverity());
        m.put("flags", f.flags());
        m.put("covering_rule_id", f.coveringRuleId());
        m.put("violated_pairs", expViolatedPairs(f, versionId, labels));
        m.put("undecided_parts", f.undecidedParts());
        m.put("first_observed_at", text(f.firstObservedAt()));
        m.put("first_observed_any_version", text(f.firstObservedAnyVersion()));
        m.put("last_observed_at", text(f.lastObservedAt()));
        return m;
    }

    private static Map<String, Object> expRun(Run r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("run_id", r.runId());
        m.put("state", r.state());
        m.put("failure_reason", r.failureReason());
        m.put("version_id", r.versionId());
        m.put("version_number", r.versionNumber());
        m.put("content_sha256", r.contentSha256());
        m.put("started_at", text(r.startedAt()));
        m.put("finished_at", text(r.finishedAt()));
        m.put("snapshot_collected_at", text(r.snapshotCollectedAt()));
        m.put("coverage", r.coverage());
        if (r.counts() == null) {
            m.put("counts", null);
        } else {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("violation", r.counts().violation());
            c.put("compliant", r.counts().compliant());
            c.put("not_evaluable", r.counts().notEvaluable());
            c.put("unknown", r.counts().unknown());
            c.put("not_applicable", r.counts().notApplicable());
            c.put("findings", r.counts().findings());
            m.put("counts", c);
        }
        return m;
    }

    /** The whole body the contract and javadoc call for, built from the stored summary and the query. */
    private static Map<String, Object> expectedBody(StoredSummary s, FakeLabels labels, ZoneMatrixSummaryView.Query q) {
        boolean hasActive = hasActive(s);
        String activeId = hasActive ? s.activeVersion().versionId() : null;
        Map<String, String> policyNames = new HashMap<>();
        for (PolicyCoverage p : s.policies()) policyNames.put(p.policyId(), labels.policyName(p.policyName()));

        Map<String, Object> b = new LinkedHashMap<>();
        b.put("evaluated_at", s.evaluatedAt().toString());
        String state = !hasActive ? "NO_ACTIVE_VERSION" : s.policies().isEmpty() ? "NO_EVALUABLE_POLICY"
                : s.policies().stream().allMatch(p -> p.latestCompleteRun() == null) ? "NO_COMPLETE_RUN" : "READY";
        b.put("state", state);
        b.put("state_text", "@present");
        b.put("masked", labels.masked());
        b.put("policy_names_masked", labels.policyNamesMasked());
        b.put("witnesses_included", false);
        StalenessThreshold t = s.stalenessThreshold();
        Map<String, Object> th = new LinkedHashMap<>();
        th.put("seconds", t.value().toSeconds());
        th.put("hours", t.value().toSeconds() % 3600 == 0 ? (Object) (t.value().toSeconds() / 3600) : null);
        boolean interim = t.value().equals(Duration.ofHours(24)) && t.source().equals("interim (PO 2026-11-23) until the bank states it");
        th.put("interim", interim);
        th.put("source", t.source());
        th.put("label", interim ? ZoneMatrixSummaryView.INTERIM_THRESHOLD_LABEL : "source: " + t.source());
        b.put("staleness_threshold", th);
        if (hasActive) {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("version_id", s.activeVersion().versionId());
            a.put("version_number", s.activeVersion().number());
            a.put("content_sha256", s.activeVersion().contentSha256());
            a.put("published_at", text(s.activeVersion().publishedAt()));
            b.put("active_version", a);
        } else {
            b.put("active_version", null);
        }

        // headline (ZM-26): exact only when the evidence allows it, a lower bound otherwise
        StoredHeadline h = s.headline();
        if (h == null) {
            b.put("headline", null);
        } else {
            boolean exact = exactAllowed(s);
            Map<String, Object> hm = new LinkedHashMap<>();
            hm.put("version_id", h.versionId());
            hm.put("version_number", h.versionNumber());
            hm.put("distinct_violating_rules", h.distinctViolatingRules());
            hm.put("violated_zone_pairs", h.violatedZonePairs());
            hm.put("critical_rules", h.criticalRules());
            hm.put("covered_by_earlier_rule", h.coveredByEarlierRule());
            hm.put("conditional_rules", h.conditionalRules());
            hm.put("outside_headline_ordered_layer", h.outsideHeadlineOrderedLayer());
            hm.put("not_evaluable_findings", h.notEvaluableFindings());
            hm.put("unknown_findings", h.unknownFindings());
            hm.put("became_undecided_findings", h.becameUndecidedFindings());
            hm.put("stale_policies", h.stalePolicies());
            hm.put("incomplete_policies", h.incompletePolicies());
            hm.put("older_version_policies", h.olderVersionPolicies());
            hm.put("not_evaluated_policies", h.notEvaluatedPolicies());
            hm.put("resolved_by_version_change_last_7_days", s.resolvedByVersionChangeLast7Days().size());
            hm.put("exact", exact);
            hm.put("outside_headline_text", h.outsideHeadlineText());
            Map<String, Object> st = new LinkedHashMap<>();
            if (exact) {
                hm.put("count_text", h.countText());
                hm.put("text", h.text());
                st.put("count", h.stalenessHeadline().count());
                st.put("exact", h.stalenessHeadline().exact());
                st.put("text", h.stalenessHeadline().text());
            } else {
                hm.put("count_text", "at least " + h.distinctViolatingRules());
                // text: checked as a property (see checkHeadlineText), not byte for byte
                hm.put("text", "@checked");
                st.put("count", h.stalenessHeadline().count());
                st.put("exact", false);
                st.put("text", "at least " + h.stalenessHeadline().count());
            }
            hm.put("staleness_headline", st);
            b.put("headline", hm);
        }
        b.put("headline_absent_reason", h == null ? "@present" : null);

        // policies and not evaluated, in the order the run service gave them
        List<Object> pol = new ArrayList<>();
        for (PolicyCoverage p : s.policies()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("policy_id", p.policyId());
            m.put("policy_name", labels.policyName(p.policyName()));
            m.put("vendor", p.vendor());
            m.put("source_id", p.sourceId());
            m.put("source_name", labels.sourceName(p.sourceName(), p.sourceId()));
            m.put("container_id", p.containerId());
            m.put("container_name", labels.containerName(p.containerName()));
            m.put("collected_at", p.collectedAt());
            m.put("rule_count", p.ruleCount());
            m.put("access_rule_count", p.ruleCountSplit().access());
            m.put("nat_rule_count", p.ruleCountSplit().nat());
            m.put("other_rule_count", p.ruleCountSplit().other());
            Map<String, Object> sm = new LinkedHashMap<>();
            sm.put("verdict", p.staleness().verdict().name());
            sm.put("reasons", p.staleness().reasons().stream().map(Enum::name).toList());
            sm.put("snapshot_age_seconds", secs(p.staleness().snapshotAge()));
            sm.put("snapshot_age_known", p.staleness().snapshotAge() != null);
            m.put("staleness", sm);
            m.put("coverage", p.coverage());
            m.put("coverage_items", p.coverageItems());
            m.put("collection_failures", p.latestCompleteRun() == null ? null : p.collectionFailures());
            m.put("has_complete_run", p.latestCompleteRun() != null);
            m.put("latest_complete_run", p.latestCompleteRun() == null ? null : expRun(p.latestCompleteRun()));
            Map<String, Object> latestRun = p.latestRun() == null ? null : expRun(p.latestRun());
            if (latestRun != null) latestRun.put("retried_once", p.latestRunRetriedOnce());
            m.put("latest_run", latestRun);
            pol.add(m);
        }
        b.put("policies", pol);
        List<Object> ne = new ArrayList<>();
        for (NotEvaluatedPolicy p : s.notEvaluated()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", p.id());
            m.put("name", labels.policyName(p.name()));
            m.put("vendor", p.vendor());
            m.put("source_id", p.sourceId());
            m.put("source_name", labels.sourceName(p.sourceName(), p.sourceId()));
            m.put("reason", p.reason());
            ne.add(m);
        }
        b.put("not_evaluated", ne);

        // findings: filter, sort, cap
        List<StoredFinding> matching = new ArrayList<>();
        for (StoredFinding f : s.findings()) {
            if (q.policyId() != null && !q.policyId().equals(f.finding().policySourceId())) continue;
            if (q.outcome() != null && !q.outcome().equals(f.finding().outcome())) continue;
            matching.add(f);
        }
        List<StoredFinding> sorted = sortedFindings(matching);
        int returned = Math.min(q.limit(), sorted.size());
        List<Object> rows = new ArrayList<>();
        for (StoredFinding f : sorted.subList(0, returned)) {
            Map<String, Object> m = expFindingCore(f.finding(), f.versionId(), policyNames, labels);
            m.put("finding_id", f.findingId() == null ? null : String.valueOf(f.findingId()));
            m.put("run_id", f.runId());
            m.put("version_id", f.versionId());
            m.put("version_number", f.versionNumber());
            m.put("content_sha256", f.contentSha256());
            m.put("on_active_version", activeId != null && activeId.equals(f.versionId()));
            m.put("policy_staleness", f.policyStaleness().name());
            m.put("snapshot_age_seconds", secs(f.snapshotAge()));
            // A.1 Q2 / Q1: closed pair words as stored (null = no pairing), the same-content flag, and the binding text
            // through the caller's section-name projection (the stored section name; null when none).
            m.put("ha_pair_outcome", f.haPairOutcome());
            m.put("same_content_as_peer", f.sameContentAsPeer());
            String binding = f.finding().sectionName();
            m.put("binding_context", binding == null || binding.isBlank() ? null : labels.sectionName(binding));
            rows.add(m);
        }
        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("policy_id", q.policyId());
        filters.put("outcome", q.outcome());
        filters.put("limit", q.limit());
        b.put("filters", filters);
        b.put("unfiltered_findings", s.findings().size());
        b.put("total_findings", matching.size());
        b.put("returned", returned);
        b.put("more", matching.size() - returned);
        b.put("capped", matching.size() > returned);
        b.put("findings", rows);

        // cell counts
        if (s.cellCounts() == null || !hasActive) {
            for (String k : List.of("cell_counts", "cell_counts_exact", "cell_counts_total", "cell_counts_returned",
                    "cell_counts_more", "cell_counts_capped")) b.put(k, null);
        } else {
            List<CellCount> cs = new ArrayList<>(s.cellCounts());
            cs.sort((x, y) -> {
                int c = Integer.compare(sevRank(x.highestSeverity()), sevRank(y.highestSeverity()));
                if (c != 0) return c;
                c = x.sourceZoneId().compareTo(y.sourceZoneId());
                if (c != 0) return c;
                return cmpNullsLast(x.destinationZoneId(), y.destinationZoneId());
            });
            int n = Math.min(cs.size(), q.limit());
            List<Object> cr = new ArrayList<>();
            for (CellCount c : cs.subList(0, n)) {
                Map<String, Object> m = expPair(c.sourceZoneId(), c.destinationZoneId(), activeId, labels);
                m.put("headline_rules", c.headlineRules());
                m.put("outside_headline_rules", c.outsideHeadlineRules());
                m.put("highest_severity", c.highestSeverity());
                cr.add(m);
            }
            b.put("cell_counts", cr);
            b.put("cell_counts_exact", h == null ? null : exactAllowed(s));
            b.put("cell_counts_total", cs.size());
            b.put("cell_counts_returned", n);
            b.put("cell_counts_more", cs.size() - n);
            b.put("cell_counts_capped", cs.size() > n);
        }

        // zone definition gaps
        boolean complete = gapsComplete(s, q.policyId());
        List<StoredZoneDefinitionGap> gs = new ArrayList<>();
        for (StoredZoneDefinitionGap g : s.zoneDefinitionGaps()) {
            if (q.policyId() == null || q.policyId().equals(g.policySourceId())) gs.add(g);
        }
        gs.sort((x, y) -> {
            int c = x.policySourceId().compareTo(y.policySourceId());
            if (c != 0) return c;
            c = cmpNullsLast(x.gap().ruleNumber(), y.gap().ruleNumber());
            if (c != 0) return c;
            return cmpNullsLast(x.gap().ruleId(), y.gap().ruleId());
        });
        int gn = Math.min(gs.size(), q.limit());
        List<Object> gr = new ArrayList<>();
        for (StoredZoneDefinitionGap g : gs.subList(0, gn)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("policy_source_id", g.policySourceId());
            m.put("policy_name", policyNames.getOrDefault(g.policySourceId(), UNKNOWN));
            m.put("rule_id", g.gap().ruleId());
            m.put("rule_number", g.gap().ruleNumber());
            m.put("rule_name", labels.ruleName(g.gap().ruleName(), g.gap().ruleNumber()));
            String section = g.gap().sectionName();
            m.put("section_name", (labels.masked() || labels.policyNamesMasked()) && section != null && !section.isEmpty()
                    ? "SECTION-MASKED" : section);
            m.put("range_count", g.gap().unassignedPrivateRanges().size());
            m.put("unassigned_private_ranges", null);
            gr.add(m);
        }
        boolean evidence = complete || gn > 0;
        b.put("zone_definition_gaps", evidence ? gr : null);
        b.put("zone_definition_gaps_complete", complete);
        b.put("zone_definition_gaps_total", evidence ? (Object) gs.size() : null);
        b.put("zone_definition_gaps_returned", evidence ? (Object) gn : null);
        b.put("zone_definition_gaps_more", evidence ? (Object) (gs.size() - gn) : null);
        b.put("zone_definition_gaps_capped", evidence ? (Object) (gs.size() > gn) : null);
        b.put("zone_definition_gaps_more_text", gs.size() > gn ? "+" + (gs.size() - gn) + " more" : null);

        // resolved by version change
        List<ResolvedByVersionFinding> recent = new ArrayList<>(s.resolvedByVersionChangeLast7Days());
        recent.sort((x, y) -> {
            int c = y.resolvedAt().compareTo(x.resolvedAt());
            return c != 0 ? c : cmpIdentity(x.finding(), y.finding());
        });
        int rn = Math.min(recent.size(), q.limit());
        List<Object> rr = new ArrayList<>();
        for (ResolvedByVersionFinding x : recent.subList(0, rn)) {
            Map<String, Object> m = expFindingCore(x.finding(), x.resolvedFromVersionId(), policyNames, labels);
            m.put("resolved_from_version_id", x.resolvedFromVersionId());
            m.put("resolved_from_version_number", x.resolvedFromVersionNumber());
            m.put("resolved_in_version_id", x.resolvedInVersionId());
            m.put("resolved_in_version_number", x.resolvedInVersionNumber());
            m.put("resolved_at", text(x.resolvedAt()));
            rr.add(m);
        }
        List<Object> byVersion = new ArrayList<>();
        s.resolvedByVersionChangeByVersion().forEach((vid, list) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("version_id", vid);
            m.put("version_number", list.isEmpty() ? null
                    : list.get(0).resolvedInVersionNumber() != null ? list.get(0).resolvedInVersionNumber()
                            : list.get(0).resolvedFromVersionNumber());
            m.put("count", list.size());
            byVersion.add(m);
        });
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("window_days", 7L);
        res.put("total_last_7_days", recent.size());
        res.put("returned", rn);
        res.put("more", recent.size() - rn);
        res.put("capped", recent.size() > rn);
        res.put("last_7_days", rr);
        res.put("by_version", byVersion);
        b.put("resolved_by_version_change", res);
        return b;
    }

    /** Independent form of "gap evidence covers every evaluable policy in scope on the active version". */
    private static boolean gapsComplete(StoredSummary s, String policyId) {
        if (!hasActive(s)) return false;
        for (NotEvaluatedPolicy n : s.notEvaluated()) if (policyId == null || policyId.equals(n.id())) return false;
        boolean any = false;
        for (PolicyCoverage p : s.policies()) {
            if (policyId != null && !policyId.equals(p.policyId())) continue;
            any = true;
            Run latest = p.latestRun();
            Run done = p.latestCompleteRun();
            if (latest == null || done == null || !"COMPLETE".equals(latest.state()) || !latest.runId().equals(done.runId())
                    || !s.activeVersion().versionId().equals(done.versionId()) || !"COMPLETE".equals(p.coverage())
                    || done.zoneDefinitionGaps() == null) {
                return false;
            }
        }
        return any;
    }

    // ================================================================ comparison helpers

    private static JsonNode tree(Object o) {
        try {
            return MAPPER.readTree(MAPPER.writeValueAsString(o));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String shorten(JsonNode n) {
        String s = n.toString();
        return s.length() > 160 ? s.substring(0, 160) + "..." : s;
    }

    private static String firstDiff(String path, JsonNode e, JsonNode a) {
        if (e.equals(a)) return null;
        if (e.isObject() && a.isObject()) {
            Set<String> names = new TreeSet<>();
            e.fieldNames().forEachRemaining(names::add);
            a.fieldNames().forEachRemaining(names::add);
            for (String n : names) {
                if (!e.has(n)) return path + "." + n + " unexpected key, value " + shorten(a.get(n));
                if (!a.has(n)) return path + "." + n + " missing key";
                String d = firstDiff(path + "." + n, e.get(n), a.get(n));
                if (d != null) return d;
            }
        }
        if (e.isArray() && a.isArray()) {
            if (e.size() != a.size()) return path + " has " + a.size() + " entries, expected " + e.size();
            for (int i = 0; i < e.size(); i++) {
                String d = firstDiff(path + "[" + i + "]", e.get(i), a.get(i));
                if (d != null) return d;
            }
        }
        return path + ": expected " + shorten(e) + " but was " + shorten(a);
    }

    // ================================================================ the run per seed

    private static final class Floors {
        int summaries, capped, masked, nullAge, incompletePolicy, refused, filtered, tampered, noActive, noComplete,
                unreadableZone, unknownThreshold, undecided, shuffles;
    }

    private void runSeed(long seed) {
        Floors fl = new Floors();
        int plantedNamesSeenWhenUnmasked = 0;
        for (int i = 0; i < SUMMARIES_PER_SEED; i++) {
            Case c = generate(seed, i);
            StoredSummary s = c.summary();
            String tag = c.tag();
            fl.summaries++;
            if (c.labels().masked()) fl.masked++;
            if (s.policies().stream().anyMatch(p -> p.staleness().snapshotAge() == null)) fl.nullAge++;
            if (s.policies().stream().anyMatch(p -> !"COMPLETE".equals(p.coverage()))) fl.incompletePolicy++;
            if (c.world().tampered) fl.tampered++;
            if (!hasActive(s)) fl.noActive++;
            if (s.policies().stream().allMatch(p -> p.latestCompleteRun() == null)) fl.noComplete++;
            if (s.stalenessThreshold().value().toSeconds() % 3600 != 0) fl.unknownThreshold++;
            if (s.findings().stream().anyMatch(f -> undecided(f.finding()))) fl.undecided++;
            if (c.query().policyId() != null || c.query().outcome() != null) fl.filtered++;

            // ---- a policy_id that names no policy is refused, and a refusal is never a projection (property 3)
            boolean known = c.query().policyId() == null
                    || s.policies().stream().anyMatch(p -> p.policyId().equals(c.query().policyId()))
                    || s.notEvaluated().stream().anyMatch(p -> p.id().equals(c.query().policyId()));
            if (!known) {
                fl.refused++;
                Refused refusal = assertThrows(Refused.class, () -> ZoneMatrixSummaryView.project(s, c.labels(), c.query()),
                        tag + ": an unknown policy_id must be refused");
                assertEquals(400, refusal.status, tag);
                assertEquals("UNKNOWN_POLICY", refusal.code, tag);
                continue;
            }

            StoredSummary before = generate(seed, i).summary(); // a second, independently built copy of the input
            Map<String, Object> body = ZoneMatrixSummaryView.project(s, c.labels(), c.query());
            String bodyJson = json(body);

            // ---- the whole body against the reference (properties 2, 4, 5)
            Map<String, Object> expected = expectedBody(s, c.labels(), c.query());
            JsonNode exp = tree(expected);
            JsonNode act = tree(body);
            resolvePlaceholders(tag, s, (com.fasterxml.jackson.databind.node.ObjectNode) exp, act);
            String diff = firstDiff("$", exp, act);
            if (diff != null) fail(tag + ": projection differs from the reference at " + diff);

            // ---- findings: sorted, filtered, capped (property 4)
            JsonNode findings = act.get("findings");
            int total = act.get("total_findings").asInt();
            assertEquals(Math.min(c.query().limit(), total), act.get("returned").asInt(), tag);
            assertEquals(findings.size(), act.get("returned").asInt(), tag);
            assertEquals(total - findings.size(), act.get("more").asInt(), tag);
            assertEquals(total > findings.size(), act.get("capped").asBoolean(), tag);
            if (act.get("capped").asBoolean()) fl.capped++;
            List<String> filteredKeys = new ArrayList<>();
            for (StoredFinding f : s.findings()) {
                boolean pOk = c.query().policyId() == null || c.query().policyId().equals(f.finding().policySourceId());
                boolean oOk = c.query().outcome() == null || c.query().outcome().equals(f.finding().outcome());
                if (pOk && oOk) filteredKeys.add(fid(f));
            }
            assertEquals(filteredKeys.size(), total, tag + ": total_findings counts exactly the matching findings");
            List<String> expectedKeys = sortedFindings(s.findings().stream()
                    .filter(f -> filteredKeys.contains(fid(f))).toList()).stream().map(ZoneMatrixSummaryViewProjectionOracleTest::fid).toList();
            List<String> actualKeys = new ArrayList<>();
            findings.forEach(n -> actualKeys.add(n.get("policy_source_id").asText() + "|" + n.get("rule_uid").asText()));
            assertEquals(expectedKeys.subList(0, actualKeys.size()), actualKeys, tag + ": returned = first entries of the sorted list");

            // ---- masking (property 1)
            for (String planted : c.world().witnessStrings) {
                assertFalse(bodyJson.contains(planted), tag + ": a witness tuple, address or NAT view reached the body");
            }
            for (String key : List.of("\"witness\"", "\"nat_view\"", "\"blocks\"", "\"source_range\"", "\"destination_range\"",
                    "\"sample_source_ip\"", "\"sample_destination_ip\"", "\"natView\"")) {
                assertFalse(bodyJson.contains(key), tag + ": a body carries " + key);
            }
            assertFalse(bodyJson.contains("192.0.2.") || bodyJson.contains("198.51.100."), tag + ": an address reached the body");
            assertTrue(!c.labels().canViewZoneBlocks(), tag + ": canViewZoneBlocks defaults to false");
            if (c.labels().policyNamesMasked()) {
                for (String planted : c.world().policySideNames) {
                    assertFalse(bodyJson.contains(planted), tag + ": a raw policy-side name reached a masked body");
                }
            } else {
                for (PolicyCoverage p : s.policies()) {
                    if (p.policyName() != null && !p.policyName().isEmpty()) {
                        assertTrue(bodyJson.contains(p.policyName()), tag + ": positive control, the unmasked policy name is shown");
                        plantedNamesSeenWhenUnmasked++;
                    }
                }
            }
            if (c.labels().masked()) {
                for (String planted : c.world().zoneNames) {
                    assertFalse(bodyJson.contains(planted), tag + ": a raw zone name reached the masked body");
                }
            }
            if (hasUnreadableZoneRow(act)) fl.unreadableZone++;

            // ---- UNKNOWN stays UNKNOWN (property 2), spot checks on top of the whole-body comparison
            JsonNode policies = act.get("policies");
            for (int k = 0; k < policies.size(); k++) {
                PolicyCoverage p = s.policies().get(k);
                JsonNode pj = policies.get(k);
                if (p.staleness().snapshotAge() == null) {
                    assertTrue(pj.get("staleness").get("snapshot_age_seconds").isNull(), tag + ": an unknown age is never a number");
                    assertFalse(pj.get("staleness").get("snapshot_age_known").asBoolean(), tag);
                }
                if (p.latestCompleteRun() == null) {
                    assertTrue(pj.get("collection_failures").isNull(), tag + ": no COMPLETE run, failures unknown, never 0");
                    assertTrue(pj.get("latest_complete_run").isNull(), tag);
                    assertFalse(pj.get("has_complete_run").asBoolean(), tag);
                }
            }
            JsonNode th = act.get("staleness_threshold");
            if (s.stalenessThreshold().value().toSeconds() % 3600 != 0) {
                assertTrue(th.get("hours").isNull(), tag + ": a threshold that is not whole hours has no hours figure");
            }
            if (!ZoneMatrixStaleness.INTERIM_PO_2026_11_23.equals(s.stalenessThreshold())) {
                assertFalse(th.get("interim").asBoolean(), tag + ": only the PO interim value is labelled interim");
                assertFalse(th.get("label").asText().contains("interim value"), tag);
            }
            if (!hasActive(s)) {
                assertTrue(act.get("headline").isNull(), tag + ": no active version, no headline row");
                assertTrue(act.get("active_version").isNull(), tag);
                assertTrue(act.get("cell_counts").isNull() && act.get("cell_counts_total").isNull(), tag + ": never a 0");
                assertEquals("NO_ACTIVE_VERSION", act.get("state").asText(), tag);
            }

            // ---- ZM-26: never a bare 0 while undecided evidence or an incomplete policy exists (property 5)
            if (act.get("headline").isObject()) {
                JsonNode h = act.get("headline");
                boolean mustBeBound = s.policies().isEmpty()
                        || s.policies().stream().anyMatch(p -> p.staleness().verdict() != Verdict.CURRENT || !"COMPLETE".equals(p.coverage()))
                        || s.findings().stream().anyMatch(f -> undecided(f.finding()));
                if (mustBeBound) {
                    assertFalse(h.get("exact").asBoolean(), tag + ": exact headline against stale, incomplete or undecided evidence");
                    assertTrue(h.get("count_text").asText().startsWith("at least "), tag + ": a bare count " + h.get("count_text"));
                    assertTrue(h.get("staleness_headline").get("text").asText().startsWith("at least "), tag);
                    assertFalse(h.get("staleness_headline").get("exact").asBoolean(), tag);
                    assertFalse(cellCountsExact(act), tag + ": per-cell counts are a lower bound too");
                    assertFalse(h.get("text").asText().matches("^[0-9].*"), tag + ": headline text opens with a bare number");
                }
            }

            // ---- the input is never mutated, two projections are equal (property 6)
            assertEquals(before, s, tag + ": the input summary changed");
            assertEquals(bodyJson, json(ZoneMatrixSummaryView.project(s, c.labels(), c.query())), tag + ": two projections differ");

            // ---- shuffles: byte-identical output (property 4)
            int rounds = i % 4 == 0 ? 20 : 2;
            for (int k = 0; k < rounds; k++) {
                fl.shuffles++;
                StoredSummary shuffled = shuffled(s, new Random(seed * 31 + i * 131L + k));
                assertEquals(bodyJson, json(ZoneMatrixSummaryView.project(shuffled, c.labels(), c.query())),
                        tag + ": shuffle " + k + " changed the projection");
            }

            // ---- the filters never drop or add a matching finding: widen the query and compare membership
            if (c.query().policyId() != null || c.query().outcome() != null) {
                var wide = new ZoneMatrixSummaryView.Query(c.query().policyId(), c.query().outcome(), ZoneMatrixSummaryView.MAX_LIMIT);
                JsonNode all = tree(ZoneMatrixSummaryView.project(s, c.labels(), wide)).get("findings");
                if (s.findings().size() <= ZoneMatrixSummaryView.MAX_LIMIT) {
                    assertEquals(filteredKeys.size(), all.size(), tag + ": the filter dropped or added a finding");
                }
            }
        }
        assertTrue(fl.summaries >= 300, "seed " + seed + ": summaries " + fl.summaries);
        assertTrue(fl.capped >= 100, "seed " + seed + ": capped lists " + fl.capped);
        assertTrue(fl.masked >= 100, "seed " + seed + ": masked " + fl.masked);
        assertTrue(fl.nullAge >= 100, "seed " + seed + ": null age " + fl.nullAge);
        assertTrue(fl.incompletePolicy >= 100, "seed " + seed + ": incomplete policy " + fl.incompletePolicy);
        assertTrue(fl.refused >= 5, "seed " + seed + ": refused policy_id " + fl.refused);
        assertTrue(fl.filtered >= 100, "seed " + seed + ": filtered " + fl.filtered);
        assertTrue(fl.tampered >= 20, "seed " + seed + ": defective stored headlines " + fl.tampered);
        assertTrue(fl.noActive >= 10, "seed " + seed + ": no active version " + fl.noActive);
        assertTrue(fl.noComplete >= 10, "seed " + seed + ": no complete run " + fl.noComplete);
        assertTrue(fl.unknownThreshold >= 20, "seed " + seed + ": threshold not in whole hours " + fl.unknownThreshold);
        assertTrue(fl.undecided >= 100, "seed " + seed + ": undecided findings " + fl.undecided);
        assertTrue(fl.unreadableZone >= 100, "seed " + seed + ": unreadable zone " + fl.unreadableZone);
        assertTrue(plantedNamesSeenWhenUnmasked >= 100, "seed " + seed + ": positive controls " + plantedNamesSeenWhenUnmasked);
    }

    private static boolean cellCountsExact(JsonNode body) {
        JsonNode n = body.get("cell_counts_exact");
        return n != null && !n.isNull() && n.asBoolean();
    }

    /** A returned finding row names an unreadable zone as UNKNOWN (checked against the planted zone table by the reference). */
    private static boolean hasUnreadableZoneRow(JsonNode body) {
        for (JsonNode f : body.get("findings")) {
            for (JsonNode p : f.get("violated_pairs")) {
                if (UNKNOWN.equals(p.get("source_name").asText()) || UNKNOWN.equals(p.get("destination_name").asText())) return true;
            }
        }
        return false;
    }

    /**
     * Texts the contract does not fix to the letter are checked as properties, then the placeholder takes the actual text:
     * the state text and the absent reason say something and never "OK"; a lower-bound headline text never opens with a
     * bare number (ZM-26).
     */
    private static void resolvePlaceholders(String tag, StoredSummary s, com.fasterxml.jackson.databind.node.ObjectNode exp,
            JsonNode act) {
        String stateText = act.get("state_text").asText();
        assertFalse(stateText.isBlank() || stateText.equals("OK"), tag + ": state text '" + stateText + "'");
        exp.set("state_text", act.get("state_text"));
        if (s.headline() == null) {
            String reason = act.get("headline_absent_reason").asText("");
            assertFalse(reason.isBlank(), tag + ": a missing headline says why");
            exp.set("headline_absent_reason", act.get("headline_absent_reason"));
            return;
        }
        JsonNode h = act.get("headline");
        com.fasterxml.jackson.databind.node.ObjectNode eh = (com.fasterxml.jackson.databind.node.ObjectNode) exp.get("headline");
        if (!"@checked".equals(eh.get("text").asText())) return;
        int n = s.headline().distinctViolatingRules();
        String text = h.get("text").asText();
        if (n == 0) {
            assertEquals(NO_PROVEN, text, tag + ": ZM-26 text for an unproven zero");
        } else {
            assertTrue(text.startsWith("at least " + n + " "), tag + ": lower bound text '" + text + "'");
        }
        eh.set("text", h.get("text"));
    }

    private static StoredSummary shuffled(StoredSummary s, Random r) {
        List<StoredFinding> f = new ArrayList<>(s.findings());
        Collections.shuffle(f, r);
        List<ResolvedByVersionFinding> res = new ArrayList<>(s.resolvedByVersionChangeLast7Days());
        Collections.shuffle(res, r);
        List<CellCount> cells = null;
        if (s.cellCounts() != null) {
            cells = new ArrayList<>(s.cellCounts());
            Collections.shuffle(cells, r);
        }
        List<StoredZoneDefinitionGap> gaps = new ArrayList<>(s.zoneDefinitionGaps());
        Collections.shuffle(gaps, r);
        return new StoredSummary(s.evaluatedAt(), s.stalenessThreshold(), s.activeVersion(), s.policies(), s.notEvaluated(), f,
                s.headline(), res, s.resolvedByVersionChangeByVersion(), cells, gaps);
    }

    @Test void seed1() { runSeed(SEEDS[0]); }

    @Test void seed2() { runSeed(SEEDS[1]); }

    @Test void seed3() { runSeed(SEEDS[2]); }

    // ================================================================ the query grammar (property 3)

    private static void assertRefused(String what, String code, Runnable r) {
        Refused e = assertThrows(Refused.class, r::run, what);
        assertEquals(400, e.status, what);
        assertEquals(code, e.code, what);
    }

    /** Independent reference for {@code limit}: ASCII digits only, at most seven of them, value 1..1000. */
    private static Integer expectedLimit(String s) {
        if (s == null) return ZoneMatrixSummaryView.DEFAULT_LIMIT;
        if (s.isEmpty() || s.length() > 7) return null;
        for (char ch : s.toCharArray()) if (ch < '0' || ch > '9') return null;
        long v = Long.parseLong(s);
        return v >= 1 && v <= 1000 ? (int) v : null;
    }

    @Test void queryParsingFollowsTheIndependentTable() {
        List<String> limits = new ArrayList<>(java.util.Arrays.asList(null, "", " ", "0", "-1", "+5", "1", "2", "999", "1000",
                "1001", "1e3", "1.0", "5 ", " 5", "5\n", "abc", "٣", "１２", "0x10", "00", "0000007", "9999999", "10000000",
                "2147483648", "-0", "1,000", "١٠"));
        Random r = new Random(SEEDS[0]);
        String alphabet = "0123456789-+. eE\t";
        for (int i = 0; i < 3000; i++) {
            StringBuilder b = new StringBuilder();
            int len = r.nextInt(9);
            for (int k = 0; k < len; k++) b.append(alphabet.charAt(r.nextInt(r.nextInt(3) == 0 ? alphabet.length() : 10)));
            limits.add(b.toString());
        }
        for (String s : limits) {
            Integer expected = expectedLimit(s);
            if (expected == null) {
                assertRefused("limit '" + s + "'", "INVALID_LIMIT", () -> ZoneMatrixSummaryView.Query.parse(null, null, s));
            } else {
                assertEquals(expected, ZoneMatrixSummaryView.Query.parse(null, null, s).limit(), "limit '" + s + "'");
            }
        }
        assertEquals(200, ZoneMatrixSummaryView.Query.parse(null, null, null).limit());
        assertEquals(ZoneMatrixSummaryView.MAX_LIMIT, ZoneMatrixSummaryView.Query.parse(null, null, "1000").limit());
        assertRefused("MAX_LIMIT+1 is refused, never clamped", "INVALID_LIMIT",
                () -> ZoneMatrixSummaryView.Query.parse(null, null, String.valueOf(ZoneMatrixSummaryView.MAX_LIMIT + 1)));

        for (String o : List.of("VIOLATION", "UNKNOWN", "NOT_EVALUABLE")) {
            assertEquals(o, ZoneMatrixSummaryView.Query.parse(null, o, null).outcome());
        }
        for (String o : java.util.Arrays.asList("", " ", "violation", "Violation", "COMPLIANT", "NOT_APPLICABLE", "ALL",
                "VIOLATION ", "UNKNOWN\n", "null")) {
            assertRefused("outcome '" + o + "'", "INVALID_OUTCOME", () -> ZoneMatrixSummaryView.Query.parse(null, o, null));
        }
        assertNull(ZoneMatrixSummaryView.Query.parse(null, null, null).outcome());

        for (String p : List.of("P-1", " P-1 ", "p-1", "a b", "UNKNOWN", "../x", "%00", "é")) {
            assertEquals(p, ZoneMatrixSummaryView.Query.parse(p, null, null).policyId(), "policy_id is passed through as given");
        }
        for (String p : List.of("", " ", "\t", "\n", "  \t ")) {
            assertRefused("blank policy_id '" + p.replace("\n", "\\n") + "'", "INVALID_POLICY_ID",
                    () -> ZoneMatrixSummaryView.Query.parse(p, null, null));
        }
        assertNull(ZoneMatrixSummaryView.Query.parse(null, null, null).policyId());

        // the record itself never holds an out-of-range limit
        for (int bad : new int[] {0, -1, 1001, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> new ZoneMatrixSummaryView.Query(null, null, bad));
        }
        var d = ZoneMatrixSummaryView.Query.defaults();
        assertEquals(200, d.limit());
        assertNull(d.policyId());
        assertNull(d.outcome());
    }

    @Test void parameterNamesAreCheckedAgainstTheClosedSet() {
        Set<String> accepted = Set.of("policy_id", "outcome", "limit");
        ZoneMatrixSummaryView.Query.checkParameterNames(null);
        ZoneMatrixSummaryView.Query.checkParameterNames(new LinkedHashMap<>());
        for (String name : List.of("policy_id", "outcome", "limit")) {
            Map<String, String[]> m = new LinkedHashMap<>();
            m.put(name, new String[] {"x"});
            ZoneMatrixSummaryView.Query.checkParameterNames(m);
            m.put(name, new String[0]);
            ZoneMatrixSummaryView.Query.checkParameterNames(m);
            m.put(name, null);
            ZoneMatrixSummaryView.Query.checkParameterNames(m);
        }
        for (String name : List.of("Limit", "LIMIT", "policyId", "policy-id", "policy_id ", " limit", "offset", "page", "sort",
                "severity", "", "outcome[]", "limit\n", "policy_ID", "q")) {
            assertFalse(accepted.contains(name));
            Map<String, String[]> m = new LinkedHashMap<>();
            m.put(name, new String[] {"1"});
            assertRefused("parameter '" + name + "'", "UNKNOWN_PARAMETER", () -> ZoneMatrixSummaryView.Query.checkParameterNames(m));
            Map<String, String[]> mixed = new LinkedHashMap<>();
            mixed.put("limit", new String[] {"5"});
            mixed.put(name, new String[] {"1"});
            assertRefused("parameter '" + name + "' next to a known one", "UNKNOWN_PARAMETER",
                    () -> ZoneMatrixSummaryView.Query.checkParameterNames(mixed));
        }
        for (String name : List.of("policy_id", "outcome", "limit")) {
            Map<String, String[]> m = new LinkedHashMap<>();
            m.put(name, new String[] {"1", "2"});
            assertRefused("repeated " + name, "REPEATED_PARAMETER", () -> ZoneMatrixSummaryView.Query.checkParameterNames(m));
        }
    }

    // ================================================================ OBSERVED_ pins: questions for the Product Owner

    @Test void OBSERVED_zeroPaddedLimitIsAcceptedUpToSevenDigitsAndRefusedBeyond() {
        // PO question: "0000007" reads as 7 but "00000007" (eight digits) is refused as INVALID_LIMIT; a refusal is fail-closed, so left as is.
        assertEquals(7, ZoneMatrixSummaryView.Query.parse(null, null, "0000007").limit());
        assertRefused("eight digits", "INVALID_LIMIT", () -> ZoneMatrixSummaryView.Query.parse(null, null, "00000007"));
    }

    @Test void OBSERVED_policiesNotEvaluatedAndByVersionKeepTheStoredOrderAndAreNotSorted() {
        // PO question: only findings, cell counts, gaps and resolved rows are sorted by the view; policies, not_evaluated and
        // by_version keep the order the run service stored (catalog order); the Coverage tab shows them in that order.
        Case c = generate(SEEDS[0], 1);
        StoredSummary s = c.summary();
        int i = 2;
        while (s.policies().size() < 3 || !hasActive(s)) s = generate(SEEDS[0], i++).summary();
        List<PolicyCoverage> reversed = new ArrayList<>(s.policies());
        Collections.reverse(reversed);
        StoredSummary r = new StoredSummary(s.evaluatedAt(), s.stalenessThreshold(), s.activeVersion(), reversed,
                s.notEvaluated(), s.findings(), s.headline(), s.resolvedByVersionChangeLast7Days(),
                s.resolvedByVersionChangeByVersion(), s.cellCounts(), s.zoneDefinitionGaps());
        FakeLabels labels = new FakeLabels(false, false, new HashMap<>());
        JsonNode a = tree(ZoneMatrixSummaryView.project(s, labels, ZoneMatrixSummaryView.Query.defaults())).get("policies");
        JsonNode b = tree(ZoneMatrixSummaryView.project(r, labels, ZoneMatrixSummaryView.Query.defaults())).get("policies");
        assertEquals(a.get(0).get("policy_id"), b.get(b.size() - 1).get("policy_id"));
    }

    /**
     * One covered policy that is CURRENT and COMPLETE, with {@code distinctViolatingRules} stored as {@code n} and a stored
     * {@code exact = true}; {@code notEvaluated} policies are listed beside it.
     */
    private static StoredSummary coveredCleanSummary(int n, List<NotEvaluatedPolicy> notEvaluated) {
        Version v = new Version("V-1", 1, "ACTIVE", 1L, "{}", "sha", null, "a", NOW, "a", NOW, "p", NOW);
        Run run = new Run("RUN-1", "V-1", 1, "sha", "P-1", "e", "COMPLETE", null, NOW, NOW, NOW, 1, "CP", true, "COMPLETE",
                List.of(), 0, new Counts(0, 1, 0, 0, 0, 0), 1L, List.of());
        PolicyStaleness st = new PolicyStaleness("P-1", Verdict.CURRENT, List.of(), Duration.ofMinutes(5),
                ZoneMatrixStaleness.INTERIM_PO_2026_11_23);
        PolicyCoverage p = new PolicyCoverage("P-1", "n", "CP", "S", "s", "C", "c", NOW.toString(), 1, st, "COMPLETE",
                List.of(), 0, run, run);
        String bare = Integer.toString(n);
        StoredHeadline h = new StoredHeadline("V-1", 1, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, notEvaluated.size(),
                new CountHeadline(0, true, "0"), true, bare, bare + " rules violate the zone matrix (v1)", null);
        return new StoredSummary(NOW, ZoneMatrixStaleness.INTERIM_PO_2026_11_23, v, List.of(p), notEvaluated,
                List.of(), h, List.of(), Map.of(), List.of());
    }

    private static final NotEvaluatedPolicy NOT_EVALUATED_ASA =
            new NotEvaluatedPolicy("N-1", "x", "ASA", "NS", "ns", "not evaluated: policy not collected");

    @Test void notEvaluatedPolicyMakesTheHeadlineALowerBound() {
        // Contract 7.2 (reading sheet Z-16, Q13 option A, orchestrator decision 2026-11-30 22:10): an in-scope policy that is not
        // evaluated is a gap, so a stored exact count is never read as exact while one is listed. Fail closed on read.
        JsonNode body = tree(ZoneMatrixSummaryView.project(coveredCleanSummary(0, List.of(NOT_EVALUATED_ASA)),
                new FakeLabels(true, true, new HashMap<>()), ZoneMatrixSummaryView.Query.defaults()));
        JsonNode hl = body.get("headline");
        assertFalse(hl.get("exact").asBoolean());
        assertEquals("at least 0", hl.get("count_text").asText());
        assertEquals("no proven violations in evaluated rules", hl.get("text").asText());
        assertEquals(1, hl.get("not_evaluated_policies").asInt());
        assertFalse(body.get("cell_counts_exact").asBoolean());
    }

    @Test void notEvaluatedPolicyWithViolationsReadsAtLeastN() {
        JsonNode hl = tree(ZoneMatrixSummaryView.project(coveredCleanSummary(3, List.of(NOT_EVALUATED_ASA)),
                new FakeLabels(true, true, new HashMap<>()), ZoneMatrixSummaryView.Query.defaults())).get("headline");
        assertFalse(hl.get("exact").asBoolean());
        assertEquals("at least 3", hl.get("count_text").asText());
        assertTrue(hl.get("text").asText().startsWith("at least 3 "), hl.get("text").asText());
        assertEquals(1, hl.get("not_evaluated_policies").asInt());
    }

    @Test void nothingNotEvaluatedKeepsTheExactCount() {
        // The opposite pin: the same summary with no not-evaluated policy and every covered policy CURRENT and COMPLETE stays exact.
        JsonNode body = tree(ZoneMatrixSummaryView.project(coveredCleanSummary(0, List.of()),
                new FakeLabels(true, true, new HashMap<>()), ZoneMatrixSummaryView.Query.defaults()));
        JsonNode hl = body.get("headline");
        assertTrue(hl.get("exact").asBoolean());
        assertEquals("0", hl.get("count_text").asText());
        assertEquals(0, hl.get("not_evaluated_policies").asInt());
        assertTrue(body.get("cell_counts_exact").asBoolean());
    }

    @Test void regression_aStoredExactHeadlineAgainstAnIncompletePolicyIsProjectedAsALowerBound() {
        // ZM-26 on read, permanent regression for the defect the oracle proved: a stored headline that says exact while a
        // policy is INCOMPLETE reads "at least N" and, for N = 0, "no proven violations in evaluated rules".
        Version v = new Version("V-1", 1, "ACTIVE", 1L, "{}", "sha", null, "a", NOW, "a", NOW, "p", NOW);
        Run run = new Run("RUN-1", "V-1", 1, "sha", "P-1", "e", "COMPLETE", null, NOW, NOW, NOW, 1, "CP", true, "INCOMPLETE",
                List.of("RULEBASE_TRUNCATED"), 1, new Counts(0, 1, 0, 0, 0, 0), 1L, List.of());
        PolicyStaleness st = new PolicyStaleness("P-1", Verdict.CURRENT, List.of(), Duration.ofMinutes(5),
                ZoneMatrixStaleness.INTERIM_PO_2026_11_23);
        PolicyCoverage p = new PolicyCoverage("P-1", "n", "CP", "S", "s", "C", "c", NOW.toString(), 1, st, "INCOMPLETE",
                List.of("RULEBASE_TRUNCATED"), 1, run, run);
        StoredHeadline h = new StoredHeadline("V-1", 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                new CountHeadline(0, true, "0"), true, "0", "0 rules violate the zone matrix (v1)", null);
        StoredSummary s = new StoredSummary(NOW, ZoneMatrixStaleness.INTERIM_PO_2026_11_23, v, List.of(p), List.of(),
                List.of(), h, List.of(), Map.of(), List.of());
        JsonNode body = tree(ZoneMatrixSummaryView.project(s, new FakeLabels(true, true, new HashMap<>()),
                ZoneMatrixSummaryView.Query.defaults()));
        JsonNode hl = body.get("headline");
        assertFalse(hl.get("exact").asBoolean());
        assertEquals("at least 0", hl.get("count_text").asText());
        assertEquals(NO_PROVEN, hl.get("text").asText());
        assertEquals("at least 0", hl.get("staleness_headline").get("text").asText());
        assertFalse(hl.get("staleness_headline").get("exact").asBoolean());
    }
}
