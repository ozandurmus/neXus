package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S4 (count storage contract, FROZEN 2026-12-17): the rows a report becomes (S4-5 row invariants, S4-10 determinism,
 * part of S4-4 "no name in a stored row"), the closed reason codes (U3) and the card function over stored rows against a line-by-line
 * mirror of {@code policyInsightActions.ts} over the live report (S4-6, U4). Synthetic data only.
 */
class PolicyInsightCountsTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static PolicySnapshot cpFixture() {
        return cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), cp("r2", 2, "Accept", "host", "any"),
            PolicyInsightsTest.withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null)));
    }

    // ------------------------------------------------------------------ synthetic report builder

    static PolicyInsights.Insight insight(String type, String grade, Map<String, Object> counter, String... evidence) {
        return new PolicyInsights.Insight(UUID.randomUUID().toString(), type, grade, "package", List.of(), List.of(), grade, "NONE", List.of(),
            List.of(evidence), counter == null ? Map.of() : counter);
    }
    static PolicyInsights.Counts counts(int rules, int notReadable, int hitsCollected, int hitsMissing) {
        return new PolicyInsights.Counts(rules, 0, 0, 0, 0, 0, notReadable, 0, List.of(), List.of(), hitsCollected, hitsMissing, 2, 1);
    }
    static PolicyInsights.Report report(PolicyInsights.Counts counts, List<PolicyInsights.Insight> insights, List<PolicyInsights.NotEvaluable> ne,
            List<Map<String, Object>> union, List<Map<String, Object>> partial, List<Map<String, Object>> merge, List<Map<String, Object>> reorder) {
        Map<String, Integer> byType = new LinkedHashMap<>(), byGrade = new LinkedHashMap<>();
        PolicyInsights.TYPES.forEach(t -> byType.put(t, 0)); PolicyInsights.GRADES.forEach(g -> byGrade.put(g, 0));
        for (var i : insights) { byType.merge(i.type(), 1, Integer::sum); byGrade.merge(i.grade(), 1, Integer::sum); }
        return new PolicyInsights.Report(counts, insights, byType, byGrade, true, "2026-12-01T00:00:00Z",
            new PolicyInsights.UnionCover(1, 0, 0, union), new PolicyInsights.PartialShadow(1, 0, 0, 0, partial),
            new PolicyInsights.Merge(1, 0, 0, 0, 0, 0, 0, 0, 0, merge), new PolicyInsights.SafeReorder(1, 0, 0, 0, 0, 0, 0, reorder), ne);
    }

    /** A Palo Alto-shaped report touching every card, sub-kind and not-evaluable path. */
    static PolicyInsights.Report wideReport(int hitsCollected, int hitsMissing) {
        List<PolicyInsights.Insight> ins = List.of(
            insight("I9", "PROVEN", Map.of("scheduleSubKind", "EXPIRED")),
            insight("I9", "PROVEN", Map.of("scheduleSubKind", "EXPIRING_14D")),
            insight("I9", "PROVEN", Map.of("scheduleSubKind", "EXPIRING_14D")),
            insight("I9", "NOT_EVALUABLE", Map.of("scheduleSubKind", "SCHEDULE_UNKNOWN"), "Schedule evidence is incomplete."),
            insight("I8", "PROVEN", null), insight("I8", "PROVEN", null),
            insight("I1", "PROVEN", null), insight("I2", "PROVEN", null),
            insight("I3", "PROVEN", Map.of("coverAction", "DIFFERENT")), insight("I3", "PROVEN", Map.of("coverAction", "SAME")),
            insight("I3", "PROVEN", Map.of("coverAction", "INLINE_LAYER")), insight("I3", "NOT_EVALUABLE", Map.of("unionReason", "analysis budget")),
            insight("I4", "PROVEN", null), insight("I4", "NOT_EVALUABLE", null),
            insight("I10", "SUPPORTED", zeroHits()), insight("I10", "SUPPORTED", oldHit()),
            insight("I6", "PROVEN", null), insight("I6", "NOT_EVALUABLE", null), insight("I13", "SUPPORTED", null), insight("I14", "SUPPORTED", null),
            insight("I5", "PROVEN", null), insight("I7", "PROVEN", null), insight("I7", "NOT_EVALUABLE", null),
            insight("I11", "INDICATED", null), insight("I12", "PROVEN", null), insight("I11", "NOT_EVALUABLE", null));
        List<PolicyInsights.NotEvaluable> ne = List.of(
            new PolicyInsights.NotEvaluable("I10", PolicyInsights.HITS_TARGET_MISSING, 3, "SUPPORTED", "NEW_COLLECTION"),
            new PolicyInsights.NotEvaluable("I14", PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, 2, "SUPPORTED", "TRAFFIC_LOGS"),
            new PolicyInsights.NotEvaluable("I6", PolicyInsights.I6_UNKNOWN, 1, "PROVEN", "TRAFFIC_LOGS"),
            new PolicyInsights.NotEvaluable("I13", PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE, null, "SUPPORTED", "NOT_RESOLVABLE"),
            new PolicyInsights.NotEvaluable("I11", PanObjectInsights.SCOPE_FAILED, null, "INDICATED", "NEW_COLLECTION", 4),
            new PolicyInsights.NotEvaluable("I12", PolicyInsights.I12_NOT_COMPARABLE, null, "PROVEN", "NEW_COLLECTION"));
        return report(counts(20, 4, hitsCollected, hitsMissing), ins, ne,
            List.of(Map.of("unionReason", "opaque selector", "rules", 2)), List.of(Map.of("partialReason", "rule not resolved", "rules", 1)),
            List.of(Map.of("mergeReason", "earlier sections not analysed", "rules", 3)), List.of(Map.of("reorderReason", "opaque selector", "rules", 5)));
    }
    static Map<String, Object> zeroHits() { Map<String, Object> m = new HashMap<>(); m.put("hits", 0L); m.put("lastHit", null); m.put("level", "zero"); return m; }
    static Map<String, Object> oldHit() { Map<String, Object> m = new HashMap<>(); m.put("hits", 7L); m.put("lastHit", "2026-01-01T00:00:00Z"); return m; }

    /** Package-wide I6 not evaluable and nothing found: the Broad card is null; Expired is null by a package-wide I9 row. */
    static PolicyInsights.Report wholePackageReport() {
        List<PolicyInsights.NotEvaluable> ne = List.of(
            new PolicyInsights.NotEvaluable("I6", PolicyInsights.I6_UNKNOWN, null, "PROVEN", "TRAFFIC_LOGS"),
            new PolicyInsights.NotEvaluable("I9", "an engine sentence no code names", null, "PROVEN", "NEW_COLLECTION"));
        return report(counts(3, 0, 3, 0), List.of(insight("I1", "PROVEN", null)), ne, List.of(), List.of(), List.of(), List.of());
    }

    // ------------------------------------------------------------------ U3: closed reason codes

    @Test void everyEngineSentenceHasOneClosedCodeInTheSchemaListAndAnUnknownOneIsUnlistedNeverDropped() {
        for (var code : PolicyInsightCounts.REASON_CODES.values()) assertTrue(PolicyInsightCountRepository.REASONS.contains(code), code);
        for (var reason : PolicyUnionCover.NOT_EVALUABLE_REASONS) assertNotEquals(PolicyInsightCountRepository.UNLISTED, PolicyInsightCounts.reasonCode(reason), reason);
        for (var reason : PanObjectInsights.COLLECTION_REASONS) assertNotEquals(PolicyInsightCountRepository.UNLISTED, PolicyInsightCounts.reasonCode(reason), reason);
        for (var reason : PolicySnapshot.ADVISORY_REASONS) assertEquals(reason, PolicyInsightCounts.reasonCode(reason));
        for (var sentence : PolicyQueryService.HITS_MISSING_EVIDENCE) assertNotEquals(PolicyInsightCountRepository.UNLISTED, PolicyInsightCounts.reasonCode(sentence), sentence);
        assertEquals(PolicyInsightCountRepository.UNLISTED, PolicyInsightCounts.reasonCode("FW-TANGO-04 rule text"));
        assertEquals(PolicyInsightCountRepository.UNLISTED, PolicyInsightCounts.reasonCode(null));
        // A code is a closed word: upper-case letters, digits and underscores, never an engine sentence.
        for (var code : PolicyInsightCountRepository.REASONS) assertTrue(code.matches("[A-Z0-9_]{2,64}"), code);
    }

    // ------------------------------------------------------------------ S4-5: row invariants

    static void assertInvariants(List<CountRow> rows, PolicyInsights.Report report) {
        var totals = rows.stream().filter(r -> r.rowKind().equals("TYPE_TOTAL")).toList();
        assertEquals(PolicyInsights.TYPES, totals.stream().map(CountRow::insightType).toList(), "one TYPE_TOTAL per type, in type order");
        for (var t : totals) {
            int sum = rows.stream().filter(r -> r.rowKind().equals("FINDING") && r.insightType().equals(t.insightType())).mapToInt(CountRow::itemCount).sum();
            if (t.itemCount() == null) assertEquals(0, sum, t.insightType() + ": a null total has no findings");
            else {
                assertEquals(t.itemCount().intValue(), sum, t.insightType() + ": FINDING rows sum to the total");
                assertEquals(report.byType().get(t.insightType()), t.itemCount(), t.insightType());
            }
        }
        Set<List<String>> keys = new HashSet<>();
        for (var r : rows) {
            assertTrue(keys.add(List.of(r.rowKind(), r.insightType(), r.evidenceGrade(), r.subKind(), r.reason(), r.scope())), "primary key unique: " + r);
            assertTrue(PolicyInsightCountRepository.ROW_KINDS.contains(r.rowKind()));
            assertTrue(PolicyInsightCountRepository.INSIGHT_TYPES.contains(r.insightType()));
            assertTrue(PolicyInsightCountRepository.GRADES.contains(r.evidenceGrade()));
            assertTrue(PolicyInsightCountRepository.SUB_KINDS.contains(r.subKind()));
            assertTrue(PolicyInsightCountRepository.REASONS.contains(r.reason()));
            assertTrue(PolicyInsightCountRepository.SCOPES.contains(r.scope()));
            if (r.rowKind().equals("FINDING")) assertTrue(r.itemCount() != null && r.itemCount() > 0, "no zero FINDING row: " + r);
            if (r.itemCount() == null) assertTrue(r.rowKind().equals("TYPE_TOTAL") || r.scope().equals("PACKAGE"), "null only package-wide: " + r);
        }
    }

    @Test void s4_5_aRealCheckPointReportBecomesFourteenTotalsAndFindingRowsThatSumToThem() {
        var snapshot = cpFixture();
        var report = PolicyInsightsTest.report(snapshot);
        var rows = PolicyInsightCounts.rows(snapshot, report);
        assertInvariants(rows, report);
        assertTrue(rows.stream().anyMatch(r -> r.rowKind().equals("FINDING") && r.insightType().equals("I1") && r.subKind().equals("REDUNDANT")));
        assertTrue(rows.stream().anyMatch(r -> r.rowKind().equals("FINDING") && r.insightType().equals("I10") && r.subKind().equals("ZERO_HITS")));
        assertTrue(rows.stream().noneMatch(r -> r.rowKind().equals("ADVISORY")), "no failure, no advisory row");
    }

    @Test void s4_5_theWideReportKeepsEveryInvariantAndStoresEveryNotEvaluableSourceOnce() {
        var report = wideReport(3, 5);
        var rows = PolicyInsightCounts.rows(cpFixture(), report);
        assertInvariants(rows, report);
        Map<String, Integer> ne = new TreeMap<>();
        for (var r : rows) if (r.rowKind().equals("NOT_EVALUABLE")) ne.put(r.insightType() + "/" + r.reason() + "/" + r.scope(), r.itemCount());
        Map<String, Integer> expected = new TreeMap<>();
        expected.put("I10/HITS_TARGET_MISSING/RULES", 3); expected.put("I14/UNDER_OBSERVATION/RULES", 2); expected.put("I6/I6_PERMISSIVENESS_UNKNOWN/RULES", 1);
        expected.put("I13/LEDGER_UNREADABLE/PACKAGE", null); expected.put("I11/PAN_SCOPE_FAILED/OBJECTS", 4); expected.put("I12/OBJECTS_NOT_COMPARABLE/PACKAGE", null);
        expected.put("I3/OPAQUE/RULES", 2); expected.put("I4/NOT_RESOLVED/RULES", 1); expected.put("I5/ORDER_UNPROVEN/RULES", 3); expected.put("I7/OPAQUE/RULES", 5);
        expected.put("I1/SHADOW_NOT_READABLE/RULES", 4);
        assertEquals(expected, ne);
        // I12 is package-wide not evaluable but one I12 was found: its total is the count found, never null and never hidden.
        assertEquals(1, rows.stream().filter(r -> r.rowKind().equals("TYPE_TOTAL") && r.insightType().equals("I12")).findFirst().orElseThrow().itemCount());
        // I13 found one and is package-wide unreadable too: the found count stays.
        assertEquals(1, rows.stream().filter(r -> r.rowKind().equals("TYPE_TOTAL") && r.insightType().equals("I13")).findFirst().orElseThrow().itemCount());
        var i9 = rows.stream().filter(r -> r.rowKind().equals("FINDING") && r.insightType().equals("I9")).toList();
        assertEquals(Set.of("EXPIRED", "EXPIRING", "SCHEDULE_UNKNOWN"), i9.stream().map(CountRow::subKind).collect(java.util.stream.Collectors.toSet()));
    }

    @Test void s4_5_aTypeNotEvaluableForTheWholePackageThatFoundNothingHasANullTotalNeverZero() {
        var report = wholePackageReport();
        var rows = PolicyInsightCounts.rows(cpFixture(), report);
        assertInvariants(rows, report);
        Map<String, Integer> totals = new HashMap<>();
        rows.stream().filter(r -> r.rowKind().equals("TYPE_TOTAL")).forEach(r -> totals.put(r.insightType(), r.itemCount()));
        assertNull(totals.get("I6")); assertNull(totals.get("I9"));
        assertEquals(0, totals.get("I2"), "an evaluated type with nothing found is an explicit zero");
        assertTrue(rows.stream().anyMatch(r -> r.insightType().equals("I9") && r.reason().equals("UNLISTED") && r.scope().equals("PACKAGE")),
            "an unmapped sentence is stored as UNLISTED, never dropped");
    }

    @Test void s4_7_advisoryFailuresOfARuleCompleteCollectionBecomeAdvisoryRows() {
        var base = cpFixture();
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(
            new PolicySnapshot.CollectionFailure("layer-1", "POLICY_HITS_UNAVAILABLE"), new PolicySnapshot.CollectionFailure("layer-2", "POLICY_HITS_UNAVAILABLE"),
            new PolicySnapshot.CollectionFailure("nat", PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT", 0)));
        assertTrue(snapshot.ruleComplete());
        var rows = PolicyInsightCounts.rows(snapshot, PolicyInsightsTest.report(snapshot));
        Map<String, Integer> advisory = new TreeMap<>();
        rows.stream().filter(r -> r.rowKind().equals("ADVISORY")).forEach(r -> advisory.put(r.reason(), r.itemCount()));
        assertEquals(Map.of("NAT_PART_UNKNOWN", 1, "POLICY_HITS_UNAVAILABLE", 2), advisory);
        assertTrue(rows.stream().filter(r -> r.rowKind().equals("ADVISORY")).allMatch(r -> r.insightType().equals("NONE") && r.evidenceGrade().equals("NONE")));
    }

    // ------------------------------------------------------------------ S4-4 (unit part): no name reaches a row

    @Test void s4_4_plantedRuleSectionAndObjectNamesNeverReachAStoredRow() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "host", "any"), cp("r2", 2, "Accept", "host", "any")));
        var planted = new PolicySnapshot(new PolicySnapshot.Metadata(snapshot.metadata().id(), "src-1", "MGR-BRAVO-01", "CP", "dom-1", "DOM-TANGO-01",
            "PKG-PLANTED-77", snapshot.metadata().collectedAt(), null, List.of()), snapshot.sections(), snapshot.objects());
        var rows = PolicyInsightCounts.rows(planted, PolicyInsightsTest.report(planted));
        String text = rows.toString();
        for (String name : List.of("PKG-PLANTED-77", "MGR-BRAVO-01", "DOM-TANGO-01", "LAYER-ALPHA", "fw-tango-04", "src-1", "dom-1")) {
            assertFalse(text.contains(name), name + " reached a stored row");
        }
        for (var r : rows) for (String word : List.of(r.rowKind(), r.insightType(), r.evidenceGrade(), r.subKind(), r.reason(), r.scope()))
            assertTrue(word.matches("[A-Z0-9_]{2,64}"), "closed word only: " + word);
    }

    // ------------------------------------------------------------------ S4-10: determinism and the evaluation instant

    @Test void s4_10_theSameSnapshotThresholdsAndLedgerDayGiveEqualRowsTwiceAndTheInstantIsTheCollection() {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        var snapshot = cpFixture();
        var at = Instant.parse("2026-12-01T06:00:00Z");
        List<Instant> seen = new ArrayList<>();
        query.setHygieneComputer((s, days, now) -> { seen.add(now); return query.compute(s, days, now); });
        var first = PolicyInsightCounts.rows(snapshot, query.countReport(snapshot, 180, 14, at, LocalDate.parse("2026-12-01")));
        var second = PolicyInsightCounts.rows(snapshot, query.countReport(snapshot, 180, 14, at, LocalDate.parse("2026-12-01")));
        assertEquals(first, second);
        assertEquals(List.of(at, at), seen, "the analysis is evaluated at the collection instant, never at the clock");
        assertEquals(2, query.freeAnalysisSlots(), "every slot is released");
    }

    // ------------------------------------------------------------------ S4-6: card parity with the TypeScript partition

    /** A line-by-line mirror of policyInsightActions.ts queueCardSummaries / queueNotEvaluable / extraCardCounts over the live report. */
    record LiveCard(String queue, Integer count, int rowCount, Integer notEvaluable, Map<String, Integer> breakdown) {}

    static String tsI9SubKind(PolicyInsights.Insight i) {
        Object explicit = i.counter().get("scheduleSubKind");
        if ("EXPIRED".equals(explicit) || "EXPIRING_14D".equals(explicit) || "SCHEDULE_UNKNOWN".equals(explicit)) return (String) explicit;
        if (i.grade().equals("NOT_EVALUABLE")) return "SCHEDULE_UNKNOWN";
        return i.evidence().stream().anyMatch(e -> e.matches("Stored schedule expires within [0-9]{1,3} days?\\.")) ? "EXPIRING_14D" : "EXPIRED";
    }
    static String tsShadowSubKind(PolicyInsights.Insight i) {
        if (i.grade().equals("NOT_EVALUABLE")) return "NOT_EVALUABLE";
        if (i.type().equals("I1")) return "REDUNDANT";
        if (i.type().equals("I2")) return "CONFLICT";
        if (i.type().equals("I3")) { String ca = String.valueOf(i.counter().getOrDefault("coverAction", "")); return ca.equals("DIFFERENT") || ca.equals("INLINE_LAYER") ? "CONFLICT" : "REDUNDANT"; }
        return "PARTIAL";
    }
    static String tsUnusedSubKind(PolicyInsights.Insight i) {
        if (i.grade().equals("NOT_EVALUABLE")) return "NOT_EVALUABLE";
        Object lastHit = i.counter().get("lastHit"), hits = i.counter().get("hits");
        boolean falsyLast = lastHit == null || "".equals(lastHit);
        if (falsyLast && (hits instanceof Number n && n.doubleValue() == 0 || "zero".equals(i.counter().get("level")))) return "ZERO_HITS";
        return "OLD_LAST_HIT";
    }

    static List<LiveCard> liveCards(PolicyInsights.Report r) {
        var all = r.insights();
        java.util.function.BiFunction<Set<String>, java.util.function.Predicate<PolicyInsights.Insight>, Integer> n =
            (types, p) -> (int) all.stream().filter(i -> types.contains(i.type()) && p.test(i)).count();
        java.util.function.Predicate<PolicyInsights.Insight> notNe = i -> !i.grade().equals("NOT_EVALUABLE"), isNe = i -> i.grade().equals("NOT_EVALUABLE");
        class Ne { int total; boolean whole; void pkg(Set<String> types) {
            for (var row : r.notEvaluable()) if (types.contains(row.insightType())) {
                if (row.rules() == null && row.objects() == null) whole = true; else total += row.rules() != null ? row.rules() : row.objects();
            } }
            Integer count() { return whole && total == 0 ? null : total; } }
        List<LiveCard> out = new ArrayList<>();
        // expired
        { var ne = new Ne(); ne.total += n.apply(Set.of("I9"), i -> tsI9SubKind(i).equals("SCHEDULE_UNKNOWN")); ne.pkg(Set.of("I9"));
          int ended = n.apply(Set.of("I9"), i -> tsI9SubKind(i).equals("EXPIRED")), expiring = n.apply(Set.of("I9"), i -> tsI9SubKind(i).equals("EXPIRING_14D"));
          int rows = n.apply(Set.of("I9"), i -> !tsI9SubKind(i).equals("SCHEDULE_UNKNOWN"));
          out.add(new LiveCard("expired", ne.whole ? null : rows, rows, ne.count(), Map.of("ended", ended, "expiring", expiring,
              "scheduleUnknown", n.apply(Set.of("I9"), i -> tsI9SubKind(i).equals("SCHEDULE_UNKNOWN"))))); }
        // disabled
        { var ne = new Ne(); ne.total += n.apply(Set.of("I8"), isNe); ne.pkg(Set.of("I8")); int rows = n.apply(Set.of("I8"), notNe);
          out.add(new LiveCard("disabled", ne.whole ? null : rows, rows, ne.count(), Map.of())); }
        // shadowed
        { Set<String> t = Set.of("I1", "I2", "I3", "I4"); var ne = new Ne(); ne.total += n.apply(t, isNe);
          for (var u : r.unionCover().notEvaluable()) ne.total += ((Number) u.get("rules")).intValue();
          for (var p : r.partialShadow().notEvaluable()) ne.total += ((Number) p.get("rules")).intValue();
          ne.total += r.counts().notReadable(); ne.pkg(t);
          int rows = n.apply(t, i -> !tsShadowSubKind(i).equals("NOT_EVALUABLE"));
          out.add(new LiveCard("shadowed", ne.whole ? null : rows, rows, ne.count(), Map.of("redundant", n.apply(t, i -> tsShadowSubKind(i).equals("REDUNDANT")),
              "conflict", n.apply(t, i -> tsShadowSubKind(i).equals("CONFLICT")), "partial", n.apply(t, i -> tsShadowSubKind(i).equals("PARTIAL"))))); }
        // unused
        { int neRows = n.apply(Set.of("I10"), isNe); int pkgCount = 0; boolean whole = false;
          for (var row : r.notEvaluable()) if (row.insightType().equals("I10")) { pkgCount += row.rules() == null ? 0 : row.rules(); if (row.rules() == null && row.objects() == null) whole = true; }
          int total = Math.max(r.counts().hitsMissing(), Math.max(pkgCount, neRows));
          if (r.counts().hitsCollected() == 0 && total > 0) whole = true;
          boolean noHits = r.counts().hitsCollected() == 0 && r.counts().hitsMissing() > 0;
          int rows = n.apply(Set.of("I10"), i -> !tsUnusedSubKind(i).equals("NOT_EVALUABLE"));
          out.add(new LiveCard("unused", noHits ? null : rows, rows, whole && total == 0 ? null : total, Map.of("oldLastHit",
              n.apply(Set.of("I10"), i -> tsUnusedSubKind(i).equals("OLD_LAST_HIT")), "zeroHits", n.apply(Set.of("I10"), i -> tsUnusedSubKind(i).equals("ZERO_HITS")),
              "noCounterReturned", total))); }
        // broad
        { Set<String> t = Set.of("I6", "I13", "I14"); int total = n.apply(t, isNe);
          boolean i6Whole = r.notEvaluable().stream().anyMatch(row -> row.insightType().equals("I6") && row.rules() == null);
          for (var row : r.notEvaluable()) if (t.contains(row.insightType()) && (row.rules() != null || row.objects() != null)) total += row.rules() != null ? row.rules() : row.objects();
          int rows = n.apply(t, notNe);
          out.add(new LiveCard("broad", i6Whole && rows == 0 ? null : rows, rows, i6Whole && total == 0 ? null : total, Map.of("broad", n.apply(Set.of("I6"), notNe),
              "unusedMembers", n.apply(Set.of("I13"), notNe), "observedNarrower", n.apply(Set.of("I14"), notNe)))); }
        // reorder
        { Set<String> t = Set.of("I5", "I7"); var ne = new Ne(); ne.total += n.apply(t, isNe);
          for (var x : r.safeReorder().notEvaluable()) ne.total += ((Number) x.get("rules")).intValue();
          for (var x : r.merge().notEvaluable()) ne.total += ((Number) x.get("rules")).intValue();
          ne.pkg(t); int rows = n.apply(t, notNe);
          java.util.function.Predicate<PolicyInsights.Insight> narrow = i -> "NARROW_ABOVE_WIDE".equals(i.counter().get("mergeResult"));
          out.add(new LiveCard("reorder", ne.whole ? null : rows, rows, ne.count(), Map.of("moves", n.apply(Set.of("I7"), notNe),
              "merges", n.apply(Set.of("I5"), notNe.and(narrow.negate())), "narrowed", n.apply(Set.of("I5"), notNe.and(narrow))))); }
        return out;
    }

    static void assertParity(PolicySnapshot snapshot, PolicyInsights.Report report) {
        var rows = PolicyInsightCounts.rows(snapshot, report);
        var stored = PolicyInsightCounts.cards(rows, PolicyInsightCounts.facts(snapshot, report));
        var live = liveCards(report);
        assertEquals(live.size(), stored.size());
        for (int i = 0; i < live.size(); i++) {
            var l = live.get(i); var s = stored.get(i);
            assertEquals(l.queue(), s.queue());
            assertEquals(l.count(), s.count(), l.queue() + " count");
            assertEquals(l.rowCount(), s.rowCount(), l.queue() + " rows");
            assertEquals(l.notEvaluable(), s.notEvaluable(), l.queue() + " +N not evaluable");
            assertEquals(l.breakdown(), s.breakdown(), l.queue() + " breakdown");
        }
        var extra = PolicyInsightCounts.extra(rows, stored);
        int objects = (int) report.insights().stream().filter(i -> (i.type().equals("I11") || i.type().equals("I12")) && !i.grade().equals("NOT_EVALUABLE")).count();
        int notEvaluable = (int) report.insights().stream().filter(i -> i.grade().equals("NOT_EVALUABLE")).count();
        assertEquals(objects, extra.objects());
        assertEquals(notEvaluable, extra.notEvaluable());
        assertEquals(live.stream().mapToInt(LiveCard::rowCount).sum() + objects + notEvaluable, extra.all(), "All insights is the sum of the cards");
        // The cards partition the insights: every insight is in exactly one card or extra (design section 9 item 3).
        assertEquals(report.insights().size(), extra.all());
    }

    @Test void s4_6_storedCardsEqualTheTypeScriptPartitionOfTheLiveReport() {
        var cp = cpFixture();
        assertParity(cp, PolicyInsightsTest.report(cp));
        assertParity(cp, wideReport(3, 5));
        assertParity(cp, wideReport(0, 5));
        assertParity(cp, wholePackageReport());
        assertParity(cp, report(counts(0, 0, 0, 0), List.of(), List.of(), List.of(), List.of(), List.of(), List.of()));
    }

    @Test void s4_6_nullCardsAreUnknownNeverZero() {
        var cp = cpFixture();
        var noCounters = PolicyInsightCounts.cards(PolicyInsightCounts.rows(cp, wideReport(0, 5)), PolicyInsightCounts.facts(cp, wideReport(0, 5)));
        var unused = noCounters.stream().filter(c -> c.queue().equals("unused")).findFirst().orElseThrow();
        assertNull(unused.count(), "no counter returned by the manager: Unused is UNKNOWN, not 0");
        var whole = PolicyInsightCounts.cards(PolicyInsightCounts.rows(cp, wholePackageReport()), PolicyInsightCounts.facts(cp, wholePackageReport()));
        assertNull(whole.stream().filter(c -> c.queue().equals("broad")).findFirst().orElseThrow().count());
        assertNull(whole.stream().filter(c -> c.queue().equals("expired")).findFirst().orElseThrow().count());
        assertEquals(List.of(), PolicyInsightCounts.cards(List.of(), null), "a NOT_COUNTED header has no cards at all");
    }

    // ------------------------------------------------------------------ S4-14: the read holds no analysis

    @Test void s4_14_theReadHoldsNoQueryServiceSoItCannotRunAnAnalysisOrParseASnapshotDocument() {
        for (var field : PolicyInsightCountReader.class.getDeclaredFields()) {
            assertNotEquals(PolicyQueryService.class, field.getType(), field.getName());
            assertNotEquals(PolicySnapshot.class, field.getType(), field.getName());
        }
        for (var field : PolicyInsightCountReader.Settings.class.getDeclaredFields()) assertNotEquals(PolicyQueryService.class, field.getType());
    }

    // ------------------------------------------------------------------ S4-15 (unit part): the aiview projection of the read

    @Test void s4_15_theAiviewProjectionPassesClosedWordsAndWithholdsAnythingElse() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("rowKind", "TYPE_TOTAL"); row.put("countType", "NONE"); row.put("countGrade", "NONE"); row.put("subKind", "EXPIRING");
        row.put("countReason", "HITS_TARGET_MISSING"); row.put("countScope", "PACKAGE"); row.put("itemCount", 3);
        Map<String, Object> collection = new LinkedHashMap<>();
        collection.put("snapshotCollectedAt", "2026-12-01T06:00:00Z"); collection.put("countState", "COUNTED"); collection.put("notCountedReason", null);
        collection.put("ledgerDay", "2026-12-01"); collection.put("counts", List.of(row));
        collection.put("cards", List.of(Map.of("findingQueue", "unused", "count", 2, "breakdown", Map.of("zeroHits", 1))));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("policyId", "pol-synthetic-1"); body.put("vendor", "CP"); body.put("countStatus", "CURRENT");
        body.put("insightCountsNote", PolicyInsightCountReader.NOTE); body.put("collections", List.of(collection));
        body.put("nextBefore", "2026-11-30T00:00:00Z");
        @SuppressWarnings("unchecked") var masked = (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips);
        assertEquals(mapper.valueToTree(body), mapper.valueToTree(masked), "a closed-word body passes the projection unchanged");
        Map<String, Object> planted = new LinkedHashMap<>(body);
        planted.put("countStatus", "FW-TANGO-04"); planted.put("insightCountsNote", "FW-TANGO-04 192.0.2.7");
        planted.put("collections", List.of(Map.of("countReason", "FW-TANGO-04", "subKind", "192.0.2.7", "countType", "FW-TANGO-04")));
        String out = mapper.valueToTree(PolicyPrivacy.mask(planted, "", names, ips)).toString();
        assertFalse(out.contains("FW-TANGO-04")); assertFalse(out.contains("192.0.2.7"));
    }
}
