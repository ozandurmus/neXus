package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.FleetPackage;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.NotCovered;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.NotCoveredPackage;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S5 fleet overview (count storage contract section 10 "S5 -- fleet overview" steps 5 and 6, FROZEN 2026-12-17; answers Q9,
 * Q10): the order and tie-break, null-last (never as zero), the status words, NOT_COVERED vendors, no fleet sum, the masked projection and
 * the page-size cap, against an in-memory store. The database half (a constant statement count over 1,000 packages, only the stored tables
 * read) is PolicyInsightCountsPostgresTest. Synthetic data only.
 */
class PolicyInsightFleetReaderTest {
    static final Instant NOW_COLLECTION = Instant.parse("2026-12-01T06:00:00Z"), OLDER_COLLECTION = Instant.parse("2026-11-30T06:00:00Z");
    static final Facts FACTS = new Facts(10, 0, 0, 0, 0, 0, 8, 1, 0, 8, 0);
    static final Facts NO_COUNTERS = new Facts(10, 0, 0, 0, 0, 0, 8, 1, 0, 0, 8);
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    /** An in-memory store with the repository's newest-per-package semantics already applied by the fixture. */
    static final class FakeStore implements PolicyInsightFleetReader.Store {
        final List<FleetPackage> packages = new ArrayList<>();
        final Map<String, Header> newest = new HashMap<>(), counted = new HashMap<>();
        final Map<Long, List<CountRow>> rows = new HashMap<>();
        final List<NotCovered> notCovered = new ArrayList<>();
        int statements;
        long ids = 100;

        @Override public List<FleetPackage> fleetPackages() { statements++; return packages; }
        @Override public Map<String, Header> fleetNewest(int version, int unusedDays, int horizonDays, boolean countedOnly) {
            statements++; return countedOnly ? counted : newest;
        }
        @Override public Map<Long, List<CountRow>> rows(Collection<Long> headerIds) {
            if (headerIds.isEmpty()) return Map.of(); // the repository issues no statement for an empty set
            statements++;
            Map<Long, List<CountRow>> out = new HashMap<>();
            for (long id : headerIds) if (rows.containsKey(id)) out.put(id, rows.get(id));
            return out;
        }
        @Override public List<NotCovered> fleetNotCovered() { statements++; return notCovered; }
        final List<NotCoveredPackage> notCoveredPackages = new ArrayList<>();
        @Override public List<NotCoveredPackage> fleetNotCoveredPackages() { statements++; return notCoveredPackages; }

        FleetPackage pkg(String id, Instant collectedAt) {
            var p = new FleetPackage(id, collectedAt, "CP", "src-1", "dom-1", "PKG-" + id, "DOM-" + id, "MGR-" + id);
            packages.add(p);
            return p;
        }
        /** A COUNTED header of {@code at} with the given rows; it is the newest and the newest counted one. */
        Header counted(String id, Instant at, Facts facts, CountRow... r) {
            var h = new Header(++ids, id, at, "src-1", "dom-1", "CP", PolicyInsightCountRepository.COUNTED, null, 180, 14, null,
                PolicyInsightCounts.DEFINITION_VERSION, facts);
            newest.put(id, h); counted.put(id, h); rows.put(h.id(), List.of(r));
            return h;
        }
        /** A NOT_COUNTED header as the newest one; an earlier counted header of the package (if any) stays the newest counted one. */
        void notCounted(String id, Instant at, String reason) {
            newest.put(id, new Header(++ids, id, at, "src-1", "dom-1", "CP", PolicyInsightCountRepository.NOT_COUNTED, reason, 180, 14, null,
                PolicyInsightCounts.DEFINITION_VERSION, null));
        }
    }

    static CountRow shadow(int n) { return new CountRow("FINDING", "I1", "PROVEN", "REDUNDANT", "NONE", "NONE", n); }
    static CountRow shadowNotEvaluableForPackage() { return new CountRow("NOT_EVALUABLE", "I1", "NOT_EVALUABLE", "NONE", "SHADOW_NOT_READABLE", "PACKAGE", null); }

    static PolicyInsightCountReader.Settings settings() {
        return new PolicyInsightCountReader.Settings() {
            @Override public int unusedDays() { return 180; }
            @Override public int expiringHorizonDays() { return 14; }
            @Override public boolean exists(String policyId) { throw new AssertionError("the fleet read never asks whether a package exists"); }
        };
    }

    JsonNode read(FakeStore store, String queue, int page, int size) {
        return mapper.valueToTree(new PolicyInsightFleetReader(store, settings()).read(queue, page, size).body());
    }
    static List<String> ids(JsonNode body) {
        List<String> out = new ArrayList<>();
        body.path("packages").forEach(p -> out.add(p.path("policyId").asText()));
        return out;
    }
    static JsonNode row(JsonNode body, String id) {
        for (var p : body.path("packages")) if (p.path("policyId").asText().equals(id)) return p;
        return fail("no row " + id);
    }
    static JsonNode card(JsonNode row, String queue) {
        for (var c : row.path("cards")) if (c.path("findingQueue").asText().equals(queue)) return c;
        return fail("no card " + queue);
    }

    @Test void aLabelFilterNarrowsRowsTotalsStatusCountsAndNotCoveredAndNoLabelChangesNothing() {
        var store = new FakeStore();
        for (String id : List.of("pkg-1", "pkg-2", "pkg-3")) store.pkg(id, NOW_COLLECTION);
        store.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(5));
        store.counted("pkg-2", NOW_COLLECTION, FACTS, shadow(9));
        store.notCovered.add(new NotCovered("ASA", 2));
        store.notCoveredPackages.add(new NotCoveredPackage("asa-1", "ASA"));
        store.notCoveredPackages.add(new NotCoveredPackage("asa-2", "ASA"));
        var reader = new PolicyInsightFleetReader(store, settings());
        var plain = read(store, "shadowed", 0, 50);
        assertEquals(plain, mapper.valueToTree(reader.read("shadowed", 0, 50, null).body()));
        assertFalse(plain.has("labelFilter"));

        JsonNode body = mapper.valueToTree(reader.read("shadowed", 0, 1, PolicyLabelFilteredReadsTest.chosen("pkg-1", "pkg-3", "asa-2")).body());
        assertEquals(List.of("pkg-1"), ids(body), "pkg-2 has the highest count and is filtered out");
        assertEquals(2, body.path("total").asInt());
        assertEquals(1, body.path("moreCount").asInt());
        assertEquals(1, body.path("statusCounts").path("CURRENT").asInt());
        assertEquals(1, body.path("statusCounts").path("NOT_COUNTED_YET").asInt());
        assertEquals(1, body.path("notCovered").get(0).path("packages").asInt());
        assertEquals(PolicyLabelFilteredReadsTest.DMZ, body.path("labelFilter").path("values").get(0).asText());
    }

    @Test void s5_orderIsTheRequestedQueueCountDescendingTieBrokenByPolicyIdAndNullsSortAfterEveryCountedPackageNeverAsZero() {
        var store = new FakeStore();
        for (String id : List.of("pkg-3", "pkg-1", "pkg-2", "pkg-4", "pkg-5", "pkg-6", "pkg-7")) store.pkg(id, NOW_COLLECTION);
        store.counted("pkg-3", NOW_COLLECTION, FACTS, shadow(5));
        store.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(5));
        store.counted("pkg-2", NOW_COLLECTION, FACTS, shadow(9));
        // pkg-4: never counted. pkg-5: counted, but the shadow card is not decidable for the whole package (UNKNOWN). pkg-6: counted, zero findings.
        store.counted("pkg-5", NOW_COLLECTION, FACTS, shadowNotEvaluableForPackage());
        store.counted("pkg-6", NOW_COLLECTION, FACTS);
        store.notCounted("pkg-7", NOW_COLLECTION, PolicyInsightCountRepository.COLLECTION_INCOMPLETE);
        var body = read(store, "shadowed", 0, 50);
        assertEquals(List.of("pkg-2", "pkg-1", "pkg-3", "pkg-6", "pkg-4", "pkg-5", "pkg-7"), ids(body),
            "9, then 5 and 5 by policy id, then the counted zero, then the packages with no number by policy id");
        assertEquals(0, card(row(body, "pkg-6"), "shadowed").path("count").asInt(-1), "a counted zero is a zero");
        for (String unknown : List.of("pkg-4", "pkg-5", "pkg-7")) assertTrue(card(row(body, unknown), "shadowed").path("count").isNull(), unknown + " is UNKNOWN, not 0");
        assertEquals("shadowed", body.path("findingQueue").asText());
    }

    @Test void s5_aNullCardCarriesItsClosedReasonAndAPackageWithoutCountsCarriesTheStatusReason() {
        var store = new FakeStore();
        store.pkg("pkg-a", NOW_COLLECTION); store.pkg("pkg-b", NOW_COLLECTION); store.pkg("pkg-c", NOW_COLLECTION);
        store.counted("pkg-a", NOW_COLLECTION, NO_COUNTERS, shadow(2));
        store.notCounted("pkg-c", NOW_COLLECTION, PolicyInsightCountRepository.ENGINE_FAILED);
        var body = read(store, "unused", 0, 50);
        var a = row(body, "pkg-a");
        assertTrue(card(a, "unused").path("count").isNull());
        assertEquals(PolicyInsightFleetReader.NO_COUNTER_RETURNED, card(a, "unused").path("unknownReason").asText(), "no hit counter was returned: UNKNOWN with its reason");
        assertEquals(2, card(a, "shadowed").path("count").asInt(-1), "the other cards of the same package still count");
        assertTrue(card(a, "shadowed").path("unknownReason").isNull());
        assertEquals(PolicyInsightFleetReader.NOT_COUNTED_YET, row(body, "pkg-b").path("unknownReason").asText());
        assertEquals(PolicyInsightFleetReader.ENGINE_FAILED, row(body, "pkg-c").path("unknownReason").asText());
        for (var c : row(body, "pkg-b").path("cards")) { assertTrue(c.path("count").isNull()); assertEquals("NOT_COUNTED_YET", c.path("unknownReason").asText()); }
        assertTrue(row(body, "pkg-b").path("snapshotCollectedAt").isNull(), "no counted collection, so no time of one");
    }

    @Test void s5_aCardSaysHowManyOfItsNotEvaluableItemsAreRowsAndEngineTotalsAreNotAmongThem() {
        var store = new FakeStore();
        store.pkg("pkg-a", NOW_COLLECTION);
        store.counted("pkg-a", NOW_COLLECTION, FACTS, shadow(2),
            new CountRow("FINDING", "I3", "NOT_EVALUABLE", "NONE", "NONE", "NONE", 3),
            new CountRow("NOT_EVALUABLE", "I1", "NOT_EVALUABLE", "NONE", "SHADOW_NOT_READABLE", "RULES", 4),
            new CountRow("FINDING", "I9", "PROVEN", "SCHEDULE_UNKNOWN", "NONE", "NONE", 2));
        var a = row(read(store, "shadowed", 0, 50), "pkg-a");
        assertEquals(7, card(a, "shadowed").path("notEvaluableCount").asInt(-1));
        assertEquals(3, card(a, "shadowed").path("notEvaluableRows").asInt(-1), "the engine's not-readable total has no row per rule");
        assertEquals(2, card(a, "expired").path("notEvaluableRows").asInt(-1), "Expired lists its schedule-unknown rows");
        assertEquals(0, card(a, "disabled").path("notEvaluableRows").asInt(-1));
    }

    @Test void s5_statusWordsFollowTheNewestHeaderAndTheNewestCountedHeader() {
        var store = new FakeStore();
        for (String id : List.of("cur", "old", "inc", "fail", "none")) store.pkg(id, NOW_COLLECTION);
        store.counted("cur", NOW_COLLECTION, FACTS, shadow(1));
        store.counted("old", OLDER_COLLECTION, FACTS, shadow(2));
        // The newest header of "inc" is a NOT_COUNTED one while the newest counted header is the older collection: its numbers stay, labelled by time.
        store.counted("inc", OLDER_COLLECTION, FACTS, shadow(4));
        store.notCounted("inc", NOW_COLLECTION, PolicyInsightCountRepository.COLLECTION_INCOMPLETE);
        store.counted("fail", OLDER_COLLECTION, FACTS, shadow(6));
        store.notCounted("fail", NOW_COLLECTION, PolicyInsightCountRepository.ENGINE_FAILED);
        var body = read(store, "shadowed", 0, 50);
        assertEquals("CURRENT", row(body, "cur").path("countStatus").asText());
        assertEquals("OLDER_COLLECTION", row(body, "old").path("countStatus").asText());
        assertEquals("LAST_COLLECTION_INCOMPLETE", row(body, "inc").path("countStatus").asText());
        assertEquals("COUNT_FAILED", row(body, "fail").path("countStatus").asText());
        assertEquals("NOT_COUNTED_YET", row(body, "none").path("countStatus").asText());
        assertEquals(OLDER_COLLECTION.toString(), row(body, "old").path("snapshotCollectedAt").asText(), "the numbers carry the time of their collection");
        assertEquals(NOW_COLLECTION.toString(), row(body, "old").path("collectedAt").asText(), "and the package's current collection is stated beside it");
        assertEquals(6, card(row(body, "fail"), "shadowed").path("count").asInt(-1), "a failed newest count keeps the older numbers, as of their time");
        assertEquals(OLDER_COLLECTION.toString(), row(body, "fail").path("snapshotCollectedAt").asText());
        var counts = body.path("statusCounts");
        assertEquals(1, counts.path("CURRENT").asInt(-1)); assertEquals(1, counts.path("OLDER_COLLECTION").asInt(-1));
        assertEquals(1, counts.path("LAST_COLLECTION_INCOMPLETE").asInt(-1)); assertEquals(1, counts.path("COUNT_FAILED").asInt(-1));
        assertEquals(1, counts.path("NOT_COUNTED_YET").asInt(-1));
        assertFalse(counts.has("NOT_COVERED"), "NOT_COVERED vendors are listed apart, not among the counted statuses");
    }

    @Test void s5_otherVendorsAreListedAsNotCoveredNeverAsZeros() {
        var store = new FakeStore();
        store.pkg("pkg-1", NOW_COLLECTION);
        store.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(1));
        store.notCovered.add(new NotCovered("FGT", 2)); store.notCovered.add(new NotCovered("ASA", 1));
        var body = read(store, "expired", 0, 50);
        assertEquals(2, body.path("notCovered").size());
        for (var n : body.path("notCovered")) {
            assertEquals("NOT_COVERED", n.path("countStatus").asText());
            assertFalse(n.has("count") || n.has("cards"), "a vendor the counts do not cover carries no number of findings at all");
        }
        assertEquals(1, body.path("total").asInt(), "they are not rows of the ranked table");
    }

    @Test void s5_noFleetOrContainerSumIsProduced() {
        var store = new FakeStore();
        store.pkg("pkg-1", NOW_COLLECTION); store.pkg("pkg-2", NOW_COLLECTION);
        store.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(3)); store.counted("pkg-2", NOW_COLLECTION, FACTS, shadow(4));
        var body = read(store, "shadowed", 0, 50);
        List<String> keys = new ArrayList<>();
        body.fieldNames().forEachRemaining(keys::add);
        assertFalse(keys.stream().anyMatch(k -> k.toLowerCase(Locale.ROOT).contains("sum") || k.toLowerCase(Locale.ROOT).contains("fleetcount")), keys.toString());
        assertTrue(body.path("insightFleetNote").asText().contains("never summed"));
    }

    @Test void s5_theReadTakesAConstantNumberOfStatementsHoweverManyPackagesExist() {
        var small = new FakeStore();
        small.pkg("pkg-1", NOW_COLLECTION); small.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(1));
        read(small, "shadowed", 0, 50);
        var large = new FakeStore();
        for (int i = 0; i < 300; i++) { String id = String.format("pkg-%04d", i); large.pkg(id, NOW_COLLECTION); large.counted(id, NOW_COLLECTION, FACTS, shadow(i % 7)); }
        read(large, "shadowed", 0, 50);
        assertEquals(5, small.statements, "package list, newest header, newest counted header, count rows, other vendors");
        assertEquals(small.statements, large.statements);
    }

    @Test void s5_pageSizeIsCappedAt200AndPagesCarryTotalAndMore() {
        var store = new FakeStore();
        for (int i = 0; i < 250; i++) { String id = String.format("pkg-%04d", i); store.pkg(id, NOW_COLLECTION); store.counted(id, NOW_COLLECTION, FACTS, shadow(1)); }
        var big = read(store, "shadowed", 0, 1000);
        assertEquals(200, big.path("pageSize").asInt()); assertEquals(200, big.path("listed").asInt()); assertEquals(250, big.path("total").asInt());
        assertEquals(50, big.path("moreCount").asInt(), "+50 more");
        var second = read(store, "shadowed", 1, 200);
        assertEquals(50, second.path("listed").asInt()); assertEquals(0, second.path("moreCount").asInt());
        assertEquals("pkg-0200", ids(second).get(0), "the pages continue the one order");
        var dflt = read(store, "shadowed", 0, 0);
        assertEquals(PolicyInsightFleetReader.DEFAULT_PAGE_SIZE, dflt.path("pageSize").asInt());
        var past = read(store, "shadowed", 99, 50);
        assertEquals(0, past.path("listed").asInt(), "a page past the end is empty, with the true total");
        assertEquals(250, past.path("total").asInt());
        assertThrows(IllegalArgumentException.class, () -> read(store, "not-a-queue", 0, 50));
        assertEquals("expired", read(store, "", 0, 50).path("findingQueue").asText(), "no queue asked: the first card queue");
    }

    @Test void s5_theAiviewProjectionHidesEveryPlantedNameAndKeepsCountsStatusWordsAndTimes() {
        var store = new FakeStore();
        store.packages.add(new FleetPackage("pkg-1", NOW_COLLECTION, "CP", "src-1", "dom-1", "PKG-PLANTED-S5", "DOM-PLANTED-S5", "MGR-PLANTED-S5"));
        store.counted("pkg-1", NOW_COLLECTION, FACTS, shadow(7));
        store.packages.add(new FleetPackage("pkg-2", OLDER_COLLECTION, "PAN", "src-1", "dom-2", "PKG-PLANTED-S5-B 192.0.2.7", "DOM-PLANTED-S5-B", null));
        var raw = new PolicyInsightFleetReader(store, settings()).read("shadowed", 0, 50).body();
        assertTrue(mapper.valueToTree(raw).toString().contains("PKG-PLANTED-S5"), "the unmasked answer carries the display names");
        var masked = PolicyPrivacy.mask(raw, "", names, ips);
        String out = mapper.valueToTree(masked).toString();
        assertFalse(out.contains("PLANTED"), "no package, container or source name reaches the masked answer");
        assertFalse(out.contains("192.0.2.7"));
        JsonNode m = mapper.valueToTree(masked);
        assertEquals(7, card(row(m, "pkg-1"), "shadowed").path("count").asInt(-1));
        assertEquals("CURRENT", row(m, "pkg-1").path("countStatus").asText());
        assertEquals(NOW_COLLECTION.toString(), row(m, "pkg-1").path("snapshotCollectedAt").asText());
        assertEquals("NOT_COUNTED_YET", row(m, "pkg-2").path("unknownReason").asText());
        assertEquals("CP", row(m, "pkg-1").path("vendor").asText());
        assertEquals(PolicyInsightFleetReader.NOTE, m.path("insightFleetNote").asText());
        assertFalse(row(m, "pkg-1").path("policyName").asText().isBlank(), "the package still has a (pseudonymous) name");
        // A planted word where a closed word belongs reads as the weakest word, never as the planted text.
        Map<String, Object> planted = new LinkedHashMap<>();
        planted.put("insightFleetNote", "FW-TANGO-04"); planted.put("unknownReason", "FW-TANGO-04"); planted.put("countStatus", "FW-TANGO-04");
        String hidden = mapper.valueToTree(PolicyPrivacy.mask(planted, "", names, ips)).toString();
        assertFalse(hidden.contains("FW-TANGO-04"));
    }

    @Test void s5_theReadHoldsNoQueryServiceSoItCannotRunAnAnalysisOrParseASnapshotDocument() {
        for (var field : PolicyInsightFleetReader.class.getDeclaredFields()) {
            assertNotEquals(PolicyQueryService.class, field.getType(), field.getName());
            assertNotEquals(com.securityexpert.nexus.ui2.policy.PolicySnapshot.class, field.getType(), field.getName());
        }
        // fleetNotCoveredPackages takes the place of fleetNotCovered when a label filter is chosen.
        assertEquals(Set.of("fleetPackages", "fleetNewest", "rows", "fleetNotCovered", "fleetNotCoveredPackages", "of"),
            new TreeSet<>(Arrays.stream(PolicyInsightFleetReader.Store.class.getDeclaredMethods()).filter(m -> !m.isSynthetic()).map(m -> m.getName()).toList()),
            "the store has exactly the five statements of the performance guard");
    }
}
