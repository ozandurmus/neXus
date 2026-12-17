package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.PackageRef;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S6 at the reader (count storage contract, FROZEN 2026-12-17, section 10): the insight-counts answer carries the
 * {@code trend} of the page it read, the read still holds no analysis (S4-14 by construction), and the aiview projection passes exactly
 * the keys the trend adds. In-memory store, fixed instants, synthetic data only.
 */
class PolicyInsightTrendReaderTest {
    static final String POLICY = "pol-s6-1";
    static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");
    static final Facts FACTS = new Facts(10, 1, 4, 0, 0, 0, 8, 2, 0, 8, 0);
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static Instant at(int collection) { return T0.plusSeconds(21_600L * collection); }

    /** An in-memory store of one Check Point package. */
    static final class FakeStore implements PolicyInsightCountReader.Store {
        final List<Header> headers = new ArrayList<>();
        final Map<Long, List<CountRow>> rows = new HashMap<>();
        long otherVersions;
        int headerReads;
        long nextId = 1;

        Header counted(int collection, int unused, int horizon, int expired) {
            var h = new Header(nextId++, POLICY, at(collection), "src-1", "box-1", "CP", PolicyInsightCountRepository.COUNTED, null, unused, horizon,
                LocalDate.parse("2026-12-01"), PolicyInsightCounts.DEFINITION_VERSION, FACTS);
            headers.add(h);
            rows.put(h.id(), List.of(new CountRow("FINDING", "I9", "PROVEN", "EXPIRED", "NONE", "NONE", expired)));
            return h;
        }
        Header notCounted(int collection, String reason) {
            var h = new Header(nextId++, POLICY, at(collection), "src-1", "box-1", "CP", PolicyInsightCountRepository.NOT_COUNTED, reason, 180, 14, null,
                PolicyInsightCounts.DEFINITION_VERSION, null);
            headers.add(h);
            return h;
        }
        @Override public Optional<PackageRef> packageRef(String policyId) {
            return POLICY.equals(policyId) ? Optional.of(new PackageRef(POLICY, at(10), "CP", "src-1", "box-1")) : Optional.empty();
        }
        @Override public List<Header> headers(String policyId, int version, Instant before, int limit) {
            headerReads++;
            return headers.stream().filter(h -> before == null || h.snapshotCollectedAt().isBefore(before))
                .sorted(Comparator.comparing(Header::snapshotCollectedAt).reversed().thenComparing(Comparator.comparing(Header::id).reversed()))
                .limit(limit).toList();
        }
        @Override public Map<Long, List<CountRow>> rows(Collection<Long> ids) {
            Map<Long, List<CountRow>> out = new LinkedHashMap<>();
            for (var id : ids) out.put(id, rows.getOrDefault(id, List.of()));
            return out;
        }
        @Override public long headersOfOtherVersions(String policyId, int version) { return otherVersions; }
        @Override public Optional<Header> newest(String policyId, int version, int unusedDays, int horizonDays, boolean countedOnly) {
            return headers.stream().filter(h -> h.unusedDays() == unusedDays && h.expiringHorizonDays() == horizonDays)
                .max(Comparator.comparing(Header::snapshotCollectedAt).thenComparing(Header::id));
        }
    }

    static PolicyInsightCountReader.Settings settings() {
        return new PolicyInsightCountReader.Settings() {
            @Override public int unusedDays() { return 180; }
            @Override public int expiringHorizonDays() { return 14; }
            @Override public boolean exists(String policyId) { return POLICY.equals(policyId); }
        };
    }

    JsonNode answer(FakeStore store, Instant before, int limit) {
        return mapper.valueToTree(new PolicyInsightCountReader(store, settings()).read(POLICY, before, limit).orElseThrow().body());
    }

    @Test void theAnswerCarriesTheTrendOldestFirstBesideTheNewestFirstCollections() {
        var store = new FakeStore();
        store.counted(1, 180, 14, 5); store.counted(2, 180, 14, 4); store.notCounted(3, PolicyInsightCountRepository.COLLECTION_INCOMPLETE);
        store.counted(4, 180, 14, 2);
        store.otherVersions = 6;
        var body = answer(store, null, 50);
        assertEquals(at(4).toString(), body.at("/collections/0/snapshotCollectedAt").asText(), "collections stay newest first");
        var points = body.at("/trend/points");
        assertEquals(4, points.size());
        assertEquals(at(1).toString(), points.get(0).path("snapshotCollectedAt").asText(), "the trend is oldest first");
        assertEquals(List.of(5, 4, 2), List.of(points.get(0).at("/queues/0/count").asInt(), points.get(1).at("/queues/0/count").asInt(),
            points.get(3).at("/queues/0/count").asInt()), "the expired queue (first card) counts the I9 findings of each collection");
        assertEquals("expired", points.get(0).at("/queues/0/findingQueue").asText());
        assertEquals(PolicyInsightCountRepository.NOT_COUNTED, points.get(2).path("countState").asText());
        assertEquals(PolicyInsightCountRepository.COLLECTION_INCOMPLETE, points.get(2).path("notCountedReason").asText());
        assertEquals(6, body.at("/trend/earlierDefinitionVersionHeaders").asInt());
        assertEquals(body.path("otherDefinitionVersions").asInt(), body.at("/trend/earlierDefinitionVersionHeaders").asInt());
        assertFalse(body.path("moreEarlier").asBoolean());
        assertEquals(0, body.at("/trend/earlierCollections").asInt());
        assertEquals(1, body.at("/trend/seriesCount").asInt());
    }

    @Test void plusNEarlierIsTheNumberOfEarlierCollectionsAndTheCursorLoadsThem() {
        var store = new FakeStore();
        for (int i = 1; i <= 5; i++) store.counted(i, 180, 14, i);
        var first = answer(store, null, 2);
        assertEquals(2, first.at("/trend/pointCount").asInt());
        assertEquals(at(4).toString(), first.at("/trend/points/0/snapshotCollectedAt").asText());
        assertTrue(first.path("moreEarlier").asBoolean());
        assertEquals(3, first.at("/trend/earlierCollections").asInt());
        assertFalse(first.at("/trend/earlierCapped").asBoolean());
        var next = answer(store, Instant.parse(first.path("nextBefore").asText()), 50);
        assertEquals(List.of(at(1).toString(), at(2).toString(), at(3).toString()),
            next.at("/trend/points").findValuesAsText("snapshotCollectedAt").stream().distinct().toList());
        assertFalse(next.path("moreEarlier").asBoolean());
        assertEquals(0, next.at("/trend/earlierCollections").asInt());
    }

    @Test void aPackageNeverCountedHasNoPointsAndSaysNotCountedYet() {
        var body = answer(new FakeStore(), null, 50);
        assertEquals(PolicyInsightCountReader.NOT_COUNTED_YET, body.path("countStatus").asText());
        assertEquals(0, body.at("/trend/pointCount").asInt());
        assertEquals(0, body.at("/trend/points").size());
    }

    @Test void theReadStillHoldsNoAnalysisAndTheTrendAddsNone() {
        for (var field : PolicyInsightCountReader.class.getDeclaredFields()) {
            assertNotEquals(PolicyQueryService.class, field.getType(), field.getName());
            assertNotEquals(PolicySnapshot.class, field.getType(), field.getName());
        }
        for (var field : PolicyInsightCountReader.Store.class.getDeclaredMethods()) {
            assertNotEquals(PolicySnapshot.class, field.getReturnType(), field.getName());
        }
        for (var field : PolicyInsightTrend.class.getDeclaredFields()) assertNotEquals(PolicyQueryService.class, field.getType(), field.getName());
    }

    /** The keys of the trend whose values are text: the only ones the aiview projection has to know. */
    private static void stringKeys(JsonNode node, String key, Set<String> into) {
        if (node.isTextual()) into.add(key);
        else if (node.isObject()) node.fields().forEachRemaining(e -> stringKeys(e.getValue(), e.getKey(), into));
        else if (node.isArray()) node.forEach(item -> stringKeys(item, key, into));
    }

    @Test void theAiviewProjectionPassesExactlyTheTrendKeys() {
        var store = new FakeStore();
        var wholePackage = store.counted(1, 90, 14, 3);
        // The expired queue cannot be evaluated for the whole package at collection 1: its count is UNKNOWN with a reason, never zero.
        store.rows.put(wholePackage.id(), List.of(new CountRow("NOT_EVALUABLE", "I9", "NOT_EVALUABLE", "NONE", "NONE", "PACKAGE", null)));
        store.counted(2, 180, 14, 4); store.counted(2, 90, 14, 9);
        store.notCounted(3, PolicyInsightCountRepository.ENGINE_FAILED); store.counted(4, 180, 14, 1);
        var body = new PolicyInsightCountReader(store, settings()).read(POLICY, null, 50).orElseThrow().body();
        var plain = mapper.valueToTree(body);
        var masked = mapper.valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        assertEquals(plain.path("trend"), masked.path("trend"), "closed words, counts and collection times pass the projection unchanged");

        Set<String> keys = new TreeSet<>();
        stringKeys(plain.path("trend"), "trend", keys);
        assertEquals(new TreeSet<>(Set.of("trendNote", "breakReason", "startReason", "unknownReason", "startsAt", "endsAt", "snapshotCollectedAt",
            "countState", "notCountedReason", "findingQueue")), keys, "a new text key in the trend must get its allowlist entry and a row here");
        assertFalse(plain.toString().contains("\"name\""), "no name travels with the trend");
    }

    @Test void aPlantedValueUnderAnyTrendKeyIsWithheldInAiview() {
        Map<String, Object> planted = new LinkedHashMap<>();
        planted.put("trendNote", "FW-TANGO-04 192.0.2.7"); planted.put("breakReason", "FW-TANGO-04"); planted.put("startReason", "FW-TANGO-04");
        planted.put("unknownReason", "FW-TANGO-04"); planted.put("startsAt", "192.0.2.7"); planted.put("endsAt", "FW-TANGO-04");
        planted.put("findingQueue", "FW-TANGO-04"); planted.put("countState", "FW-TANGO-04"); planted.put("notCountedReason", "FW-TANGO-04");
        var out = mapper.valueToTree(PolicyPrivacy.mask(Map.of("trend", planted), "", names, ips)).toString();
        assertFalse(out.contains("FW-TANGO-04"), out);
        assertFalse(out.contains("192.0.2.7"), out);
    }
}
