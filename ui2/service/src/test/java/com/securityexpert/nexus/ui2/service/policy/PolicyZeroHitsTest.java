package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/** A zero-hit rule says since when the policy's counters count (PO 2026-12-24). Synthetic names only. */
class PolicyZeroHitsTest {
    static final String NOW = "2026-11-30T08:00:00Z";
    /** 22:30 UTC on 15 June is already 16 June in the display zone. */
    static final String OLDEST = "2026-06-15T22:30:00Z";
    static final String DATED = "The manager reports zero hits and no last-hit date. The oldest hit in this policy's counters is 2026-06-16; "
        + "use before that date is not visible here.";
    static final String UNDATED = "The manager reports zero hits and no last-hit date. Since when the counters count is not known.";
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    @BeforeEach void noObservationGate() {
        // No ledger of observed days behind the mock transaction: a zero-hit rule is offered on the counter alone, as PolicyInsightsTest reads it.
        query.observationReader = (snapshot, hygiene) -> PolicyObservationFacts.Result.NOT_WIRED;
    }

    static Rule rule(String id, int number, Long hits, String firstHit, String lastHit) {
        var counts = new HitCounts(hits, firstHit, lastHit, "mds", NOW, null, List.of());
        return new Rule(id, "uid-" + id + "-0000", number, "Rule PLANT " + id, true, new Cell(List.of("host"), false), new Cell(List.of("any"), false),
            new Cell(List.of("https"), false), new Cell(List.of("any"), false), "Accept", "Log", "", Map.of(), counts);
    }

    /** The zero-hit rule is first; the oldest first hit is on the last of 250 rules of a second section, past the first page. */
    static PolicySnapshot policy(String oldest) {
        var zero = rule("z1", 1, 0L, null, null);
        var used = rule("u1", 2, 7L, oldest == null ? null : "2026-08-01T10:00:00Z", "2026-11-20T10:00:00Z");
        var more = new ArrayList<>(IntStream.range(0, 249).mapToObj(i -> rule("m" + i, 3 + i, 1L, null, "2026-11-20T10:00:00Z")).toList());
        more.add(rule("old", 252, 3L, oldest, "2026-11-20T10:00:00Z"));
        var objects = new HashMap<String, PolicyObject>();
        for (String[] o : new String[][] {{"any", "any"}, {"host", "host"}, {"https", "service-tcp"}})
            objects.put(o[0], new PolicyObject(o[0], "OBJ-PLANT-" + o[0], o[1], List.of(), List.of(), "RESOLVED"));
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(zero, used)),
            new Section("sec2", "SECTION-PLANT-TWO", "CP access layer", null, more)), objects);
    }

    @Test void theOldestFirstHitIsTheOldestOverEveryRuleAndSection() {
        assertEquals(OLDEST, PolicyZeroHits.oldestFirstHit(policy(OLDEST)));
        assertNull(PolicyZeroHits.oldestFirstHit(policy(null)), "no rule carries a first hit");
        assertEquals(DATED, PolicyZeroHits.sentence(OLDEST));
        assertEquals(UNDATED, PolicyZeroHits.sentence(null));
        assertTrue(PolicyZeroHits.isSentence(DATED));
        assertTrue(PolicyZeroHits.isSentence(UNDATED));
        assertFalse(PolicyZeroHits.isSentence(DATED + " 192.0.2.8"));
        assertFalse(PolicyZeroHits.applies(null, null), "a missing count is not zero");
        assertFalse(PolicyZeroHits.applies(0L, "2026-11-20T10:00:00Z"));
    }

    @Test void theRulesPageAndTheRuleCarryTheFactOfTheWholePolicy() {
        var page = mapper.valueToTree(query.page(policy(OLDEST), 0, "", false).body());
        assertEquals(200, page.findValues("hitCounts").size(), "the rule holding the oldest date is not on this page");
        assertEquals(OLDEST, page.get("metadata").get("oldestFirstHit").asText());
        var one = mapper.valueToTree(query.rule(policy(OLDEST), "z1", 90).orElseThrow().body());
        assertEquals(OLDEST, one.get("metadata").get("oldestFirstHit").asText());
        assertFalse(mapper.valueToTree(query.page(policy(null), 0, "", false).body()).get("metadata").has("oldestFirstHit"));
        assertFalse(mapper.valueToTree(query.insights(policy(null), 0, "I10", "", 90).body()).has("oldestFirstHit"));
    }

    @Test void theInsightAndItsDetailSayTheSentenceAndTheMaskedViewKeepsIt() {
        var list = mapper.valueToTree(PolicyPrivacy.mask(query.insights(policy(OLDEST), 0, "I10", "", 90).body(), "", names, ips));
        assertEquals(OLDEST, list.get("oldestFirstHit").asText());
        var row = list.get("insights").get(0);
        assertEquals(DATED, row.get("evidence").get(0).asText());
        var detail = mapper.valueToTree(PolicyPrivacy.mask(
            query.insightDetail(policy(OLDEST), row.get("insightId").asText(), 90).orElseThrow().body(), "", names, ips));
        assertEquals(OLDEST, detail.get("oldestFirstHit").asText());
        assertEquals(DATED, detail.get("insight").get("evidence").get(0).asText());
        var page = mapper.valueToTree(PolicyPrivacy.mask(query.page(policy(OLDEST), 0, "", true).body(), "", names, ips));
        assertEquals(OLDEST, page.get("metadata").get("oldestFirstHit").asText());
        var undated = mapper.valueToTree(PolicyPrivacy.mask(query.insights(policy(null), 0, "I10", "", 90).body(), "", names, ips));
        assertEquals(UNDATED, undated.get("insights").get(0).get("evidence").get(0).asText());
    }

    @Test void theExportsSayItForTheZeroHitRuleOnlyAndARuleWithHitsIsUnchanged() {
        for (boolean masked : new boolean[] {false, true}) {
            String rules = text(query.rulesCsv(policy(OLDEST), "", masked, "", 90, "", "").body());
            var lines = rules.split("\r\n");
            assertTrue(lines[1].contains(",\"0\",\"" + DATED + "\",\"" + NOW), lines[1]);
            assertTrue(lines[2].contains(",\"7\",\"2026-11-20T10:00:00Z\",\"" + NOW), lines[2]);
            assertFalse(lines[2].contains("zero hits"), lines[2]);
            assertTrue(text(query.insightsCsv(policy(OLDEST), "I10", "", 90, masked)).contains(DATED));
            assertTrue(text(query.hygieneCsv(policy(OLDEST), "unused", "", 90, masked)).contains(DATED));
        }
        assertTrue(text(query.rulesCsv(policy(null), "", false, "", 90, "", "").body()).contains(",\"0\",\"" + UNDATED + "\","));
        for (String export : List.of(text(query.rulesCsv(policy(OLDEST), "", false, "", 90, "", "").body()),
                text(query.insightsCsv(policy(OLDEST), "", "", 90, false)))) {
            assertFalse(export.toLowerCase(Locale.ROOT).contains("never used"));
            assertFalse(export.toLowerCase(Locale.ROOT).contains("unused since"));
        }
    }

    @Test void theRiskyRulesExportSaysItInTheLastHitCell() {
        Map<String, Object> zero = new HashMap<>(Map.of("number", 1, "hits", 0L, "ruleId", "z1"));
        String csv = text(PolicyRiskyRules.csv(List.of(zero), List.of(), OLDEST));
        assertTrue(csv.contains(",\"0\",\"" + DATED + "\",\"z1\""), csv);
    }

    private static String text(byte[] body) { return new String(body, StandardCharsets.UTF_8); }
}
