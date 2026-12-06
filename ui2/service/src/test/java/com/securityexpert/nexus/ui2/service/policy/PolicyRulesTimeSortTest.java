package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * The rules table's Time sort ({@code sort=time}): the instant a rule's time restriction finally closes, soonest first, with every
 * rule that has no provable end last in both directions. Every date is built from one {@code NOW} taken at class load, never a
 * literal date the clock can overtake. Synthetic names only.
 */
class PolicyRulesTimeSortTest {
    static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.MINUTES);
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    static String local(Duration offset) { return LocalDateTime.ofInstant(NOW.plus(offset), ZoneOffset.UTC).truncatedTo(ChronoUnit.MINUTES).toString(); }
    static PolicySchedule oneTime(Duration start, Duration end, boolean zoneKnown) {
        return new PolicySchedule("one-time", start == null ? null : local(start), end == null ? null : local(end), List.of(), "UTC", zoneKnown);
    }
    static PolicyObject time(String id, PolicySchedule schedule) { return new PolicyObject(id, "TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule); }
    static PolicyObject timeGroup(String id, String... members) { return new PolicyObject(id, "TIMES-" + id, "time-group", List.of(members), List.of(), "RESOLVED"); }
    static Rule rule(String id, int number, String... timeRefs) {
        var any = new Cell(List.of("any"), false);
        return new Rule(id, "uid-" + id, number, "RULE-" + id, true, any, any, any, any, "Accept", "Log", "",
            timeRefs.length == 0 ? Map.<String, List<String>>of() : Map.of("time", List.of(timeRefs)));
    }

    /** Palo Alto fixture: a rule without a time reference is "always" there. Numbers: 1 ends in 10 days ... 10 is the unresolved reference. */
    PolicySnapshot snapshot() {
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", new PolicyObject("any", "any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("t10d", time("t10d", oneTime(Duration.ofDays(-1), Duration.ofDays(10), true)));
        objects.put("t2d", time("t2d", oneTime(Duration.ofDays(-1), Duration.ofDays(2), true)));
        objects.put("tyesterday", time("tyesterday", oneTime(Duration.ofDays(-30), Duration.ofDays(-1), true)));
        objects.put("tunknownzone", time("tunknownzone", oneTime(Duration.ofDays(-30), Duration.ofHours(-5), false)));
        objects.put("trecurring", time("trecurring", new PolicySchedule("recurring", null, null,
            List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true)));
        objects.put("tend3d", time("tend3d", oneTime(Duration.ofDays(-1), Duration.ofDays(3), true)));
        objects.put("tend6d", time("tend6d", oneTime(Duration.ofDays(-1), Duration.ofDays(6), true)));
        objects.put("tnoend", time("tnoend", oneTime(Duration.ofDays(-1), null, true)));
        objects.put("g-open", timeGroup("g-open", "tend3d", "tnoend"));
        objects.put("g-both", timeGroup("g-both", "tend3d", "tend6d"));
        var rules = List.of(rule("r01", 1, "t10d"), rule("r02", 2, "t2d"), rule("r03", 3, "tyesterday"), rule("r04", 4, "tunknownzone"),
            rule("r05", 5), rule("r06", 6, "trecurring"), rule("r07", 7, "g-open"), rule("r08", 8, "g-both"), rule("r09", 9, "missing-time-object"));
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "PAN", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW.toString(), "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "PAN pre rules", null, rules)), objects);
    }

    List<Integer> listOrder(String sort, String order) {
        JsonNode body = mapper.valueToTree(query.page(snapshot(), 0, "", false, "", 90, sort, order).body());
        List<Integer> numbers = new ArrayList<>();
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) numbers.add(rule.path("number").asInt());
        return numbers;
    }
    List<Integer> csvOrder(String sort, String order) {
        String csv = new String(query.rulesCsv(snapshot(), "", false, "", 90, sort, order).body(), StandardCharsets.UTF_8);
        return Arrays.stream(csv.split("\r\n")).skip(1).map(l -> Integer.parseInt(l.split("\",\"", -1)[1].replaceAll("^\"|\"$", ""))).toList();
    }

    @Test void ascendingIsEndedFirstThenSoonestThenRulesWithoutAProvableEnd() {
        // 3 ended yesterday, 2 ends in 2 days, 8 (both alternatives finite) ends with the later one in 6 days, 1 in 10 days.
        // Last, in rule-id order: 4 (unknown zone, status unknown), 5 (always), 6 (recurring, no end date), 7 (an alternative without
        // an end), 9 (the time object is not in the evidence).
        assertEquals(List.of(3, 2, 8, 1, 4, 5, 6, 7, 9), listOrder("time", "asc"));
    }

    @Test void descendingIsLatestEndFirstAndTheRulesWithoutAProvableEndStayLast() {
        assertEquals(List.of(1, 8, 2, 3, 4, 5, 6, 7, 9), listOrder("time", "desc"));
    }

    @Test void theCsvFollowsTheSameOrderAsTheList() {
        assertEquals(listOrder("time", "asc"), csvOrder("time", "asc"));
        assertEquals(listOrder("time", "desc"), csvOrder("time", "desc"));
    }

    @Test void timeIsAnAllowedSortAndAnUnknownKeyIsStillRefused() {
        assertTrue(PolicyQueryService.validRuleSort("time", "asc"));
        assertTrue(PolicyQueryService.validRuleSort("time", "desc"));
        assertTrue(PolicyQueryService.validRuleSort("time", ""));
        assertFalse(PolicyQueryService.validRuleSort("times", "asc"));
        assertThrows(IllegalArgumentException.class, () -> query.page(snapshot(), 0, "", false, "", 90, "ends", "asc"));
    }

    @Test void windowClosesFollowsTheLatestAlternativeAndNeverInventsAnEnd() {
        var objects = snapshot().objects();
        var vendor = "PAN";
        var both = PolicyRuleMetrics.windowCloses(PolicyRuleMetrics.time(rule("x", 1, "g-both"), objects, NOW, vendor));
        assertEquals(NOW.plus(Duration.ofDays(6)), both);
        assertNull(PolicyRuleMetrics.windowCloses(PolicyRuleMetrics.time(rule("x", 1, "g-open"), objects, NOW, vendor)));
        assertNull(PolicyRuleMetrics.windowCloses(PolicyRuleMetrics.time(rule("x", 1), objects, NOW, vendor)));
        // The status of record still decides: an unknown-zone end 5 hours past is "unknown", so it has no key.
        assertEquals("unknown", PolicyRuleMetrics.time(rule("x", 1, "tunknownzone"), objects, NOW, vendor).status());
        assertNull(PolicyRuleMetrics.windowCloses(PolicyRuleMetrics.time(rule("x", 1, "tunknownzone"), objects, NOW, vendor)));
    }
}
