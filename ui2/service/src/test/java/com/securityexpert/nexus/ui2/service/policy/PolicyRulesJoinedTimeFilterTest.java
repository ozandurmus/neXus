package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * The rules table's time filters (the presets and the {@code q=} terms) and the rule detail judge a rule's schedules on the same
 * joined time objects and at the same instant as the Time column. A Check Point time object the rulebase dictionary left as a stub
 * takes its schedule from the domain inventory; a stub the inventory cannot fill stays UNKNOWN. Every test injects its clock.
 * Synthetic names only.
 */
class PolicyRulesJoinedTimeFilterTest {
    static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    static final Metadata META = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01",
        "POL-ALPHA-01", "2026-12-01T00:00:00Z", "artifact-1", List.of());
    static final Cell EMPTY = new Cell(List.of(), false);
    static final String PAYROLL = "CORP-PAYROLL-ALLOW";
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    /** A clock the test moves between two requests of one service. */
    static final class MovableClock extends Clock {
        volatile Instant now;
        MovableClock(Instant now) { this.now = now; }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    static String id(String uid) { return ref(META.id(), "object", uid); }
    static String local(Instant at) { return java.time.LocalDateTime.ofInstant(at, ZoneOffset.UTC).withSecond(0).withNano(0).toString(); }
    static PolicySchedule oneTime(Instant start, Instant end, boolean zoneKnown) {
        return new PolicySchedule("one-time", start == null ? null : local(start), end == null ? null : local(end), List.of(), "UTC", zoneKnown);
    }
    static CpObjectInventory.Item item(String uid, PolicySchedule schedule) {
        return new CpObjectInventory.Item(ref("source-1", "domain-1", "object", uid), uid, "OBJ-" + uid, "time", List.of(), List.of(), schedule, List.of());
    }
    static Rule rule(int number, String name, String timeUid) {
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("time", List.of(id(timeUid)));
        extras.put("layer-name", List.of("LAYER-ALPHA"));
        var any = new Cell(List.of(id("any")), false);
        return new Rule("r" + number, "uuid-r" + number, number, name, true, any, any, any, EMPTY, "Accept", "Log", "", extras);
    }
    static final Map<String, PolicySchedule> INVENTORY = new LinkedHashMap<>();
    static {
        INVENTORY.put("t1", oneTime(NOW.minusSeconds(86400L * 200), NOW.minusSeconds(86400L * 100), true));   // expired
        INVENTORY.put("t2", oneTime(NOW.minusSeconds(86400L * 10), NOW.plusSeconds(86400L * 300), true));     // active, not expiring
        INVENTORY.put("t3", oneTime(NOW.plusSeconds(86400L * 20), NOW.plusSeconds(86400L * 50), true));       // not yet active
        INVENTORY.put("t4", oneTime(NOW.minusSeconds(86400L * 10), NOW.plusSeconds(86400L * 5), true));       // active, expiring
        INVENTORY.put("t5", new PolicySchedule("recurring", null, null,
            List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true));        // recurring
        INVENTORY.put("t6", PolicySchedule.unknown());                                                       // unreadable
        // t7 has no inventory row at all. t8: zone unknown, ends in six hours: not provable either way.
        INVENTORY.put("t8", oneTime(NOW.minusSeconds(86400L * 10), NOW.plusSeconds(6 * 3600L), false));
    }
    static PolicySnapshot snapshot() {
        var map = new HashMap<String, PolicyObject>();
        map.put(id("any"), new PolicyObject(id("any"), "ANY", "any", List.of(), List.of(), "RESOLVED"));
        List<Rule> rules = new ArrayList<>();
        int number = 1;
        for (String uid : List.of("t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8")) {
            map.put(id(uid), new PolicyObject(id(uid), "OBJ-" + uid, "time", List.of(), List.of(), "RESOLVED"));
            rules.add(rule(number, number == 1 ? PAYROLL : "OBJ-RULE-0" + number, uid)); number++;
        }
        return new PolicySnapshot(META, List.of(new Section("layer-1", "OBJ-LAYER-01", "CP access layer", null, rules)), map);
    }
    static PolicyDomainIndex index(PolicySnapshot snapshot) {
        var items = INVENTORY.entrySet().stream().map(e -> item(e.getKey(), e.getValue())).toList();
        return new PolicyDomainIndex(List.of(
            new CpObjectInventory("source-1", "domain-1", "times", "2026-12-01T00:00:00Z", "RESOLVED", "", items, 1, 1),
            new CpObjectInventory("source-1", "domain-1", "time-groups", "2026-12-01T00:00:00Z", "RESOLVED", "", List.of(), 1, 1)), List.of(snapshot));
    }
    PolicyQueryService service(Clock clock) {
        var index = index(snapshot());
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips, clock);
        query.setInventoryIndexSource(snapshot -> index);
        return query;
    }

    static List<Integer> numbers(JsonNode body) {
        List<Integer> out = new ArrayList<>();
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) out.add(rule.path("number").asInt());
        return out;
    }
    List<Integer> pageNumbers(PolicyQueryService query, String q, boolean masked) {
        return numbers(mapper.valueToTree(query.page(snapshot(), 0, q, masked).body()));
    }
    List<Integer> csvNumbers(PolicyQueryService query, String q, boolean masked) {
        String csv = new String(query.rulesCsv(snapshot(), q, masked, "", 90, "", "").body(), StandardCharsets.UTF_8);
        return Arrays.stream(csv.split("\r\n")).skip(1).filter(l -> !l.isBlank())
            .map(l -> Integer.parseInt(l.split("\",\"", -1)[1].replaceAll("^\"|\"$", ""))).toList();
    }
    Map<Integer, String> timeColumn(PolicyQueryService query) {
        var body = mapper.valueToTree(query.page(snapshot(), 0, "", false).body());
        Map<Integer, String> out = new LinkedHashMap<>();
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) out.put(rule.path("number").asInt(), rule.path("timeStatus").asText());
        return out;
    }

    @Test void theTimeColumnReadsTheJoinedObjectsAndThePresetsAgreeWithIt() {
        var query = service(Clock.fixed(NOW, ZoneOffset.UTC));
        // The Time column: 1 expired, 2 active, 3 upcoming, 4 active, 5 active (recurring, all day), 6 / 7 / 8 unknown.
        assertEquals(Map.of(1, "expired", 2, "active", 3, "upcoming", 4, "active", 5, "active", 6, "unknown", 7, "unknown", 8, "unknown"), timeColumn(query));
        assertEquals(List.of(1), pageNumbers(query, "expired=true", false));
        assertEquals(List.of(1), pageNumbers(query, "schedule='expired'", false));
        assertEquals(List.of(2, 4, 5), pageNumbers(query, "schedule='active'", false));
        assertEquals(List.of(3), pageNumbers(query, "schedule='upcoming'", false));
        assertEquals(List.of(4), pageNumbers(query, "expiring=true", false));
        assertEquals(List.of(5), pageNumbers(query, "recurring=true", false));
        // A schedule that cannot be proven (unreadable, no inventory row, unknown zone) is never "expired" and never "no time limit".
        for (String q : List.of("expired=true", "expired=false", "schedule='always'", "time='any'"))
            for (int unprovable : List.of(6, 7, 8)) assertFalse(pageNumbers(query, q, false).contains(unprovable), q + " must not decide rule " + unprovable);
        assertEquals(List.of(2, 3, 4, 5), pageNumbers(query, "expired=false", false));
        // Every filter row says what the filter says in the Time column.
        var column = timeColumn(query);
        pageNumbers(query, "expired=true", false).forEach(n -> assertEquals("expired", column.get(n)));
        pageNumbers(query, "schedule='upcoming'", false).forEach(n -> assertEquals("upcoming", column.get(n)));
    }

    @Test void theRulesCsvHasExactlyTheRowsOfThePage() {
        var query = service(Clock.fixed(NOW, ZoneOffset.UTC));
        for (String q : List.of("", "expired=true", "schedule='active'", "schedule='upcoming'", "expiring=true", "recurring=true", "expired=false", "time='bound'"))
            for (boolean masked : List.of(false, true)) assertEquals(pageNumbers(query, q, masked), csvNumbers(query, q, masked), q + " masked=" + masked);
    }

    @Test void maskedSearchStillMatchesMaskedNamesAndNeverTheRealOnes() {
        var query = service(Clock.fixed(NOW, ZoneOffset.UTC));
        assertEquals(List.of(1), pageNumbers(query, "expired=true", true), "the time term reads the joined schedules under masking too");
        String masked = names.maskPolicyName("rule", PAYROLL);
        assertNotEquals(PAYROLL, masked);
        assertEquals(List.of(1), pageNumbers(query, "name='" + masked + "' AND expired=true", true));
        assertEquals(List.of(), pageNumbers(query, "name='" + PAYROLL + "' AND expired=true", true));
        assertEquals(List.of(1), pageNumbers(query, "name='" + PAYROLL + "' AND expired=true", false));
        assertEquals(List.of(1), csvNumbers(query, "name='" + masked + "' AND expired=true", true));
        assertEquals(List.of(), csvNumbers(query, "name='" + PAYROLL + "' AND expired=true", true));
    }

    @Test void twoRequestsAtDifferentInstantsGiveDifferentAnswersForTheSameData() {
        var clock = new MovableClock(NOW);
        var query = service(clock);
        assertEquals(List.of(4), pageNumbers(query, "expiring=true", false));
        assertEquals(List.of(1), pageNumbers(query, "expired=true", false));
        clock.now = NOW.plusSeconds(86400L * 7);   // t4 ended two days ago and t8 a week ago (past the zone margin); t1 stays expired
        assertEquals(List.of(), pageNumbers(query, "expiring=true", false));
        assertEquals(List.of(1, 4, 8), pageNumbers(query, "expired=true", false));
        assertEquals(List.of(1, 4, 8), csvNumbers(query, "expired=true", false));
        assertEquals("expired", timeColumn(query).get(4));
        clock.now = NOW.minusSeconds(86400L * 150);   // before t1 ended: it is active then
        assertEquals(List.of(), pageNumbers(query, "expired=true", false));
        assertEquals("active", timeColumn(query).get(1));
    }
    @Test void oneInstantIsInTheRowsTheCsvAndTheRuleDetail() {
        var clock = new MovableClock(NOW.plusMillis(789));
        var query = service(clock);
        var body = mapper.valueToTree(query.page(snapshot(), 0, "", false).body());
        int states = 0;
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) {
            assertEquals(rule.path("schedules").size(), rule.path("scheduleStates").size());
            // The instant is the injected clock truncated to the second: the one the filters judged at.
            for (JsonNode state : rule.path("scheduleStates")) { assertEquals(NOW.toString(), state.path("asOf").asText()); states++; }
        }
        assertEquals(6, states, "one state per readable schedule alternative; the stubs the inventory cannot fill have none");
        var detail = mapper.valueToTree(query.rule(snapshot(), "r4", 90).orElseThrow().body()).path("rule");
        assertEquals("active", detail.path("timeStatus").asText());
        assertTrue(detail.path("expiring").asBoolean());
        assertEquals(1, detail.path("scheduleStates").size());
        var state = detail.path("scheduleStates").get(0);
        assertEquals("active", state.path("status").asText());
        assertTrue(state.path("expiring").asBoolean());
        assertEquals(5, state.path("daysLeft").asInt());
        assertEquals(NOW.toString(), state.path("asOf").asText());
        // A rule whose stub no inventory row fills has no schedule and no state: unknown, never expired and never always.
        var unfilled = mapper.valueToTree(query.rule(snapshot(), "r7", 90).orElseThrow().body()).path("rule");
        assertEquals("unknown", unfilled.path("timeStatus").asText());
        assertEquals(0, unfilled.path("scheduleStates").size());
        // The zone-unknown alternative says why it is unknown.
        var zone = mapper.valueToTree(query.rule(snapshot(), "r8", 90).orElseThrow().body()).path("rule");
        assertEquals("unknown", zone.path("scheduleStates").get(0).path("status").asText());
        assertEquals("ZONE_UNKNOWN", zone.path("scheduleStates").get(0).path("statusBasis").asText());
    }

    @Test void theAiviewProjectionKeepsOnlyClosedWordsOfTheStates() {
        var query = service(Clock.fixed(NOW, ZoneOffset.UTC));
        var response = query.rule(snapshot(), "r4", 90).orElseThrow().body();
        var masked = mapper.valueToTree(PolicyPrivacy.mask(response, "", names, ips)).path("rule");
        var state = masked.path("scheduleStates").get(0);
        assertEquals(Set.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), fieldNames(state));
        assertEquals("active", state.path("status").asText());
        assertEquals(NOW.toString(), state.path("asOf").asText());
        // A hostile entry carries nothing beyond the closed words.
        var hostile = new LinkedHashMap<String, Object>();
        hostile.put("status", "owned by CORP-PAYROLL-ALLOW"); hostile.put("statusBasis", "free text 192.0.2.7"); hostile.put("expiring", "yes");
        hostile.put("daysLeft", "soon"); hostile.put("timezoneKnown", "UTC+3"); hostile.put("asOf", "not a time"); hostile.put("note", "198.51.100.9");
        var swept = mapper.valueToTree(PolicyPrivacy.mask(Map.of("rule", Map.of("scheduleStates", List.of(hostile))), "", names, ips)).path("rule").path("scheduleStates").get(0);
        assertEquals("unknown", swept.path("status").asText());
        assertTrue(swept.path("statusBasis").isNull());
        assertFalse(swept.path("expiring").asBoolean());
        assertTrue(swept.path("daysLeft").isNull());
        assertTrue(swept.path("asOf").isNull());
        assertFalse(swept.has("note"));
        assertFalse(swept.toString().contains("CORP-PAYROLL") || swept.toString().contains("192.0.2") || swept.toString().contains("198.51"));
        // And the whole masked page answer carries no schedule text: no start, end, window or time zone field name survives in a state.
        var page = mapper.valueToTree(PolicyPrivacy.mask(query.page(snapshot(), 0, "", true).body(), "", names, ips));
        for (JsonNode section : page.path("sections")) for (JsonNode rule : section.path("rules")) for (JsonNode s : rule.path("scheduleStates"))
            assertEquals(Set.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), fieldNames(s));
    }
    private static Set<String> fieldNames(JsonNode node) { Set<String> out = new TreeSet<>(); node.fieldNames().forEachRemaining(out::add); return out; }
}
