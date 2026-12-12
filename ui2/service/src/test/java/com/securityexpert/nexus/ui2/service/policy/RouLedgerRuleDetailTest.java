package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * Step L8, the rule detail of the usage ledger over an in-memory ledger: the numbers equal the ledger rows, 89 covered days not
 * seen is "under observation" and 90 is a candidate (D1, ROU-L8), UNKNOWN and NOT_AUDITABLE are never counted as not seen
 * (ROU-L5, ROU-L9), a removed member keeps its history (ROU-L7) and a rule with no rows is UNKNOWN. Synthetic data only; every
 * day is built from one fixed clock.
 */
class RouLedgerRuleDetailTest {
    private static final String SCOPE = "policy-1";
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T00:00:00Z"), ZoneOffset.UTC);
    private static final LocalDate FIRST = LocalDate.now(CLOCK).minusDays(200);

    /** The ledger tables of the port, in memory; any other method of the port fails the test if called. */
    static final class Ledger {
        final List<UsageRow> usage = new ArrayList<>();
        final List<CoverageRow> coverage = new ArrayList<>();

        RouLedgerRepository port() {
            return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
                new Class<?>[] {RouLedgerRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "usage" -> usage.stream().filter(r -> args[1] == null || r.ruleKey().equals(args[1])).toList();
                    case "coverage" -> coverage.stream().filter(r -> r.ruleKey().equals(args[1])).toList();
                    default -> throw new AssertionError("unexpected port call " + method.getName());
                });
        }

        /** {@code count} consecutive days with {@code word}, starting at {@code from}. */
        void days(String ruleKey, LocalDate from, int count, CoverageWord word) {
            for (int i = 0; i < count; i++) coverage.add(new CoverageRow(ruleKey, from.plusDays(i), word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        }

        void member(String ruleKey, Dimension dimension, String objectId, LocalDate since) {
            usage.add(new UsageRow(ruleKey, dimension, objectId, null, null, 0, 0, since, null, false));
        }

        void seen(String ruleKey, Dimension dimension, String objectId, LocalDate since, LocalDate first, LocalDate last, long flows, int daysSeen) {
            usage.add(new UsageRow(ruleKey, dimension, objectId, first.atStartOfDay().toInstant(ZoneOffset.UTC),
                last.atTime(12, 0).toInstant(ZoneOffset.UTC), flows, daysSeen, since, null, false));
        }

        void removed(String ruleKey, Dimension dimension, String objectId, LocalDate since, LocalDate last, LocalDate removedOn) {
            usage.add(new UsageRow(ruleKey, dimension, objectId, last.atStartOfDay().toInstant(ZoneOffset.UTC),
                last.atTime(12, 0).toInstant(ZoneOffset.UTC), 7, 1, since, removedOn, true));
        }
    }

    private static PolicyObject object(String id, String type, String... members) {
        return new PolicyObject(id, "OBJ-" + id.toUpperCase(), type, List.of(members), List.of(), "RESOLVED");
    }

    private static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        for (PolicyObject o : List.of(object("host-1", "host"), object("host-2", "host"), object("host-3", "host"),
            object("grp-1", "group", "host-2", "host-3"), object("host-d", "host"), object("svc-1", "service-tcp"), object("any-1", "any"))) {
            objects.put(o.id(), o);
        }
        return objects;
    }

    private static Rule rule(String id, String uuid, Cell source, Cell destination, Cell service) {
        return new Rule(id, uuid, 1, "RULE-" + id.toUpperCase(), true, source, destination, service, new Cell(List.of(), false), "Accept", "Log", "", Map.of());
    }

    private static final Cell SOURCE = new Cell(List.of("host-1", "grp-1"), false);
    private static final Cell DESTINATION = new Cell(List.of("host-d"), false);
    private static final Cell SERVICE = new Cell(List.of("svc-1"), false);

    private static PolicySnapshot snapshot(String vendor, Map<String, PolicyObject> objects, Rule... rules) {
        var meta = new Metadata(SCOPE, "src-1", "SRC", vendor, "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", "CP access layer", null, List.of(rules))), objects, List.of());
    }

    private static final Rule RULE = rule("r-a", "uid-a", SOURCE, DESTINATION, SERVICE);
    private static final String KEY = PolicySnapshot.ref("cp", SCOPE, "uid-a");

    private static RouLedgerRuleDetail detail(Ledger ledger) {
        var coverage = new RouCoverageService(ledger.port(), id -> Optional.empty(), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        return new RouLedgerRuleDetail(ledger.port(), coverage);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> members(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("members");
    }

    private static Map<String, Object> member(Map<String, Object> body, String dimension, String objectId) {
        return members(body).stream().filter(m -> m.get("dimension").equals(dimension) && m.get("objectId").equals(objectId)).findFirst().orElseThrow();
    }

    private static Map<String, Object> run(Ledger ledger) {
        return detail(ledger).detail(snapshot("CP", objects(), RULE), "r-a").orElseThrow();
    }

    // ---------------------------------------------------------------------------------------------- D1 threshold

    @Test
    void rouL8EightyNineCoveredDaysNotSeenIsUnderObservationAndNinetyIsACandidate() {
        for (int covered : new int[] {89, 90}) {
            var ledger = new Ledger();
            ledger.days(KEY, FIRST, covered, CoverageWord.COVERED);
            ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
            var host = member(run(ledger), "source", "host-1");
            assertEquals("NOT_SEEN", host.get("ledgerState"));
            assertEquals(covered, host.get("notSeenCoveredDays"));
            assertEquals(covered == 89 ? "UNDER_OBSERVATION" : "CANDIDATE", host.get("ledgerObservation"));
            assertNull(host.get("ledgerReason"));
        }
    }

    @Test
    void onlyCoveredDaysCountAndTheyNeedNotBeConsecutive() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 50, CoverageWord.COVERED);
        ledger.days(KEY, FIRST.plusDays(50), 30, CoverageWord.PARTIAL_GATEWAYS);
        ledger.days(KEY, FIRST.plusDays(80), 40, CoverageWord.COVERED);
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var body = run(ledger);
        assertEquals(90, body.get("coveredDays"), "the covered-day count of the rule");
        assertEquals(120, body.get("calendarSpanDays"), "the calendar span stands beside it");
        assertEquals(List.of("COVERED"), body.get("countedWords"), "the count says what it counts");
        var host = member(body, "source", "host-1");
        assertEquals(90, host.get("notSeenCoveredDays"), "30 partial days do not count");
        assertEquals("CANDIDATE", host.get("ledgerObservation"));
        assertEquals(FIRST.plusDays(119).toString(), body.get("lastCoveredDay"), "the age is the age of the evidence");
    }

    @Test
    void theClockStartsAfterTheLastSeenDayAndAtMemberSinceWhenThatIsLater() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 100, CoverageWord.COVERED);
        // host-1 last seen on day 40: covered days 41..99 = 59 are not seen; the seen day itself is not "not seen"
        ledger.seen(KEY, Dimension.SOURCE, "host-1", FIRST, FIRST.plusDays(10), FIRST.plusDays(40), 120, 5);
        // host-d was seen on day 10 but re-added on day 60: the clock restarts at memberSince, 40 covered days
        ledger.seen(KEY, Dimension.DESTINATION, "host-d", FIRST.plusDays(60), FIRST.plusDays(5), FIRST.plusDays(10), 9, 2);
        var body = run(ledger);
        assertEquals(59, member(body, "source", "host-1").get("notSeenCoveredDays"));
        assertEquals(40, member(body, "destination", "host-d").get("notSeenCoveredDays"));
        assertEquals("UNDER_OBSERVATION", member(body, "source", "host-1").get("ledgerObservation"));
    }

    // ---------------------------------------------------------------------------------------------- not-seen window and calendar facts

    @SuppressWarnings("unchecked")
    private static Map<String, Object> facts(Map<String, Object> entry) {
        return (Map<String, Object>) entry.get("calendarFacts");
    }

    @Test
    void aNotSeenMemberCarriesTheWindowItsCountCoversAndItsCalendarFacts() {
        var ledger = new Ledger();
        // The fixed clock puts FIRST at 2026-05-15.
        assertEquals(LocalDate.parse("2026-05-15"), FIRST);
        ledger.days(KEY, FIRST, 100, CoverageWord.COVERED);
        // host-2: never seen, member since FIRST: the window starts at memberSince and ends on the last covered day (2026-08-22).
        ledger.member(KEY, Dimension.SOURCE, "host-2", FIRST);
        // host-1: last seen on 2026-05-25; the window starts the day after.
        ledger.seen(KEY, Dimension.SOURCE, "host-1", FIRST, FIRST.plusDays(3), FIRST.plusDays(10), 9, 2);
        var body = run(ledger);
        var never = member(body, "source", "host-2");
        assertEquals("NOT_SEEN", never.get("ledgerState"));
        assertEquals("2026-05-15", never.get("notSeenWindowFrom"));
        assertEquals("2026-08-22", never.get("notSeenWindowTo"));
        assertEquals(Map.of("monthEnd", true, "quarterEnd", true, "yearEnd", false, "spanDays", 100), facts(never));
        var seen = member(body, "source", "host-1");
        assertEquals(89, seen.get("notSeenCoveredDays"));
        assertEquals("2026-05-26", seen.get("notSeenWindowFrom"));
        assertEquals("2026-08-22", seen.get("notSeenWindowTo"));
        assertEquals(Map.of("monthEnd", true, "quarterEnd", true, "yearEnd", false, "spanDays", 89), facts(seen));
        // The rule has no ledger row of its own: every covered day counts and the window starts at the first one.
        assertEquals("NOT_SEEN", body.get("ledgerState"));
        assertEquals("2026-05-15", body.get("notSeenWindowFrom"));
        assertEquals("2026-08-22", body.get("notSeenWindowTo"));
        assertEquals(Map.of("monthEnd", true, "quarterEnd", true, "yearEnd", false, "spanDays", 100), facts(body));
    }

    @Test
    void theWindowEndsOnTheLastCoveredDayCountedNotOnALaterUncoveredDay() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 20, CoverageWord.COVERED);
        ledger.days(KEY, FIRST.plusDays(20), 5, CoverageWord.PARTIAL_GATEWAYS);
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var host = member(run(ledger), "source", "host-1");
        assertEquals("2026-05-15", host.get("notSeenWindowFrom"));
        assertEquals(FIRST.plusDays(19).toString(), host.get("notSeenWindowTo"));
        // 2026-05-15 .. 2026-06-03 holds 31 May, no quarter end, no year end.
        assertEquals(Map.of("monthEnd", true, "quarterEnd", false, "yearEnd", false, "spanDays", 20), facts(host));
    }

    @Test
    void everyOtherStateCarriesNullsNeverFalse() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 30, CoverageWord.COVERED);
        ledger.seen(KEY, Dimension.SOURCE, "host-1", FIRST, FIRST.plusDays(2), FIRST.plusDays(29), 4321, 17);
        var body = run(ledger);
        for (Map<String, Object> entry : List.of(member(body, "source", "host-1"), member(body, "destination", "host-d"))) {
            assertTrue(entry.containsKey("notSeenWindowFrom") && entry.containsKey("notSeenWindowTo") && entry.containsKey("calendarFacts"), "the keys are always present");
            assertNull(entry.get("notSeenWindowFrom"));
            assertNull(entry.get("notSeenWindowTo"));
            assertNull(entry.get("calendarFacts"));
        }
        assertEquals("USED", member(body, "source", "host-1").get("ledgerState"));
        assertEquals("UNKNOWN", member(body, "destination", "host-d").get("ledgerState"));

        var notLogged = new Ledger();
        notLogged.days(KEY, FIRST, 100, CoverageWord.NOT_LOGGED);
        notLogged.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var host = member(run(notLogged), "source", "host-1");
        assertEquals("NOT_AUDITABLE", host.get("ledgerState"));
        assertNull(host.get("notSeenWindowFrom"));
        assertNull(host.get("calendarFacts"));

        var empty = new Ledger();
        var rule = run(empty);
        assertEquals("UNKNOWN", rule.get("ledgerState"));
        assertNull(rule.get("notSeenWindowTo"));
        assertNull(rule.get("calendarFacts"));
    }

    // ---------------------------------------------------------------------------------------------- coverage day strip

    @Test
    @SuppressWarnings("unchecked")
    void theCoverageDayListHoldsTheNewest120DaysNewestFirstAndCountsEveryStoredDay() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 70, CoverageWord.COVERED);
        ledger.days(KEY, FIRST.plusDays(70), 40, CoverageWord.PARTIAL_GATEWAYS);
        ledger.days(KEY, FIRST.plusDays(110), 20, CoverageWord.NOT_LOGGED);
        var body = run(ledger);
        var list = (List<Map<String, Object>>) body.get("coverageDayList");
        assertEquals(120, list.size());
        assertEquals(FIRST.plusDays(129).toString(), list.get(0).get("day"));
        assertEquals("NOT_LOGGED", list.get(0).get("word"));
        assertEquals(FIRST.plusDays(10).toString(), list.get(119).get("day"));
        assertEquals("COVERED", list.get(119).get("word"));
        assertEquals(0, list.get(0).get("missingGateways"));
        assertEquals("SNAPSHOT_IN_FORCE", list.get(0).get("basis"));
        assertEquals(10, body.get("coverageDayListNotShown"));
        var counts = (Map<String, Integer>) body.get("coverageWordCounts");
        assertEquals(Map.of("COVERED", 70, "PARTIAL_GATEWAYS", 40, "NOT_LOGGED", 20), counts);
        // the aggregates keep their meaning for the same fixture
        assertEquals(70, body.get("coveredDays"));
        assertEquals(130, body.get("coverageDays"));
        assertEquals("NOT_LOGGED", body.get("latestCoverageWord"));
        assertEquals(FIRST.plusDays(69).toString(), body.get("lastCoveredDay"));
        assertEquals(List.of("COVERED"), body.get("countedWords"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aRuleWithNoCoverageRowsHasAnEmptyDayListAndHistogram() {
        var ledger = new Ledger();
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var body = run(ledger);
        assertEquals(List.of(), body.get("coverageDayList"));
        assertEquals(0, body.get("coverageDayListNotShown"));
        assertEquals(Map.of(), body.get("coverageWordCounts"));
        assertEquals(0, body.get("coverageDays"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aListedDayCarriesItsMissingGatewaysAndNearestSnapshotBasis() {
        var ledger = new Ledger();
        ledger.coverage.add(new CoverageRow(KEY, FIRST, CoverageWord.PARTIAL_GATEWAYS, 2, SnapshotBasis.SNAPSHOT_NEAREST));
        var list = (List<Map<String, Object>>) run(ledger).get("coverageDayList");
        assertEquals(Map.of("day", FIRST.toString(), "word", "PARTIAL_GATEWAYS", "missingGateways", 2, "basis", "SNAPSHOT_NEAREST"), list.get(0));
    }

    // ---------------------------------------------------------------------------------------------- numbers equal rows

    @Test
    void theNumbersEqualTheLedgerRowsAndAMemberSeenOnTheLastCoveredDayIsUsed() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 30, CoverageWord.COVERED);
        ledger.seen(KEY, Dimension.SOURCE, "host-1", FIRST, FIRST.plusDays(2), FIRST.plusDays(29), 4321, 17);
        ledger.member(KEY, Dimension.SOURCE, "host-2", FIRST);
        var body = run(ledger);
        var host = member(body, "source", "host-1");
        assertEquals("USED", host.get("ledgerState"));
        assertNull(host.get("ledgerObservation"));
        assertNull(host.get("notSeenCoveredDays"));
        assertEquals(FIRST.plusDays(2).toString(), host.get("ledgerFirstSeen"));
        assertEquals(FIRST.plusDays(29).toString(), host.get("ledgerLastSeen"));
        assertEquals(17, host.get("daysSeen"));
        assertEquals(4321L, host.get("flowCount"));
        assertEquals(FIRST.toString(), host.get("ledgerMemberSince"));
        assertEquals(30, body.get("coveredDays"));
        assertEquals(90, body.get("candidateAfterCoveredDays"));
        assertEquals(30, member(body, "source", "host-2").get("notSeenCoveredDays"));
    }

    @Test
    void groupMembersAreListedBelowTheirGroupInTreeOrder() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 10, CoverageWord.COVERED);
        for (String id : List.of("host-1", "grp-1", "host-2", "host-3")) ledger.member(KEY, Dimension.SOURCE, id, FIRST);
        var body = run(ledger);
        List<String> order = members(body).stream().filter(m -> m.get("dimension").equals("source")).map(m -> (String) m.get("objectId")).toList();
        assertEquals(List.of("host-1", "grp-1", "host-2", "host-3"), order);
        assertEquals("grp-1", member(body, "source", "host-2").get("parentId"));
        assertEquals(1, member(body, "source", "host-2").get("depth"));
        assertEquals(List.of("destination", "service", "source").stream().sorted().toList(),
            members(body).stream().map(m -> (String) m.get("dimension")).distinct().sorted().toList());
    }

    // ---------------------------------------------------------------------------------------------- never not-seen

    @Test
    void rouL5ARuleThatDoesNotLogOrWhoseLogSettingIsUnknownIsNeverNotSeenEvenAfterNinetyCoveredDays() {
        for (CoverageWord latest : new CoverageWord[] {CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN}) {
            var ledger = new Ledger();
            ledger.days(KEY, FIRST, 120, CoverageWord.COVERED);
            ledger.days(KEY, FIRST.plusDays(120), 3, latest);
            ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
            var host = member(run(ledger), "source", "host-1");
            assertEquals(latest == CoverageWord.NOT_LOGGED ? "NOT_AUDITABLE" : "UNKNOWN", host.get("ledgerState"));
            assertEquals(latest == CoverageWord.NOT_LOGGED ? RouLedgerRuleDetail.NOT_LOGGED : RouLedgerRuleDetail.LOG_UNKNOWN, host.get("ledgerReason"));
            assertNull(host.get("notSeenCoveredDays"), "never counted as not seen");
            assertNull(host.get("ledgerObservation"), "never a candidate");
        }
    }

    @Test
    void rouL9AnyANegatedCellAndAnUnresolvedObjectNeverCountAsNotSeen() {
        var objects = objects();
        objects.put("host-x", new PolicyObject("host-x", "OBJ-X", "host", List.of(), List.of(), "UNRESOLVED"));
        Rule rule = rule("r-a", "uid-a", new Cell(List.of("any-1", "host-x", "ghost"), false), new Cell(List.of("host-d"), true), SERVICE);
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 200, CoverageWord.COVERED);
        for (var pair : List.of(Map.entry(Dimension.SOURCE, "any-1"), Map.entry(Dimension.SOURCE, "host-x"), Map.entry(Dimension.DESTINATION, "host-d")))
            ledger.member(KEY, pair.getKey(), pair.getValue(), FIRST);
        var body = detail(ledger).detail(snapshot("CP", objects, rule), "r-a").orElseThrow();
        assertEquals("NOT_AUDITABLE", member(body, "source", "any-1").get("ledgerState"));
        assertEquals("any", member(body, "source", "any-1").get("ledgerReason"));
        assertEquals("UNKNOWN", member(body, "source", "host-x").get("ledgerState"));
        assertEquals("unresolved object", member(body, "source", "host-x").get("ledgerReason"));
        assertEquals("UNKNOWN", member(body, "source", "ghost").get("ledgerState"));
        assertEquals("object not in snapshot", member(body, "source", "ghost").get("ledgerReason"));
        assertEquals("NOT_AUDITABLE", member(body, "destination", "host-d").get("ledgerState"));
        assertEquals("negated cell", member(body, "destination", "host-d").get("ledgerReason"));
        assertEquals(0, ((Map<?, ?>) body.get("memberCounts")).get("NOT_SEEN"));
        assertEquals(0, body.get("candidateMembers"));
        assertTrue(members(body).stream().noneMatch(m -> m.get("notSeenCoveredDays") != null && !m.get("dimension").equals("service")));
    }

    @Test
    void aMemberTheLedgerNeverRecordedIsUnknownNotNotSeen() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 200, CoverageWord.COVERED);
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var other = member(run(ledger), "destination", "host-d");
        assertEquals("UNKNOWN", other.get("ledgerState"));
        assertEquals(RouLedgerRuleDetail.NOT_RECORDED, other.get("ledgerReason"));
        assertNull(other.get("notSeenCoveredDays"));
    }

    @Test
    void aRuleWithNoCoveredDayYetIsUnknownNotNotSeen() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 5, CoverageWord.PARTIAL_GATEWAYS);
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        var host = member(run(ledger), "source", "host-1");
        assertEquals("UNKNOWN", host.get("ledgerState"));
        assertEquals(RouLedgerRuleDetail.NO_COVERED_DAY, host.get("ledgerReason"));
    }

    // ---------------------------------------------------------------------------------------------- no rows, identity

    @Test
    void aRuleWithNoLedgerRowsIsUnknownWithTheNoDayReasonAndNeverNotSeen() {
        var body = run(new Ledger());
        assertEquals("UNKNOWN", body.get("ledgerState"));
        assertEquals("no day uploaded for this policy", body.get("ledgerReason"));
        assertEquals(0, body.get("coveredDays"));
        assertFalse(members(body).isEmpty(), "the members are still listed, each unknown");
        for (var m : members(body)) {
            assertEquals("UNKNOWN", m.get("ledgerState"));
            assertEquals("no day uploaded for this policy", m.get("ledgerReason"));
            assertNull(m.get("notSeenCoveredDays"));
        }
    }

    @Test
    void aCiscoAsaRuleIsNotAuditableAndARuleWithoutIdentityIsUnknown() {
        var asa = detail(new Ledger()).detail(snapshot("ASA", objects(), RULE), "r-a").orElseThrow();
        assertEquals("NOT_AUDITABLE", asa.get("ledgerState"));
        assertEquals(RouLedgerRuleDetail.ASA, asa.get("ledgerReason"));
        assertEquals(false, asa.get("ledgerKeyed"));
        Rule noUid = rule("r-a", "", SOURCE, DESTINATION, SERVICE);
        var cp = detail(new Ledger()).detail(snapshot("CP", objects(), noUid), "r-a").orElseThrow();
        assertEquals("UNKNOWN", cp.get("ledgerState"));
        assertEquals(RouLedgerRuleDetail.NO_KEY, cp.get("ledgerReason"));
        assertEquals("NOT_AUDITABLE", member(asa, "source", "host-1").get("ledgerState"));
    }

    @Test
    void aPaloAltoNameFallbackKeyIsFlaggedAndStillJudged() {
        Rule rule = rule("r-a", "", SOURCE, DESTINATION, SERVICE);
        var snapshot = snapshot("PAN", objects(), rule);
        String key = RouRuleKeys.of(snapshot, snapshot.sections().get(0), rule).orElseThrow();
        var ledger = new Ledger();
        ledger.days(key, FIRST, 10, CoverageWord.COVERED);
        ledger.member(key, Dimension.SOURCE, "host-1", FIRST);
        var body = detail(ledger).detail(snapshot, "r-a").orElseThrow();
        assertEquals(true, body.get("identityFallback"));
        assertEquals(10, member(body, "source", "host-1").get("notSeenCoveredDays"));
    }

    @Test
    void anUnknownRuleHasNoDetail() {
        assertTrue(detail(new Ledger()).detail(snapshot("CP", objects(), RULE), "missing").isEmpty());
    }

    // ---------------------------------------------------------------------------------------------- removed members

    @SuppressWarnings("unchecked")
    @Test
    void rouL7ARemovedMemberKeepsItsHistoryAndIsListedApart() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 40, CoverageWord.COVERED);
        ledger.member(KEY, Dimension.SOURCE, "host-1", FIRST);
        ledger.removed(KEY, Dimension.SOURCE, "host-gone", FIRST, FIRST.plusDays(3), FIRST.plusDays(20));
        var body = run(ledger);
        assertTrue(members(body).stream().noneMatch(m -> m.get("objectId").equals("host-gone")), "not in the rule any more");
        var removed = (List<Map<String, Object>>) body.get("removedMembers");
        assertEquals(1, removed.size());
        assertEquals("REMOVED_FROM_RULE", removed.get(0).get("ledgerState"));
        assertEquals(FIRST.plusDays(20).toString(), removed.get(0).get("ledgerRemovedOn"));
        assertEquals(FIRST.plusDays(3).toString(), removed.get(0).get("ledgerLastSeen"));
        assertEquals(7L, removed.get(0).get("flowCount"));
        assertNull(removed.get(0).get("ledgerObservation"));
    }

    @Test
    void aMemberTheLedgerMarkedRemovedButTheRuleStillListsIsUnknownUntilTheChangeIsRecorded() {
        var ledger = new Ledger();
        ledger.days(KEY, FIRST, 100, CoverageWord.COVERED);
        ledger.removed(KEY, Dimension.SOURCE, "host-1", FIRST, FIRST.plusDays(3), FIRST.plusDays(20));
        var host = member(run(ledger), "source", "host-1");
        assertEquals("UNKNOWN", host.get("ledgerState"));
        assertEquals(RouLedgerRuleDetail.MEMBERSHIP_PENDING, host.get("ledgerReason"));
        assertNull(host.get("notSeenCoveredDays"));
    }

    // ---------------------------------------------------------------------------------------------- caps

    @Test
    void aLongMemberListIsCappedAndTheRemainderIsCounted() {
        var objects = objects();
        List<String> ids = new ArrayList<>();
        int total = RouLedgerRuleDetail.MAX_MEMBERS + 5;
        for (int i = 0; i < total; i++) {
            String id = "bulk-" + i;
            ids.add(id);
            objects.put(id, object(id, "host"));
        }
        objects.put("big", object("big", "group", ids.toArray(String[]::new)));
        Rule rule = rule("r-a", "uid-a", new Cell(List.of("big"), false), DESTINATION, SERVICE);
        var body = detail(new Ledger()).detail(snapshot("CP", objects, rule), "r-a").orElseThrow();
        assertEquals(RouLedgerRuleDetail.MAX_MEMBERS, members(body).size());
        // the group, its members, the destination and the service: total + 3 entries, the cap listed
        assertEquals(total + 3 - RouLedgerRuleDetail.MAX_MEMBERS, body.get("membersNotShown"));
        assertEquals(false, body.get("membersNotShownIsLowerBound"));
    }
}
