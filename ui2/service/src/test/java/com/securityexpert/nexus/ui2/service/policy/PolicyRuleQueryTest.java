package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

class PolicyRuleQueryTest {
    @Test void hitFiltersAreNumericComposableAndUnknownSafe() {
        var uncollected = rule(empty);
        var never = uncollected.withHitCounts(new HitCounts(0L, null, null, "mds", now.toString(), "zero", List.of()));
        var old = uncollected.withHitCounts(new HitCounts(12L, "2026-01-01T00:00:00Z", "2026-06-01T12:00:00Z", "device", now.toString(), null, List.of()));
        assertTrue(match("hits=0", never)); assertFalse(match("lasthit.days>90", never));
        assertTrue(match("lasthit.days>90 AND NOT hits=0", old));
        assertFalse(match("hits=0", uncollected)); assertFalse(match("NOT hits=0", uncollected));
        assertFalse(match("NOT lasthit.days>90", uncollected));
        assertThrows(IllegalArgumentException.class, () -> match("hits=-1", old));
        assertThrows(IllegalArgumentException.class, () -> match("lasthit.days>99999999999999999999", old));
    }
    private final Instant now = Instant.parse("2026-10-02T12:00:00Z");
    private final Cell empty = new Cell(List.of(), false);
    private Map<String, PolicyObject> objects() {
        return Map.of("group", new PolicyObject("group", "OBJ-GROUP-01", "group", List.of("network", "range"), List.of(), "RESOLVED"),
                "network", new PolicyObject("network", "OBJ-ADDRESS-01", "address", List.of(), List.of("subnet4: 192.0.2.0", "mask-length4: 25"), "RESOLVED"),
                "range", new PolicyObject("range", "OBJ-ADDRESS-02", "address", List.of(), List.of("ip-address-first: 192.0.2.128", "ip-address-last: 192.0.2.255"), "RESOLVED"),
                "service", new PolicyObject("service", "OBJ-SERVICE-01", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"),
                "any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
    }
    private Rule rule(Cell source) {
        return new Rule("r1", "uuid-1", 1, "OBJ-RULE-01", true, source, new Cell(List.of("any"), false),
                new Cell(List.of("service"), false), empty, "Accept", "Log", "Synthetic comment", Map.of("from", List.of("OBJ-ZONE-01"), "source-user", List.of("OBJ-USER-01")));
    }
    private boolean match(String query, Rule rule) { return PolicyRuleQuery.compile(query, objects(), now).test(rule); }
    private Rule withUid(String uid) {
        var base = rule(new Cell(List.of("any"), false));
        return new Rule(base.id(), uid, 1, "FW-TANGO-04 web rule", true, base.source(), base.destination(), base.service(), base.application(), "Accept", "Log", "Synthetic comment", Map.of());
    }
    @Test void ruleUidMatchesWholeValueOnly() {
        var r = withUid("0000000a-0000-4000-8000-000000000001");
        assertTrue(match("uid='0000000a-0000-4000-8000-000000000001'", r));
        assertTrue(match("UID='0000000A-0000-4000-8000-000000000001'", r));
        assertTrue(match("uid=' {0000000A-0000-4000-8000-000000000001} '", r));
        assertTrue(match("uid='0000000a-0000-4000-8000-000000000001' AND action='accept'", r));
        assertFalse(match("uid='0000000a-0000-4000-8000-000000000001' AND action='drop'", r));
        assertFalse(match("uid='00000000-0000-4000-8000-000000000002'", r));
        assertTrue(match("NOT uid='00000000-0000-4000-8000-000000000002'", r));
        assertFalse(match("uid='0000000a'", r));
        assertEquals(Set.of("uid", "action"), PolicyRuleQuery.fieldsRead("uid='0000000a-0000-4000-8000-000000000001' AND action='accept'"));
    }
    @Test void plainTextFindsAFullUidAndStillSearchesNames() {
        var r = withUid("0000000a-0000-4000-8000-000000000001");
        assertTrue(match("0000000a-0000-4000-8000-000000000001", r));
        assertTrue(match(" {0000000A-0000-4000-8000-000000000001} ", r));
        assertFalse(match("00000000-0000-4000-8000-000000000002", r));
        assertFalse(match("0000000a-0000", r));
        assertTrue(match("tango-04", r));
        assertEquals(Set.of("name", "comment", "uid"), PolicyRuleQuery.fieldsRead("0000000a-0000-4000-8000-000000000001"));
        assertEquals(Set.of("name", "comment"), PolicyRuleQuery.fieldsRead("tango"));
    }
    @Test void ruleWithoutADeviceUidIsUnknown() {
        for (String stored : Arrays.asList(null, "", "RULE-TANGO-01")) {
            var r = withUid(stored);
            assertFalse(match("uid='00000000-0000-4000-8000-000000000001'", r));
            assertFalse(match("NOT uid='00000000-0000-4000-8000-000000000001'", r));
            assertFalse(match("uid='RULE-TANGO-01'", r));
            assertFalse(match("00000000-0000-4000-8000-000000000001", r));
        }
    }
    @Test void precedenceParenthesesAllFieldsAndGroupRangeContainment() {
        var r = rule(new Cell(List.of("group"), false));
        assertTrue(match("source.ip='192.0.2.10' AND destination.ip='192.0.2.0/24' AND service='tcp/443' AND action='accept'", r));
        assertTrue(match("source.ip='192.0.2.0/24' AND (enabled=true OR action='drop') AND NOT name='other'", r));
        assertTrue(match("name='OBJ-RULE-01' AND comment='Synthetic comment' AND user='OBJ-USER-01' AND zone.from='OBJ-ZONE-01' AND time='any' AND expired=false", r));
        assertTrue(match("name='other' OR action='accept' AND enabled=true", r));
        assertFalse(match("(name='other' OR action='accept') AND enabled=false", r));
        assertFalse(match("source.ip='198.51.100.1'", r));
        assertFalse(match("source.ip='192.0.2.0/23'", r));
    }
    @Test void unresolvedNegationAndPartialOverlapNeverInventMatches() {
        assertFalse(match("NOT source.ip='192.0.2.1'", rule(new Cell(List.of("missing"), false))));
        assertFalse(match("source.ip='192.0.2.1'", rule(new Cell(List.of("group"), true))));
        assertTrue(match("source.ip='198.51.100.1'", rule(new Cell(List.of("group"), true))));
        assertFalse(match("source.ip='192.0.2.0/23'", rule(new Cell(List.of("group"), true))));
        assertFalse(match("NOT application='any'", rule(empty)));
    }
    @Test void invalidQueriesAreRejectedWithoutExecutingAnything() {
        for (String q : List.of("source.ip='192.0.2.999'", "source.ip='192.0.2.0/33'", "device='anything'", "name='unterminated", "enabled='maybe'", "time='sometimes'", "(name='x'", "name='x' OR", "name='x';"))
            assertThrows(IllegalArgumentException.class, () -> PolicyRuleQuery.compile(q, objects(), now), q);
    }
    @Test void scheduleFilteringAndExplainablePermissiveness() {
        var schedule = new PolicySchedule("one-time", null, "2026-09-29T23:59", List.of(), "UTC", false); // > 26 h before now: expiry is provable without a known timezone
        Map<String, PolicyObject> objects = new HashMap<>(objects());
        objects.put("time", new PolicyObject("time", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED", schedule));
        var base = rule(new Cell(List.of("any"), false));
        var timed = new Rule(base.id(), base.uuid(), 1, base.name(), true, base.source(), base.destination(), base.service(), base.application(), "Accept", "Log", "", Map.of("time", List.of("time")));
        assertTrue(PolicyRuleQuery.compile("expired=true AND time='bound'", objects, now).test(timed));
        assertEquals("High", PolicyRuleMetrics.permissiveness(base, objects).get("level"));
        assertTrue(((List<?>) PolicyRuleMetrics.permissiveness(base, objects).get("reasons")).contains("Any source"));
        assertEquals("Unknown", PolicyRuleMetrics.permissiveness(rule(empty), objects).get("level"));
    }
    private Rule timedRule(Map<String, PolicyObject> objects, PolicySchedule schedule) {
        objects.put("time", new PolicyObject("time", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED", schedule));
        var base = rule(new Cell(List.of("any"), false));
        return new Rule(base.id(), base.uuid(), 1, base.name(), true, base.source(), base.destination(), base.service(), base.application(), "Accept", "Log", "", Map.of("time", List.of("time")));
    }
    private boolean matchTimed(String query, PolicySchedule schedule) {
        Map<String, PolicyObject> objects = new HashMap<>(objects());
        Rule timed = timedRule(objects, schedule);
        return PolicyRuleQuery.compile(query, objects, now).test(timed);
    }
    @Test void scheduleStateFieldsFollowTheEvaluatedStatus() {
        var inWindow = new PolicySchedule("one-time", "2026-10-01T00:00", "2026-12-31T23:59", List.of(), "UTC", true);
        assertTrue(matchTimed("schedule='active'", inWindow)); assertFalse(matchTimed("schedule='upcoming'", inWindow));
        assertTrue(matchTimed("NOT schedule='upcoming'", inWindow)); assertTrue(matchTimed("SCHEDULE='active'", inWindow));
        var later = new PolicySchedule("one-time", "2026-11-01T00:00", "2026-12-31T23:59", List.of(), "UTC", true);
        assertTrue(matchTimed("schedule='upcoming'", later)); assertFalse(matchTimed("schedule='active'", later));
        var ended = new PolicySchedule("one-time", null, "2026-09-01T00:00", List.of(), "UTC", true);
        assertTrue(matchTimed("schedule='expired'", ended)); assertFalse(matchTimed("schedule='expired' AND expiring=true", ended));
        var soon = new PolicySchedule("one-time", null, "2026-10-09T12:00", List.of(), "UTC", true);
        assertTrue(matchTimed("expiring=true", soon)); assertFalse(matchTimed("expiring=false", soon));
        var farEnd = new PolicySchedule("one-time", null, "2026-11-01T12:00", List.of(), "UTC", true);
        assertFalse(matchTimed("expiring=true", farEnd)); assertTrue(matchTimed("expiring=false", farEnd));
        assertTrue(matchTimed("schedule='active' AND expiring=true AND enabled=true", soon));
        assertFalse(matchTimed("schedule='active' AND expiring=true AND enabled=true", farEnd));
        assertFalse(matchTimed("recurring=true", soon)); assertTrue(matchTimed("recurring=false", soon));
    }
    @Test void recurringScheduleOutsideItsWindowReadsUpcomingAndRecurring() {
        var night = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "01:00", "02:00")), "UTC", true);
        assertTrue(matchTimed("schedule='upcoming' AND recurring=true", night));
        assertFalse(matchTimed("recurring=false", night)); assertFalse(matchTimed("schedule='active'", night));
    }
    @Test void ruleWithoutTimeReferenceIsAlwaysOutsideCheckPoint() {
        var plain = rule(new Cell(List.of("any"), false));
        assertTrue(match("schedule='always'", plain)); assertTrue(match("recurring=false", plain));
        assertFalse(match("recurring=true", plain)); assertFalse(match("expiring=true", plain)); assertTrue(match("expiring=false", plain));
    }
    @Test void unknownScheduleNeverMatchesAClauseOrItsNegation() {
        var plain = rule(new Cell(List.of("any"), false));
        for (String clause : List.of("schedule='always'", "schedule='active'", "expiring=true", "expiring=false", "recurring=true", "recurring=false")) {
            assertFalse(PolicyRuleQuery.compile(clause, objects(), now, "CP").test(plain), clause);
            assertFalse(PolicyRuleQuery.compile("NOT " + clause, objects(), now, "CP").test(plain), "NOT " + clause);
        }
        // Unknown timezone: the end passed 3 h ago, expiry is not provable until 26 h past it.
        var unprovable = new PolicySchedule("one-time", null, "2026-10-02T09:00", List.of(), "UTC", false);
        for (String clause : List.of("schedule='expired'", "schedule='active'", "expiring=true", "expiring=false")) {
            assertFalse(matchTimed(clause, unprovable), clause);
            assertFalse(matchTimed("NOT " + clause, unprovable), "NOT " + clause);
        }
    }
    private final PolicySchedule.Window weekdayWindow = new PolicySchedule.Window(List.of(1, 2, 3, 4, 5), List.of(), "08:00", "17:00");
    private void assertRecurring(PolicySchedule schedule, Boolean expected) {
        assertEquals(expected == null ? false : expected, matchTimed("recurring=true", schedule), "recurring=true");
        assertEquals(expected == null ? false : !expected, matchTimed("recurring=false", schedule), "recurring=false");
        assertEquals(expected == null ? false : !expected, matchTimed("NOT recurring=true", schedule), "NOT recurring=true");
    }
    @Test void recurringAnswersFromTheScheduleKindAlsoWhenTheDeviceTimeZoneIsNotStored() {
        var noZone = new PolicySchedule("recurring", null, null, List.of(weekdayWindow), "UTC", false);
        assertRecurring(noZone, true);
        // The other time words stay on the evaluated status: a zone-unknown rule is not expired or active until proven.
        assertEquals("unknown", PolicyRuleMetrics.time(timedRule(new HashMap<>(objects()), noZone), timeObjectsOf(noZone), now, "").status());
        for (String clause : List.of("expired=true", "expired=false", "schedule='active'", "schedule='upcoming'", "schedule='expired'", "expiring=true", "expiring=false")) {
            assertFalse(matchTimed(clause, noZone), clause);
            assertFalse(matchTimed("NOT " + clause, noZone), "NOT " + clause);
        }
        assertRecurring(new PolicySchedule("recurring", null, null, List.of(weekdayWindow), "UTC", true), true);
    }
    @Test void oneTimeScheduleWithoutAStoredZoneIsNotRecurring() {
        assertRecurring(new PolicySchedule("one-time", "2026-10-01T00:00", "2026-12-31T23:59", List.of(), "UTC", false), false);
        assertRecurring(new PolicySchedule("one-time", null, "2026-10-02T09:00", List.of(), "UTC", false), false);
        assertRecurring(new PolicySchedule("one-time", null, "2026-09-01T00:00", List.of(), "UTC", true), false);
    }
    @Test void unreadableOrContradictorySchedulesStayUnknownForBothValues() {
        assertRecurring(new PolicySchedule("one-time", "2026-12-31T00:00", "2026-10-01T00:00", List.of(), "UTC", false), null); // start after end
        assertRecurring(new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "22:00", "06:00")), "UTC", false), null); // crosses midnight
        assertRecurring(new PolicySchedule("recurring", null, null, List.of(), "UTC", false), null); // no window
        assertRecurring(PolicySchedule.unknown(), null);
        assertRecurring(new PolicySchedule("monthly", null, null, List.of(weekdayWindow), "UTC", true), null);
    }
    @Test void aRuleWithoutATimeRestrictionKeepsItsAnswerAndAnUnreadOneStaysUnknown() {
        var plain = rule(new Cell(List.of("any"), false));
        assertTrue(match("recurring=false", plain)); assertFalse(match("recurring=true", plain));
        // A rule that names a time object that did not resolve is not read completely: NO would be a guess.
        var dangling = new Rule(plain.id(), plain.uuid(), 1, plain.name(), true, plain.source(), plain.destination(), plain.service(), plain.application(), "Accept", "Log", "", Map.of("time", List.of("missing")));
        assertFalse(match("recurring=false", dangling)); assertFalse(match("recurring=true", dangling));
        // One readable recurring schedule among others decides YES; a one-time schedule beside an unreadable one stays UNKNOWN.
        var oneTime = new PolicySchedule("one-time", "2026-10-01T00:00", "2026-12-31T23:59", List.of(), "UTC", false);
        var recurring = new PolicySchedule("recurring", null, null, List.of(weekdayWindow), "UTC", false);
        assertTrue(matchGroup("recurring=true", oneTime, recurring)); assertFalse(matchGroup("recurring=false", oneTime, recurring));
        assertTrue(matchGroup("recurring=false", oneTime, oneTime));
        assertFalse(matchGroup("recurring=false", oneTime, PolicySchedule.unknown())); assertFalse(matchGroup("recurring=true", oneTime, PolicySchedule.unknown()));
    }
    private Map<String, PolicyObject> timeObjectsOf(PolicySchedule schedule) {
        Map<String, PolicyObject> objects = new HashMap<>(objects());
        timedRule(objects, schedule);
        return objects;
    }
    private boolean matchGroup(String query, PolicySchedule first, PolicySchedule second) {
        Map<String, PolicyObject> objects = new HashMap<>(objects());
        objects.put("t1", new PolicyObject("t1", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED", first));
        objects.put("t2", new PolicyObject("t2", "OBJ-TIME-02", "time", List.of(), List.of(), "RESOLVED", second));
        objects.put("tg", new PolicyObject("tg", "OBJ-TIME-GROUP-01", "time-group", List.of("t1", "t2"), List.of(), "RESOLVED"));
        var base = rule(new Cell(List.of("any"), false));
        var timed = new Rule(base.id(), base.uuid(), 1, base.name(), true, base.source(), base.destination(), base.service(), base.application(), "Accept", "Log", "", Map.of("time", List.of("tg")));
        return PolicyRuleQuery.compile(query, objects, now).test(timed);
    }
    /** The rules query and the Objects list judge a schedule's recurrence through the same helper: rule by rule they cannot disagree. */
    @Test void rulesQueryAndObjectsListAgreeOnTheRecurringFlagForTheSameSchedules() {
        var schedules = List.of(
            new PolicySchedule("recurring", null, null, List.of(weekdayWindow), "UTC", false),
            new PolicySchedule("recurring", null, null, List.of(weekdayWindow), "UTC", true),
            new PolicySchedule("one-time", "2026-10-01T00:00", "2026-12-31T23:59", List.of(), "UTC", false),
            new PolicySchedule("one-time", null, "2026-09-01T00:00", List.of(), "UTC", true),
            new PolicySchedule("one-time", "2026-12-31T00:00", "2026-10-01T00:00", List.of(), "UTC", false),
            new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "22:00", "06:00")), "UTC", false),
            new PolicySchedule("recurring", null, null, List.of(), "UTC", false),
            PolicySchedule.unknown());
        for (var schedule : schedules) {
            var state = PolicyScheduleState.of(schedule, now);
            boolean listed = PolicyScheduleState.matches("recurring", state);
            assertEquals(listed, matchTimed("recurring=true", schedule), schedule.toString());
            Boolean flag = (Boolean) state.get("recurring");
            assertEquals(flag != null && !flag, matchTimed("recurring=false", schedule), schedule.toString());
        }
    }
    @Test void invalidScheduleStateValuesAreRejected() {
        for (String q : List.of("schedule='sometimes'", "schedule='unknown'", "schedule=true", "expiring='yes'", "recurring='maybe'", "expiring=1"))
            assertThrows(IllegalArgumentException.class, () -> PolicyRuleQuery.compile(q, objects(), now), q);
    }
    @Test void broadServiceRangesAndLargeCidrsHaveReasonsAndResolveServiceQueries() {
        Map<String, PolicyObject> objects = new HashMap<>(objects());
        objects.put("service", new PolicyObject("service", "OBJ-SERVICE-01", "service", List.of(),
                List.of("protocol: tcp", "port: 1-2048"), "RESOLVED"));
        objects.put("network", new PolicyObject("network", "OBJ-ADDRESS-01", "address", List.of(),
                List.of("subnet4: 192.0.2.0", "mask-length4: 16"), "RESOLVED"));
        var r = rule(new Cell(List.of("network"), false));
        assertTrue(PolicyRuleQuery.compile("service='tcp/443'", objects, now).test(r));
        var reasons = (List<?>) PolicyRuleMetrics.permissiveness(r, objects).get("reasons");
        assertTrue(reasons.contains("Large CIDR in source")); assertTrue(reasons.contains("Broad service range"));
    }

}
