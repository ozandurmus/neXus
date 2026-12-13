package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.time.Instant;
import java.util.*;

/**
 * A rule a lookup names carries its time state at the lookup's own instant: closed words, the expiring flag and the schedule
 * projection of the rules list. A rule with no time limit carries none of it. The state never changes a verdict: a rule
 * limited in time still cannot decide a lookup (A0-ASA-8, A0-FG-5), so it shows up as an undecidable row.
 */
class PolicyLookupTimeStateTest {
    private static final Instant AS_OF = Instant.parse("2026-12-01T12:00:00Z");
    private static final PolicyLookup.Query QUERY = new PolicyLookup.Query("192.0.2.8", "198.51.100.8", "tcp/443", null, null, null, null);
    private static final Set<String> TIME_FIELDS = Set.of("timeStatus", "expiring", "timeStatusReason", "schedules", "scheduleStates");

    private static PolicySchedule recurringAllDay() {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "Europe/Istanbul", true);
    }
    private static PolicySchedule endsInDays(int days, boolean zoneKnown) {
        String end = AS_OF.plusSeconds(days * 86400L).toString().replace("Z", "").substring(0, 16);
        return new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), "UTC", zoneKnown);
    }
    private static PolicySchedule endedHoursBefore(long hours) {
        String end = AS_OF.minusSeconds(hours * 3600).toString().replace("Z", "").substring(0, 16);
        return new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), "UTC", false);
    }
    private static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static PolicySnapshot with(PolicySnapshot base, PolicyObject... extra) {
        var objects = new HashMap<>(base.objects());
        for (var object : extra) objects.put(object.id(), object);
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }
    private static Rule cpTimed(String id, String action, String timeId) { return edit(cpRule(id, action), cell("any"), Map.of("time", List.of(timeId))); }
    private static Rule panScheduled(String id, String action, String scheduleId) {
        return edit(rule(id, "host", "port", action, true), cell("host"), Map.of("schedule", List.of(scheduleId)));
    }
    private static PolicySnapshot cp(PolicyObject schedule, String id) {
        return with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", id), cpRule("r2", "Accept"))), schedule);
    }
    private static PolicySnapshot pan(PolicyObject schedule, String id) {
        return with(sections("PAN", panSection("Shared", "pre-rulebase", panScheduled("r1", "deny", id), rule("r2", "host", "port", "allow", true))), schedule);
    }
    private static Map<String, Object> run(PolicySnapshot snapshot) { return PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF).body(); }
    private static Set<String> fieldNames(com.fasterxml.jackson.databind.JsonNode node) {
        var names = new HashSet<String>(); node.fieldNames().forEachRemaining(names::add); return names;
    }
    private static Map<?, ?> undecidable(Map<String, Object> body) { return (Map<?, ?>) ((List<?>) body.get("undecidableRules")).get(0); }
    private static Map<?, ?> deciding(Map<String, Object> body) { return (Map<?, ?>) body.get("decidingRule"); }

    @Test void aRecurringWindowThatIsOpenNowIsActiveOnItsUndecidableRowForCheckPointAndPaloAlto() {
        for (var snapshot : List.of(cp(time("t1", recurringAllDay()), "t1"), pan(time("t1", recurringAllDay()), "t1"))) {
            var body = run(snapshot);
            assertEquals("UNKNOWN", body.get("verdict"));
            var row = undecidable(body);
            assertEquals("r1", row.get("ruleId"));
            assertEquals("active", row.get("timeStatus")); assertEquals(false, row.get("expiring"));
            assertFalse(row.containsKey("timeStatusReason"));
            var schedules = (List<?>) row.get("schedules");
            assertEquals(1, schedules.size());
            assertEquals("recurring", ((Map<?, ?>) schedules.get(0)).get("kind"));
            assertEquals(AS_OF.toString(), body.get("schedulesAsOf"));
            // The server's own recurring flag rides on the row, one state per alternative, judged at the lookup's instant.
            var states = (List<?>) row.get("scheduleStates");
            assertEquals(1, states.size());
            assertEquals(true, ((Map<?, ?>) states.get(0)).get("recurring"));
            assertEquals(AS_OF.toString(), ((Map<?, ?>) states.get(0)).get("asOf"));
            // The rule with no time limit decides: it carries none of the time fields.
            assertEquals("r2", deciding(body).get("ruleId"));
            assertTrue(Collections.disjoint(deciding(body).keySet(), TIME_FIELDS));
        }
    }
    @Test void anExpiringOneTimeRuleSaysExpiringAndKeepsItsEnd() {
        for (var snapshot : List.of(cp(time("t1", endsInDays(3, true)), "t1"), pan(time("t1", endsInDays(3, true)), "t1"))) {
            var row = undecidable(run(snapshot));
            assertEquals("active", row.get("timeStatus")); assertEquals(true, row.get("expiring"));
            var schedule = (Map<?, ?>) ((List<?>) row.get("schedules")).get(0);
            assertEquals("one-time", schedule.get("kind")); assertEquals("2026-12-04T12:00", schedule.get("end"));
            assertEquals(true, schedule.get("timezoneKnown"));
            assertEquals(false, ((Map<?, ?>) ((List<?>) row.get("scheduleStates")).get(0)).get("recurring"), "a readable one-time schedule is false, not null");
        }
    }
    @Test void aRuleFarFromItsEndIsNotExpiring() {
        assertEquals(false, undecidable(run(cp(time("t1", endsInDays(60, true)), "t1"))).get("expiring"));
    }
    @Test void anUnknownZoneWithinTwentySixHoursOfTheEndIsUnknownNeverEndedAndNeverAlways() {
        for (var snapshot : List.of(cp(time("t1", endedHoursBefore(20)), "t1"), pan(time("t1", endedHoursBefore(20)), "t1"))) {
            var body = run(snapshot);
            assertEquals("UNKNOWN", body.get("verdict"));
            var row = undecidable(body);
            assertEquals("unknown", row.get("timeStatus")); assertEquals(false, row.get("expiring"));
            var schedule = (Map<?, ?>) ((List<?>) row.get("schedules")).get(0);
            assertEquals(false, schedule.get("timezoneKnown")); assertEquals("UNKNOWN", schedule.get("timezone"));
            assertEquals(0, body.get("skippedExpiredTotal"));
        }
    }
    @Test void anOffsetlessScheduleOfUnknownZoneThatCouldBeActiveInSomeZonesIsUnknownWithTheClosedZoneReason() {
        var unknownZoneWindow = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "11:00", "13:00")), "UTC", false);
        var row = undecidable(run(cp(time("t1", unknownZoneWindow), "t1")));
        assertEquals("unknown", row.get("timeStatus"));
        assertEquals("TIMEZONE_UNKNOWN", row.get("timeStatusReason"));
    }
    @Test void aRuleWithNoTimeLimitCarriesNoTimeFieldsAtAll() {
        var always = PolicyLookup.evaluate(sections("CP", cpSection("s1", null, cpRule("r1", "Accept"))), QUERY, 250000, AS_OF).body();
        assertEquals("ALLOWED", always.get("verdict"));
        assertTrue(Collections.disjoint(deciding(always).keySet(), TIME_FIELDS));
        var pan = PolicyLookup.evaluate(sections("PAN", panSection("Shared", "pre-rulebase", rule("r1", "host", "port", "allow", true))), QUERY, 250000, AS_OF).body();
        assertEquals("ALLOWED", pan.get("verdict"));
        assertTrue(Collections.disjoint(deciding(pan).keySet(), TIME_FIELDS));
    }
    @Test void anUnreadableScheduleIsUnknownNotAlways() {
        var row = undecidable(run(cp(time("t1", PolicySchedule.unknown()), "t1")));
        assertEquals("unknown", row.get("timeStatus"));
        assertNull(((Map<?, ?>) ((List<?>) row.get("scheduleStates")).get(0)).get("recurring"), "an unreadable schedule is null, never false");
    }
    @Test void anEvaluationWithoutAnInstantCarriesNoTimeFields() {
        var body = PolicyLookup.evaluate(cp(time("t1", recurringAllDay()), "t1"), QUERY, 250000, ExpirySkip.NONE).body();
        assertEquals("UNKNOWN", body.get("verdict"));
        assertTrue(Collections.disjoint(undecidable(body).keySet(), TIME_FIELDS));
    }
    @Test void theStateIsJudgedAtTheLookupInstantOnlyAndTheSameRuleMovesWithTheInstant() {
        var snapshot = cp(time("t1", endsInDays(3, true)), "t1");
        var before = PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF).body();
        var after = PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF.plusSeconds(10 * 86400L)).body();
        assertEquals("active", undecidable(before).get("timeStatus"));
        // Ten days later the zone-known end is past: the rule is skipped as proven expired and the later rule decides, with no time row.
        assertEquals("ALLOWED", after.get("verdict")); assertEquals(1, after.get("skippedExpiredTotal"));
    }
    @Test void theAiviewProjectionKeepsTheClosedWordsTheFlagAndTheScheduleShapeAndNothingElse() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var body = run(cp(time("t1", endsInDays(3, true)), "t1"));
        var masked = new ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips)).path("undecidableRules").get(0);
        assertEquals("active", masked.path("timeStatus").asText());
        assertTrue(masked.path("expiring").asBoolean());
        var schedule = masked.path("schedules").get(0);
        assertEquals("one-time", schedule.path("kind").asText());
        assertEquals("2026-12-04T12:00", schedule.path("end").asText());
        assertTrue(schedule.path("timezoneKnown").asBoolean());
        assertEquals(Set.of("kind", "start", "end", "windows", "timezone", "timezoneKnown"), fieldNames(schedule));
        // A planted free-text word under the new keys never survives.
        var planted = new HashMap<String, Object>(Map.of("ruleId", "r1", "timeStatus", "planted-text", "timeStatusReason", "planted-text"));
        var out = new ObjectMapper().valueToTree(PolicyPrivacy.mask(planted, "", names, ips));
        assertEquals("unknown", out.path("timeStatus").asText()); assertEquals("UNKNOWN", out.path("timeStatusReason").asText());
    }
    private static Map<String, Object> runWithHorizon(PolicySnapshot snapshot, int horizonDays) {
        return PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF, null, java.time.Duration.ofDays(horizonDays)).body();
    }
    private static Map<?, ?> firstState(Map<?, ?> row) { return (Map<?, ?>) ((List<?>) row.get("scheduleStates")).get(0); }

    @Test void aWiderStoredHorizonMakesARuleEndingInTwentyDaysExpiringAndTheAnswerStatesIt() {
        for (var snapshot : List.of(cp(time("t1", endsInDays(20, true)), "t1"), pan(time("t1", endsInDays(20, true)), "t1"))) {
            var body = runWithHorizon(snapshot, 30);
            var row = undecidable(body);
            assertEquals(true, row.get("expiring"));
            assertEquals(30L, firstState(row).get("expiringHorizonDays"));
            assertEquals(true, firstState(row).get("expiring"));
            assertEquals(20L, firstState(row).get("daysLeft"));
            assertEquals(30L, body.get("expiringHorizonDays"));
            // The default stays 14: the same rule is not expiring when no horizon is passed.
            var plain = run(snapshot);
            assertEquals(false, undecidable(plain).get("expiring"));
            assertEquals(14L, firstState(undecidable(plain)).get("expiringHorizonDays"));
            assertEquals(14L, plain.get("expiringHorizonDays"));
        }
    }
    @Test void aNarrowerStoredHorizonMakesARuleEndingInFiveDaysNotExpiring() {
        for (var snapshot : List.of(cp(time("t1", endsInDays(5, true)), "t1"), pan(time("t1", endsInDays(5, true)), "t1"))) {
            assertEquals(true, undecidable(run(snapshot)).get("expiring"), "inside the default 14 days");
            var body = runWithHorizon(snapshot, 3);
            var row = undecidable(body);
            assertEquals("active", row.get("timeStatus")); assertEquals(false, row.get("expiring"));
            assertEquals(false, firstState(row).get("expiring")); assertNull(firstState(row).get("daysLeft"));
            assertEquals(3L, firstState(row).get("expiringHorizonDays"));
            assertEquals(3L, body.get("expiringHorizonDays"));
        }
    }
    @Test void anExpiredRuleAndAnUnknownScheduleDoNotChangeWithTheHorizon() {
        var expired = cp(time("t1", endsInDays(-2, true)), "t1");
        for (int days : new int[] {3, 14, 30}) {
            var body = runWithHorizon(expired, days);
            assertEquals(1, body.get("skippedExpiredTotal"));
            assertEquals("ALLOWED", body.get("verdict"));
            assertEquals((long) days, body.get("expiringHorizonDays"));
        }
        for (int days : new int[] {3, 90}) {
            var row = undecidable(runWithHorizon(cp(time("t1", PolicySchedule.unknown()), "t1"), days));
            assertEquals("unknown", row.get("timeStatus")); assertEquals(false, row.get("expiring"));
            var zoneUnknown = undecidable(runWithHorizon(cp(time("t1", endedHoursBefore(20)), "t1"), days));
            assertEquals("unknown", zoneUnknown.get("timeStatus")); assertEquals(false, zoneUnknown.get("expiring"));
        }
    }
    @Test void aLookupWithoutAnInstantStatesNoHorizon() {
        var body = PolicyLookup.evaluate(cp(time("t1", endsInDays(20, true)), "t1"), QUERY, 250000, ExpirySkip.NONE).body();
        assertFalse(body.containsKey("expiringHorizonDays"));
    }
    @Test void theExpirySkipCarriesTheHorizonAndDefaultsToFourteenDays() {
        assertEquals(java.time.Duration.ofDays(14), ExpirySkip.at(AS_OF).horizon());
        assertEquals(java.time.Duration.ofDays(14), ExpirySkip.NONE.horizon());
        assertEquals(java.time.Duration.ofDays(30), ExpirySkip.at(AS_OF, java.time.Duration.ofDays(30)).horizon());
        assertNotEquals(ExpirySkip.at(AS_OF), ExpirySkip.at(AS_OF, java.time.Duration.ofDays(30)));
    }
    @Test void anAsaTimeRangeRuleStaysUnknownAndOnlyGainsTheStateOnItsRow() {
        var asa = AsaPolicyEvaluationTest.asa("""
                access-list ACL-OUT extended deny tcp any host 198.51.100.21 eq 443 time-range TR-OFFICE
                access-list ACL-OUT extended permit tcp any any eq 443
                access-group ACL-OUT in interface outside
                """);
        var query = new PolicyLookup.Query("203.0.113.5", "198.51.100.21", "tcp/443", "outside", "inside", null, null);
        var snapshot = with(asa, time("TR-OFFICE", recurringAllDay()));
        var body = PolicyLookup.evaluate(snapshot, query, 250000, AS_OF).body();
        assertEquals("UNKNOWN", body.get("verdict"), "a time-constrained ASA rule never decides, active or not (A0-ASA-8)");
        assertEquals("earlier rule could match", body.get("lookupReason"));
        var row = undecidable(body);
        assertEquals("active", row.get("timeStatus"));
        // The same lookup without the stored schedule: the state is unknown, still never a verdict.
        var bare = PolicyLookup.evaluate(asa, query, 250000, AS_OF).body();
        assertEquals("UNKNOWN", bare.get("verdict"));
        assertEquals("unknown", undecidable(bare).get("timeStatus"));
    }
}
