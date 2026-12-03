package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

/** A rule whose every schedule is proven expired is skipped by the lookup, which says as of when; nothing else changes. */
class PolicyLookupExpiredScheduleTest {
    private static final Instant AS_OF = Instant.parse("2026-12-01T12:00:00Z");
    private static final PolicyLookup.Query QUERY = new PolicyLookup.Query("192.0.2.8", "198.51.100.8", "tcp/443", null, null, null, null);

    /** One-time schedule ending {@code hoursBeforeAsOf} before {@link #AS_OF}; the zone of the stored wall-clock time is not known. */
    private static PolicySchedule endedHoursBefore(long hoursBeforeAsOf, boolean zoneKnown) {
        String end = AS_OF.minusSeconds(hoursBeforeAsOf * 3600).toString().replace("Z", "").substring(0, 16);
        return new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), "UTC", zoneKnown);
    }
    private static PolicySchedule openUntilNextYear() {
        return new PolicySchedule("one-time", "2026-01-01T00:00", "2027-12-31T00:00", List.of(), "UTC", false);
    }
    private static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static PolicySnapshot with(PolicySnapshot base, PolicyObject... extra) {
        var objects = new HashMap<>(base.objects());
        for (var object : extra) objects.put(object.id(), object);
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }
    private static Rule cpTimed(String id, String action, String... timeIds) {
        return edit(cpRule(id, action), cell("any"), Map.of("time", List.of(timeIds)));
    }
    private static Rule panScheduled(String id, String action, String... scheduleIds) {
        return edit(rule(id, "host", "port", action, true), cell("host"), Map.of("schedule", List.of(scheduleIds)));
    }
    private static PolicySnapshot pan(Rule... rules) { return sections("PAN", panSection("Shared", "pre-rulebase", rules)); }
    private static Map<String, Object> run(PolicySnapshot snapshot) { return PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF).body(); }
    private static List<?> skipped(Map<String, Object> body) { return (List<?>) body.get("skippedExpiredRules"); }

    @Test void checkPointRuleExpiredBeyondTheUnknownZoneMarginIsSkippedAndTheLaterRuleDecides() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(48, false)));
        var body = run(snapshot);
        assertEquals("ALLOWED", body.get("verdict"));
        assertEquals("r2", ((Map<?, ?>) body.get("decidingRule")).get("ruleId"));
        assertEquals(List.of(), body.get("undecidableRules"));
        assertEquals(AS_OF.toString(), body.get("schedulesAsOf"));
        assertEquals(1, body.get("skippedExpiredTotal"));
        assertEquals(1, skipped(body).size());
        var row = (Map<?, ?>) skipped(body).get(0);
        assertEquals("r1", row.get("ruleId")); assertEquals(1, row.get("number")); assertEquals("OBJ-RULE-r1", row.get("name"));
        assertEquals(Set.of("ruleId", "number", "name"), row.keySet());
    }
    @Test void unknownZoneWithinTwentySixHoursOfTheEndStaysUnknown() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(20, false)));
        var body = run(snapshot);
        assertEquals("UNKNOWN", body.get("verdict")); assertEquals("earlier rule could match", body.get("lookupReason"));
        assertEquals(List.of("r1"), ((List<?>) body.get("undecidableRules")).stream().map(r -> ((Map<?, ?>) r).get("ruleId")).toList());
        assertEquals("time or content constraint", ((Map<?, ?>) ((List<?>) body.get("undecidableRules")).get(0)).get("lookupReason"));
        assertEquals(List.of(), skipped(body)); assertEquals(0, body.get("skippedExpiredTotal"));
    }
    @Test void aKnownZoneProvesExpiryRightAfterTheEnd() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(2, true)));
        assertEquals("ALLOWED", run(snapshot).get("verdict"));
    }
    @Test void oneActiveTimeObjectAmongExpiredOnesKeepsTheRule() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1", "t2"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(48, false)), time("t2", openUntilNextYear()));
        var body = run(snapshot);
        assertEquals("UNKNOWN", body.get("verdict"));
        assertEquals(0, body.get("skippedExpiredTotal"));
        // Every referenced schedule expired: the same rule is skipped.
        var allExpired = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1", "t3"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(48, false)), time("t3", endedHoursBefore(100, false)));
        assertEquals("ALLOWED", run(allExpired).get("verdict"));
    }
    @Test void aTimeGroupAnUnresolvedObjectAndAScheduleLessStubAreNeverSkipped() {
        var group = new PolicyObject("tg", "OBJ-TG-01", "time-group", List.of("t1"), List.of(), "RESOLVED");
        var unresolved = new PolicyObject("tu", "OBJ-TIME-tu", "time", List.of(), List.of(), "UNRESOLVED");
        var stub = new PolicyObject("ts", "OBJ-TIME-ts", "time", List.of(), List.of(), "RESOLVED");
        for (String id : List.of("tg", "tu", "ts", "missing")) {
            var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", id), cpRule("r2", "Accept"))),
                time("t1", endedHoursBefore(48, false)), group, unresolved, stub);
            var body = run(snapshot);
            assertEquals("UNKNOWN", body.get("verdict"), id);
            assertEquals(0, body.get("skippedExpiredTotal"), id);
        }
    }
    @Test void upcomingAndUnreadableSchedulesAreNeverSkipped() {
        var upcoming = new PolicySchedule("one-time", "2027-01-01T00:00", "2027-02-01T00:00", List.of(), "UTC", true);
        var unreadable = new PolicySchedule("one-time", "2026-01-01T00:00", "not a time", List.of(), "UTC", true);
        for (var schedule : List.of(upcoming, unreadable, PolicySchedule.unknown())) {
            var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))), time("t1", schedule));
            assertEquals("UNKNOWN", run(snapshot).get("verdict"));
        }
    }
    @Test void paloAltoRuleWithAnExpiredOneTimeScheduleIsSkipped() {
        var snapshot = with(pan(panScheduled("r1", "deny", "sch1"), rule("r2", "host", "port", "allow", true)),
            time("sch1", endedHoursBefore(72, false)));
        var body = run(snapshot);
        assertEquals("ALLOWED", body.get("verdict"));
        assertEquals("r2", ((Map<?, ?>) body.get("decidingRule")).get("ruleId"));
        assertEquals(1, body.get("skippedExpiredTotal"));
        assertEquals("r1", ((Map<?, ?>) skipped(body).get(0)).get("ruleId"));
        // The same rule without the expired schedule decides.
        assertEquals("DENIED", run(pan(rule("r1", "host", "port", "deny", true), rule("r2", "host", "port", "allow", true))).get("verdict"));
    }
    @Test void aDisabledRuleIsStillPassedOverAndNotListedAsExpired() {
        var disabled = edit(rule("r1", "host", "port", "deny", false), cell("host"), Map.of("schedule", List.of("sch1")));
        var snapshot = with(pan(disabled, rule("r2", "host", "port", "allow", true)), time("sch1", endedHoursBefore(72, false)));
        var body = run(snapshot);
        assertEquals("ALLOWED", body.get("verdict"));
        assertEquals(0, body.get("skippedExpiredTotal")); assertEquals(List.of(), skipped(body));
    }
    @Test void schedulesJoinedFromAnotherObjectMapDecideNotTheStoredStub() {
        var stub = new PolicyObject("t1", "OBJ-TIME-t1", "time", List.of(), List.of(), "RESOLVED");
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))), stub);
        assertEquals("UNKNOWN", run(snapshot).get("verdict"));
        var joined = new HashMap<>(snapshot.objects()); joined.put("t1", time("t1", endedHoursBefore(48, false)));
        var body = PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF, joined).body();
        assertEquals("ALLOWED", body.get("verdict")); assertEquals(1, body.get("skippedExpiredTotal"));
    }
    @Test void skippedRowsAreCappedButTheTotalIsComplete() {
        var rules = new ArrayList<Rule>();
        for (int i = 0; i < 60; i++) rules.add(edit(rule("x" + i, "host", "port", "deny", true), cell("host"), Map.of("schedule", List.of("sch1"))));
        rules.add(rule("r2", "host", "port", "allow", true));
        var snapshot = with(sections("PAN", panSection("Shared", "pre-rulebase", rules.toArray(Rule[]::new))), time("sch1", endedHoursBefore(72, false)));
        var body = run(snapshot);
        assertEquals("ALLOWED", body.get("verdict"));
        assertEquals(60, body.get("skippedExpiredTotal")); assertEquals(50, skipped(body).size());
    }
    @Test void anUndecidableSnapshotStillSaysAsOf() {
        var body = PolicyLookup.evaluate(sections("CP", cpSection("empty", null)), QUERY, 250000, AS_OF).body();
        assertEquals("UNKNOWN", body.get("verdict"));
        assertEquals(AS_OF.toString(), body.get("schedulesAsOf")); assertEquals(0, body.get("skippedExpiredTotal"));
    }
    @Test void thePreparedLookupKeepsItsPreparationInstantForEveryRow() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))), time("t1", endedHoursBefore(48, false)));
        var prepared = PolicyLookup.prepare(snapshot, 250000, AS_OF);
        for (int i = 0; i < 3; i++) assertEquals(AS_OF.toString(), prepared.evaluate(QUERY).body().get("schedulesAsOf"));
        // An explicit current instant judges at the current time; the signatures without an instant skip nothing (see below).
        var now = PolicyLookup.evaluate(snapshot, QUERY, 250000, Instant.now()).body();
        assertEquals("ALLOWED", now.get("verdict")); assertNotNull(Instant.parse((String) now.get("schedulesAsOf")));
    }
    /** G1575: historical traffic (offline log analysis, cutover) never skips a rule for its schedule (the rule stays in the evaluation, undecidable) and the result carries no as-of fields. */
    @Test void noExpirySkipEvaluatesTheExpiredRuleAndCarriesNoAsOfFields() {
        var snapshot = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))), time("t1", endedHoursBefore(48, false)));
        var skipped = PolicyLookup.evaluate(snapshot, QUERY, 250000, AS_OF).body();
        assertEquals("ALLOWED", skipped.get("verdict"));
        var every = PolicyLookup.evaluate(snapshot, QUERY, 250000, ExpirySkip.NONE).body();
        assertEquals("UNKNOWN", every.get("verdict"), "the scheduled rule is still evaluated (and undecidable) when no skip is asked for");
        assertFalse(every.containsKey("schedulesAsOf")); assertFalse(every.containsKey("skippedExpiredRules")); assertFalse(every.containsKey("skippedExpiredTotal"));
        assertEquals("UNKNOWN", PolicyLookup.prepare(snapshot, 250000, ExpirySkip.NONE).evaluate(QUERY).body().get("verdict"));
    }
    @Test void anAsaRuleWithAnExpiredScheduleIsNeverSkippedSilentlyAndTheResultStaysConsistent() {
        // ASA lists are normalized later and not through the skip path: the rule keeps its own answer, and the disclosure
        // fields (built from the same Expired value the ASA branch now carries) agree with what was actually skipped.
        var timed = edit(rule("r1", "host", "port", "deny", true), cell("host"), Map.of("time", List.of("t1")));
        var base = sections("ASA");
        var section = new Section(ref(base.metadata().id(), "in", "inside"), "inside in", "ASA access-group", null,
            List.of(timed, rule("r2", "host", "port", "allow", true)));
        var snapshot = with(sections("ASA", section), time("t1", endedHoursBefore(48, false)));
        var query = new PolicyLookup.Query("192.0.2.8", "198.51.100.8", "tcp/443", "inside", null, null, null);
        var body = PolicyLookup.evaluate(snapshot, query, 250000, AS_OF).body();
        assertEquals(AS_OF.toString(), body.get("schedulesAsOf"));
        assertEquals(skipped(body).size(), body.get("skippedExpiredTotal"));
        if (!"ALLOWED".equals(body.get("verdict"))) assertEquals(0, body.get("skippedExpiredTotal"));
        else assertEquals(1, body.get("skippedExpiredTotal"));
    }
    @Test void anIncompleteSnapshotReportsNoSkippedRules() {
        var complete = with(sections("CP", cpSection("s1", null, cpTimed("r1", "Drop", "t1"), cpRule("r2", "Accept"))),
            time("t1", endedHoursBefore(48, false)));
        var failed = new PolicySnapshot(complete.metadata(), complete.sections(), complete.objects(), List.of(new PolicySnapshot.CollectionFailure("s1", "timeout")));
        var body = run(failed);
        assertEquals("UNKNOWN", body.get("verdict"));
        assertEquals(0, body.get("skippedExpiredTotal")); assertEquals(List.of(), skipped(body));
    }
    @Test void anExpiredRuleInsideAnInlineLayerOfADisabledParentIsNotCountedAsSkipped() {
        var parent = edit(cpRule("r1", "Apply Layer"), cell("any"), Map.of());
        var disabledParent = new Rule(parent.id(), parent.uuid(), parent.number(), parent.name(), false, parent.source(), parent.destination(), parent.service(),
            parent.application(), parent.action(), parent.log(), parent.comment(), parent.extras());
        var snapshot = with(sections("CP", cpSection("s1", null, disabledParent, cpRule("r2", "Accept")),
            cpSection("s2", "r1", cpTimed("r3", "Drop", "t1"))), time("t1", endedHoursBefore(48, false)));
        var body = run(snapshot);
        assertEquals(0, body.get("skippedExpiredTotal")); assertEquals(List.of(), skipped(body));
    }
}
