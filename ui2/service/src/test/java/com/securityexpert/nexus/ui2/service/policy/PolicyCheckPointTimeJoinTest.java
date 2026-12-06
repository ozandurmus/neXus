package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.policy.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Check Point rule time status when the rulebase dictionary carried only a stub of the time object: the stored domain
 * inventory's time object (same uid) supplies the schedule. Synthetic objects only. A schedule the inventory cannot supply
 * keeps the rule's time status unknown (never a guessed active).
 */
class PolicyCheckPointTimeJoinTest {
    private static final Instant NOW = Instant.parse("2026-11-28T12:00:00Z");
    private static final Cell EMPTY = new Cell(List.of(), false);
    private static final Metadata META = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01",
        "POL-ALPHA-01", "2026-11-28T00:00:00Z", "artifact-1", List.of());

    private static String id(String uid) { return ref(META.id(), "object", uid); }
    private static PolicySchedule oneTime(String start, String end) { return new PolicySchedule("one-time", start, end, List.of(), "UTC", false); }
    private static CpObjectInventory.Item item(String uid, String type, List<String> members, PolicySchedule schedule) {
        return new CpObjectInventory.Item(ref("source-1", "domain-1", "object", uid), uid, "OBJ-" + uid, type, members, List.of(), schedule, List.of());
    }
    private static PolicyObject stub(String uid, String type, String status) {
        return new PolicyObject(id(uid), "OBJ-" + uid, type, List.of(), List.of(), status);
    }
    private static Rule rule(String... timeUids) {
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("time", Arrays.stream(timeUids).map(PolicyCheckPointTimeJoinTest::id).toList());
        extras.put("layer-name", List.of("LAYER-ALPHA"));
        return new Rule("r1", "uuid-r1", 1, "OBJ-RULE-01", true, new Cell(List.of(id("any")), false), new Cell(List.of(id("any")), false),
            new Cell(List.of(id("any")), false), EMPTY, "Accept", "Log", "", extras);
    }
    private static PolicySnapshot snapshot(Rule rule, PolicyObject... objects) {
        var map = new HashMap<String, PolicyObject>();
        map.put(id("any"), new PolicyObject(id("any"), "ANY", "any", List.of(), List.of(), "RESOLVED"));
        for (var object : objects) map.put(object.id(), object);
        return new PolicySnapshot(META, List.of(new Section("layer-1", "OBJ-LAYER-01", "CP access layer", null, List.of(rule))), map);
    }
    private static PolicyDomainIndex index(PolicySnapshot snapshot, CpObjectInventory.Item... items) {
        return new PolicyDomainIndex(List.of(
            new CpObjectInventory("source-1", "domain-1", "times", "2026-11-28T00:00:00Z", "RESOLVED", "",
                Arrays.stream(items).filter(i -> !i.type().equals("time-group")).toList(), 1, 1),
            new CpObjectInventory("source-1", "domain-1", "time-groups", "2026-11-28T00:00:00Z", "RESOLVED", "",
                Arrays.stream(items).filter(i -> i.type().equals("time-group")).toList(), 1, 1)), List.of(snapshot));
    }
    private static PolicyHygiene.Assessment analyze(PolicySnapshot snapshot, PolicyDomainIndex index) {
        return PolicyHygiene.analyze(snapshot, 90, NOW, 250_000, PolicyQueryService.breadthObjects(snapshot, index)).rules().get("r1");
    }

    @Test void stubTimeObjectTakesItsStoredScheduleStatus() {
        var cases = Map.of("expired", oneTime("2026-01-01T00:00", "2026-06-30T00:00"),
            "upcoming", oneTime("2027-01-01T00:00", "2027-06-30T00:00"),
            "active", oneTime("2026-01-01T00:00", "2027-06-30T00:00"),
            "always", oneTime(null, null));
        cases.forEach((expected, schedule) -> {
            // A dictionary stub: RESOLVED, type time, no schedule. Before the join the rule's status was unknown.
            var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
            assertEquals("unknown", analyze(snapshot, null).timeStatus(), expected);
            var assessment = analyze(snapshot, index(snapshot, item("t1", "time", List.of(), schedule)));
            assertEquals(expected, assessment.timeStatus());
            assertEquals(expected.equals("expired"), assessment.findings().stream().anyMatch(f -> f.findingClass().equals("expired")), expected);
            assertEquals(expected.equals("unknown"), assessment.findings().stream().anyMatch(f -> f.findingClass().equals("unknown")
                && f.evidence().equals("Schedule evidence is incomplete.")));
        });
    }

    @Test void unresolvedTimeReferenceResolvesFromTheInventory() {
        var snapshot = snapshot(rule("t1"), new PolicyObject(id("t1"), "t1", "unresolved", List.of(), List.of(), "UNRESOLVED"));
        var assessment = analyze(snapshot, index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00"))));
        assertEquals("expired", assessment.timeStatus());
    }

    @Test void timeGroupStubTakesItsMembersFromTheInventory() {
        var snapshot = snapshot(rule("g1"), stub("g1", "time-group", "RESOLVED"));
        var expiredBoth = index(snapshot, item("g1", "time-group", List.of("t1", "t2"), null),
            item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00")),
            item("t2", "time", List.of(), oneTime("2026-02-01T00:00", "2026-03-30T00:00")));
        assertEquals("expired", analyze(snapshot, expiredBoth).timeStatus());
        // A union: one live alternative keeps the rule active; expiry needs every alternative expired.
        var oneLive = index(snapshot, item("g1", "time-group", List.of("t1", "t2"), null),
            item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00")),
            item("t2", "time", List.of(), oneTime("2026-01-01T00:00", "2027-06-30T00:00")));
        assertEquals("active", analyze(snapshot, oneLive).timeStatus());
        // A member the inventory does not hold leaves the union unknown.
        var missing = index(snapshot, item("g1", "time-group", List.of("t1", "t3"), null),
            item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00")));
        assertEquals("unknown", analyze(snapshot, missing).timeStatus());
    }

    @Test void anUnreadableStoredScheduleStaysUnknown() {
        var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
        assertEquals("unknown", analyze(snapshot, index(snapshot, item("t1", "time", List.of(), PolicySchedule.unknown()))).timeStatus());
        assertEquals("unknown", analyze(snapshot, index(snapshot, item("t1", "time", List.of(), null))).timeStatus());
        // The uid is absent from the inventory altogether.
        assertEquals("unknown", analyze(snapshot, index(snapshot)).timeStatus());
        // An end before the start is contradictory evidence, not an expiry.
        assertEquals("unknown", analyze(snapshot, index(snapshot, item("t1", "time", List.of(), oneTime("2026-06-30T00:00", "2026-01-01T00:00")))).timeStatus());
        // Inside the 26 h window past the end the offset is unknown: unknown, never expired.
        assertEquals("unknown", analyze(snapshot, index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-11-28T00:00")))).timeStatus());
    }

    private static PolicyHygiene.Assessment analyze(PolicySnapshot snapshot, PolicyDomainIndex index, java.time.ZoneId zone) {
        return PolicyHygiene.analyze(snapshot, 90, NOW, 250_000, PolicyQueryService.breadthObjects(snapshot, index, zone)).rules().get("r1");
    }

    /** PO 2026-11-30 B10: the gateway's stored timezone decides exactly; without it expiry needs 26 h past the end. */
    @Test void aStoredGatewayZoneReadsTheInventoryScheduleExactlyAndUnknownNeedsTwentySixHours() {
        var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
        var istanbul = java.time.ZoneId.of("Europe/Istanbul");
        // Wall-clock end 2026-11-28T00:00: UTC+3 means 2026-11-27T21:00Z, already past at NOW (12:00Z).
        var ended = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-11-28T00:00")));
        assertEquals("unknown", analyze(snapshot, ended).timeStatus(), "no stored zone: 12 h past the end is not proven");
        assertEquals("unknown", analyze(snapshot, ended, null).timeStatus());
        assertEquals("expired", analyze(snapshot, ended, istanbul).timeStatus());
        // Wall-clock end 2026-11-28T20:00 is 17:00Z in Istanbul: still active at NOW.
        var open = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-11-28T20:00")));
        assertEquals("active", analyze(snapshot, open, istanbul).timeStatus());
        // Unknown zone: 20 h past the end is not proven expired, 27 h is.
        var twenty = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-11-27T16:00")));
        var twentySeven = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-11-27T09:00")));
        assertEquals("unknown", analyze(snapshot, twenty, null).timeStatus());
        assertEquals("expired", analyze(snapshot, twentySeven, null).timeStatus());
    }

    @Test void aSchedulelessRowOfAnotherClassIsNotUsed() {
        // The same uid under a different native type must not lend its (absent or foreign) shape to a time object.
        var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
        var wrong = item("t1", "host", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00"));
        assertEquals("unknown", analyze(snapshot, index(snapshot, wrong)).timeStatus());
    }

    @Test void aDictionaryScheduleIsNeverReplacedByTheInventory() {
        var own = new PolicyObject(id("t1"), "OBJ-t1", "time", List.of(), List.of(), "RESOLVED", oneTime("2026-01-01T00:00", "2027-06-30T00:00"));
        var snapshot = snapshot(rule("t1"), own);
        var assessment = analyze(snapshot, index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00"))));
        assertEquals("active", assessment.timeStatus());
    }

    @Test void theRuleViewAndTheFleetFindingAgree() {
        var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
        var index = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00")));
        var result = PolicyHygiene.analyze(snapshot, 90, NOW, 250_000, PolicyQueryService.breadthObjects(snapshot, index));
        var joined = PolicyRuleMetrics.time(snapshot.sections().get(0).rules().get(0), result.objects(), NOW, "CP");
        assertEquals("expired", joined.status());
        assertEquals(1, joined.schedules().size());
        assertEquals("unknown", PolicyRuleMetrics.time(snapshot.sections().get(0).rules().get(0), snapshot.objects(), NOW, "CP").status());
    }

    @Test void theI9InsightCountsCheckPointExpiredRules() {
        var snapshot = snapshot(rule("t1"), stub("t1", "time", "RESOLVED"));
        var index = index(snapshot, item("t1", "time", List.of(), oneTime("2026-01-01T00:00", "2026-06-30T00:00")));
        var assessment = analyze(snapshot, index);
        // PolicyInsights derives I9 from the hygiene "expired" finding; the joined CP rule now carries exactly that finding.
        assertTrue(assessment.findings().stream().anyMatch(f -> f.findingClass().equals("expired") && f.evidence().equals("Stored schedule has expired.")));
        assertFalse(assessment.findings().stream().anyMatch(f -> f.findingClass().equals("unknown") && f.evidence().equals("Schedule evidence is incomplete.")));
    }
}
