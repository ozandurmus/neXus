package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Q19 option A (reading sheet R-02, R-03): a schedule written in wall-clock time with no stored device time zone is "active" or
 * "upcoming" only when every possible zone agrees; otherwise the rule's time status is "unknown" and the zone is the reason.
 * The reason ({@code Time.zoneUnknown}, {@code statusBasis}, {@code timeStatusReason}) is not hygiene evidence: the hygiene
 * findings and fleet counts of such a rule are those of the same rule with a stored zone. Synthetic Check Point shapes; every
 * instant is explicit.
 */
class PolicyScheduleZoneUnknownTest {
    private static final Instant NOW = Instant.parse("2026-11-28T12:00:00Z");
    private static final Cell EMPTY = new Cell(List.of(), false);
    private static final Metadata META = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01",
        "POL-ALPHA-01", "2026-11-28T00:00:00Z", "artifact-1", List.of());
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static String id(String uid) { return ref(META.id(), "object", uid); }
    /** A daily 08:00-18:00 window: with no stored zone it reads unknown at every instant, with a stored zone it is exact. */
    private static PolicySchedule daily(boolean zoneKnown) {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00")), "UTC", zoneKnown);
    }
    private static PolicyObject timeObject(String uid, PolicySchedule schedule) {
        return new PolicyObject(id(uid), "OBJ-" + uid, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static Rule rule(String... timeUids) {
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("time", Arrays.stream(timeUids).map(PolicyScheduleZoneUnknownTest::id).toList());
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
    private static PolicyHygiene.Result analyze(PolicySnapshot snapshot) { return PolicyHygiene.analyze(snapshot, 90, NOW, 250_000); }
    private static PolicyRuleMetrics.Time time(PolicySnapshot snapshot, Instant now) {
        return PolicyRuleMetrics.time(snapshot.sections().get(0).rules().get(0), snapshot.objects(), now, "CP");
    }

    @Test void aZoneOnlyUnknownRuleIsUnknownWithTheZoneAsItsReason() {
        var open = snapshot(rule("t1"), timeObject("t1", daily(false)));
        var t = time(open, NOW);
        assertEquals("unknown", t.status());
        assertTrue(t.zoneUnknown());
        var stored = time(snapshot(rule("t1"), timeObject("t1", daily(true))), Instant.parse("2026-11-28T12:00:00Z"));
        assertEquals("active", stored.status());          // a stored zone keeps the exact word
        assertFalse(stored.zoneUnknown());
        assertEquals("upcoming", time(snapshot(rule("t1"), timeObject("t1", daily(true))), Instant.parse("2026-11-28T20:00:00Z")).status());
    }

    @Test void theReasonIsNotClaimedForOtherUnknowns() {
        // an unreadable schedule, a missing object and an unresolved reference keep the generic unknown
        var unreadable = snapshot(rule("t1"), timeObject("t1", PolicySchedule.unknown()));
        assertEquals("unknown", time(unreadable, NOW).status()); assertFalse(time(unreadable, NOW).zoneUnknown());
        var missing = snapshot(rule("t1"));
        assertEquals("unknown", time(missing, NOW).status()); assertFalse(time(missing, NOW).zoneUnknown());
        // a zone-dependent schedule next to an unreadable one is not "only the zone"
        var mixed = snapshot(rule("t1", "t2"), timeObject("t1", daily(false)), timeObject("t2", PolicySchedule.unknown()));
        assertEquals("unknown", time(mixed, NOW).status()); assertFalse(time(mixed, NOW).zoneUnknown());
        // inside the 26 h margin of an unknown-zone end the unknown is the margin's, not a zone-agreement unknown
        var margin = snapshot(rule("t1"), timeObject("t1", new PolicySchedule("one-time", null, "2026-11-28T00:00", List.of(), "UTC", false)));
        assertEquals("unknown", time(margin, NOW).status()); assertFalse(time(margin, NOW).zoneUnknown());
        // a provable "active" alternative wins over a zone-dependent one (union rule): a daily window plus an open one-time schedule
        var union = snapshot(rule("t1", "t2"), timeObject("t1", daily(false)),
            timeObject("t2", new PolicySchedule("one-time", "2020-01-01T00:00:00Z", null, List.of(), "UTC", false)));
        assertEquals("active", time(union, NOW).status()); assertFalse(time(union, NOW).zoneUnknown());
    }

    @Test void hygieneFindingsAndFleetCountsAreThoseOfTheSameRuleWithAStoredZone() {
        var open = analyze(snapshot(rule("t1"), timeObject("t1", daily(false)))).rules().get("r1");
        var stored = analyze(snapshot(rule("t1"), timeObject("t1", daily(true)))).rules().get("r1");
        assertEquals("unknown", open.timeStatus());
        assertEquals("active", stored.timeStatus());
        assertEquals(stored.findings(), open.findings(), "the zone alone adds no finding");
        assertTrue(open.findings().stream().noneMatch(f -> f.evidence().equals("Schedule evidence is incomplete.")));
        assertEquals(stored.findings().stream().filter(f -> f.findingClass().equals("unknown")).count(),
            open.findings().stream().filter(f -> f.findingClass().equals("unknown")).count(), "no new hygiene UNKNOWN count");
        assertEquals(stored.expiring(), open.expiring());
        // an unreadable schedule still reads as incomplete evidence
        var unreadable = analyze(snapshot(rule("t1"), timeObject("t1", PolicySchedule.unknown()))).rules().get("r1");
        assertTrue(unreadable.findings().stream().anyMatch(f -> f.evidence().equals("Schedule evidence is incomplete.")));
    }

    @Test void theObjectStateCarriesTheBasisAndThePrivacyProjectionKeepsOnlyTheClosedWord() {
        var state = PolicyScheduleState.of(daily(false), NOW);
        assertEquals("unknown", state.get("status"));
        assertEquals("ZONE_UNKNOWN", state.get("statusBasis"));
        assertNull(PolicyScheduleState.of(daily(true), NOW).get("statusBasis"));
        assertNull(PolicyScheduleState.of(new PolicySchedule("one-time", "2020-01-01T00:00", null, List.of(), "UTC", false), NOW).get("statusBasis"));   // definite in every zone
        assertNull(PolicyScheduleState.of(PolicySchedule.unknown(), NOW).get("statusBasis"));                                                              // unreadable, not the zone
        assertTrue(PolicyScheduleState.matches("unknown", state));      // the Unknown filter lists it
        assertFalse(PolicyScheduleState.matches("active", state));
        var masked = PolicyScheduleState.mask(state);
        assertEquals("ZONE_UNKNOWN", masked.get("statusBasis"));
        // a planted value in the basis never passes
        var planted = new LinkedHashMap<String, Object>(state);
        planted.put("statusBasis", "FW-SECRET-" + "planted");
        assertNull(PolicyScheduleState.mask(planted).get("statusBasis"));
        assertFalse(new ObjectMapper().valueToTree(PolicyPrivacy.mask(Map.of("scheduleState", planted), "", names, ips)).toString().contains("planted"));
        assertEquals("ZONE_UNKNOWN", new ObjectMapper().valueToTree(PolicyPrivacy.mask(Map.of("scheduleState", state), "", names, ips)).path("scheduleState").path("statusBasis").asText());
    }

    @Test void theRuleReasonPassesTheAiviewProjectionOnlyAsItsClosedWord() {
        assertEquals("TIMEZONE_UNKNOWN", PolicyPrivacy.mask("TIMEZONE_UNKNOWN", "timeStatusReason", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("FW-TANGO-" + "04 planted free text", "timeStatusReason", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("timezone_unknown", "timeStatusReason", names, ips));
        var rule = new LinkedHashMap<String, Object>(Map.of("timeStatus", "unknown", "timeStatusReason", "TIMEZONE_UNKNOWN"));
        var masked = new ObjectMapper().valueToTree(PolicyPrivacy.mask(Map.of("rule", rule), "", names, ips)).path("rule");
        assertEquals("unknown", masked.path("timeStatus").asText());
        assertEquals("TIMEZONE_UNKNOWN", masked.path("timeStatusReason").asText());
    }
}
