package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

/**
 * A timezone lookup that fails leaves a Check Point policy's schedules UNKNOWN (26 h margin, PO 2026-12-01) and never fails
 * the snapshot read behind the policy screen: the stored snapshot loads, and the screen's schedules say so.
 */
class PolicyScheduleZoneLookupFailureTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    private PolicySnapshot stored() {
        var meta = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-11-28T00:00:00Z", "artifact-1", List.of(new Target("device-1", "FW-TANGO-04", "", "UNKNOWN")));
        var time = new PolicyObject("time-1", "TIME-ALPHA-01", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", "2026-11-01T08:00:00", "2026-11-02T18:00:00", List.of(), PolicySchedule.UNKNOWN_ZONE, false));
        return new PolicySnapshot(meta, List.of(), Map.of(time.id(), time));
    }
    private JooqTransactionBoundary database(String zoneAnswer, List<String> sql) throws Exception {
        String json = mapper.writeValueAsString(stored());
        var create = DSL.using(SQLDialect.POSTGRES);
        return new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            if (context.sql().contains("device_configuration_run")) {
                if (zoneAnswer == null) throw new SQLException("permission denied for table device_configuration_run", "42501");
                return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"device_id", "tz"}, new String[]{"device-1", zoneAnswer}))};
            }
            if (context.sql().contains("set_config")) return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"set_config"}, new String[]{"1000"}))};
            if (context.sql().contains("snapshot::text")) return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"version", "snapshot"}, new String[]{"v1", json}))};
            return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"version"}, new String[]{"v1"}))};
        }), SQLDialect.POSTGRES));
    }

    /** The first view asks (and gets UNKNOWN, no zone SQL); one background pass loads the answer; the next view carries it. */
    private static PolicySnapshot afterOnePass(PolicyQueryService service) {
        service.find("policy-1").orElseThrow();
        service.refreshScheduleZones();
        return service.find("policy-1").orElseThrow();
    }
    @Test void aFailingLookupLeavesTheScheduleUnknownAndTheSnapshotLoads() throws Exception {
        var sql = new ArrayList<String>();
        var service = new PolicyQueryService(database(null, sql), mapper, names);
        var found = afterOnePass(service);
        var schedule = found.objects().get("time-1").schedule();
        assertFalse(schedule.timezoneKnown());
        assertEquals(PolicySchedule.UNKNOWN_ZONE, schedule.timezone());
        assertEquals("unknown", schedule.status(java.time.Instant.parse("2026-11-02T20:00:00Z")), "within 26 h of the end: not proven expired");
        assertEquals("expired", schedule.status(java.time.Instant.parse("2026-11-04T00:00:00Z")));
        assertEquals(1, sql.stream().filter(q -> q.contains("device_configuration_run")).count());
        service.find("policy-1"); service.refreshScheduleZones();
        assertEquals(1, sql.stream().filter(q -> q.contains("device_configuration_run")).count(), "a failed lookup is not repeated on every pass");
    }
    @Test void theRequestPathNeverRunsTheZoneLookup() throws Exception {
        var sql = new ArrayList<String>();
        var service = new PolicyQueryService(database("Europe/Istanbul", sql), mapper, names);
        for (int n = 0; n < 5; n++) service.find("policy-1").orElseThrow();
        assertEquals(0, sql.stream().filter(q -> q.contains("device_configuration_run") || q.contains("set_config")).count());
        assertEquals("UNKNOWN", service.find("policy-1").orElseThrow().objects().get("time-1").schedule().timezone());
    }
    @Test void aStoredZoneIsStampedOnTheScheduleOnceLoaded() throws Exception {
        var service = new PolicyQueryService(database("Europe/Istanbul", new ArrayList<>()), mapper, names);
        var first = service.find("policy-1").orElseThrow();
        var schedule = afterOnePass(service).objects().get("time-1").schedule();
        assertTrue(schedule.timezoneKnown());
        assertEquals("Europe/Istanbul", schedule.timezone());
        assertSame(service.find("policy-1").orElseThrow(), service.find("policy-1").orElseThrow(), "the same instance while the zone stays, so analyses keyed to it are reused");
        assertFalse(first.objects().get("time-1").schedule().timezoneKnown(), "a snapshot read before the pass is not changed afterwards");
    }
    @Test void aLookupAnswerThatIsNotAZoneIsUnknown() throws Exception {
        var service = new PolicyQueryService(database("FW-TANGO-04", new ArrayList<>()), mapper, names);
        var schedule = afterOnePass(service).objects().get("time-1").schedule();
        assertFalse(schedule.timezoneKnown());
        assertEquals(PolicySchedule.UNKNOWN_ZONE, schedule.timezone());
    }
    @Test void thePolicyScreenBodyCarriesOnlyAZoneNameOrUnknown() throws Exception {
        for (String answer : new String[]{"Europe/Istanbul", null, "FW-TANGO-04"}) {
            var service = new PolicyQueryService(database(answer, new ArrayList<>()), mapper, names);
            var found = afterOnePass(service);
            var schedule = mapper.convertValue(found.objects().get("time-1").schedule(), Map.class);
            var masked = mapper.writeValueAsString(PolicyPrivacy.mask(Map.of("schedule", schedule), "", names,
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
            var zone = mapper.readTree(masked).findValues("timezone").stream().map(n -> n.asText()).distinct().toList();
            assertEquals(List.of("Europe/Istanbul".equals(answer) ? "Europe/Istanbul" : PolicySchedule.UNKNOWN_ZONE), zone);
            assertFalse(masked.contains("FW-TANGO-04"), "no raw identity reaches the zone text");
        }
    }
    @Test void theMaskedZoneIsARegionIdOrUnknownWhateverTheStoredText() {
        var ips = new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]);
        for (String stored : List.of("Europe/Istanbul", "UTC", "UNKNOWN", "FW-TANGO-04", "192.0.2.8", "+03:00", "UTC+3", "Europe/Atlantis"))
            assertEquals(java.time.ZoneId.getAvailableZoneIds().contains(stored) ? stored : PolicySchedule.UNKNOWN_ZONE,
                ((Map<?, ?>) PolicyPrivacy.mask(Map.of("timezone", stored), "", names, ips)).get("timezone"), "stored zone text: " + stored.length());
    }
}
