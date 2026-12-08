package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

/**
 * The review defects of the stored-device-timezone reading: a Gaia region written "Europe / Istanbul" is the region id (and
 * nothing looser is), a policy whose rules reference only a time-group stub or an unresolved reference still gets the zone
 * lookup, and object detail / time-group expansion carry the same zone as the rule view. Synthetic names only.
 */
class PolicyScheduleZoneReviewFixesTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private static final Metadata META = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01",
        "POL-ALPHA-01", "2026-11-28T00:00:00Z", "artifact-1", List.of(new Target("device-1", "FW-TANGO-04", "", "UNKNOWN")));

    private PolicyQueryService service(String gaiaLine, List<String> sql) {
        var create = DSL.using(SQLDialect.POSTGRES);
        return new PolicyQueryService(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            if (context.sql().contains("device_configuration_run"))
                return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"device_id", "tz"}, new String[]{"device-1", gaiaLine}))};
            return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"set_config"}, new String[]{"1000"}))};
        }), SQLDialect.POSTGRES)), mapper, names);
    }
    private static PolicySnapshot snapshotOf(PolicyObject... objects) {
        var map = new java.util.LinkedHashMap<String, PolicyObject>();
        for (var object : objects) map.put(object.id(), object);
        return new PolicySnapshot(META, List.of(), map);
    }
    private static PolicyObject stub(String uid, String type, String status) {
        return new PolicyObject(uid, "OBJ-" + uid, type, List.of(), List.of(), status);
    }
    private static PolicySchedule oneTime(String end) { return new PolicySchedule("one-time", null, end, List.of(), PolicySchedule.UNKNOWN_ZONE, false); }
    private static CpObjectInventory.Item item(String uid, String type, List<String> members, PolicySchedule schedule) {
        return new CpObjectInventory.Item(ref("source-1", "domain-1", "object", uid), uid, "OBJ-" + uid, type, members, List.of(), schedule, List.of());
    }
    private static PolicyDomainIndex index(PolicySnapshot snapshot, CpObjectInventory.Item... items) {
        return new PolicyDomainIndex(List.of(
            new CpObjectInventory("source-1", "domain-1", "times", "2026-11-28T00:00:00Z", "RESOLVED", "",
                Arrays.stream(items).filter(i -> !i.type().equals("time-group")).toList(), 1, 1),
            new CpObjectInventory("source-1", "domain-1", "time-groups", "2026-11-28T00:00:00Z", "RESOLVED", "",
                Arrays.stream(items).filter(i -> i.type().equals("time-group")).toList(), 1, 1)), List.of(snapshot));
    }
    /** The zone a request sees after it asked once and one background pass loaded the answer; a request alone never loads it. */
    private static java.time.ZoneId zone(PolicyQueryService service, PolicySnapshot snapshot) {
        assertNull(service.scheduleZone(snapshot), "the request path alone never loads a zone");
        service.refreshScheduleZones();
        return service.scheduleZone(snapshot);
    }
    private static long lookups(List<String> sql) { return sql.stream().filter(q -> q.contains("device_configuration_run")).count(); }

    // (a) the Gaia line as the repository's own fixtures print it
    @Test void aGaiaRegionPrintedWithSpacesAroundTheSlashIsTheRegionId() {
        assertEquals(java.time.ZoneId.of("Europe/Istanbul"), PolicySnapshot.configuredZone("Europe / Istanbul").orElseThrow());
        assertEquals(java.time.ZoneId.of("Europe/Istanbul"), PolicySnapshot.configuredZone("  Europe /Istanbul \r").orElseThrow());
        assertEquals(java.time.ZoneId.of("America/Argentina/Buenos_Aires"), PolicySnapshot.configuredZone("America / Argentina / Buenos_Aires").orElseThrow());
        var found = zone(service("Europe / Istanbul", new ArrayList<>()), snapshotOf(stub("t1", "time", "RESOLVED")));
        assertEquals(java.time.ZoneId.of("Europe/Istanbul"), found);
    }
    @Test void anythingThatIsNotExactlyARegionIdStaysUnknown() {
        // Identity law: no alias table, no case folding, no offset reading.
        for (String text : new String[]{"europe/istanbul", "EUROPE / ISTANBUL", "Istanbul", "Turkiye", "Europe /", "/ Istanbul", "+03:00", "UTC+3", "GMT+3",
                "04", "", "  ", "Europe  Istanbul", "Europe / Atlantis", "Europe//Istanbul /"})
            assertTrue(PolicySnapshot.configuredZone(text).isEmpty(), "not a region id: '" + text + "'");
        assertTrue(PolicySnapshot.configuredZone(null).isEmpty());
        assertNull(zone(service("Europe / Atlantis", new ArrayList<>()), snapshotOf(stub("t1", "time", "RESOLVED"))));
    }

    // (b) a policy that references only a stub still reads the zone, and detail / expansion carry it
    @Test void aPolicyWithOnlyATimeGroupStubGetsTheZoneLookup() {
        var sql = new ArrayList<String>();
        var zone = zone(service("Europe / Istanbul", sql), snapshotOf(stub("g1", "time-group", "RESOLVED")));
        assertEquals(java.time.ZoneId.of("Europe/Istanbul"), zone);
        assertEquals(1, lookups(sql));
    }
    @Test void aPolicyWithOnlyAnUnresolvedReferenceGetsTheZoneLookup() {
        for (var unresolved : List.of(stub("u1", "address", "UNRESOLVED"), stub("u1", "unresolved", "RESOLVED"))) {
            var sql = new ArrayList<String>();
            assertEquals(java.time.ZoneId.of("Europe/Istanbul"), zone(service("Europe / Istanbul", sql), snapshotOf(unresolved)));
            assertEquals(1, lookups(sql));
        }
    }
    @Test void aPolicyWithoutAnyScheduleCarryingObjectNeverTouchesTheConfigurationTable() {
        var sql = new ArrayList<String>();
        assertNull(service("Europe / Istanbul", sql).scheduleZone(snapshotOf(stub("a1", "address", "RESOLVED"))));
        assertEquals(0, lookups(sql));
    }
    @SuppressWarnings("unchecked")
    @Test void objectDetailAndTimeGroupExpansionCarryTheRuleViewZone() {
        var snapshot = snapshotOf(stub("g1", "time-group", "UNRESOLVED"), stub("t1", "time", "UNRESOLVED"));
        var index = index(snapshot, item("g1", "time-group", List.of("t2"), null), item("t1", "time", List.of(), oneTime("2026-11-28T00:00")),
            item("t2", "time", List.of(), oneTime("2026-11-29T00:00")));
        var istanbul = service("Europe / Istanbul", new ArrayList<>());
        zone(istanbul, snapshot);
        var time = (Map<String, Object>) istanbul.object(snapshot, "t1", index).body().get("object");
        var timeSchedule = (PolicySchedule) time.get("schedule");
        assertTrue(timeSchedule.timezoneKnown());
        assertEquals("Europe/Istanbul", timeSchedule.timezone());
        var group = (Map<String, Object>) istanbul.object(snapshot, "g1", index).body().get("object");
        var child = ((List<Map<String, Object>>) group.get("children")).get(0);
        var childSchedule = (PolicySchedule) child.get("schedule");
        assertTrue(childSchedule.timezoneKnown(), "a member of an expanded time-group is read in the same zone");
        assertEquals("Europe/Istanbul", childSchedule.timezone());
        // No stored zone: the same expansion is UNKNOWN, never UTC.
        var atlantis = service("Europe / Atlantis", new ArrayList<>());
        zone(atlantis, snapshot);
        var none = (Map<String, Object>) atlantis.object(snapshot, "t1", index).body().get("object");
        assertFalse(((PolicySchedule) none.get("schedule")).timezoneKnown());
        assertEquals(PolicySchedule.UNKNOWN_ZONE, ((PolicySchedule) none.get("schedule")).timezone());
    }
    @Test void theScheduleObjectsOfTheRuleSearchAreReadInTheSameZone() {
        var snapshot = snapshotOf(stub("t1", "time", "RESOLVED"));
        var index = index(snapshot, item("t1", "time", List.of(), oneTime("2026-11-28T00:00")));
        var service = service("Europe / Istanbul", new ArrayList<>());
        zone(service, snapshot);
        var joined = PolicyQueryService.breadthObjects(snapshot, index, service.scheduleZone(snapshot));
        assertEquals("Europe/Istanbul", joined.get("t1").schedule().timezone());
    }
}
