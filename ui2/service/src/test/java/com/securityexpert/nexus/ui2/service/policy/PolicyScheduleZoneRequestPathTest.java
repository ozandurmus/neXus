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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

/**
 * Opening a policy view never waits for the gateway timezone lookup (the lookup sat on the request path when the policy screen's
 * preview e2e failed three times). A synthetic estate of 200 Check Point gateways: statements are counted through the
 * transaction boundary stub, not timed. Synthetic names only.
 */
class PolicyScheduleZoneRequestPathTest {
    private static final int GATEWAYS = 200;
    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    private PolicySnapshot stored() {
        var targets = new ArrayList<Target>();
        for (int n = 0; n < GATEWAYS; n++) targets.add(new Target("device-" + n, "FW-TANGO-04", "", "UNKNOWN"));
        var meta = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-11-28T00:00:00Z", "artifact-1", targets);
        var time = new PolicyObject("time-1", "TIME-ALPHA-01", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", "2026-11-01T08:00:00", "2026-11-02T18:00:00", List.of(), PolicySchedule.UNKNOWN_ZONE, false));
        return new PolicySnapshot(meta, List.of(), Map.of(time.id(), time));
    }
    private PolicyQueryService service(AtomicInteger zoneStatements) throws Exception {
        String json = mapper.writeValueAsString(stored());
        var create = DSL.using(SQLDialect.POSTGRES);
        var ids = new String[GATEWAYS]; var zones = new String[GATEWAYS];
        for (int n = 0; n < GATEWAYS; n++) { ids[n] = "device-" + n; zones[n] = "Europe/Istanbul"; }
        return new PolicyQueryService(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            if (context.sql().contains("device_configuration_run")) {
                zoneStatements.incrementAndGet();
                var rows = new ArrayList<String[]>();
                for (int n = 0; n < GATEWAYS; n++) rows.add(new String[]{ids[n], zones[n]});
                return new MockResult[]{new MockResult(GATEWAYS, create.fetchFromStringData(java.util.stream.Stream.concat(java.util.stream.Stream.<String[]>of(new String[]{"device_id", "tz"}),
                    rows.stream()).toList()))};
            }
            if (context.sql().contains("set_config")) return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"set_config"}, new String[]{"1000"}))};
            if (context.sql().contains("snapshot::text")) return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"version", "snapshot"}, new String[]{"v1", json}))};
            return new MockResult[]{new MockResult(1, create.fetchFromStringData(new String[]{"version"}, new String[]{"v1"}))};
        }), SQLDialect.POSTGRES)), mapper, names);
    }

    @Test void aColdCacheReadOf200GatewaysIssuesNoZoneStatementAndTheBackgroundPassIsBounded() throws Exception {
        var zoneStatements = new AtomicInteger();
        var service = service(zoneStatements);
        for (int n = 0; n < 10; n++) {
            var found = service.find("policy-1").orElseThrow();
            assertFalse(found.objects().get("time-1").schedule().timezoneKnown(), "cold: UNKNOWN with the 26 h margin");
            assertEquals(PolicySchedule.UNKNOWN_ZONE, found.objects().get("time-1").schedule().timezone());
        }
        assertEquals(0, zoneStatements.get(), "the request path issues no zone statement");
        // The background passes: at most PASS_LIMIT gateways per pass, BATCH per statement, one pass at a time.
        int passes = 0;
        while (service.scheduleZone(service.find("policy-1").orElseThrow()) == null && passes < 10) { assertTrue(service.refreshScheduleZones()); passes++; }
        assertEquals((GATEWAYS + DeviceTimezones.PASS_LIMIT - 1) / DeviceTimezones.PASS_LIMIT, passes);
        assertEquals((GATEWAYS + DeviceTimezones.BATCH - 1) / DeviceTimezones.BATCH, zoneStatements.get());
        var warm = service.find("policy-1").orElseThrow().objects().get("time-1").schedule();
        assertTrue(warm.timezoneKnown());
        assertEquals("Europe/Istanbul", warm.timezone());
        int before = zoneStatements.get();
        for (int n = 0; n < 10; n++) service.find("policy-1").orElseThrow();
        assertEquals(before, zoneStatements.get(), "a warm read issues none either");
        assertFalse(service.refreshScheduleZones(), "nothing is due: the answers are current");
    }
}
