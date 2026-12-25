package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The fifteen Citrix ADC measurement rows (PO 2026-12-23; docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md section 3):
 * the fixture and the V421 migration carry exactly the proposal's literals, every row is a MEASUREMENT_ONLY class 0 read with no
 * retry and a 30 s timeout, only the session start and end are POSTs, and the general resolver never resolves one.
 */
class CitrixAdcMeasurementGateTest {

    /** The proposal's section 3, copied by hand: row id -> exact literal. */
    static final Map<String, String> PROPOSAL = new LinkedHashMap<>();
    static {
        PROPOSAL.put("n0a", "POST /nitro/v1/config/login");
        PROPOSAL.put("n15", "GET /nitro/v1/config/nsmode");
        PROPOSAL.put("n5", "GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp");
        PROPOSAL.put("n6", "GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes");
        PROPOSAL.put("n7", "GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,"
                + "Static,permanent,direct");
        PROPOSAL.put("n9", "GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,"
                + "curstate,backupvserver,listenpolicy,netprofile");
        PROPOSAL.put("n11a", "GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes");
        PROPOSAL.put("n11b", "GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes");
        PROPOSAL.put("n12a", "GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile");
        PROPOSAL.put("n12b", "GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes");
        PROPOSAL.put("n12c", "GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,"
                + "serviceconftype2");
        PROPOSAL.put("n12d", "GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td");
        PROPOSAL.put("n13a", "GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,"
                + "listenpolicy,netprofile");
        PROPOSAL.put("n13b", "GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes");
        PROPOSAL.put("n0b", "POST /nitro/v1/config/logout");
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(CitrixAdcMeasurementGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> citrixRows() {
        // The regular read's rows (citrix_read_, V446) have their own literals and test (NetscalerReadTest).
        return fixture().stream().filter(row -> row.vendor().equals("citrix_adc") && !row.gateId().startsWith("citrix_read_"))
                .toList();
    }

    @Test
    void theFixtureHoldsExactlyTheProposalLiteralsAsMeasurementOnlyReads() {
        List<GateRow> rows = citrixRows();
        assertEquals(15, rows.size(), "exactly the proposal rows, nothing else for citrix_adc");
        for (GateRow row : rows) {
            assertTrue(row.gateId().startsWith("citrix_measure_"), row.gateId());
            String expected = PROPOSAL.get(row.gateId().substring("citrix_measure_".length()));
            assertTrue(expected != null, "a row the proposal does not name: " + row.gateId());
            assertEquals(expected, row.canonicalCommandKey(), row.gateId());
            assertEquals(30, row.timeoutS(), "gate item 4: 30 s per request");
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("citrix_adc_lb", row.platformRoleScope());
            assertEquals("not_applicable", row.shellContext());
            assertEquals("HTTPS", row.transportKind());
            assertEquals("none", row.retryRule(), "no retry");
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.maxFrequency().contains("UI2_CITRIX_ADC_MEASURE_ALLOWED"), row.gateId());
        }
        assertEquals(PROPOSAL.size(), rows.stream().map(GateRow::gateId).distinct().count());
    }

    @Test
    void onlyLoginAndLogoutArePostsAndNoRowReachesANeverIssuedResource() {
        for (GateRow row : citrixRows()) {
            String literal = row.canonicalCommandKey();
            if (row.gateId().equals("citrix_measure_n0a") || row.gateId().equals("citrix_measure_n0b")) {
                assertTrue(literal.equals("POST /nitro/v1/config/login") || literal.equals("POST /nitro/v1/config/logout"), literal);
                continue;
            }
            assertTrue(literal.startsWith("GET /nitro/v1/config/"), row.gateId());
            for (String forbidden : List.of("/stat/", "action=", "nsrunningconfig", "nsconfig", "systemfile", "systembackup", "sslcert",
                    "sslkey", "certkey", "systemuser", "filter=", "pagesize", " ", "\n", "%")) {
                assertFalse(literal.substring(4).contains(forbidden), row.gateId() + " contains " + forbidden);
            }
        }
    }

    @Test
    void theGeneralResolverNeverResolvesAMeasurementOnlyRow() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : citrixRows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            GateResolution.Unknown unknown = assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertTrue(unknown.reason().contains("MEASUREMENT_ONLY"), unknown.reason());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameRows() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            Path file = files.filter(p -> p.getFileName().toString().endsWith("__citrix_adc_command_measurement.sql")).findFirst()
                    .orElseThrow();
            sql = Files.readString(file);
        }
        for (GateRow row : citrixRows()) {
            String tuple = "('" + row.gateId() + "', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', " + row.timeoutS() + ", 'none',\n     '"
                    + row.maxFrequency() + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef() + "',\n     '" + row.secretOutputRisk() + "',\n";
            assertTrue(sql.contains(tuple), "V421 row equals the fixture row: " + row.gateId());
            assertTrue(sql.contains("'" + row.sourceDocumentPointer() + "')"), row.gateId());
            assertTrue(sql.contains("'" + row.gateId() + "'"), "the row's measurement source is allowed: " + row.gateId());
        }
        assertEquals(15, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "fifteen rows inserted");
        assertTrue(sql.contains("ON CONFLICT (gate_id) DO NOTHING"), "repeatable");
    }
}
