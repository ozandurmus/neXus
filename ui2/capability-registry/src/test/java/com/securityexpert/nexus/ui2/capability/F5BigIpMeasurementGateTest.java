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
 * The ten F5 BIG-IP measurement rows (PO 2026-12-17; docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md section 3): the
 * fixture and the V408 migration carry exactly the proposal's literals, every row is a MEASUREMENT_ONLY class 0 read with no retry
 * and a 30 s timeout, and the general resolver never resolves one (so no collection, diagnostic read or capability step can issue
 * it). F0b (logout) is not proposed and has no row.
 */
class F5BigIpMeasurementGateTest {

    /** The proposal's section 3, copied by hand: row id -> exact literal. */
    static final Map<String, String> PROPOSAL = new LinkedHashMap<>();
    static {
        PROPOSAL.put("f0a", "POST /mgmt/shared/authn/login");
        PROPOSAL.put("f1", "GET /mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup");
        PROPOSAL.put("f2", "GET /mgmt/tm/net/route?$select=name,partition,fullPath,network,gw,tmInterface,blackhole,pool");
        PROPOSAL.put("f3", "GET /mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans");
        PROPOSAL.put("f4", "GET /mgmt/tm/ltm/virtual?expandSubcollections=true");
        PROPOSAL.put("f5", "GET /mgmt/tm/ltm/pool?expandSubcollections=true");
        PROPOSAL.put("f6", "GET /mgmt/tm/ltm/snatpool?$select=name,partition,fullPath,members");
        PROPOSAL.put("f7", "GET /mgmt/tm/ltm/snat-translation?$select=name,partition,fullPath,address");
        PROPOSAL.put("f8", "GET /mgmt/tm/ltm/snat?$select=name,partition,fullPath,origins,translation,snatpool,automap,vlans,"
                + "vlansEnabled,vlansDisabled");
        PROPOSAL.put("f9", "GET /mgmt/tm/ltm/nat?$select=name,partition,fullPath,originatingAddress,translationAddress,vlans,"
                + "vlansEnabled,vlansDisabled,enabled,disabled");
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(F5BigIpMeasurementGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    /** The REST (iControl) rows; the SSH rows of PO 2026-12-24 are pinned by {@code F5BigIpSshMeasurementGateTest}. */
    private static List<GateRow> f5Rows() {
        return fixture().stream().filter(row -> row.vendor().equals("f5_bigip") && row.transportKind().equals("HTTPS")).toList();
    }

    @Test
    void theFixtureHoldsExactlyTheTenProposalLiteralsAsMeasurementOnlyReads() {
        List<GateRow> rows = f5Rows();
        assertEquals(10, rows.size(), "exactly the ten proposal rows, nothing else for f5_bigip");
        for (GateRow row : rows) {
            assertTrue(row.gateId().startsWith("f5_measure_"), row.gateId());
            String expected = PROPOSAL.get(row.gateId().substring("f5_measure_".length()));
            assertTrue(expected != null, "a row the proposal does not name: " + row.gateId());
            assertEquals(expected, row.canonicalCommandKey(), row.gateId());
            assertEquals(30, row.timeoutS(), "gate item 4: 30 s per request");
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("f5_bigip_ltm", row.platformRoleScope());
            assertEquals("not_applicable", row.shellContext());
            assertEquals("HTTPS", row.transportKind());
            assertEquals("none", row.retryRule(), "no retry");
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.maxFrequency().contains("UI2_F5_MEASURE_ALLOWED"), row.gateId());
        }
        assertEquals(PROPOSAL.size(), rows.stream().map(GateRow::gateId).distinct().count());
    }

    @Test
    void onlyTheSessionStartIsAPostAndNoRowReachesANeverIssuedPath() {
        for (GateRow row : f5Rows()) {
            String literal = row.canonicalCommandKey();
            if (row.gateId().equals("f5_measure_f0a")) {
                assertEquals("POST /mgmt/shared/authn/login", literal);
                continue;
            }
            assertTrue(literal.startsWith("GET /mgmt/tm/net/") || literal.startsWith("GET /mgmt/tm/ltm/"), row.gateId());
            for (String forbidden : List.of("/sys/", "/util/", "/cm/", "/auth/", "/shared/", "stats", "running-config", "rule",
                    "monitor", "profile", "$filter", "$top", "$skip", " ", "\n", "%")) {
                assertFalse(literal.substring(4).contains(forbidden), row.gateId() + " contains " + forbidden);
            }
        }
        assertTrue(fixture().stream().noneMatch(row -> row.canonicalCommandKey().contains("/mgmt/shared/authz/tokens")),
                "F0b is not proposed: no token DELETE, list or PATCH row exists");
    }

    @Test
    void theGeneralResolverNeverResolvesAMeasurementOnlyRow() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : f5Rows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            GateResolution.Unknown unknown = assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertTrue(unknown.reason().contains("MEASUREMENT_ONLY"), unknown.reason());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationInsertsTheSameTenRows() throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            Path file = files.filter(p -> p.getFileName().toString().endsWith("__f5_bigip_command_measurement.sql")).findFirst()
                    .orElseThrow();
            sql = Files.readString(file);
        }
        for (GateRow row : f5Rows()) {
            String tuple = "('" + row.gateId() + "', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', " + row.timeoutS() + ", 'none',\n     '"
                    + row.maxFrequency() + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef() + "',\n     '" + row.secretOutputRisk() + "',\n";
            assertTrue(sql.contains(tuple), "V408 row equals the fixture row: " + row.gateId());
            assertTrue(sql.contains("'" + row.sourceDocumentPointer() + "')"), row.gateId());
        }
        assertEquals(10, sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, "ten rows inserted");
        assertTrue(sql.contains("ON CONFLICT (gate_id) DO NOTHING"), "repeatable");
    }
}
