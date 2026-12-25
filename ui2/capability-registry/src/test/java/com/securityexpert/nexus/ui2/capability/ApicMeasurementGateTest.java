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
 * The 31 Cisco ACI APIC measurement rows (18: PO 2026-12-17, docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md section 2;
 * 13 count rows: PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md): the
 * fixture and the V410 and V448 migrations carry exactly those literals, every row is a MEASUREMENT_ONLY class 0 read with no retry
 * and a 30 s timeout, and the general resolver never resolves one (so no collection, diagnostic read or capability step can issue
 * it).
 */
class ApicMeasurementGateTest {

    private static final String PAGE = "&page=<N>&page-size=500";

    /** The proposal's section 2, copied by hand (the table's escaped pipe written as the pipe it stands for): row -> literal. */
    static final Map<String, String> PROPOSAL = new LinkedHashMap<>();
    static {
        PROPOSAL.put("a0a", "POST /api/aaaLogin.json");
        PROPOSAL.put("a0c", "GET /api/aaaRefresh.json");
        PROPOSAL.put("a0b", "POST /api/aaaLogout.json");
        PROPOSAL.put("a1", "GET /api/class/fvCtx.json?order-by=fvCtx.dn|asc" + PAGE);
        PROPOSAL.put("a2", "GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn|asc" + PAGE);
        PROPOSAL.put("a3", "GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet"
                + "&order-by=fvAEPg.dn|asc" + PAGE);
        PROPOSAL.put("a4", "GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn|asc"
                + PAGE);
        PROPOSAL.put("a5", "GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons"
                + "&order-by=l3extInstP.dn|asc" + PAGE);
        PROPOSAL.put("a6", "GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp"
                + "&order-by=l3extRsPathL3OutAtt.dn|asc" + PAGE);
        PROPOSAL.put("a7", "GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn|asc"
                + PAGE);
        PROPOSAL.put("a8", "GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,"
                + "vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn|asc" + PAGE);
        PROPOSAL.put("a9", "GET /api/class/vzEntry.json?order-by=vzEntry.dn|asc" + PAGE);
        PROPOSAL.put("a10", "GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons"
                + "&order-by=vzAny.dn|asc" + PAGE);
        PROPOSAL.put("a11", "GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode"
                + "&order-by=vnsAbsGraph.dn|asc" + PAGE);
        PROPOSAL.put("a12", "GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,"
                + "vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn|asc" + PAGE);
        PROPOSAL.put("a13", "GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest"
                + "&order-by=vnsSvcRedirectPol.dn|asc" + PAGE);
        PROPOSAL.put("a14", "GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst"
                + "&order-by=vnsGraphInst.dn|asc" + PAGE);
        PROPOSAL.put("a15", "GET /api/class/fvESg.json?rsp-subtree-include=count");
        PROPOSAL.put("c1", "GET /api/class/fvRsProtBy.json?rsp-subtree-include=count");
        PROPOSAL.put("c2", "GET /api/class/fvRsConsIf.json?rsp-subtree-include=count");
        PROPOSAL.put("c3", "GET /api/class/vzRsAnyToConsIf.json?rsp-subtree-include=count");
        PROPOSAL.put("c4", "GET /api/class/fvRsSecInherited.json?rsp-subtree-include=count");
        PROPOSAL.put("c5", "GET /api/class/fvRsIntraEpg.json?rsp-subtree-include=count");
        PROPOSAL.put("c6", "GET /api/class/vzProvLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c7", "GET /api/class/vzConsLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c8", "GET /api/class/vzProvSubjLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c9", "GET /api/class/vzConsSubjLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c10", "GET /api/class/vzProvCtrctLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c11", "GET /api/class/vzConsCtrctLbl.json?rsp-subtree-include=count");
        PROPOSAL.put("c12", "GET /api/class/vzException.json?rsp-subtree-include=count");
        PROPOSAL.put("c13", "GET /api/class/l2extInstP.json?rsp-subtree-include=count");
    }

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(ApicMeasurementGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static List<GateRow> apicRows() {
        // The regular read's rows (apic_read_*, V443) are pinned by ApicReadTest (job-engine).
        return fixture().stream().filter(row -> row.vendor().equals("cisco_apic") && !row.gateId().startsWith("apic_read_"))
                .toList();
    }

    @Test
    void theFixtureHoldsExactlyTheApprovedLiteralsAsMeasurementOnlyReads() {
        List<GateRow> rows = apicRows();
        assertEquals(31, rows.size(), "exactly the 31 approved rows as measurement rows");
        for (GateRow row : rows) {
            assertTrue(row.gateId().startsWith("apic_measure_"), row.gateId());
            String expected = PROPOSAL.get(row.gateId().substring("apic_measure_".length()));
            assertTrue(expected != null, "a row the proposal does not name: " + row.gateId());
            assertEquals(expected, row.canonicalCommandKey(), row.gateId());
            assertEquals(30, row.timeoutS(), "gate item 4: 30 s per request");
            assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState(), row.gateId());
            assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            assertEquals("cisco_apic_cluster", row.platformRoleScope());
            assertEquals("not_applicable", row.shellContext());
            assertEquals("HTTPS", row.transportKind());
            assertEquals("none", row.retryRule(), "gate item 5: no retry");
            assertFalse(row.violatesWriteMarkerDenylist(), row.gateId());
            assertTrue(row.maxFrequency().contains("UI2_APIC_MEASURE_ALLOWED"), row.gateId());
        }
        assertEquals(PROPOSAL.size(), rows.stream().map(GateRow::gateId).distinct().count());
    }

    @Test
    void onlyTheSessionStartAndEndArePostsAndNoRowReachesANeverIssuedForm() {
        for (GateRow row : apicRows()) {
            String literal = row.canonicalCommandKey();
            if (row.gateId().equals("apic_measure_a0a") || row.gateId().equals("apic_measure_a0b")) {
                assertTrue(literal.startsWith("POST /api/aaaLog"), row.gateId());
                continue;
            }
            assertTrue(literal.startsWith("GET /api/"), row.gateId());
            if (!row.gateId().equals("apic_measure_a0c")) assertTrue(literal.startsWith("GET /api/class/"), row.gateId());
            for (String forbidden : List.of("/api/mo/", "/api/node/", "query-target-filter", "rsp-prop-include", "faults", "health",
                    "stats", "audit-logs", "event-logs", "subscription", "fvCEp", "fvIp", "aaaUser", "pki", " ", "\n", "%")) {
                assertFalse(literal.substring(literal.indexOf(' ') + 1).contains(forbidden), row.gateId() + " contains " + forbidden);
            }
        }
    }

    @Test
    void theGeneralResolverNeverResolvesAMeasurementOnlyRow() {
        List<GateRow> rows = fixture();
        GateRegistryPort registry = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        for (GateRow row : apicRows()) {
            GateResolution resolution = GateResolver.resolve(row.key(), Optional.of(ActionClass.CLASS_0_READ), registry);
            GateResolution.Unknown unknown = assertInstanceOf(GateResolution.Unknown.class, resolution, row.gateId());
            assertTrue(unknown.reason().contains("MEASUREMENT_ONLY"), unknown.reason());
            assertFalse(resolution.executionEligible(), row.gateId());
        }
    }

    @Test
    void theMigrationsInsertTheSameRows() throws Exception {
        List<GateRow> counts = apicRows().stream().filter(row -> row.gateId().startsWith("apic_measure_c")).toList();
        assertEquals(13, counts.size());
        assertMigration("__apic_command_measurement.sql", apicRows().stream().filter(row -> !counts.contains(row)).toList());
        assertMigration("__apic_count_measurement.sql", counts);
    }

    private static void assertMigration(String suffix, List<GateRow> expected) throws Exception {
        Path migrations = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        String sql;
        try (Stream<Path> files = Files.list(migrations)) {
            Path file = files.filter(p -> p.getFileName().toString().endsWith(suffix)).findFirst().orElseThrow();
            sql = Files.readString(file);
        }
        for (GateRow row : expected) {
            String tuple = "('" + row.gateId() + "', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',\n     '"
                    + row.canonicalCommandKey() + "', 'read', 'MEASUREMENT_ONLY', " + row.timeoutS() + ", 'none',\n     '"
                    + row.maxFrequency().replace("'", "''") + "',\n     '" + row.sessionReuseRule().replace("'", "''") + "',\n     '"
                    + row.unsupportedBehaviorRef().replace("'", "''") + "',\n     '" + row.secretOutputRisk().replace("'", "''") + "',\n";
            assertTrue(sql.contains(tuple), "migration row equals the fixture row: " + row.gateId());
            assertTrue(sql.contains("'" + row.sourceDocumentPointer() + "')"), row.gateId());
        }
        assertEquals(expected.size(), sql.split("'MEASUREMENT_ONLY', ", -1).length - 1, suffix + ": rows inserted");
        assertTrue(sql.contains("ON CONFLICT (gate_id) DO NOTHING"), "repeatable");
    }
}
