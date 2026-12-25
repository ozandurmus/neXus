package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Kind;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Settings;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/** The closed APIC measurement set: literal gate, per-row setting, approved order, wire form and the MEASUREMENT_ONLY-only resolver. */
class ApicCommandMeasurementTest {

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(ApicCommandMeasurementTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static GateRegistryPort registry(List<GateRow> rows) {
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static Settings all() {
        return new Settings("A0a,A0c,A0b,A1,A2,A3,A4,A5,A6,A7,A8,A9,A10,A11,A12,A13,A14,A15,C1,C2,C3,C4,C5,C6,C7,C8,C9,C10,C11,C12,C13");
    }

    private static GateRow copy(GateRow row, String gateId, ActionClass actionClass, SignOffState state, int timeout) {
        return new GateRow(gateId, row.vendor(), row.platformRoleScope(), row.shellContext(), row.transportKind(),
                row.canonicalCommandKey(), actionClass, state, timeout, row.retryRule(), row.maxFrequency(), row.sessionReuseRule(),
                row.unsupportedBehaviorRef(), row.secretOutputRisk(), row.safeTelemetryFields(), row.sourceDocumentPointer());
    }

    @Test
    void theLiteralsAreTheProposalsExactRequestLines() {
        // ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md section 2, copied by hand.
        assertEquals("POST /api/aaaLogin.json", Row.A0A.literal());
        assertEquals("GET /api/aaaRefresh.json", Row.A0C.literal());
        assertEquals("POST /api/aaaLogout.json", Row.A0B.literal());
        assertEquals("GET /api/class/fvCtx.json?order-by=fvCtx.dn|asc&page=<N>&page-size=500", Row.A1.literal());
        assertEquals("GET /api/class/vzEntry.json?order-by=vzEntry.dn|asc&page=<N>&page-size=500", Row.A9.literal());
        assertEquals("GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,vzInTerm,"
                + "vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn|asc&page=<N>&page-size=500",
                Row.A8.literal());
        assertEquals("GET /api/class/fvESg.json?rsp-subtree-include=count", Row.A15.literal());
        assertEquals("{\"aaaUser\":{\"attributes\":{\"name\":\"<USER>\",\"" + "pwd\":\"<SECRET>\"}}}",
                ApicCommandMeasurement.LOGIN_BODY_TEMPLATE);
        assertEquals("{\"aaaUser\":{\"attributes\":{\"name\":\"<USER>\"}}}", ApicCommandMeasurement.LOGOUT_BODY_TEMPLATE);
        assertEquals("APIC-cookie", ApicCommandMeasurement.SESSION_COOKIE);
        for (Row row : Row.values()) {
            assertEquals(30, row.timeoutS(), row.name());
            boolean post = row == Row.A0A || row == Row.A0B;
            assertEquals(post ? "POST" : "GET", row.method(), "only A0a and A0b are POSTs; no PUT or DELETE");
            for (String never : List.of("query-target-filter", "rsp-prop-include", "/api/mo/", "faults", "health", "stats"))
                assertFalse(row.literal().contains(never), row.name() + " " + never);
            assertEquals(row.kind() == Kind.READ, row.paged(), "A1..A14 are paged, A15 and the session rows are not");
            assertEquals(row.session(), row.mainClass() == null);
        }
    }

    @Test
    void theRequestTargetIsTheLiteralWithThePageNumberAndOnlyPipeAndCommaEncoded() {
        assertEquals("/api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet%2CfvRsCtx&order-by=fvBD.dn%7Casc"
                + "&page=3&page-size=500", Row.A2.requestTarget(3));
        assertEquals("/api/class/fvESg.json?rsp-subtree-include=count", Row.A15.requestTarget(0));
        assertEquals("/api/aaaLogin.json", Row.A0A.requestTarget(0));
        for (Row row : Row.values()) {
            for (int page : new int[] {0, 1, 199}) {
                String target = row.requestTarget(page);
                assertFalse(target.contains("|") || target.contains(",") || target.contains("<") || target.contains(" "), target);
                String decoded = URLDecoder.decode(target, StandardCharsets.UTF_8);
                assertEquals(row.pathAndQuery().replace(ApicCommandMeasurement.PAGE_PLACEHOLDER, Integer.toString(page)), decoded,
                        "nothing but the page number and the two encodings differs from the literal");
            }
        }
        assertThrows(IllegalArgumentException.class, () -> Row.A1.requestTarget(200), "at most 200 pages");
        assertThrows(IllegalArgumentException.class, () -> Row.A1.requestTarget(-1));
    }

    /** The 14 count literals of the ACI contracts amendment section 7 B, byte for byte, in the order of the document. */
    @Test
    void theFourteenCountLiteralsAreThoseOfTheDocument() {
        List<String> document = List.of(
                "GET /api/class/fvRsProtBy.json?rsp-subtree-include=count",
                "GET /api/class/fvRsConsIf.json?rsp-subtree-include=count",
                "GET /api/class/vzRsAnyToConsIf.json?rsp-subtree-include=count",
                "GET /api/class/fvRsSecInherited.json?rsp-subtree-include=count",
                "GET /api/class/fvRsIntraEpg.json?rsp-subtree-include=count",
                "GET /api/class/vzProvLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzConsLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzProvSubjLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzConsSubjLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzProvCtrctLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzConsCtrctLbl.json?rsp-subtree-include=count",
                "GET /api/class/vzException.json?rsp-subtree-include=count",
                "GET /api/class/fvESg.json?rsp-subtree-include=count",
                "GET /api/class/l2extInstP.json?rsp-subtree-include=count");
        List<Row> rows = List.of(Row.C1, Row.C2, Row.C3, Row.C4, Row.C5, Row.C6, Row.C7, Row.C8, Row.C9, Row.C10, Row.C11,
                Row.C12, Row.A15, Row.C13);
        assertEquals(document, rows.stream().map(Row::literal).toList());
        for (Row row : rows) {
            assertEquals(Kind.COUNT, row.kind(), row.name());
            assertFalse(row.paged(), row.name());
            assertEquals(row.pathAndQuery(), row.requestTarget(0), "nothing to encode: sent as written");
        }
        assertEquals(14, java.util.Arrays.stream(Row.values()).filter(r -> r.kind() == Kind.COUNT).count());
    }

    @Test
    void theClassAllowlistIsTheClassesTheLiteralNames() {
        assertEquals(Set.of("fvBD", "fvSubnet", "fvRsCtx"), Row.A2.literalClasses());
        assertEquals(Set.of("l3extRsPathL3OutAtt", "l3extMember", "l3extIp"), Row.A6.literalClasses());
        assertEquals(Set.of("fvESg"), Row.A15.literalClasses());
        assertEquals(Set.of(), Row.A0A.literalClasses());
        for (Row row : Row.values()) {
            if (row.mainClass() == null) continue;
            assertTrue(row.literal().startsWith("GET /api/class/" + row.mainClass() + ".json?"), row.name());
            for (String sub : row.subtreeClasses()) assertTrue(row.literal().contains(sub), row.name() + " " + sub);
        }
    }

    @Test
    void everyRowResolvesAgainstItsOwnFixtureRow() {
        GateRegistryPort gates = registry(fixture());
        for (Row row : Row.values()) {
            var gate = ApicCommandMeasurement.gate(row, gates);
            assertTrue(gate.isPresent(), row.name());
            assertEquals(row.gateId(), gate.get().gateId());
            assertEquals(row.timeoutS(), gate.get().timeoutS());
            assertEquals(ActionClass.CLASS_0_READ, gate.get().actionClass());
            assertEquals(Optional.of(row), ApicCommandMeasurement.rowForLiteral(row.literal()));
            assertTrue(ApicCommandMeasurement.issuable(row.literal(), all(), gates).isPresent(), row.name());
        }
    }

    @Test
    void theGateRefusesEveryLiteralThatIsNotAnApprovedOne() {
        GateRegistryPort gates = registry(fixture());
        List<String> refused = new ArrayList<>(List.of(
                "GET /api/class/fvCtx.json", "GET /api/class/fvCtx.json?order-by=fvCtx.dn|asc&page=0&page-size=500",
                "GET /api/class/fvCtx.json?order-by=fvCtx.dn%7Casc&page=<N>&page-size=500",
                "get /api/class/fvCtx.json?order-by=fvCtx.dn|asc&page=<N>&page-size=500",
                " GET /api/class/fvESg.json?rsp-subtree-include=count", "GET /api/class/fvESg.json?rsp-subtree-include=count ",
                "GET /api/class/fvESg.json?rsp-subtree-include=count\n", "GET /api/class/fvESg.json",
                "GET /api/class/fvCEp.json", "GET /api/class/fvTenant.json", "GET /api/class/topSystem.json",
                "GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&rsp-prop-include=config-only"
                        + "&order-by=fvBD.dn|asc&page=<N>&page-size=500",
                "GET /api/class/fvBD.json?query-target-filter=eq(fvBD.unicastRoute,\"yes\")",
                "POST /api/mo/uni.json", "DELETE /api/mo/uni/tn-x.json", "POST /api/aaaRefresh.json", "GET /api/aaaLogin.json",
                "POST /api/aaaLogin.json ", "GET /api/class/aaaUser.json", "/api/aaaLogin.json", ""));
        refused.add(null);
        for (String literal : refused) {
            assertTrue(ApicCommandMeasurement.rowForLiteral(literal).isEmpty(), String.valueOf(literal));
            assertTrue(ApicCommandMeasurement.issuable(literal, all(), gates).isEmpty(), String.valueOf(literal));
        }
    }

    @Test
    void aRowNotNamedByTheSettingIsNotIssuable() {
        GateRegistryPort gates = registry(fixture());
        Settings settings = new Settings("A0a,A15");
        assertTrue(ApicCommandMeasurement.issuable(Row.A0A.literal(), settings, gates).isPresent());
        assertTrue(ApicCommandMeasurement.issuable(Row.A15.literal(), settings, gates).isPresent());
        for (Row row : Row.values()) {
            if (row == Row.A0A || row == Row.A15) continue;
            assertTrue(ApicCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty(), row.name());
        }
        for (Row row : Row.values()) {
            assertTrue(ApicCommandMeasurement.issuable(row.literal(), new Settings(""), gates).isEmpty());
            assertTrue(ApicCommandMeasurement.issuable(row.literal(), new Settings(null), gates).isEmpty());
            assertTrue(ApicCommandMeasurement.issuable(row.literal(), null, gates).isEmpty());
        }
    }

    @Test
    void theSettingIsOffByDefaultAndRunsTheEnabledRowsInTheApprovedOrder() {
        assertEquals(List.of(), new Settings(null).allowedRows());
        assertEquals(List.of(), new Settings("  ").allowedRows());
        assertEquals(List.of(), Settings.from(name -> null).allowedRows(), "unset in the environment: nothing runs");
        assertEquals(List.of(Row.A0A), new Settings("A0a").allowedRows(), "A0a alone: the session start, no read");
        assertEquals(List.of(Row.A0A, Row.A15, Row.A1, Row.A0B), new Settings("A0b,A1, A15,A0a").allowedRows(),
                "the approved order, not the setting's");
        assertEquals(List.of(Row.A0A, Row.A9, Row.A10, Row.A8), new Settings("A0a,A8,A10,A9,A8").allowedRows());
        assertEquals(List.of(Row.A0A, Row.A2), Settings.from(Map.of("UI2_APIC_MEASURE_ALLOWED", "A0a,A2")::get).allowedRows());
        Settings refresh = new Settings("A0a,A0c,A1");
        assertEquals(List.of(Row.A0A, Row.A1), refresh.allowedRows(), "A0c is interleaved, not in the sequence");
        assertTrue(refresh.refreshEnabled());
        assertTrue(refresh.enables(Row.A0C));
        assertFalse(new Settings("A0a,A1").refreshEnabled(), "AQ-3 option b unless the setting names A0c");
        assertEquals(List.of(Row.A0A, Row.A15, Row.C1, Row.C2, Row.C3, Row.C4, Row.C5, Row.C6, Row.C7, Row.C8, Row.C9, Row.C10,
                Row.C11, Row.C12, Row.C13, Row.A0B),
                new Settings("A0b,C13,C12,C11,C10,C9,C8,C7,C6,C5,C4,C3,C2,C1,A15,A0a").allowedRows(),
                "the one approved measurement run: A0a, A15, C1..C13, A0b");
        for (String invalid : List.of("C0", "C14", "c1", "C1", "A16", "A0", "A0d", "a0a", "A0A", "a1", "A0a,foo", "A01", "ALL", "A0a;A1", "*",
                "A1", "A15,A1", "A0b", "A0c", "A0b,A0c")) {
            Settings settings = new Settings(invalid);
            assertEquals(List.of(), settings.allowedRows(), invalid);
            assertTrue(settings.allowedSettingInvalid(), invalid + ": unknown token, or a row without the A0a session");
            assertFalse(settings.refreshEnabled(), invalid);
            for (Row row : Row.values()) assertFalse(settings.enables(row), invalid);
        }
        assertEquals(EnumSet.complementOf(EnumSet.of(Row.A0C)), EnumSet.copyOf(ApicCommandMeasurement.ISSUE_ORDER));
        assertEquals(List.of(Row.A0A, Row.A15, Row.C1, Row.C2, Row.C3, Row.C4, Row.C5, Row.C6, Row.C7, Row.C8, Row.C9, Row.C10,
                Row.C11, Row.C12, Row.C13, Row.A1, Row.A2, Row.A3, Row.A4, Row.A5, Row.A6, Row.A7, Row.A9, Row.A10, Row.A8,
                Row.A11, Row.A12, Row.A13, Row.A14, Row.A0B), ApicCommandMeasurement.ISSUE_ORDER, "issue order");
    }

    @Test
    void onlyAMeasurementOnlyClassZeroRowWithTheExactShapeResolves() {
        GateRow base = fixture().stream().filter(r -> r.gateId().equals(Row.A1.gateId())).findFirst().orElseThrow();
        for (SignOffState state : SignOffState.values()) {
            if (state == SignOffState.MEASUREMENT_ONLY) continue;
            GateRow other = copy(base, base.gateId(), ActionClass.CLASS_0_READ, state, base.timeoutS());
            assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(other))).isEmpty(), state.name());
        }
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(copy(base, base.gateId(), ActionClass.CLASS_1_RECOVERY_WRITE,
                SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "a write class");
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(copy(base, base.gateId(), ActionClass.CLASS_0_READ,
                SignOffState.MEASUREMENT_ONLY, 90)))).isEmpty(), "another timeout");
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(copy(base, "apic_measure_other", ActionClass.CLASS_0_READ,
                SignOffState.MEASUREMENT_ONLY, base.timeoutS())))).isEmpty(), "another gate id");
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(base, base))).isEmpty(), "ambiguous: two rows");
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of())).isEmpty(), "no row");
        assertTrue(ApicCommandMeasurement.gate(Row.A1, null).isEmpty());
        assertTrue(ApicCommandMeasurement.gate(Row.A1, key -> { throw new IllegalStateException("database down"); }).isEmpty());
        assertTrue(ApicCommandMeasurement.gate(Row.A1, registry(List.of(base))).isPresent());
    }

    @Test
    void theRowShapesAndParseScopeFollowTheProposal() {
        assertEquals("apic_measure_a0a", Row.A0A.gateId());
        assertEquals("A0c", Row.A0C.token());
        assertEquals("apic_measure_a15", Row.A15.gateId());
        assertEquals(Kind.COUNT, Row.A15.kind());
        assertEquals(List.of("unspecified", "Redirect", "redirect"), ApicCommandMeasurement.VOCABULARIES.get("vnsAbsNode.routingMode"),
                "routingMode counted with case (M-A2)");
        assertTrue(ApicCommandMeasurement.BITMASKS.get("l3extSubnet.scope").contains("import-security"));
        assertTrue(ApicCommandMeasurement.ADDRESS_PROPERTIES.contains("l3extIp.addr"), "A6 secondary address (T1 A-I1)");
        assertTrue(ApicCommandMeasurement.PRESENCE_PROPERTIES.contains("vnsRedirectDest.mac"), "a MAC is compared only");
        for (String scoped : ApicCommandMeasurement.VOCABULARIES.keySet()) {
            String cls = scoped.substring(0, scoped.indexOf('.'));
            assertTrue(EnumSet.allOf(Row.class).stream().anyMatch(row -> row.literalClasses().contains(cls)), scoped);
        }
    }
}
