package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.NOW;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.apache.poi.ss.usermodel.CellType;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/** The Excel export of one policy: the rules sheet (the CSV's cells plus "Rule UID", "Rule created" and "Last changed") and the networks behind the firewalls. */
class PolicyRulesXlsxTest {
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(),
            new TopologyNamePseudonymizer(new byte[32]), null, new SubnetPreservingIpMasker(new byte[32]));

    PolicySnapshot snapshot() {
        var base = new PolicyRulesCsvTest().checkPoint();
        var metadata = new PolicySnapshot.Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY PLANT/ALPHA", NOW, "a1",
                List.of(new PolicySnapshot.Target("d1", "FW-TANGO-04", null, "in sync"),
                        new PolicySnapshot.Target("d2", "FW-TANGO-05", null, "in sync")));
        return new PolicySnapshot(metadata, base.sections(), base.objects());
    }

    static InventoryInterface face(String id, String name, String... addresses) {
        List<InventoryAddress> list = new ArrayList<>();
        for (String address : addresses)
            list.add(new InventoryAddress(id + list.size(), address, InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER));
        return new InventoryInterface(id, name, Optional.empty(), InventoryInterface.KIND_PHYSICAL, "up", list);
    }

    static InventoryRoute route(String id, String destination, String nextHop, String protocol) {
        return new InventoryRoute(id, destination, Optional.ofNullable(nextHop), Optional.of("eth1"), protocol, Optional.empty());
    }

    static PolicyRulesXlsx.Evidence evidence() {
        var context = new InventoryContext(InventoryContext.PHYSICAL,
                List.of(face("i1", "eth1", "192.0.2.1/24"), face("i2", "eth1", "192.0.2.2/24")),
                List.of(route("r1", "203.0.113.0/24", "192.0.2.254", InventoryRoute.PROTOCOL_STATIC),
                        route("r2", "198.51.100.0/24", "192.0.2.253", InventoryRoute.PROTOCOL_STATIC),
                        route("r3", "0.0.0.0/0", "192.0.2.254", InventoryRoute.PROTOCOL_STATIC),
                        route("r4", "192.0.2.0/24", null, InventoryRoute.PROTOCOL_CONNECTED)));
        var run = new InventoryRun("run1", "d1", "job1", Instant.parse(NOW), 1, List.of(context));
        return new PolicyRulesXlsx.Evidence(ids -> ids.contains("d1") ? List.of(run) : List.of(), List::of);
    }

    static List<String> row(Sheet sheet, int number, int width) {
        Row row = sheet.getRow(number);
        List<String> out = new ArrayList<>();
        for (int c = 0; c < width; c++) {
            var cell = row.getCell(c);
            out.add(cell == null ? "" : cell.getCellType() == CellType.NUMERIC ? String.valueOf((long) cell.getNumericCellValue())
                    : cell.getStringCellValue());
        }
        return out;
    }

    @Test void theWorkbookHoldsTheRulesWithTheirUidAndTheNetworksBehindTheFirewalls() throws IOException {
        var snapshot = snapshot();
        var table = query.rulesTable(snapshot, "", "", 90, "", "", null, "", false);
        var file = PolicyRulesXlsx.workbook(table, PolicyRulesXlsx.networks(snapshot.metadata(), evidence()),
                RuleReferenceDates.of(snapshot, () -> RuleReferenceDates.History.NONE));
        try (var workbook = new XSSFWorkbook(new ByteArrayInputStream(file.body()))) {
            assertEquals(2, workbook.getNumberOfSheets());
            Sheet rules = workbook.getSheet(PolicyRulesXlsx.RULES_SHEET);
            int width = rules.getRow(0).getLastCellNum();
            var header = row(rules, 0, width);
            int name = header.indexOf("Rule name"), hits = header.indexOf("Hit count");
            assertEquals("Rule UID", header.get(name + 1));
            assertEquals(List.of("Rule UID", "Rule created", "Last changed"), header.subList(name + 1, name + 4));
            assertEquals(table.header().split(",").length + 3, width);
            assertEquals(4, rules.getLastRowNum());
            assertEquals("uid-r1-0000", row(rules, 1, width).get(name + 1));
            assertEquals(CellType.NUMERIC, rules.getRow(1).getCell(hits).getCellType());
            assertEquals(12d, rules.getRow(1).getCell(hits).getNumericCellValue());
            assertEquals(CellType.STRING, rules.getRow(1).getCell(name).getCellType());
            assertEquals("'=SUM(1+1)", rules.getRow(1).getCell(name).getStringCellValue());

            Sheet behind = workbook.getSheet(PolicyRulesXlsx.NETWORKS_SHEET);
            assertEquals(PolicyRulesXlsx.NETWORK_COLUMNS, row(behind, 0, 7));
            List<List<String>> rows = new ArrayList<>();
            for (int i = 1; i <= behind.getLastRowNum(); i++) rows.add(row(behind, i, 7));
            assertEquals(List.of(
                    List.of("FW-TANGO-04", "physical", "Connected route", "192.0.2.0/24", "eth1", "", NOW_INSTANT),
                    List.of("FW-TANGO-04", "physical", "Interface network", "192.0.2.0/24", "eth1", "", NOW_INSTANT),
                    List.of("FW-TANGO-04", "physical", "Static route", "198.51.100.0/24", "eth1", "192.0.2.253", NOW_INSTANT),
                    List.of("FW-TANGO-04", "physical", "Static route", "203.0.113.0/24", "eth1", "192.0.2.254", NOW_INSTANT),
                    List.of("FW-TANGO-05", "", "No inventory collected", "", "", "", "")), rows);
        }
    }

    static final String NOW_INSTANT = Instant.parse(NOW).toString();

    static final Instant CREATED = Instant.parse("2026-03-01T10:00:00Z");
    static final Instant CHANGED = Instant.parse("2026-05-02T12:30:00Z");

    static RuleReferenceDates.Dates dates(Instant created, boolean orEarlier, Instant changed, boolean addition, boolean unreadable) {
        return new RuleReferenceDates.Dates(created, orEarlier, changed, addition, unreadable);
    }

    static List<String> cells(RuleReferenceDates.Dates dates) {
        return List.of(PolicyRulesXlsx.created(dates), PolicyRulesXlsx.lastChanged(dates));
    }

    @Test void theDateCellsSayOnlyWhatIsKnown() {
        assertEquals(List.of("2026-03-01T10:00:00Z", ""), cells(dates(CREATED, false, null, false, false)));
        assertEquals(List.of("2026-03-01T10:00:00Z or earlier", ""), cells(dates(CREATED, true, null, false, false)));
        assertEquals(List.of("2026-03-01T10:00:00Z", "2026-05-02T12:30:00Z"), cells(dates(CREATED, false, CHANGED, false, false)));
        assertEquals(List.of("2026-03-01T10:00:00Z", ""), cells(dates(CREATED, false, CREATED.plusSeconds(30), false, false)),
                "a modification in the creation minute is the creation");
        assertEquals(List.of("2026-05-02T12:30:00Z (first seen by a collection)", ""), cells(dates(null, false, CHANGED, true, false)));
        assertEquals(List.of("UNKNOWN", "2026-05-02T12:30:00Z"), cells(dates(null, false, CHANGED, false, false)));
        assertEquals(List.of("2026-03-01T10:00:00Z", "UNKNOWN"), cells(dates(CREATED, false, null, false, true)));
        assertEquals(List.of("UNKNOWN", "UNKNOWN"), cells(dates(null, false, null, false, false)));
        assertEquals(List.of("UNKNOWN", "UNKNOWN"), cells(null));
    }

    @Test void theSheetHoldsEachRulesDatesByItsIdAndTheCsvKeepsItsColumns() throws IOException {
        var snapshot = snapshot();
        var table = query.rulesTable(snapshot, "", "", 90, "", "", null, "", false);
        var byId = java.util.Map.of("r1", dates(CREATED, false, null, false, false), "r2", dates(CREATED, true, null, false, false),
                "r3", dates(CREATED, false, CHANGED, false, false));
        var file = PolicyRulesXlsx.workbook(table, List.of(), byId);
        try (var workbook = new XSSFWorkbook(new ByteArrayInputStream(file.body()))) {
            Sheet rules = workbook.getSheet(PolicyRulesXlsx.RULES_SHEET);
            int width = rules.getRow(0).getLastCellNum();
            int created = row(rules, 0, width).indexOf("Rule created");
            assertEquals(List.of("2026-03-01T10:00:00Z", ""), row(rules, 1, width).subList(created, created + 2));
            assertEquals(List.of("2026-03-01T10:00:00Z or earlier", ""), row(rules, 2, width).subList(created, created + 2));
            assertEquals(List.of("2026-03-01T10:00:00Z", "2026-05-02T12:30:00Z"), row(rules, 3, width).subList(created, created + 2));
            assertEquals(List.of("UNKNOWN", "UNKNOWN"), row(rules, 4, width).subList(created, created + 2));
        }
        var csv = PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(query.rulesCsv(snapshot, "", false, "", 90, "", "")));
        assertEquals(PolicyRulesCsvTest.FILE_HEADER, csv.get(0));
    }

    @Test void theRouteWritesTheDatesOfTheSnapshot() throws IOException {
        var counts = new PolicySnapshot.HitCounts(1L, null, null, "mds", NOW, null, List.of(), null, List.of(), CREATED.toString());
        var rule = PolicyRulesCsvTest.rule("r9", 1, "Rule PLANT nine", true, PolicyRulesCsvTest.cell("any"), "Accept", "", counts,
                java.util.Map.of("last-modified", List.of(CHANGED.toString())));
        var base = snapshot();
        var dated = new PolicySnapshot(base.metadata(),
                List.of(new PolicySnapshot.Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(rule))), base.objects());
        var spied = spy(query);
        doReturn(Optional.of(dated)).when(spied).find("p1");
        var controller = new PolicyController(spied);
        controller.setNetworkEvidence(evidence());
        var response = controller.rulesXlsx("p1", "", "", 90, "", "", "", false, new MockHttpServletRequest());
        try (var workbook = new XSSFWorkbook(new ByteArrayInputStream((byte[]) response.getBody()))) {
            Sheet rules = workbook.getSheet(PolicyRulesXlsx.RULES_SHEET);
            int width = rules.getRow(0).getLastCellNum();
            int created = row(rules, 0, width).indexOf("Rule created");
            assertEquals(List.of("2026-03-01T10:00:00Z", "2026-05-02T12:30:00Z"), row(rules, 1, width).subList(created, created + 2));
        }
    }

    @Test void theFileNameKeepsSafeCharactersOnly() {
        assertEquals("POLICY_PLANT_ALPHA-rules.xlsx", PolicyRulesXlsx.fileName("POLICY PLANT/ALPHA"));
        assertEquals("policy-rules.xlsx", PolicyRulesXlsx.fileName("\"//\""));
    }

    PolicyController controller() {
        var spied = spy(query);
        doReturn(Optional.of(snapshot())).when(spied).find("p1");
        doReturn(Optional.empty()).when(spied).find("nope");
        var controller = new PolicyController(spied);
        controller.setNetworkEvidence(evidence());
        return controller;
    }

    @Test void theRouteAnswersTheFileAndRefusesTheMaskedPersona() {
        var controller = controller();
        var response = controller.rulesXlsx("p1", "", "", 90, "", "", "", false, new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("attachment; filename=\"POLICY_PLANT_ALPHA-rules.xlsx\"", response.getHeaders().getFirst("Content-Disposition"));
        assertEquals("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", response.getHeaders().getContentType().toString());
        assertTrue(response.getHeaders().getCacheControl().contains("no-store"));
        assertTrue(((byte[]) response.getBody()).length > 0);

        var masked = new MockHttpServletRequest();
        masked.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        var refused = controller.rulesXlsx("p1", "", "", 90, "", "", "", false, masked);
        assertEquals(403, refused.getStatusCode().value());
        assertEquals(java.util.Map.of("error", "READ_ONLY_PERSONA"), refused.getBody());

        assertEquals(404, controller.rulesXlsx("nope", "", "", 90, "", "", "", false, new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesXlsx("p1", "", "bogus", 90, "", "", "", false, new MockHttpServletRequest()).getStatusCode().value());
    }
}
