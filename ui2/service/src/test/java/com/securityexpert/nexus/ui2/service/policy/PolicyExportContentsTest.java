package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** {@code rules.csv?contents=true} and {@code export.zip}: what the objects of a rule contain. Synthetic names only. */
class PolicyExportContentsTest {
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(),
        new TopologyNamePseudonymizer(new byte[32]), null, new SubnetPreservingIpMasker(new byte[32]));

    static PolicyObject group(String id, String name, String... members) {
        return new PolicyObject(id, name, "group", List.of(members), List.of(), "RESOLVED");
    }

    static Map<String, PolicyObject> fixture() {
        Map<String, PolicyObject> objects = new HashMap<>();
        for (var o : List.of(
                object("host-a", "HOST-PLANT-ALPHA", "address", "ipv4-address: 192.0.2.8"),
                object("net", "NET-PLANT-BRAVO", "address", "subnet4: 198.51.100.0", "mask-length4: 24"),
                object("range", "RANGE-PLANT", "address", "ipv4-address-first: 192.0.2.10", "ipv4-address-last: 192.0.2.20"),
                object("fqdn", "FQDN-PLANT", "address", "fqdn: host.example.test"),
                group("grp", "GRP-PLANT-ONE", "host-a", "sub"), group("sub", "GRP-PLANT-SUB", "net", "grp", "empty"), group("empty", "GRP-PLANT-EMPTY"),
                new PolicyObject("role", "ROLE-PLANT", "access-role", List.of(), List.of("networks: net"), "DYNAMIC"),
                new PolicyObject("dyn", "DYN-PLANT", "dynamic-object", List.of(), List.of(), "DYNAMIC"),
                new PolicyObject("unres", "UNRES-PLANT", "unresolved", List.of(), List.of(), "UNRESOLVED"),
                object("tcp", "SVC-PLANT-TCP", "service", "protocol: tcp", "port: 443"),
                object("ping", "SVC-PLANT-PING", "service", "protocol: icmp", "icmp-type: 8", "icmp-code: 0"),
                object("web", "SVC-PLANT-WEB", "service", "protocol/tcp/port: 80,8080", "protocol/tcp/source-port: 1024-65535"),
                object("formula", "=PLANT-HYPERLINK", "address", "192.0.2.30")))
            objects.put(o.id(), o);
        return objects;
    }

    static PolicySnapshot snapshot(String id, Map<String, PolicyObject> objects, Cell source, Cell destination, Cell service) {
        var rule = new Rule("r1", "uid-r1-0000", 1, "Rule PLANT", true, source, destination, service, cell(), "Drop", "Log", "", Map.of(), null);
        var metadata = new Metadata(id, "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-" + id, NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT", "CP access layer", null, List.of(rule))), objects);
    }

    static PolicySnapshot nested() {
        return snapshot("p1", fixture(), cell("grp", "role", "dyn", "unres"), new Cell(List.of("range", "fqdn"), true), cell("tcp", "ping", "web"));
    }

    String csv(PolicySnapshot snapshot, boolean masked, boolean contents) {
        return text(query.rulesCsv(snapshot, "", masked, "", 90, "", "", null, "", contents));
    }

    static List<String> contentCells(String csv) {
        var row = cells(lines(csv).get(1));
        return row.subList(row.size() - 3, row.size());
    }

    @Test void theContentsColumnsExpandGroupsAndSayWhatCannotBeRead() {
        String csv = csv(nested(), false, true);
        assertEquals(FILE_HEADER + PolicyRuleContents.HEADER, lines(csv).get(0));
        var contents = contentCells(csv);
        assertEquals("GRP-PLANT-ONE: HOST-PLANT-ALPHA = 192.0.2.8; NET-PLANT-BRAVO = 198.51.100.0/24; GRP-PLANT-ONE = group contains itself; "
            + "GRP-PLANT-EMPTY = empty group | ROLE-PLANT = user role, networks: NET-PLANT-BRAVO = 198.51.100.0/24 | DYN-PLANT = dynamic"
            + " | UNRES-PLANT = unresolved", contents.get(0));
        assertEquals("NOT (RANGE-PLANT = 192.0.2.10-192.0.2.20 | FQDN-PLANT = fqdn host.example.test)", contents.get(1));
        assertEquals("SVC-PLANT-TCP = tcp/443 | SVC-PLANT-PING = icmp type 8 code 0 | SVC-PLANT-WEB = tcp/80,8080 (source port 1024-65535)",
            contents.get(2));
    }

    @Test void theDefaultFileIsUnchangedAndTheContentsFileOnlyAppends() {
        var snapshot = nested();
        String plain = text(query.rulesCsv(snapshot, "", false, "", 90, "", ""));
        assertEquals(plain, csv(snapshot, false, false));
        var with = lines(csv(snapshot, false, true));
        var without = lines(plain);
        for (int i = 0; i < without.size(); i++) assertTrue(with.get(i).startsWith(without.get(i) + ","), with.get(i));
    }

    @Test void aMaskedCallerGetsMaskedContents() {
        String masked = csv(nested(), true, true);
        for (String plant : List.of("PLANT", "192.0.2.8", "192.0.2.10", "198.51.100", "host.example.test"))
            assertFalse(masked.contains(plant), "masked file holds " + plant);
        var contents = contentCells(masked);
        assertTrue(contents.get(0).contains("/24") && contents.get(0).contains("user role, networks: "), contents.get(0));
        assertTrue(contents.get(1).startsWith("NOT (") && contents.get(1).contains("fqdn " + PolicyRuleContents.MASKED), contents.get(1));
        assertTrue(contents.get(2).contains("tcp/443"), contents.get(2));
    }

    static PolicySnapshot huge() {
        Map<String, PolicyObject> objects = fixture();
        List<String> members = new ArrayList<>();
        for (int i = 0; i < 2000; i++) {
            objects.put("h" + i, object("h" + i, "HOST-PLANT-NUMBER-" + i, "address", "ipv4-address: 192.0.2.1"));
            members.add("h" + i);
        }
        objects.put("big", new PolicyObject("big", "GRP-PLANT-BIG", "group", members, List.of(), "RESOLVED"));
        return snapshot("p2", objects, new Cell(List.of("big"), true), cell("formula"), cell("tcp"));
    }

    @Test void aCellOverTheSpreadsheetLimitSaysHowManyMembersItLeftOutAndTheFormulaGuardHolds() {
        var answer = query.rulesCsv(huge(), "", false, "", 90, "", "", null, "", true);
        assertTrue(answer.cellsCut());
        var contents = contentCells(text(answer));
        String source = contents.get(0);
        assertTrue(source.length() <= 32_767, String.valueOf(source.length()));
        assertTrue(source.startsWith("NOT (GRP-PLANT-BIG: HOST-PLANT-NUMBER-0 = 192.0.2.1; "));
        var left = java.util.regex.Pattern.compile("= 192\\.0\\.2\\.1 \\(\\+([0-9]+) members left out\\)\\)$").matcher(source);
        assertTrue(left.find(), source.substring(source.length() - 80));
        assertEquals(2000, source.split("HOST-PLANT-NUMBER-", -1).length - 1 + Integer.parseInt(left.group(1)));
        assertEquals("'=PLANT-HYPERLINK = 192.0.2.30", contents.get(1));
        assertFalse(query.rulesCsv(nested(), "", false, "", 90, "", "", null, "", true).cellsCut());
    }

    PolicyController controller(PolicySnapshot... snapshots) {
        var spied = spy(query);
        var catalog = new ArrayList<Metadata>();
        for (var snapshot : snapshots) {
            catalog.add(snapshot.metadata());
            doReturn(Optional.of(snapshot)).when(spied).parsedForExport(snapshot.metadata().id());
        }
        catalog.add(new Metadata("broken", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-BROKEN", NOW, "a1", List.of()));
        doThrow(new IllegalStateException("Stored policy is invalid")).when(spied).parsedForExport("broken");
        doReturn(catalog).when(spied).catalog();
        return new PolicyController(spied);
    }

    static Map<String, String> unzip(MockHttpServletResponse response) throws IOException {
        Map<String, String> entries = new LinkedHashMap<>();
        try (var zip = new ZipInputStream(new ByteArrayInputStream(response.getContentAsByteArray()), StandardCharsets.UTF_8)) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry())
                entries.put(entry.getName(), new String(zip.readAllBytes(), StandardCharsets.UTF_8));
        }
        return entries;
    }

    @Test void theZipHoldsOneFilePerPolicyAndNamesTheOneThatFailedInTheIndex() throws Exception {
        var controller = controller(nested(), huge());
        var response = new MockHttpServletResponse();
        assertNull(controller.exportZip(true, new MockHttpServletRequest(), response));
        assertEquals(200, response.getStatus());
        assertEquals("application/zip", response.getContentType());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var entries = unzip(response);
        assertEquals(List.of("001_MGR-PLANT-01_DOM-PLANT-01_POLICY-PLANT-p1.csv", "002_MGR-PLANT-01_DOM-PLANT-01_POLICY-PLANT-p2.csv", "index.csv"),
            List.copyOf(entries.keySet()));
        assertEquals(csv(nested(), false, true), entries.get("001_MGR-PLANT-01_DOM-PLANT-01_POLICY-PLANT-p1.csv"), "the same renderer");
        var index = lines(entries.get("index.csv"));
        assertEquals(4, index.size());
        assertEquals(PolicyExportZip.INDEX_HEADER.strip(), index.get(0));
        var first = cells(index.get(1));
        assertEquals(List.of("MGR-PLANT-01", "DOM-PLANT-01", "POLICY-PLANT-p1", "1", "0", "1", NOW), first.subList(0, 7));
        assertTrue(cells(index.get(2)).get(8).contains("left members out"));
        var broken = cells(index.get(3));
        assertEquals("POLICY-PLANT-BROKEN", broken.get(2));
        assertEquals("UNKNOWN", broken.get(3));
        assertEquals("", broken.get(7));
        assertTrue(broken.get(8).startsWith("Not rendered: "), broken.get(8));
    }

    @Test void aMaskedCallerGetsMaskedFilesNamesAndIndex() throws Exception {
        var response = new MockHttpServletResponse();
        controller(nested()).exportZip(true, masked(), response);
        var entries = unzip(response);
        assertEquals(2, entries.size());
        entries.forEach((name, body) -> {
            assertFalse(name.contains("PLANT"), name);
            assertFalse(body.contains("PLANT"), name);
        });
    }
}
