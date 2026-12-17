package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import org.junit.jupiter.api.Test;

/** The masked projection of the slice 3 {@code hypotheses} key (contract sections 8 and 12): registered field by field. */
class PolicyChangeInvestigationPrivacyTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static Map<String, Object> item() {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("kind", "SPLIT"); item.put("confidence", "HIGH");
        item.put("policyId", "policy-a-id"); item.put("batchObservedAt", "2026-06-01T11:00:00Z");
        item.put("fromRevisionIds", List.of("1")); item.put("toRevisionIds", List.of("2", "3"));
        item.put("cells", List.of(Map.of("cell", "service", "state", "EXACT"), Map.of("cell", "source", "state", "REFS_DROPPED")));
        item.put("competingHypotheses", 2L); item.put("nameDerivedIdentity", true); item.put("reason", null);
        return item;
    }

    private static Map<String, Object> hypotheses(Map<String, Object> item) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("status", "EVALUATED"); h.put("label", PolicyChangeInvestigationHypotheses.LABEL);
        h.put("items", List.of(item));
        h.put("counts", new LinkedHashMap<>(Map.of("candidateRows", 3L, "hypotheses", 1L, "notEvaluable", 0L, "rowsNotEvaluated", 0L)));
        return h;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> maskedHypotheses(Map<String, Object> hypotheses, Map<String, Object> extraTop) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("projection", "MASKED"); body.put("hypotheses", hypotheses);
        body.putAll(extraTop);
        return (Map<String, Object>) PolicyChangeInvestigationPrivacy.mask(body, names, ips).get("hypotheses");
    }

    @SuppressWarnings("unchecked")
    @Test void theRegisteredKeysPassAsTheyAre() {
        assertTrue(PolicyChangeInvestigationPrivacy.topLevelKeys().contains("hypotheses"));
        var masked = maskedHypotheses(hypotheses(item()), Map.of());
        assertEquals("EVALUATED", masked.get("status"));
        assertEquals(PolicyChangeInvestigationHypotheses.LABEL, masked.get("label"));
        assertEquals(Map.of("candidateRows", 3L, "hypotheses", 1L, "notEvaluable", 0L, "rowsNotEvaluated", 0L), masked.get("counts"));
        var item = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals(item(), item, "enums, numbers, opaque ids and the instant pass unchanged");
    }

    @SuppressWarnings("unchecked")
    @Test void anUnregisteredKeyIsWithheldAndNoNameAppears() throws Exception {
        Map<String, Object> item = item();
        item.put("ruleName", "RULE-SYN-1"); item.put("serviceName", "svc_syn_a"); item.put("actor", "ADMIN-X");
        Map<String, Object> h = hypotheses(item);
        h.put("note", "NET-SYN-10");
        ((Map<String, Object>) h.get("counts")).put("sideCount", 9L);
        var masked = maskedHypotheses(h, Map.of("hypothesesExtra", "POLICY-A"));
        String text = JSON.writeValueAsString(masked);
        for (String planted : List.of("RULE-SYN-1", "svc_syn_a", "ADMIN-X", "NET-SYN-10", "sideCount")) assertFalse(text.contains(planted), planted);
        assertFalse(masked.containsKey("note"));
        var projectedItem = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals(item(), projectedItem);
    }

    @SuppressWarnings("unchecked")
    @Test void aWordOutsideItsVocabularyReadsUnknownAndAChangedLabelIsDropped() {
        Map<String, Object> item = item();
        item.put("kind", "RULE-SYN-1"); item.put("confidence", "svc_syn_a"); item.put("reason", "NET-SYN-10");
        Map<String, Object> h = hypotheses(item);
        h.put("label", "A free text label naming POLICY-A");
        var masked = maskedHypotheses(h, Map.of());
        assertNull(masked.get("label"));
        var projected = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals("UNKNOWN", projected.get("kind"));
        assertEquals("UNKNOWN", projected.get("confidence"));
        assertEquals("UNKNOWN", projected.get("reason"));
    }

    @Test void aNotEvaluableItemKeepsItsNullConfidenceAndClosedReason() {
        Map<String, Object> item = item();
        item.put("kind", "NOT_EVALUABLE"); item.put("confidence", null); item.put("reason", "ANY_CELL"); item.put("cells", List.of());
        @SuppressWarnings("unchecked") var projected = ((List<Map<String, Object>>) maskedHypotheses(hypotheses(item), Map.of()).get("items")).get(0);
        assertNull(projected.get("confidence"));
        assertEquals("ANY_CELL", projected.get("reason"));
        assertEquals(List.of(), projected.get("cells"));
    }

    // ---------------------------------------------------------------- slice 2 part 3: object definitions at change (section 8, 10.3)

    private static Map<String, Object> ref(String id, String name, String resolution, String status, Map<String, Object> definition) {
        Map<String, Object> ref = new LinkedHashMap<>();
        ref.put("id", id); ref.put("name", name); ref.put("resolution", resolution);
        if (status != null) ref.put("definitionStatus", status);
        if (definition != null) ref.put("definition", definition);
        return ref;
    }

    private static Map<String, Object> definition(String type, Object... pairs) {
        Map<String, Object> definition = new LinkedHashMap<>();
        definition.put("type", type);
        for (int i = 0; i < pairs.length; i += 2) definition.put((String) pairs[i], pairs[i + 1]);
        return definition;
    }

    private static Map<String, Object> changedCell(String cell, List<Map<String, Object>> before, List<Map<String, Object>> after) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cell", cell); out.put("fieldStatus", "CHANGED");
        out.put("before", Map.of("negated", false, "refs", before)); out.put("after", Map.of("negated", false, "refs", after));
        return out;
    }

    @SafeVarargs
    private static Map<String, Object> rowWith(Map<String, Object>... cells) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("revisionId", "101"); row.put("comment", "NEVER-SHOWN-COMMENT"); row.put("cells", List.of(cells));
        return row;
    }

    @SafeVarargs
    private Map<String, Object> maskedRows(Map<String, Object>... rows) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("projection", "MASKED"); body.put("rows", List.of(rows));
        return PolicyChangeInvestigationPrivacy.mask(body, names, ips);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> refsOf(Map<String, Object> masked, int row, int cell, String side) {
        var cells = (List<Map<String, Object>>) ((List<Map<String, Object>>) masked.get("rows")).get(row).get("cells");
        return (List<Map<String, Object>>) ((Map<String, Object>) cells.get(cell).get(side)).get("refs");
    }

    @SuppressWarnings("unchecked")
    @Test void definitionKeysAreRegisteredAndAnUnregisteredKeyOrACommentIsWithheld() throws Exception {
        Map<String, Object> def = definition("address-group", "members", List.of("11111111-0000-4000-8000-0000000000aa"), "negated", true,
            "comment", "NEVER-SHOWN-COMMENT", "name", "NEVER-SHOWN-NAME", "description", "NEVER-SHOWN-TEXT");
        var masked = maskedRows(rowWith(changedCell("source", List.of(), List.of(ref("11111111-0000-4000-8000-0000000000bb", "GRP-SYN-A",
            "DEFINITION_AT_CHANGE", "RECORDED", def)))));
        var shown = (Map<String, Object>) refsOf(masked, 0, 0, "after").get(0).get("definition");
        assertEquals(Set.of("type", "members", "negated"), shown.keySet(), "only the registered keys survive");
        assertEquals("address-group", shown.get("type"));
        assertEquals(List.of("11111111-0000-4000-8000-0000000000aa"), shown.get("members"), "member ids are opaque and pass");
        assertEquals(true, shown.get("negated"));
        String text = JSON.writeValueAsString(masked);
        for (String planted : List.of("NEVER-SHOWN-COMMENT", "NEVER-SHOWN-NAME", "NEVER-SHOWN-TEXT", "GRP-SYN-A")) assertFalse(text.contains(planted), planted);
        assertEquals("DEFINITION_AT_CHANGE", refsOf(masked, 0, 0, "after").get(0).get("resolution"));
        assertEquals("RECORDED", refsOf(masked, 0, 0, "after").get(0).get("definitionStatus"));
        assertEquals("Withheld in AIView", ((Map<String, Object>) ((List<Map<String, Object>>) masked.get("rows")).get(0)).get("comment"));
    }

    @SuppressWarnings("unchecked")
    @Test void ipv4PrefixesAndRangesAreSubnetPreservingMaskedAndEveryOtherAddressFormIsWithheld() throws Exception {
        Map<String, Object> def = definition("address", "values", List.of("ip-netmask: 192.0.2.0/24", "ip-range: 192.0.2.10-192.0.2.20", "ipv4-address: 192.0.2.7",
            "ip-netmask: 2001:db8::/32", "ipv6-address: 2001:db8::1", "fqdn: host-syn.example.test", "url: https://list-syn.example.test/feed", "type: ip",
            "gateway-addresses: complete", "mask-length4: 24", "color: color1", "ip-netmask: 192.0.2.0/24 and text"));
        var masked = maskedRows(rowWith(changedCell("source", List.of(), List.of(ref("11111111-0000-4000-8000-0000000000cc", "NET-SYN-A", "DEFINITION_AT_CHANGE", "RECORDED", def)))));
        List<String> values = (List<String>) ((Map<String, Object>) refsOf(masked, 0, 0, "after").get(0).get("definition")).get("values");
        assertTrue(values.get(0).startsWith("ip-netmask: ") && values.get(0).endsWith("/24"), "the prefix length is preserved: " + values.get(0));
        assertFalse(values.get(0).contains("192.0.2.0"), "the address is not the stored one: " + values.get(0));
        assertTrue(values.get(1).startsWith("ip-range: ") && values.get(1).contains("-") && !values.get(1).contains("192.0.2."), values.get(1));
        assertTrue(values.get(2).startsWith("ipv4-address: ") && !values.get(2).contains("192.0.2.7"), values.get(2));
        for (int i : new int[] {3, 4, 5, 6, 7, 8, 10, 11}) assertEquals("Withheld in AIView", values.get(i), "IPv6, FQDN, URL, EDL type and anything else: " + values.get(i));
        assertEquals("mask-length4: 24", values.get(9), "a prefix length is no address");
        String text = JSON.writeValueAsString(masked);
        for (String planted : List.of("2001:db8", "example.test", "color1")) assertFalse(text.contains(planted), planted);
        // the same address twice in one response is masked the same way
        var again = maskedRows(rowWith(changedCell("source", List.of(ref("11111111-0000-4000-8000-0000000000dd", "NET-SYN-B", "DEFINITION_AT_CHANGE", "RECORDED",
            definition("address", "values", List.of("ip-netmask: 192.0.2.0/24")))), List.of(ref("11111111-0000-4000-8000-0000000000cc", "NET-SYN-A",
            "DEFINITION_AT_CHANGE", "RECORDED", definition("address", "values", List.of("ip-netmask: 192.0.2.0/24")))))));
        assertEquals(((Map<String, Object>) refsOf(again, 0, 0, "before").get(0).get("definition")).get("values"),
            ((Map<String, Object>) refsOf(again, 0, 0, "after").get(0).get("definition")).get("values"));
    }

    @SuppressWarnings("unchecked")
    @Test void protocolAndPortsShowOnlyWhenTheyMatchTheClosedPatterns() {
        Map<String, Object> def = definition("service", "protocol", List.of("tcp", "udp", "dce-rpc", "SELECT 1", "tcp; drop"),
            "ports", List.of("protocol/tcp/port: 443", "port: 80,8080", "protocol/udp/source-port: 1024-65535", "icmp-type: 8", "port: <b>x</b>", "protocol/tcp/port: 443; host-syn"));
        var masked = maskedRows(rowWith(changedCell("service", List.of(), List.of(ref("11111111-0000-4000-8000-0000000000ee", "SVC-SYN-A", "DEFINITION_AT_CHANGE", "RECORDED", def)))));
        var shown = (Map<String, Object>) refsOf(masked, 0, 0, "after").get(0).get("definition");
        assertEquals(List.of("tcp", "udp", "dce-rpc", "Withheld in AIView", "Withheld in AIView"), shown.get("protocol"));
        assertEquals(List.of("protocol/tcp/port: 443", "port: 80,8080", "protocol/udp/source-port: 1024-65535", "icmp-type: 8", "Withheld in AIView", "Withheld in AIView"),
            shown.get("ports"));
    }

    @SuppressWarnings("unchecked")
    @Test void oneObjectIdHasOnePseudonymPerResponseInTheTypedNamespaceAndAnUnknownTypeUsesTheNameNamespaceWithNoDefinition() {
        String id = "11111111-0000-4000-8000-0000000000f1";
        var typed = ref(id, "NAME-ONE", "DEFINITION_AT_CHANGE", "RECORDED", definition("address", "values", List.of("ip-netmask: 192.0.2.5")));
        var renamed = ref(id, "NAME-TWO", "NAME_AT_CAPTURE", null, null);   // the same object, an unchanged cell, another name
        var service = ref("11111111-0000-4000-8000-0000000000f2", "NAME-SVC", "DEFINITION_AT_CHANGE", "RECORDED", definition("service", "protocol", List.of("tcp")));
        var group = ref("11111111-0000-4000-8000-0000000000f3", "NAME-GRP", "DEFINITION_AT_CHANGE", "RECORDED", definition("service-group", "members", List.of("x")));
        var app = ref("11111111-0000-4000-8000-0000000000f4", "NAME-APP", "DEFINITION_AT_CHANGE", "RECORDED", definition("application-filter"));
        var unknown = ref("11111111-0000-4000-8000-0000000000f5", "NAME-UNKNOWN", "DEFINITION_AT_CHANGE", "RECORDED", definition("weird-type", "values", List.of("ip-netmask: 192.0.2.6")));
        var untyped = ref("11111111-0000-4000-8000-0000000000f6", "NAME-NOTYPE", "DEFINITION_AT_CHANGE", "RECORDED", definition(null, "values", List.of("ip-netmask: 192.0.2.7")));
        var masked = maskedRows(rowWith(changedCell("source", List.of(typed), List.of(renamed)), changedCell("service", List.of(service, group, app), List.of(unknown, untyped))));
        String first = (String) refsOf(masked, 0, 0, "before").get(0).get("name"), second = (String) refsOf(masked, 0, 0, "after").get(0).get("name");
        assertTrue(first.startsWith("ADDR-"), "the address namespace: " + first);
        assertEquals(first, second, "one pseudonym per object id, whatever name the later occurrence carries");
        assertTrue(((String) refsOf(masked, 0, 1, "before").get(0).get("name")).startsWith("SVC-"));
        assertTrue(((String) refsOf(masked, 0, 1, "before").get(1).get("name")).startsWith("GRP-"));
        assertTrue(((String) refsOf(masked, 0, 1, "before").get(2).get("name")).startsWith("APP-"));
        var unknownRef = refsOf(masked, 0, 1, "after").get(0);
        assertTrue(((String) unknownRef.get("name")).startsWith("OBJ-"), "an unknown type uses the name namespace: " + unknownRef.get("name"));
        assertEquals("Withheld in AIView", unknownRef.get("definition"), "and no definition is shown");
        assertEquals("Withheld in AIView", refsOf(masked, 0, 1, "after").get(1).get("definition"), "a definition without a type is not shown either");
        // another response (another run) is free to choose again, but the same text under the same namespace gives the same pseudonym
        var again = maskedRows(rowWith(changedCell("source", List.of(typed), List.of())));
        assertEquals(first, refsOf(again, 0, 0, "before").get(0).get("name"));
    }

    @SuppressWarnings("unchecked")
    @Test void theResolutionAndDefinitionStatusWordsAreClosedAndTheObjectCoverageIsRegistered() {
        var odd = ref("11111111-0000-4000-8000-0000000000f7", "NAME-ODD", "SOMETHING_ELSE", "NOT_A_STATUS", null);
        var cap = ref("11111111-0000-4000-8000-0000000000f8", "NAME-CAP", "NAME_AT_CAPTURE", "CAP_REACHED", null);
        var unresolved = ref("11111111-0000-4000-8000-0000000000f9", "NAME-UNRES", "UNRESOLVED_AT_CAPTURE", "UNRESOLVED", null);
        Map<String, Object> row = rowWith(changedCell("source", List.of(), List.of(odd, cap, unresolved)));
        row.put("objectCoverage", new LinkedHashMap<>(Map.of("status", "INCOMPLETE", "reason", "OBJECT_CAP_REACHED", "objectsStored", 200L, "objectsNotStored", 6L, "comment", "NEVER-SHOWN-COMMENT")));
        Map<String, Object> coverage = new LinkedHashMap<>();
        coverage.put("counts", new LinkedHashMap<>(Map.of("objectCapReachedRows", 1L, "objectsNotStored", 6L, "notAWord", 3L)));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("projection", "MASKED"); body.put("rows", List.of(row)); body.put("coverage", coverage);
        var masked = PolicyChangeInvestigationPrivacy.mask(body, names, ips);
        var refs = refsOf(masked, 0, 0, "after");
        assertEquals("UNKNOWN", refs.get(0).get("resolution")); assertEquals("UNKNOWN", refs.get(0).get("definitionStatus"));
        assertEquals("NAME_AT_CAPTURE", refs.get(1).get("resolution")); assertEquals("CAP_REACHED", refs.get(1).get("definitionStatus"));
        assertEquals("UNRESOLVED_AT_CAPTURE", refs.get(2).get("resolution")); assertEquals("UNRESOLVED", refs.get(2).get("definitionStatus"));
        assertFalse(refs.get(1).containsKey("definition"));
        var objectCoverage = (Map<String, Object>) ((List<Map<String, Object>>) masked.get("rows")).get(0).get("objectCoverage");
        assertEquals(Map.of("status", "INCOMPLETE", "reason", "OBJECT_CAP_REACHED", "objectsStored", 200L, "objectsNotStored", 6L), objectCoverage, "the unregistered key is withheld");
        var counts = (Map<String, Object>) ((Map<String, Object>) masked.get("coverage")).get("counts");
        assertEquals(Map.of("objectCapReachedRows", 1L, "objectsNotStored", 6L, "UNKNOWN", 3L), counts);
        assertTrue(PolicyChangeInvestigationPrivacy.rowKeys().contains("objectCoverage"));
    }
}
