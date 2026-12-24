package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/** The "Risky rules" lists (PO 2026-12-23): which rule belongs to which list, what stays not evaluable, and the AIView projection. */
class PolicyRiskyRulesTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    /** Synthetic operator text, built at runtime: none of it may reach a masked caller. */
    private static final String USERS = String.join("-", "zeta", "payroll", "users");
    private static final String RULE_NAME = String.join("-", "zeta", "payroll", "rule");
    private static final String OBJECT_NAME = String.join("-", "ZETA", "PAYROLL", "HOST");

    private static PolicyObject object(String id, String type, String status, List<String> members, String... values) {
        return new PolicyObject(id, "host".equals(id) ? OBJECT_NAME : "OBJ-TEST-" + id, type, members, List.of(values), status);
    }

    private static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> out = new LinkedHashMap<>();
        out.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        out.put("host", object("host", "address", "RESOLVED", List.of(), "ipv4-address: 192.0.2.8"));
        out.put("https", object("https", "service", "RESOLVED", List.of(), "protocol: tcp", "port: 443"));
        out.put("telnet", object("telnet", "service", "RESOLVED", List.of(), "protocol: tcp", "port: 23"));
        out.put("wide", object("wide", "service", "RESOLVED", List.of(), "protocol: tcp", "port: 20-90"));
        out.put("appdef", new PolicyObject("appdef", "application-default", "service", List.of(), List.of(), "RESOLVED"));
        out.put("anygroup", object("anygroup", "group", "RESOLVED", List.of("any")));
        out.put("fqdn", object("fqdn", "address", "RESOLVED", List.of(), "fqdn: host.example.invalid"));
        out.put("excl", object("excl", "group", "UNSUPPORTED", List.of()));
        out.put("role", object("role", "access-role", "DYNAMIC", List.of()));
        out.put("app", object("app", "application", "RESOLVED", List.of()));
        out.put("any4", new PolicyObject("any4", "any4", "network", List.of(), List.of("ip-netmask: 0.0.0.0/0"), "RESOLVED"));
        return out;
    }

    private static Cell cell(String ref) { return new Cell(List.of(ref), false); }

    private static Rule rule(int number, String source, String destination, String service, String action, Boolean enabled,
            Map<String, List<String>> extras) {
        return new Rule("r" + number, "u" + number, number, number == 2 ? RULE_NAME : "RULE-TEST-" + number, enabled, cell(source),
            cell(destination), cell(service), new Cell(List.of(), false), action, "", "", extras);
    }

    private static Rule allow(int number, String source, String destination, String service) {
        return rule(number, source, destination, service, "allow", true, Map.of());
    }

    private static PolicySnapshot snapshot(String vendor, Section... sections) {
        return new PolicySnapshot(new Metadata("p1", "s1", "MGR-BRAVO-01", vendor, "c1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-12-01T10:00:00Z", "a1", List.of()), List.of(sections), objects());
    }

    private static PolicySnapshot pan() {
        Rule negated = new Rule("r3", "u3", 3, "RULE-TEST-3", true, new Cell(List.of("any"), true), cell("host"), cell("https"),
            new Cell(List.of(), false), "allow", "", "", Map.of());
        Rule telnet = allow(2, "host", "any", "telnet").withHitCounts(new HitCounts(7L, null, "2026-11-30T08:00:00Z", "panorama",
            "2026-12-01T10:00:00Z", null, List.of()));
        return snapshot("PAN",
            new Section("s1", "Pre rules", "Shared", null, List.of(
                allow(1, "any", "any", "any"), telnet, negated, allow(4, "missing", "host", "appdef"),
                rule(5, "any", "any", "https", "allow", true, Map.of("source-user", List.of(USERS))),
                rule(6, "any", "any", "any", "allow", false, Map.of()),
                rule(7, "any", "any", "any", "deny", true, Map.of()),
                rule(8, "any", "any", "any", "allow", null, Map.of()),
                allow(9, "anygroup", "fqdn", "https"), allow(10, "excl", "host", "https"))),
            new Section("s2", PolicySnapshot.PAN_PRE_NAT, "Shared", null, List.of(allow(11, "any", "any", "any"))));
    }

    private JsonNode body(PolicySnapshot snapshot, String list, String state, String q, boolean masked) {
        return mapper.valueToTree(query.riskyRules(snapshot, list, state, 0, q, masked).body());
    }

    private static List<String> ids(JsonNode body) {
        List<String> out = new ArrayList<>();
        body.path("rows").forEach(row -> out.add(row.path("ruleId").asText()));
        return out;
    }

    private static List<String> sorted(List<String> values) { return values.stream().sorted().toList(); }

    private static Map<String, String> counts(JsonNode body) {
        Map<String, String> out = new LinkedHashMap<>();
        body.path("lists").forEach(l -> out.put(l.path("id").asText(), l.path("count").asInt() + "+" + l.path("notEvaluable").asInt()));
        return out;
    }

    private List<String> members(PolicySnapshot snapshot, String list) { return ids(body(snapshot, list, "MEMBERS", "", false)); }
    private List<String> unread(PolicySnapshot snapshot, String list) { return ids(body(snapshot, list, "NOT_EVALUABLE", "", false)); }

    @Test void everyListCountsItsMembersAndWhatItCannotEvaluate() {
        var all = body(pan(), "ANY_SOURCE", "MEMBERS", "", false);
        assertTrue(all.path("supported").asBoolean());
        // Disabled, denying and NAT rules are not read; the unknown enabled state is counted apart.
        assertEquals(7, all.path("assessed").asInt());
        assertEquals(1, all.path("notAssessed").asInt());
        assertEquals(List.of("ANY_SOURCE", "ANY_DESTINATION", "ANY_SERVICE", "ANY_ALL", "BROAD_ACCESS", "HIGH_RISK_SERVICE"),
            new ArrayList<>(counts(all).keySet()));
        assertEquals(Map.of("ANY_SOURCE", "2+2", "ANY_DESTINATION", "3+0", "ANY_SERVICE", "1+0", "ANY_ALL", "1+0",
            "BROAD_ACCESS", "2+4", "HIGH_RISK_SERVICE", "1+1"), counts(all));
        // A rule limited to users is not Any source; a group holding any is; a negated any is not.
        assertEquals(List.of("r1", "r9"), sorted(members(pan(), "ANY_SOURCE")));
        assertEquals(List.of("r10", "r4"), sorted(unread(pan(), "ANY_SOURCE")));
        assertEquals(List.of("r1", "r2", "r5"), sorted(members(pan(), "ANY_DESTINATION")));
        assertEquals(List.of("r1"), members(pan(), "ANY_SERVICE"));
        assertEquals(List.of("r1"), members(pan(), "ANY_ALL"));
        assertEquals(List.of("r1", "r5"), sorted(members(pan(), "BROAD_ACCESS")));
        // Any service is listed under Any service, not under the table; application-default cannot be judged.
        assertEquals(List.of("r2"), members(pan(), "HIGH_RISK_SERVICE"));
        assertEquals(List.of("r4"), unread(pan(), "HIGH_RISK_SERVICE"));
    }

    @Test void rowsCarryAllMarksInTheDefaultOrderWithTheStoredFacts() {
        var destinations = body(pan(), "ANY_DESTINATION", "MEMBERS", "", false);
        // Most marks first; with the same number of marks the ranked (High) rule precedes the unranked one.
        assertEquals(List.of("r1", "r5", "r2"), ids(destinations));
        var first = destinations.path("rows").get(0);
        assertEquals("[\"ANY_SOURCE\",\"ANY_DESTINATION\",\"ANY_SERVICE\",\"ANY_ALL\",\"BROAD_ACCESS\"]", first.path("riskMarks").toString());
        var users = destinations.path("rows").get(1);
        assertEquals(USERS, users.path("source-user").get(0).asText());
        var telnet = destinations.path("rows").get(2);
        assertEquals("[23]", telnet.path("riskyPorts").toString());
        assertEquals(7, telnet.path("hits").asInt());
        assertEquals("2026-11-30T08:00:00Z", telnet.path("lastHit").asText());
        assertEquals("Pre rules", telnet.path("sectionName").asText());
        assertTrue(first.path("lastHit").isNull());
    }

    @Test void aPortRangeAndASecurityGroupAndAnApplicationAreReadFailClosed() {
        var asa = snapshot("ASA", new Section("s1", "ACL", "ASA access-group", null, List.of(
            rule(1, "any4", "host", "wide", "permit", true, Map.of()),
            rule(2, "any", "any", "https", "permit", true, Map.of("security-group", List.of("SGT-TEST"))))));
        // any4 is open to every IPv4 address, so it is listed with Any.
        assertEquals(List.of("r1"), members(asa, "ANY_SOURCE"));
        assertEquals(List.of("r2"), unread(asa, "ANY_SOURCE"));
        assertEquals(List.of("r2"), unread(asa, "ANY_DESTINATION"));
        assertEquals("[21,23,80]", body(asa, "HIGH_RISK_SERVICE", "MEMBERS", "", false).path("rows").get(0).path("riskyPorts").toString());

        var cp = snapshot("CP", new Section("s1", "OBJ-SECTION-01", "CP access layer", null, List.of(
            rule(1, "role", "any", "app", "Accept", true, Map.of()))));
        assertEquals(List.of(), members(cp, "ANY_SOURCE"));
        assertEquals(List.of(), unread(cp, "ANY_SOURCE"));
        assertEquals(List.of("r1"), unread(cp, "HIGH_RISK_SERVICE"));
    }

    @Test void aCellCoveringAllOfIpv4IsListedAsAnyWhileAny6AndANegatedCellAreNot() {
        String any6 = PolicySnapshot.ref("p1", "literal", "any6");
        var objects = objects();
        objects.put(any6, new PolicyObject(any6, "any6", "address", List.of(), List.of(), "UNSUPPORTED"));
        objects.put("zero", object("zero", "network", "RESOLVED", List.of(), "ip-netmask: 0.0.0.0/0"));
        objects.put("zerogroup", object("zerogroup", "group", "RESOLVED", List.of("host", "zero")));
        var negated = new Rule("r5", "u5", 5, "RULE-TEST-5", true, new Cell(List.of("any4"), true), cell("host"), cell("https"),
            new Cell(List.of(), false), "permit", "", "", Map.of());
        var asa = new PolicySnapshot(snapshot("ASA").metadata(), List.of(new Section("s1", "ACL", "ASA access-group", null, List.of(
            rule(1, "any4", "host", "https", "permit", true, Map.of()), rule(2, "host", "zero", "https", "permit", true, Map.of()),
            rule(3, "zerogroup", "any4", "https", "permit", true, Map.of()), rule(4, any6, any6, "https", "permit", true, Map.of()),
            negated, rule(6, "any4", "any4", "any", "permit", true, Map.of())))), objects);
        assertEquals(List.of("r1", "r3", "r6"), sorted(members(asa, "ANY_SOURCE")));
        assertEquals(List.of("r2", "r3", "r6"), sorted(members(asa, "ANY_DESTINATION")));
        assertEquals(List.of("r6"), members(asa, "ANY_ALL"));
    }

    @Test void anUnsupportedVendorSaysSoAndShowsNoCounts() {
        var other = body(snapshot("OTHER"), "ANY_SOURCE", "MEMBERS", "", false);
        assertFalse(other.path("supported").asBoolean());
        assertFalse(other.has("lists"));
    }

    @Test void theAiviewProjectionMasksNamesAndUsersAndTheFilterCannotProbeThem() throws Exception {
        var body = query.riskyRules(pan(), "ANY_DESTINATION", "MEMBERS", 0, "", false).body();
        String plain = mapper.writeValueAsString(body);
        for (String secret : List.of(USERS, RULE_NAME, OBJECT_NAME)) assertTrue(plain.contains(secret), secret);
        // The projection the response advice applies to every PolicyResponse.
        String masked = mapper.writeValueAsString(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        for (String secret : List.of(USERS, RULE_NAME, OBJECT_NAME)) assertFalse(masked.contains(secret), "masked body keeps operator text");
        var node = mapper.readTree(masked);
        assertEquals("ANY_DESTINATION", node.path("riskList").asText());
        assertEquals("MEMBERS", node.path("riskState").asText());
        assertEquals("ANY_SOURCE", node.path("rows").get(0).path("riskMarks").get(0).asText());
        assertEquals("r1", node.path("rows").get(0).path("ruleId").asText());
        assertEquals(counts(mapper.valueToTree(body)), counts(node));
        assertEquals("2026-11-30T08:00:00Z", node.path("rows").get(2).path("lastHit").asText());

        assertEquals(1, body(pan(), "ANY_DESTINATION", "MEMBERS", "payroll-rule", false).path("total").asInt());
        assertEquals(0, body(pan(), "ANY_DESTINATION", "MEMBERS", "payroll-rule", true).path("total").asInt());
        // What the masked caller sees is what it can search: the pseudonym of a rule name, of an object and of a user group.
        var seen = node.path("rows").get(1);
        assertEquals("r5", seen.path("ruleId").asText());
        for (var shown : List.of(seen.path("name").asText(), seen.path("source-user").get(0).asText()))
            assertEquals(List.of("r5"), ids(body(pan(), "ANY_DESTINATION", "MEMBERS", shown, true)));
        var host = java.util.stream.StreamSupport.stream(node.path("objects").spliterator(), false)
            .filter(o -> o.path("id").asText().equals("host")).findFirst().orElse(null);
        if (host != null) assertFalse(ids(body(pan(), "ANY_DESTINATION", "MEMBERS", host.path("name").asText(), true)).isEmpty());

        String csv = new String(query.riskyRulesCsv(pan(), "ANY_DESTINATION", "MEMBERS", "", false), StandardCharsets.UTF_8);
        assertTrue(csv.startsWith(PolicyRiskyRules.CSV_HEADER));
        assertEquals(4, csv.split("\r\n").length);
        assertTrue(csv.contains(RULE_NAME) && csv.contains(OBJECT_NAME) && csv.contains(USERS));
        assertTrue(csv.contains("\"tcp/23 Telnet\""));
        String safe = new String(query.riskyRulesCsv(pan(), "ANY_DESTINATION", "MEMBERS", "", true), StandardCharsets.UTF_8);
        for (String secret : List.of(USERS, RULE_NAME, OBJECT_NAME)) assertFalse(safe.contains(secret), "masked CSV keeps operator text");
        assertEquals(4, safe.split("\r\n").length);
        assertTrue(safe.contains("Any destination"));
    }

    @Test void theRoutesRefuseUnknownListsAndStates() {
        var controller = new PolicyController(mock(PolicyQueryService.class));
        var request = mock(HttpServletRequest.class);
        assertEquals(400, controller.riskyRules("p1", "BOGUS", "MEMBERS", 0, "", 90, "", request).getStatusCode().value());
        assertEquals(400, controller.riskyRules("p1", "ANY_SOURCE", "BOGUS", 0, "", 90, "", request).getStatusCode().value());
        assertEquals(400, controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", -1, "", 90, "", request).getStatusCode().value());
        assertEquals(400, controller.riskyRulesCsv("p1", "BOGUS", "MEMBERS", "", 90, "", request).getStatusCode().value());
        assertEquals(404, controller.riskyRules("p1", "ANY_SOURCE", "MEMBERS", 0, "", 90, "", request).getStatusCode().value());
    }
}
