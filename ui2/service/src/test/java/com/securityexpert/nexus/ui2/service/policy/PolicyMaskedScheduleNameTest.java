package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * AGENTS.md masking law: a schedule name a customer gave never reaches the masked view. Read through the answers the masked role
 * gets (rule list, rule detail, search, rules file, stored history) on synthetic configurations with one planted name.
 */
class PolicyMaskedScheduleNameTest {
    private static final Instant NOW = Instant.parse("2026-11-26T12:00:00Z");
    /** Built at run time, so it is in no list the product holds. */
    private static final String PLANTED = String.join("-", "FW", "TANGO", "PLANTED", "WINDOW");

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyQueryService service = new PolicyQueryService(mock(TransactionBoundary.class), mapper,
            names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));

    private static PolicySnapshot fortiGate() {
        String config = """
                #config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=0:user=admin
                config system interface
                    edit "port1"
                        set vdom "root"
                        set ip 192.0.2.1 255.255.255.0
                    next
                    edit "port2"
                        set vdom "root"
                        set ip 198.51.100.1 255.255.255.0
                    next
                end
                config firewall address
                    edit "all"
                    next
                end
                config firewall service custom
                    edit "HTTPS"
                        set tcp-portrange 443
                    next
                end
                config firewall policy
                    edit 1
                        set srcintf "port1"
                        set dstintf "port2"
                        set srcaddr "all"
                        set dstaddr "all"
                        set service "HTTPS"
                        set action accept
                        set schedule "%s"
                    next
                end
                """.formatted(PLANTED);
        return FortiGatePolicyMapper.map("dev-fgt-1", "FW-ROMEO-01", "2026-11-14T02:00:00Z", "artefact",
                FortiGateConfigPolicyParser.parse(config)).get(0);
    }

    private static PolicySnapshot asa() {
        String config = """
                ASA Version 9.18(4)22
                interface GigabitEthernet0/0
                 nameif outside
                 security-level 0
                time-range %s
                 absolute start 00:00 1 January 2026 end 23:59 31 December 2027
                access-list OUTSIDE extended permit tcp any any eq 443 time-range %s
                access-group OUTSIDE in interface outside
                """.formatted(PLANTED, PLANTED);
        return AsaPolicyMapper.map("dev-asa-1", "FW-ROMEO-02", "2026-11-14T02:00:00Z", "artefact", AsaConfigPolicyParser.parse(config));
    }

    private static PolicySnapshot paloAlto() {
        String rule = "<from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>"
                + "<destination><member>any</member></destination><service><member>any</member></service>"
                + "<application><member>any</member></application><schedule>" + PLANTED + "</schedule>";
        String xml = "<config><devices><entry name='localhost.localdomain'><device-group><entry name='DG-TANGO-01'>"
                + "<schedule><entry name='" + PLANTED + "'><schedule-type><recurring><daily><member>08:00-17:00</member></daily>"
                + "</recurring></schedule-type></entry></schedule><pre-rulebase><security><rules>"
                + "<entry name='FW-TANGO-04 rule' uuid='uuid-s1'>" + rule + "<action>allow</action></entry>"
                + "</rules></security></pre-rulebase></entry></device-group></entry></devices></config>";
        var metadata = new Metadata("policy-pan", "source-1", "MGR-BRAVO-01", "PAN", "domain-1", "DG-TANGO-01", "POL-ALPHA-01",
                "2026-11-14T02:00:00Z", "artefact", List.of());
        return new PanoramaPolicyMapper().map(metadata, xml, "DG-TANGO-01", Map.of(), false);
    }

    /** The Check Point shape: the "time" extra holds the id of a time object (the mapper's own test is in worker-policy). */
    private static PolicySnapshot checkPoint() {
        String id = ref("policy-cp", "object", "time-uid-1");
        var metadata = new Metadata("policy-cp", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-02",
                "2026-11-14T02:00:00Z", "artefact", List.of());
        var any = new Cell(List.of("any"), false);
        var rule = new Rule("r1", "uuid-r1", 1, "FW-TANGO-04 rule", true, any, any, any, new Cell(List.of(), false), "Accept", "Log", "",
                Map.of("time", List.of(id)));
        return new PolicySnapshot(metadata, List.of(new Section("sec-1", "OBJ-LAYER-01", "CP access layer", null, List.of(rule))),
                Map.of("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"),
                        id, new PolicyObject(id, PLANTED, "time", List.of(), List.of(), "RESOLVED")));
    }

    private static Rule scheduled(PolicySnapshot s) {
        return s.sections().stream().flatMap(x -> x.rules().stream())
                .filter(r -> r.extras().containsKey("time") || r.extras().containsKey("schedule")).findFirst().orElseThrow();
    }

    private static List<String> references(Rule rule, String key) {
        return rule.extras().getOrDefault(key, List.of());
    }

    /** What the response advice does to a policy answer of a masked role. */
    private JsonNode advised(Map<String, Object> body, boolean masked) {
        return mapper.valueToTree(masked ? PolicyPrivacy.mask(body, "", names, ips) : body);
    }

    private JsonNode listed(PolicySnapshot s, boolean masked) {
        var id = scheduled(s).id();
        for (JsonNode section : advised(service.page(s, 0, "", masked).body(), masked).path("sections"))
            for (JsonNode rule : section.path("rules")) if (rule.path("id").asText().equals(id)) return rule;
        return fail("the scheduled rule is not listed");
    }

    private JsonNode detail(PolicySnapshot s, boolean masked) {
        return advised(service.rule(s, scheduled(s).id(), 180).orElseThrow().body(), masked);
    }

    private String file(PolicySnapshot s, boolean masked, boolean contents) {
        return new String(service.rulesCsv(s, "", masked, "", 180, "", "", null, "", contents).body(), StandardCharsets.UTF_8);
    }

    private List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(v -> out.add(v.asText()));
        return out;
    }

    private String pseudonym() {
        return names.maskPolicyName("schedule", PLANTED);
    }

    private void noNameInAnyMaskedAnswer(PolicySnapshot s) {
        assertFalse(advised(service.page(s, 0, "", true).body(), true).toString().contains(PLANTED), "rule list");
        assertFalse(detail(s, true).toString().contains(PLANTED), "rule detail");
        for (boolean contents : List.of(false, true)) assertFalse(file(s, true, contents).contains(PLANTED), "rules file");
        for (String query : List.of(PLANTED, "name='" + PLANTED + "'")) {
            var found = advised(service.page(s, 0, query, true).body(), true);
            assertEquals(0, found.path("total").asInt(), "masked search by the real name: " + query);
            assertFalse(found.toString().contains(PLANTED));
        }
    }

    @Test void aFortiGateScheduleNameReadsAsItsPseudonym() {
        var s = fortiGate();
        assertEquals(List.of(PLANTED), references(scheduled(s), "time"), "FortiGate writes the NAME");
        noNameInAnyMaskedAnswer(s);
        assertEquals(List.of(PLANTED), strings(listed(s, false).path("extras").path("time")), "the raw view does not change");
        assertEquals(List.of(PLANTED), strings(detail(s, false).path("rule").path("extras").path("time")));
        assertEquals(List.of(pseudonym()), strings(listed(s, true).path("extras").path("time")));
        assertEquals(List.of(pseudonym()), strings(detail(s, true).path("rule").path("extras").path("time")));
    }

    @Test void aCiscoAsaTimeRangeNameReadsAsTheScheduleObjectsPseudonym() {
        var s = asa();
        var rule = scheduled(s);
        assertEquals(List.of(PLANTED), references(rule, "time"), "ASA writes the NAME under time");
        var object = s.objects().get(references(rule, "schedule").get(0));
        assertEquals(PLANTED, object.name(), "and the id of the schedule object under schedule");
        noNameInAnyMaskedAnswer(s);
        var row = listed(s, true);
        assertEquals(List.of(pseudonym()), strings(row.path("extras").path("time")));
        assertEquals(references(rule, "schedule"), strings(row.path("extras").path("schedule")), "the object reference stays");
        String shown = null;
        for (JsonNode o : detail(s, true).path("objects")) if (o.path("id").asText().equals(object.id())) shown = o.path("name").asText();
        assertEquals(pseudonym(), shown, "the same schedule has one pseudonym");
        assertEquals(listed(s, false).path("timeStatus"), row.path("timeStatus"));
    }

    @Test void aPaloAltoAndACheckPointReferenceStaysTheObjectId() {
        for (var s : List.of(paloAlto(), checkPoint())) {
            var key = s.metadata().vendor().equals("PAN") ? "schedule" : "time";
            var refs = references(scheduled(s), key);
            assertEquals(PLANTED, s.objects().get(refs.get(0)).name(), s.metadata().vendor() + " writes an object id");
            noNameInAnyMaskedAnswer(s);
            assertEquals(refs, strings(listed(s, true).path("extras").path(key)), s.metadata().vendor());
            assertEquals(refs, strings(detail(s, true).path("rule").path("extras").path(key)), s.metadata().vendor());
            // A query makes the list read the masked copy of the rules: the schedule must still resolve there.
            for (String query : List.of("time='bound'", "schedule='active'", "schedule='upcoming'", "expired=false", "recurring=true"))
                assertEquals(advised(service.page(s, 0, query, false).body(), false).path("total"),
                        advised(service.page(s, 0, query, true).body(), true).path("total"), s.metadata().vendor() + ": " + query);
        }
    }

    /** The stored rule history keeps {@code {id, name}} pairs (fn_policy_history_fields): a name reference is in "id" there. */
    @Test void theStoredHistoryShowsNoScheduleName() {
        String object = ref("policy-1", "object", "time-uid-1");
        var before = Map.of("time", List.of(Map.of("id", PLANTED, "name", "Unresolved object")));
        var after = Map.of("time", List.of(Map.of("id", object, "name", PLANTED)), "schedule", List.of(Map.of("id", object, "name", PLANTED)));
        var shown = advised(Map.of("changes", List.of(Map.of("field", "extras", "before", before, "after", after))), true);
        assertFalse(shown.toString().contains(PLANTED), "stored history");
        var change = shown.path("changes").path(0);
        assertEquals(pseudonym(), change.path("before").path("time").path(0).path("id").asText());
        assertEquals(object, change.path("after").path("time").path(0).path("id").asText());
        assertEquals(object, change.path("after").path("schedule").path(0).path("id").asText());
        assertEquals(pseudonym(), change.path("after").path("schedule").path(0).path("name").asText());
    }

    @Test void onlyAnObjectIdOfTheSamePolicyOrAVendorWordPasses() {
        String known = ref("policy-1", "object", "known"), unknown = ref("policy-1", "object", "unknown");
        var body = Map.of("rule", Map.of("extras", Map.of("time", List.of("always", "any", known, unknown, PLANTED))),
                "objects", List.of(Map.of("id", known, "type", "time", "name", "OBJ-TIME-01")));
        assertEquals(List.of("always", "any", known, names.maskPolicyName("schedule", unknown), pseudonym()),
                strings(advised(body, true).path("rule").path("extras").path("time")));
    }
}
