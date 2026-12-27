package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import java.util.zip.ZipInputStream;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/**
 * AGENTS.md masking law: a tunnel, schedule or community name a customer gave never reaches the masked view through a rule
 * extra, and reads as one pseudonym on every page. Read through the answers the masked role gets (rule list, rule detail,
 * object list, rules file, download of all policies, stored history, change investigation). Synthetic names only.
 */
class PolicyMaskedRuleExtrasTest {
    private static final Instant NOW = Instant.parse("2026-11-26T12:00:00Z");
    /** Built at run time, so they are in no list the product holds. */
    private static final String TUNNEL = String.join("-", "VPN", "TANGO", "PLANTED");
    private static final String SCHEDULE = String.join("-", "WIN", "TANGO", "PLANTED");
    private static final String COMMUNITY = String.join("-", "COMMUNITY", "TANGO", "PLANTED");
    private static final String TIME = String.join("-", "TIME", "TANGO", "PLANTED");

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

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
                        set action ipsec
                        set vpntunnel "%s"
                        set schedule "%s"
                    next
                end
                """.formatted(TUNNEL, SCHEDULE);
        return FortiGatePolicyMapper.map("dev-fgt-1", "FW-ROMEO-01", "2026-11-14T02:00:00Z", "artefact",
                FortiGateConfigPolicyParser.parse(config)).get(0);
    }

    private static final String COMMUNITY_ID = ref("policy-cp", "object", "community-uid-1");
    private static final String TIME_ID = ref("policy-cp", "object", "time-uid-1");

    /** The Check Point shape: the "vpn" and "time" extras hold object ids; a community is listed with type "unresolved". */
    private static PolicySnapshot checkPoint() {
        var metadata = new Metadata("policy-cp", "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-02",
                "2026-11-14T02:00:00Z", "artefact", List.of());
        var any = new Cell(List.of("any"), false);
        var rule = new Rule("r1", "uuid-r1", 1, "FW-TANGO-04 rule", true, any, any, any, new Cell(List.of(), false), "Accept", "Log", "",
                Map.of("vpn", List.of(COMMUNITY_ID), "time", List.of(TIME_ID)));
        return new PolicySnapshot(metadata, List.of(new Section("sec-1", "OBJ-LAYER-01", "CP access layer", null, List.of(rule))),
                Map.of("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"),
                        COMMUNITY_ID, new PolicyObject(COMMUNITY_ID, COMMUNITY, "unresolved", List.of(), List.of(), "UNSUPPORTED"),
                        TIME_ID, new PolicyObject(TIME_ID, TIME, "time", List.of(), List.of(), "RESOLVED")));
    }

    private PolicyController controller(PolicySnapshot... snapshots) {
        var local = mock(LocalFirewallPolicyService.class);
        when(local.snapshots()).thenReturn(List.of(snapshots));
        var service = new PolicyQueryService(emptyPolicyDatabase(), mapper, names, local, ips, Clock.fixed(NOW, ZoneOffset.UTC), Runnable::run);
        return new PolicyController(service);
    }

    /** No stored policy, inventory or revision: the policies are the derived local ones. */
    private static JooqTransactionBoundary emptyPolicyDatabase() {
        var create = DSL.using(SQLDialect.POSTGRES);
        return new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            String sql = context.sql();
            if (sql.contains("union") && sql.contains("domain_ref"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"source_id", "domain_ref"}))};
            if (sql.contains("as revision"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"revision"}))};
            return new MockResult[]{new MockResult(0,
                create.fetchFromStringData(new String[]{"snapshot", "object_type", "chunk_generation", "chunk_count"}))};
        }), SQLDialect.POSTGRES));
    }

    private static MockHttpServletRequest request(boolean masked) {
        var request = new MockHttpServletRequest();
        if (masked) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    /** A policy answer as the response advice sends it to this role. */
    private JsonNode advised(org.springframework.http.ResponseEntity<?> response, boolean masked) {
        assertEquals(200, response.getStatusCode().value());
        var body = ((PolicyResponse) response.getBody()).body();
        return mapper.valueToTree(masked ? PolicyPrivacy.mask(body, "", names, ips) : body);
    }

    private static Rule first(PolicySnapshot s) {
        return s.sections().stream().flatMap(x -> x.rules().stream()).filter(r -> r.extras().containsKey("vpn")).findFirst().orElseThrow();
    }

    private JsonNode listed(PolicyController controller, PolicySnapshot s, boolean masked) {
        var id = first(s).id();
        for (JsonNode section : advised(controller.filteredPage(s.metadata().id(), 0, "", "", 90, "", "", "", request(masked)), masked).path("sections"))
            for (JsonNode rule : section.path("rules")) if (rule.path("id").asText().equals(id)) return rule;
        return fail("the rule is not listed");
    }

    private static List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(v -> out.add(v.asText()));
        return out;
    }

    private static void assertNoName(String answer, String what) {
        for (String name : List.of(TUNNEL, SCHEDULE, COMMUNITY, TIME)) assertFalse(answer.contains(name), what + " holds a planted name");
    }

    private Map<String, String> exported(PolicyController controller, boolean contents, boolean masked) throws IOException {
        var response = new MockHttpServletResponse();
        controller.exportZip(contents, request(masked), response);
        Map<String, String> files = new LinkedHashMap<>();
        try (var zip = new ZipInputStream(new ByteArrayInputStream(response.getContentAsByteArray()), StandardCharsets.UTF_8)) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry())
                files.put(entry.getName(), new String(zip.readAllBytes(), StandardCharsets.UTF_8));
        }
        return files;
    }

    @Test void aFortiGateTunnelAndScheduleNameReachNoMaskedAnswer() throws IOException {
        var s = fortiGate();
        assertEquals(List.of(TUNNEL), first(s).extras().get("vpn"), "FortiGate writes the tunnel's NAME");
        assertEquals(List.of(SCHEDULE), first(s).extras().get("time"), "and the schedule's NAME");
        var controller = controller(s);
        var meta = s.metadata();
        String tunnel = names.maskPolicyName("vpn", TUNNEL), schedule = names.maskPolicyName("schedule", SCHEDULE);

        var raw = listed(controller, s, false).path("extras");
        assertEquals(List.of(TUNNEL), strings(raw.path("vpn")), "the unmasked view does not change");
        assertEquals(List.of(SCHEDULE), strings(raw.path("time")));

        assertNoName(advised(controller.filteredPage(meta.id(), 0, "", "", 90, "", "", "", request(true)), true).toString(), "policy page");
        var row = listed(controller, s, true).path("extras");
        assertEquals(List.of(tunnel), strings(row.path("vpn")));
        assertEquals(List.of(schedule), strings(row.path("time")));
        var sorted = advised(controller.filteredPage(meta.id(), 0, "", "", 90, "name", "asc", "", request(true)), true);
        assertNoName(sorted.toString(), "sorted policy page");
        var searched = advised(controller.filteredPage(meta.id(), 0, TUNNEL, "", 90, "", "", "", request(true)), true);
        assertEquals(0, searched.path("total").asInt(), "masked search by the real tunnel name");

        var detail = advised(controller.rule(meta.id(), first(s).id(), 90), true);
        assertNoName(detail.toString(), "rule detail");
        assertEquals(List.of(tunnel), strings(detail.path("rule").path("extras").path("vpn")));
        assertEquals(List.of(schedule), strings(detail.path("rule").path("extras").path("time")));

        var objects = advised(controller.objects(meta.containerId(), meta.sourceId(), 0, "", "", "", request(true)), true);
        assertTrue(objects.path("total").asInt() > 0);
        assertNoName(objects.toString(), "object page");
        var objectsFile = controller.objectsCsv(meta.containerId(), meta.sourceId(), "", "", "", "", "", "", request(true));
        assertNoName(new String((byte[]) objectsFile.getBody(), StandardCharsets.UTF_8), "object file");

        for (boolean contents : List.of(false, true)) {
            var file = controller.rulesCsv(meta.id(), "", "", 90, "", "", "", contents, request(true));
            assertEquals(200, file.getStatusCode().value());
            assertNoName(new String((byte[]) file.getBody(), StandardCharsets.UTF_8), "rules.csv");
            var files = exported(controller, contents, true);
            assertEquals(2, files.size(), "the policy's file and the index: " + files.keySet());
            files.forEach((name, text) -> assertNoName(name + text, "export.zip"));
        }
    }

    @Test void aStoredChangeAndAChangeInvestigationShowTheSamePseudonyms() {
        String tunnel = names.maskPolicyName("vpn", TUNNEL), schedule = names.maskPolicyName("schedule", SCHEDULE);
        // The stored history of a FortiGate rule: fn_policy_history_fields pairs a name with "Unresolved object" under "id".
        String fields = "{\"vpn\":[{\"id\":\"" + TUNNEL + "\",\"name\":\"Unresolved object\"}],"
                + "\"time\":[{\"id\":\"" + SCHEDULE + "\",\"name\":\"Unresolved object\"}]}";
        var change = history("[{\"field\":\"extras\",\"before\":" + fields + ",\"after\":" + fields + "}]");
        assertNoName(change.toString(), "change review");
        var before = change.path("changes").path(0).path("before");
        assertEquals(tunnel, before.path("vpn").path(0).path("id").asText());
        assertEquals("Unresolved object", before.path("vpn").path(0).path("name").asText());
        assertEquals(schedule, before.path("time").path(0).path("id").asText());

        var investigated = investigated("time", Map.of("id", SCHEDULE, "name", "Unresolved object"));
        assertNoName(investigated.toString(), "change investigation");
        assertEquals(schedule, investigated.path("id").asText(), "the same schedule, the same pseudonym");
    }

    @Test void aCheckPointCommunityAndTimeObjectReadTheSameOnEveryPage() {
        var s = checkPoint();
        var controller = controller(s);
        var meta = s.metadata();
        String community = names.maskPolicyName("unresolved", COMMUNITY), time = names.maskPolicyName("time", TIME);

        var row = listed(controller, s, true).path("extras");
        assertEquals(List.of(COMMUNITY_ID), strings(row.path("vpn")), "an object of the same policy stays a reference");
        assertEquals(List.of(TIME_ID), strings(row.path("time")));
        var detail = advised(controller.rule(meta.id(), "r1", 90), true);
        assertNoName(detail.toString(), "rule detail");
        assertEquals(Map.of(COMMUNITY_ID, community, TIME_ID, time), objectNames(detail.path("objects")));
        var listedObjects = advised(controller.objects(meta.containerId(), meta.sourceId(), 0, "", "", "", request(true)), true);
        assertNoName(listedObjects.toString(), "object page");
        var shown = objectNames(listedObjects.path("objects"));
        assertEquals(community, shown.get(COMMUNITY_ID));
        assertEquals(time, shown.get(TIME_ID));

        String fields = "{\"vpn\":[{\"id\":\"" + COMMUNITY_ID + "\",\"name\":\"" + COMMUNITY + "\"}],"
                + "\"time\":[{\"id\":\"" + TIME_ID + "\",\"name\":\"" + TIME + "\"}]}";
        var change = history("[{\"field\":\"extras\",\"before\":null,\"after\":" + fields + "}]");
        assertNoName(change.toString(), "change review");
        var after = change.path("changes").path(0).path("after");
        assertEquals(community, after.path("vpn").path(0).path("name").asText());
        assertEquals(COMMUNITY_ID, after.path("vpn").path(0).path("id").asText());
        assertEquals(time, after.path("time").path(0).path("name").asText());

        for (var reference : List.of(Map.<String, Object>of("id", TIME_ID, "name", TIME),
                Map.<String, Object>of("id", TIME_ID, "name", TIME, "definition", Map.of("type", "time")))) {
            var investigated = investigated("time", reference);
            assertNoName(investigated.toString(), "change investigation");
            assertEquals(time, investigated.path("name").asText());
            assertEquals(TIME_ID, investigated.path("id").asText());
        }
    }

    @Test void anExtraWithoutARuleIsWithheldAndAReferenceThatIsNoIdIsAPseudonym() {
        var shown = (Map<?, ?>) PolicyPrivacy.mask(Map.of("extras", Map.of("new-vendor-extra", List.of(TUNNEL),
                "install-on", List.of(TUNNEL, "Any", COMMUNITY_ID), "content", List.of(TUNNEL))), "", names, ips);
        var extras = (Map<?, ?>) shown.get("extras");
        assertEquals(List.of("Withheld in AIView"), extras.get("new-vendor-extra"));
        String object = names.maskPolicyName("object", TUNNEL);
        assertEquals(List.of(object, "Any", COMMUNITY_ID), extras.get("install-on"));
        assertEquals(List.of(object), extras.get("content"));
    }

    private static Map<String, String> objectNames(JsonNode objects) {
        Map<String, String> out = new HashMap<>();
        for (JsonNode object : objects) if (!object.path("type").asText().equals("any")) out.put(object.path("id").asText(), object.path("name").asText());
        return out;
    }

    /** One stored history row as the policy changes page answers it to a masked role. */
    private JsonNode history(String changes) {
        var row = new PolicyChangeRepository.Row(1, "p1", "r1", "uuid:opaque-001", "modified", "2026-11-09T00:00:00Z", true, null, changes,
                "{\"name\":\"POL-ALPHA-02\",\"targets\":[]}", "FW-TANGO-04 rule", 1, false);
        return mapper.valueToTree(new PolicyChangesService(mock(PolicyChangeRepository.class), mapper, names, ips).project(row, true));
    }

    /** The first reference of one changed cell as the change investigation answers it to a masked role. */
    private JsonNode investigated(String cell, Map<String, Object> reference) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("projection", "MASKED");
        body.put("rows", List.of(Map.of("cells", List.of(Map.of("cell", cell, "before", List.of(reference))))));
        return mapper.valueToTree(PolicyChangeInvestigationPrivacy.mask(body, names, ips))
                .path("rows").path(0).path("cells").path(0).path("before").path(0);
    }
}
