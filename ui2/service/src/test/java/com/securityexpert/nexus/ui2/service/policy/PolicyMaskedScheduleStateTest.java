package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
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
 * AGENTS.md "UNKNOWN / fail-closed law" on the AIView path: a rule whose schedule was not collected has the same schedule state
 * and the same answer to every schedule filter in the masked view as in the raw one. Synthetic configuration only.
 */
class PolicyMaskedScheduleStateTest {
    private static final Instant NOW = Instant.parse("2026-11-26T12:00:00Z");
    private static final List<String> SCHEDULE_QUERIES = List.of("schedule='always'", "schedule='active'", "schedule='upcoming'",
            "schedule='expired'", "time='any'", "time='bound'", "expired=true", "expired=false", "expiring=true", "expiring=false",
            "recurring=true", "recurring=false", "NOT schedule='always'", "NOT expired=true", "schedule='always' OR time='any'");

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyQueryService service = new PolicyQueryService(mock(TransactionBoundary.class), mapper,
            names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));

    /** One FortiOS 7.4 policy; {@code scheduleLine} is the whole line ("" = no schedule line). */
    private static PolicySnapshot fortiGate(String scheduleLine) {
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
                """ + scheduleLine + """
                    next
                end
                """;
        return FortiGatePolicyMapper.map("dev-fgt-1", "FW-ROMEO-01", "2026-11-14T02:00:00Z", "artefact",
                FortiGateConfigPolicyParser.parse(config)).get(0);
    }

    private static Rule policyRule(PolicySnapshot s) {
        return s.sections().stream().filter(x -> "FGT firewall policy".equals(x.source())).findFirst().orElseThrow().rules().get(0);
    }

    private static PolicySnapshot oneRule(String vendor, Map<String, List<String>> extras) {
        var metadata = new Metadata("policy-1", "source-1", "MGR-BRAVO-01", vendor, "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
                "2026-11-14T02:00:00Z", "artefact", List.of());
        var any = new Cell(List.of("any"), false);
        var rule = new Rule("r1", "uuid-r1", 1, "FW-TANGO-04 rule", true, any, any, any, new Cell(List.of(), false), "Accept", "Log", "", extras);
        return new PolicySnapshot(metadata, List.of(new Section("sec-1", "OBJ-LAYER-01", "layer", null, List.of(rule))),
                Map.of("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED")));
    }

    /** The list body as the caller gets it: {@code page} matches on the masked view, the response advice masks what is shown. */
    private JsonNode shown(PolicySnapshot s, String query, boolean masked) {
        var body = service.page(s, 0, query, masked).body();
        return mapper.valueToTree(masked ? PolicyPrivacy.mask(body, "", names, ips) : body);
    }

    private JsonNode listed(PolicySnapshot s, String query, boolean masked, String id) {
        JsonNode body = shown(s, query, masked);
        for (JsonNode section : body.path("sections"))
            for (JsonNode rule : section.path("rules")) if (rule.path("id").asText().equals(id)) return rule;
        return null;
    }

    private String csv(PolicySnapshot s, String query, boolean masked) {
        return new String(service.rulesCsv(s, query, masked, "", 90, "", "").body(), StandardCharsets.UTF_8);
    }

    private long csvRows(PolicySnapshot s, String query, boolean masked) {
        return Arrays.stream(csv(s, query, masked).split("\r\n")).skip(1).filter(line -> !line.isBlank()).count();
    }

    private void sameInBothViews(PolicySnapshot s, String id, String status) {
        for (boolean masked : List.of(false, true))
            assertEquals(status, listed(s, "", masked, id).path("timeStatus").asText(), "masked=" + masked);
        for (String query : SCHEDULE_QUERIES) {
            assertEquals(listed(s, query, false, id) != null, listed(s, query, true, id) != null, "list: " + query);
            assertEquals(csvRows(s, query, false), csvRows(s, query, true), "file: " + query);
        }
    }

    @Test void anUncollectedFortiGateScheduleStaysUnknownInTheMaskedViewToo() {
        var s = fortiGate("");
        var rule = policyRule(s);
        assertEquals(List.of("schedule"), rule.extras().get("fgt-missing-default"));
        sameInBothViews(s, rule.id(), "unknown");
        for (String query : SCHEDULE_QUERIES) assertNull(listed(s, query, true, rule.id()), "UNKNOWN decides no filter: " + query);
    }

    @Test void everySettingNameTheMapperWritesForABarePolicyPassesTheMask() {
        var s = fortiGate("""
                    next
                    edit 2
                """);
        var bare = s.sections().stream().filter(x -> "FGT firewall policy".equals(x.source())).findFirst().orElseThrow().rules().get(1);
        var written = bare.extras().get("fgt-missing-default");
        assertTrue(written.size() > 3 && written.contains("schedule"), "a bare policy leaves several settings unproven: " + written);
        assertEquals(written, mapper.convertValue(listed(s, "", true, bare.id()).path("extras").path("fgt-missing-default"), List.class));
        sameInBothViews(s, bare.id(), "unknown");
    }

    @Test void anExplicitAlwaysScheduleStillReadsAlwaysInBothViews() {
        var s = fortiGate("        set schedule \"always\"\n");
        var id = policyRule(s).id();
        sameInBothViews(s, id, "always");
        assertNotNull(listed(s, "schedule='always'", true, id));
    }

    @Test void theOtherNotCollectedTimeMarkerStaysUnknownInTheMaskedViewToo() {
        var s = oneRule("PAN", Map.of("time-uncollected", List.of("true")));
        sameInBothViews(s, "r1", "unknown");
        for (String query : SCHEDULE_QUERIES) assertNull(listed(s, query, true, "r1"), query);
    }

    @Test void onlyTheClosedSettingNamesPassTheMask() {
        // Built at run time, so it is in no list the product holds.
        String unknown = String.join("-", "FW", "TANGO", "UNLISTED", "SETTING");
        var s = oneRule("FGT", Map.of("fgt-missing-default", List.of("schedule", unknown)));
        sameInBothViews(s, "r1", "unknown");
        var row = listed(s, "", true, "r1");
        assertEquals(List.of("schedule", "Withheld in AIView"),
                mapper.convertValue(row.path("extras").path("fgt-missing-default"), List.class));
        assertFalse(shown(s, "", true).toString().contains(unknown));
        assertFalse(csv(s, "", true).contains(unknown));
    }
}
