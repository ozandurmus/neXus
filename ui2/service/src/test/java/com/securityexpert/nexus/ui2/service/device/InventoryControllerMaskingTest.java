package com.securityexpert.nexus.ui2.service.device;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.inventory.ClusterInventoryMerger;
import com.securityexpert.nexus.ui2.service.device.inventory.InventoryCollectService;
import com.securityexpert.nexus.ui2.service.device.inventory.InventoryQueryService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class InventoryControllerMaskingTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern IPV4 = Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b");
    private static final List<String> ADDRESSES = List.of(
            "192.0.2.10/24", "198.51.100.20/24", "198.51.100.21", "192.0.2.17/0", "2001:db8::10/64");
    private static final List<String> SPECIAL = List.of("0.0.0.0/0", "127.0.0.1/8", "169.254.0.1/16", "224.0.0.1/4", "255.255.255.255");
    private final byte[] key = String.join("-", "synthetic", "inventory", "mask", "key", "0001")
            .getBytes(StandardCharsets.UTF_8);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(key);
    private final PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(
            ips, new TopologyNamePseudonymizer(key));

    @Test
    void specialRoutesPassThroughWhileIdentityAddressesUseReservedSpace() {
        var body = Map.of("routes", SPECIAL.stream().map(ip -> Map.of("destination", ip)).toList(),
                "address", ADDRESSES.get(0));
        JsonNode masked = JSON.valueToTree(advice.maskObject(body, null));
        assertThat(masked.get("address").asText()).matches("(?:24[0-9]|25[0-5])\\..*/24");
        for (int i = 0; i < SPECIAL.size(); i++) {
            assertThat(masked.get("routes").get(i).get("destination").asText()).isEqualTo(SPECIAL.get(i));
        }
    }

    @Test
    void bluecoatRoutingIsMaskedOnDeviceAndClusterEndpoints() throws Exception {
        verifyInventoryEndpoints("bluecoat");
    }

    @Test
    void paloAltoPrimarySecondaryAndIpv6AddressesAreMaskedOnBothEndpoints() throws Exception {
        verifyInventoryEndpoints("paloalto");
    }

    /** The Cisco ASA pair's cluster view for aiview: the member names and the pair reference are pseudonyms. */
    @Test
    void asaFailoverPairNamesAndReferenceAreMaskedInTheClusterView() throws Exception {
        String ref = "asa-failover|" + "0".repeat(16);
        String name = "fw-tango-04";
        var members = java.util.stream.Stream.of("active", "standby").map(role -> new DeviceSummaryRecord(
                "synthetic-asa-" + role, "gateway", "cisco_asa", DeviceEnrollmentState.ENROLLED, Optional.of(name),
                Optional.empty(), Optional.empty(), Optional.of(role), Optional.of(ref))).toList();
        var query = mock(InventoryQueryService.class);
        when(query.clusterInventory(eq(ref), any())).thenReturn(
                new InventoryQueryService.ClusterInventoryOutcome.Found(ref, members, List.of()));
        var mvc = MockMvcBuilders.standaloneSetup(new InventoryController(query, mock(InventoryCollectService.class)))
                .setControllerAdvice(advice).build();

        var masked = mvc.perform(get("/clusters/{ref}/inventory", ref).requestAttr(
                GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true)).andExpect(status().isOk()).andReturn();
        JsonNode body = JSON.readTree(masked.getResponse().getContentAsString());

        assertThat(body.toString()).doesNotContain(name).doesNotContain(ref);
        assertThat(body.get("members")).hasSize(2)
                .allSatisfy(member -> assertThat(member.get("hostname").asText()).isNotBlank());
        assertThat(body.get("cluster_member_ref").asText()).isNotBlank();
    }

    private void verifyInventoryEndpoints(String vendor) throws Exception {
        String deviceId = "synthetic-" + vendor;
        var iface = new InventoryInterface("if-1", "ethernet1/1", Optional.empty(), "physical", "up",
                List.of(new InventoryAddress("a1", ADDRESSES.get(0), "ipv4", "member"),
                        new InventoryAddress("a2", ADDRESSES.get(1), "ipv4", "member"),
                        new InventoryAddress("a3", ADDRESSES.get(4), "ipv6", "member")));
        var routes = List.of(
                new InventoryRoute("r1", ADDRESSES.get(1), Optional.of(ADDRESSES.get(2)),
                        Optional.of("ethernet1/1"), "static", Optional.empty()),
                new InventoryRoute("r2", ADDRESSES.get(3), Optional.empty(), Optional.empty(), "static", Optional.empty()));
        var run = new InventoryRun("run-1", deviceId, "job-1", Instant.parse("2026-10-04T00:00:00Z"), 1,
                List.of(new InventoryContext("physical", List.of(iface), routes)));
        var query = mock(InventoryQueryService.class);
        when(query.deviceInventory(eq(deviceId), any())).thenReturn(new InventoryQueryService.DeviceInventoryOutcome.Found(
                deviceId, Optional.of(run)));
        when(query.jobFor(run)).thenReturn(Optional.empty());
        when(query.clusterInventory(eq("CLS-TEST-01"), any())).thenReturn(new InventoryQueryService.ClusterInventoryOutcome.Found(
                "CLS-TEST-01", List.of(), ClusterInventoryMerger.merge(List.of(deviceId), Map.of(deviceId, run))));
        var controller = new InventoryController(query, mock(InventoryCollectService.class));
        var mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(advice).build();
        var paths = List.of("/devices/" + deviceId + "/inventory", "/clusters/CLS-TEST-01/inventory");
        var rawBodies = List.of(controller.getDeviceInventory(deviceId).getBody(),
                controller.getClusterInventory("CLS-TEST-01").getBody());
        for (int i = 0; i < paths.size(); i++) {
            var masked = mvc.perform(get(paths.get(i)).requestAttr(
                    GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true)).andExpect(status().isOk()).andReturn();
            assertThat(masked.getResponse().getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isEqualTo("true");
            JsonNode body = JSON.readTree(masked.getResponse().getContentAsString());
            assertOnlyMaskedIps(body, maskedIps());
            String text = body.toString();
            for (String source : ADDRESSES) {
                assertThat(text).doesNotContain(source.split("/")[0]);
            }
            assertThat(text).contains("[REDACTED_IP]", ips.mask(ADDRESSES.get(0)), ips.mask(ADDRESSES.get(1)));
            var admin = mvc.perform(get(paths.get(i)).requestAttr(
                    GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, false)).andExpect(status().isOk()).andReturn();
            assertThat(admin.getResponse().getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isNull();
            assertThat(JSON.readTree(admin.getResponse().getContentAsString()))
                    .isEqualTo(JSON.valueToTree(rawBodies.get(i)));
        }
    }

    /** V184 (path analysis A1): the new name-bearing value is masked for aiview; the new facts pass unchanged. */
    @Test
    void routingContextAndRouteTableShareOneVrfPseudonymAndNewRouteFactsPassThrough() throws Exception {
        String deviceId = "synthetic-pan-a1";
        String vr = "VR-SYNTH-DMZ";
        var iface = new InventoryInterface("if-1", "ethernet1/3", Optional.empty(), "physical", "up",
                List.of(new InventoryAddress("a1", ADDRESSES.get(0), "ipv4", "member")), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.of(vr), Optional.of(InventoryInterface.GRADE_RUNTIME));
        var route = new InventoryRoute("r1", ADDRESSES.get(1), Optional.of(ADDRESSES.get(2)), Optional.of("ethernet1/3"),
                "static", Optional.of(vr), Optional.of(false), Optional.of(true), Optional.of(200L),
                Optional.of(InventoryRoute.NEXT_HOP_IP));
        var unknown = new InventoryRoute("r2", ADDRESSES.get(3), Optional.empty(), Optional.empty(), "static",
                Optional.empty());
        var run = new InventoryRun("run-1", deviceId, "job-1", Instant.parse("2026-11-04T00:00:00Z"), 1,
                List.of(new InventoryContext("1", List.of(iface), List.of(route, unknown))));
        var query = mock(InventoryQueryService.class);
        when(query.deviceInventory(eq(deviceId), any())).thenReturn(new InventoryQueryService.DeviceInventoryOutcome.Found(
                deviceId, Optional.of(run)));
        when(query.jobFor(run)).thenReturn(Optional.empty());
        var controller = new InventoryController(query, mock(InventoryCollectService.class));
        var mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(advice).build();

        var masked = mvc.perform(get("/devices/" + deviceId + "/inventory").requestAttr(
                GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true)).andExpect(status().isOk()).andReturn();
        JsonNode body = JSON.readTree(masked.getResponse().getContentAsString());
        assertThat(body.toString()).doesNotContain(vr);
        assertOnlyMaskedIps(body, maskedIps());
        JsonNode context = body.get("contexts").get(0);
        String maskedContext = context.get("interfaces").get(0).get("routing_context").asText();
        assertThat(maskedContext).isNotBlank().isNotEqualTo(vr);
        assertThat(context.get("routes").get(0).get("table").asText()).isEqualTo(maskedContext);
        assertThat(context.get("interfaces").get(0).get("evidence_grade").asText()).isEqualTo("RUNTIME");
        JsonNode maskedRoute = context.get("routes").get(0);
        assertThat(maskedRoute.get("is_active").asBoolean()).isFalse();
        assertThat(maskedRoute.get("is_ecmp").asBoolean()).isTrue();
        assertThat(maskedRoute.get("metric").asLong()).isEqualTo(200L);
        assertThat(maskedRoute.get("next_hop_kind").asText()).isEqualTo("IP");
        JsonNode unknownRoute = context.get("routes").get(1);
        for (String field : List.of("is_active", "is_ecmp", "metric", "next_hop_kind")) {
            assertThat(unknownRoute.get(field).isNull()).as(field + " UNKNOWN stays null").isTrue();
        }

        var admin = mvc.perform(get("/devices/" + deviceId + "/inventory").requestAttr(
                GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, false)).andExpect(status().isOk()).andReturn();
        JsonNode raw = JSON.readTree(admin.getResponse().getContentAsString()).get("contexts").get(0);
        assertThat(raw.get("interfaces").get(0).get("routing_context").asText()).isEqualTo(vr);
        assertThat(raw.get("routes").get(0).get("table").asText()).isEqualTo(vr);
    }

    @Test
    void addressListsAndGatewayVariantsAreRecursivelyMaskedWithoutMutatingInput() {
        var body = Map.of("contexts", List.of(Map.of(
                "routes", List.of(Map.of("destination", List.of(ADDRESSES.get(1), ADDRESSES.get(3)),
                        "next_hop", List.of(ADDRESSES.get(2)), "gateway", ADDRESSES.get(2))),
                "interfaces", List.of(Map.of("address", List.of(ADDRESSES.get(0), ADDRESSES.get(4)),
                        "ip_addresses", List.of(ADDRESSES.get(1), ADDRESSES.get(4)),
                        "addresses", List.of(ADDRESSES.get(1), ADDRESSES.get(4)),
                        "secondary_addresses", List.of(Map.of("address", ADDRESSES.get(2))),
                        "alternate_addresses", ADDRESSES.get(0) + ", " + ADDRESSES.get(1),
                        "ipv6_addresses", List.of(ADDRESSES.get(4)))))));
        String original = JSON.valueToTree(body).toString();
        JsonNode masked = JSON.valueToTree(advice.maskObject(body, null));
        assertOnlyMaskedIps(masked, maskedIps());
        assertThat(masked.toString()).doesNotContain("2001:db8", "192.0.2.", "198.51.100.");
        assertThat(JSON.valueToTree(body).toString()).isEqualTo(original);
    }

    private Set<String> maskedIps() {
        Set<String> expected = new HashSet<>();
        for (String source : ADDRESSES) {
            var matcher = IPV4.matcher(ips.mask(source));
            while (matcher.find()) expected.add(matcher.group());
        }
        return expected;
    }

    /** Walk every DTO leaf; a new address-bearing field must never silently bypass the projection. */
    private static void assertOnlyMaskedIps(JsonNode node, Set<String> expected) {
        if (node.isTextual()) {
            var matcher = IPV4.matcher(node.textValue());
            while (matcher.find()) assertThat(expected).contains(matcher.group());
        } else {
            node.elements().forEachRemaining(child -> assertOnlyMaskedIps(child, expected));
        }
    }
}
