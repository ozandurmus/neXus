package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobEvent;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

class PrivacyMaskingResponseBodyAdviceTest {
    @Test
    @SuppressWarnings("unchecked")
    void sshObservationMasksDeviceAndManagerIdentityButPreservesFingerprints() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        var body = Map.of("hostname", "synthetic-edge.example.invalid", "serial_number", "SYNTHETIC-SERIAL",
                "presented_fingerprint", "a".repeat(64), "expected_fingerprint_prefix", "b".repeat(16),
                "model", "Synthetic model", "software_version", "1.2.3.4");
        var result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(result.get("hostname")).isNotEqualTo(body.get("hostname"));
        assertThat(result.get("serial_number")).isNotEqualTo(body.get("serial_number"));
        assertThat(result.get("presented_fingerprint")).isEqualTo(body.get("presented_fingerprint"));
        assertThat(result.get("expected_fingerprint_prefix")).isEqualTo(body.get("expected_fingerprint_prefix"));
        assertThat(result.get("software_version")).isEqualTo("1.2.3.4");
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksStoredObservedValuesForDeviceReportsAndPreservesStaticGuidance() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> guidance = Map.of("summary", "Review access", "steps", List.of("Review permitted sources"),
                "references", List.of("Vendor management guide"));
        Map<String, Object> body = Map.of("hostname", "synthetic-edge.example.invalid", "device_id", "opaque-device",
                "items", List.of(Map.of("observedValue", "synthetic-edge.example.invalid at 192.0.2.10",
                        "guidance", guidance)));
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        var item = ((List<Map<String, Object>>) result.get("items")).get(0);
        assertThat(item.get("observedValue").toString()).doesNotContain("synthetic-edge.example.invalid", "192.0.2.10");
        assertThat(item.get("guidance")).isEqualTo(guidance);
        assertThat(result.get("device_id")).isEqualTo("opaque-device");
        assertThat(body.toString()).contains("192.0.2.10");
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }

    private String adviceIp() {
        return new SubnetPreservingIpMasker("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8)).mask("192.0.2.2");
    }

    private PrivacyMaskingResponseBodyAdvice advice;
    private TopologyNamePseudonymizer topologyPseudonymizer;
    private HttpServletRequest httpRequest;
    private ServletServerHttpRequest serverRequest;

    @BeforeEach
    void setUp() {
        byte[] testKey = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        SubnetPreservingIpMasker ipMasker = new SubnetPreservingIpMasker(testKey);
        topologyPseudonymizer = new TopologyNamePseudonymizer(testKey);
        advice = new PrivacyMaskingResponseBodyAdvice(ipMasker, topologyPseudonymizer);

        httpRequest = mock(HttpServletRequest.class);
        serverRequest = mock(ServletServerHttpRequest.class);
        when(serverRequest.getServletRequest()).thenReturn(httpRequest);
    }

    /** V458: the masked persona sees that a manager is paused, since when, and never who, which name or an address. */
    @Test
    @SuppressWarnings("unchecked")
    void managerReadsStateIsVisibleToAiviewWithNameActorAndReasonMasked() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        var row = Map.of("device_id", "opaque-manager-1", "hostname", "mgr-lab-01", "paused_at", "2026-12-25T23:01:00Z",
                "paused_by", "synthetic-person", "reason", "cloning on 192.0.2.10", "reminder", false);
        var result = (Map<String, Object>) advice.beforeBodyWrite(Map.of("managers_total", 1, "paused", List.of(row)),
                null, null, null, serverRequest, null);
        var masked = ((List<Map<String, Object>>) result.get("paused")).get(0);

        assertThat(masked.get("device_id")).isEqualTo("opaque-manager-1");
        assertThat(masked.get("paused_at")).isEqualTo("2026-12-25T23:01:00Z");
        assertThat(masked.get("hostname")).isNotEqualTo("mgr-lab-01");
        assertThat(masked.get("paused_by")).isNotEqualTo("synthetic-person");
        assertThat(masked.get("reason").toString()).doesNotContain("192.0.2.10");
    }

    @Test
    void masksCertificateCommonNamesInNestedEvidence() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        var cert = Map.of("subject_cn", "synthetic-appliance.example.invalid", "issuer_cn", "synthetic-issuer.example.invalid",
                "fingerprint_sha256", "a".repeat(64), "not_after", "2030-01-01T00:00:00Z");
        Object masked = advice.beforeBodyWrite(Map.of("certificates", List.of(cert)), null, null, null, serverRequest, null);
        assertThat(masked.toString()).doesNotContain("synthetic-appliance.example.invalid", "synthetic-issuer.example.invalid");
        assertThat(masked.toString()).contains("a".repeat(64), "2030-01-01T00:00:00Z");
    }

    @Test
    void masksControlDetailTextAndHostnameButPreservesDeviceId() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(Map.of("devices", List.of(Map.of(
                "device_id", "opaque-device-1", "hostname", "edge-lab-01",
                "observed_value", "192.0.2.10/24", "message", "edge-lab-01 at 192.0.2.10"))),
                null, null, null, serverRequest, null);
        @SuppressWarnings("unchecked")
        Map<String, Object> device = ((List<Map<String, Object>>) result.get("devices")).get(0);
        assertThat(device.get("device_id")).isEqualTo("opaque-device-1");
        assertThat(device.get("hostname")).isNotEqualTo("edge-lab-01");
        assertThat((String) device.get("observed_value")).doesNotContain("192.0.2.10");
        assertThat((String) device.get("message")).doesNotContain("192.0.2.10", "edge-lab-01");
    }

    @Test
    void passesAMaskedChangeFeedThroughUntouchedAndRefusesAnUnmaskedOneForAiview() {
        org.springframework.http.server.ServerHttpResponse response = mock(org.springframework.http.server.ServerHttpResponse.class);
        org.springframework.http.HttpHeaders headers = new org.springframework.http.HttpHeaders();
        when(response.getHeaders()).thenReturn(headers);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = Map.of("events", List.of(Map.of("device_name", "FW-TANGO-04", "actor", "USR-0123456789")));
        Object out = advice.beforeBodyWrite(new com.securityexpert.nexus.ui2.service.changes.ChangeFeedResponse(true, body),
                null, null, null, serverRequest, response);
        assertThat(out).isSameAs(body);
        assertThat(headers.getFirst(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isEqualTo("true");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> advice.beforeBodyWrite(
                new com.securityexpert.nexus.ui2.service.changes.ChangeFeedResponse(false, body), null, null, null, serverRequest, response));
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        assertThat(advice.beforeBodyWrite(new com.securityexpert.nexus.ui2.service.changes.ChangeFeedResponse(false, body),
                null, null, null, serverRequest, response)).isSameAs(body);
    }

    @Test
    void passesMaskedDeviceEventsThroughUntouchedAndRefusesUnmaskedOnesForAiview() {
        org.springframework.http.server.ServerHttpResponse response = mock(org.springframework.http.server.ServerHttpResponse.class);
        org.springframework.http.HttpHeaders headers = new org.springframework.http.HttpHeaders();
        when(response.getHeaders()).thenReturn(headers);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = Map.of("devices", List.of(Map.of("label", "FW-TANGO-04", "link", Map.of("device_id", "dev-1"))));
        Object out = advice.beforeBodyWrite(new com.securityexpert.nexus.ui2.service.packetanalysis.PacketDeviceEventsResponse(true, body),
                null, null, null, serverRequest, response);
        assertThat(out).isSameAs(body);
        assertThat(headers.getFirst(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isEqualTo("true");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> advice.beforeBodyWrite(
                new com.securityexpert.nexus.ui2.service.packetanalysis.PacketDeviceEventsResponse(false, body), null, null, null, serverRequest, response));
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        assertThat(advice.beforeBodyWrite(new com.securityexpert.nexus.ui2.service.packetanalysis.PacketDeviceEventsResponse(false, body),
                null, null, null, serverRequest, response)).isSameAs(body);
    }

    @Test
    void marksAMaskedResponseWithTheMaskedHeaderAndOnlyThat() {
        org.springframework.http.server.ServerHttpResponse masked = mock(org.springframework.http.server.ServerHttpResponse.class);
        org.springframework.http.HttpHeaders maskedHeaders = new org.springframework.http.HttpHeaders();
        when(masked.getHeaders()).thenReturn(maskedHeaders);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        advice.beforeBodyWrite(Map.of("device_id", "x"), null, null, null, serverRequest, masked);
        assertThat(maskedHeaders.getFirst(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isEqualTo("true");

        org.springframework.http.server.ServerHttpResponse plain = mock(org.springframework.http.server.ServerHttpResponse.class);
        org.springframework.http.HttpHeaders plainHeaders = new org.springframework.http.HttpHeaders();
        when(plain.getHeaders()).thenReturn(plainHeaders);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(null);
        advice.beforeBodyWrite(Map.of("device_id", "x"), null, null, null, serverRequest, plain);
        assertThat(plainHeaders.getFirst(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isNull();
    }

    @Test
    void returnsUnmaskedDataWhenNotReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(null);

        Map<String, Object> body = Map.of(
                "device_id", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "hostname", "FW-CKP-EXAMPLEBANKMOBAPP-AA-1",
                "cluster_member_ref", "FW-CKP-EXAMPLEBANKMOBAPP-AA-CLS"
        );

        Object result = advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(result).isSameAs(body);
    }

    @Test
    void missingHostnameRemainsMissingForBothSessionKinds() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", "148bd45b-e5b4-490b-95c5-54862e2d63d0");
        body.put("hostname", null);
        body.put("management_ip", "192.0.2.10");

        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        @SuppressWarnings("unchecked")
        Map<String, Object> unmasked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);

        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);

        assertThat(unmasked.get("hostname")).isNull();
        assertThat(masked.get("hostname")).isNull();
    }

    @Test
    void productFactsAreNeverReadAsAddressesOrNames() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("virtual_system", "SG-EXAMPLEBANK-1");
        member.put("address", "192.0.2.14");
        member.put("platform", "Reporter");
        member.put("hardware_type", "SG-Enterprise");
        member.put("hypervisor", "SGOS 7.4.15.1 SWG Edition (build 307841)");

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(Map.of("grid_members", List.of(member)), null, null,
                null, serverRequest, null);
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = ((List<Map<String, Object>>) result.get("grid_members")).get(0);
        assertThat((String) masked.get("virtual_system")).doesNotContain("EXAMPLEBANK");
        assertThat((String) masked.get("address")).doesNotContain("192.0.2.14");
        assertThat(masked.get("platform")).isEqualTo("Reporter");
        assertThat(masked.get("hardware_type")).isEqualTo("SG-Enterprise");
        assertThat(masked.get("hypervisor")).isEqualTo("SGOS 7.4.15.1 SWG Edition (build 307841)");
    }

    @Test
    void managedDeviceHealthKeepsItsStateAndMasksItsTextsForAiview() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("virtual_system", "SG-EXAMPLEBANK-1");
        member.put("address", "192.0.2.14");
        member.put("services", List.of());
        member.put("grid_master", false);
        member.put("health_state", "ERROR");
        member.put("health_errors", 1);
        member.put("health_checked_at", "2026-11-24T10:12:23");
        member.put("health_messages", List.of("Error: cannot reach 198.51.100.7 for SG-EXAMPLEBANK-1"));

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(Map.of("grid_members", List.of(member)), null, null,
                null, serverRequest, null);
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = ((List<Map<String, Object>>) result.get("grid_members")).get(0);
        assertThat(masked.get("health_state")).isEqualTo("ERROR");
        assertThat(masked.get("health_errors")).isEqualTo(1);
        assertThat(masked.get("health_checked_at")).isEqualTo("2026-11-24T10:12:23");
        assertThat(masked.get("health_messages").toString()).doesNotContain("198.51.100.7", "EXAMPLEBANK");
    }

    @Test
    void gridSummaryMasksNetworkAndLicenseMember() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = Map.of("grid_summary", Map.of(
                "top_networks", List.of(Map.of("network", "192.0.2.0/24", "percent", 87.5)),
                "licenses", List.of(Map.of("member", "ns2.example", "type", "DNS"))));
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        @SuppressWarnings("unchecked")
        Map<String, Object> summary = (Map<String, Object>) masked.get("grid_summary");
        @SuppressWarnings("unchecked")
        String network = (String) ((Map<String, Object>) ((List<?>) summary.get("top_networks")).get(0)).get("network");
        @SuppressWarnings("unchecked")
        String member = (String) ((Map<String, Object>) ((List<?>) summary.get("licenses")).get(0)).get("member");
        assertThat(network).isNotEqualTo("192.0.2.0/24");
        assertThat(member).isNotEqualTo("ns2.example");
    }

    @Test
    void aPermanentLicenseRowMasksItsMemberLikeADatedOne() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = Map.of("grid_summary", Map.of("licenses", List.of(
                Map.of("member", "ns2.example", "type", "DNS", "expiry_date", "2027-01-01"),
                Map.of("member", "ns2.example", "type", "GRID", "expiration_status", "PERMANENT"))));
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> licenses = (List<Map<String, Object>>) ((Map<String, Object>) masked.get("grid_summary")).get("licenses");
        assertThat(licenses.get(0).get("member")).isNotEqualTo("ns2.example");
        assertThat(licenses.get(1).get("member")).isEqualTo(licenses.get(0).get("member"));
    }

    @Test
    void masksDeviceSummaryListForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        Map<String, Object> dev1 = new LinkedHashMap<>();
        dev1.put("device_id", "148bd45b-e5b4-490b-95c5-54862e2d63d0");
        dev1.put("hostname", "FW-CKP-EXAMPLEBANKMOBAPP-AA-1");
        dev1.put("cluster_member_ref", "FW-CKP-EXAMPLEBANKMOBAPP-AA-CLS");
        dev1.put("virtual_systems", "VS-APP, VS-DB");
        dev1.put("latest_job_terminal_reason", "connect_failed to 192.0.2.2: timed out");

        Map<String, Object> body = Map.of("devices", List.of(dev1));

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);

        assertThat(result).isNotSameAs(body);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> devices = (List<Map<String, Object>>) result.get("devices");
        assertThat(devices).hasSize(1);

        Map<String, Object> maskedDev = devices.get(0);
        assertThat(maskedDev.get("device_id")).isEqualTo("148bd45b-e5b4-490b-95c5-54862e2d63d0");
        assertThat((String) maskedDev.get("hostname")).startsWith("FW-").doesNotContain("EXAMPLEBANK");
        assertThat((String) maskedDev.get("cluster_member_ref")).startsWith("CLS-").doesNotContain("EXAMPLEBANK");
        assertThat((String) maskedDev.get("virtual_systems")).doesNotContain("VS-APP");
        assertThat((String) maskedDev.get("latest_job_terminal_reason")).doesNotContain("192.0.2.2").contains(adviceIp());

        // In-memory original map must NOT be mutated
        assertThat(dev1.get("hostname")).isEqualTo("FW-CKP-EXAMPLEBANKMOBAPP-AA-1");
    }

    @Test
    void failoverIdsRemainOpaqueAndVsMatchesDeviceList() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        String cluster = "CLS-TEST-01";
        String vs = "VS-TEST-APP (VSID 13)";
        String id = "opaque-CLS-TEST-01-VS-TEST-APP (VSID 13)";
        @SuppressWarnings("unchecked")
        Map<String, Object> device = (Map<String, Object>) advice.beforeBodyWrite(
            Map.of("cluster_member_ref", cluster, "virtual_systems", vs), null, null, null, serverRequest, null);
        Map<String, Object> unit = new LinkedHashMap<>();
        unit.put("cluster_member_ref", cluster);
        unit.put("virtual_system", vs);
        for (String key : List.of("device_id", "unitId", "unit_id", "clusterId", "cluster_id",
                "runId", "run_id", "approvalId", "approval_id", "jobId", "job_id")) {
            unit.put(key, id);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> masked = (Map<String, Object>) advice.beforeBodyWrite(unit, null, null, null, serverRequest, null);
        assertThat(masked.get("virtual_system")).isEqualTo(device.get("virtual_systems"));
        assertThat(masked.get("cluster_member_ref")).isEqualTo(device.get("cluster_member_ref"));
        for (String key : List.of("device_id", "unitId", "unit_id", "clusterId", "cluster_id",
                "runId", "run_id", "approvalId", "approval_id", "jobId", "job_id")) {
            assertThat(masked.get(key)).as(key).isEqualTo(id);
        }
    }

    @Test
    void masksDeviceAndClusterInventoryForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        Map<String, Object> addr1 = Map.of("address", "192.0.2.1/24", "role", "cluster_virtual");
        Map<String, Object> addr2 = Map.of("address", "192.0.2.2/24", "role", "cluster_member");
        Map<String, Object> iface = Map.of("name", "eth1", "addresses", List.of(addr1, addr2));
        Map<String, Object> route = Map.of("destination", "10.50.0.0/16", "next_hop", "192.0.2.254");
        Map<String, Object> context = Map.of("context", "system", "interfaces", List.of(iface), "routes", List.of(route));

        Map<String, Object> clusterInventory = new LinkedHashMap<>();
        clusterInventory.put("cluster_member_ref", "FW-CKP-EXAMPLEBANKMOBAPP-AA-CLS");
        clusterInventory.put("contexts", List.of(context));
        clusterInventory.put("virtual_systems", List.of("VS-APP"));

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(clusterInventory, null, null, null, serverRequest, null);

        assertThat(result.get("cluster_member_ref").toString()).startsWith("CLS-").doesNotContain("EXAMPLEBANK");

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> contexts = (List<Map<String, Object>>) result.get("contexts");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ifaces = (List<Map<String, Object>>) contexts.get(0).get("interfaces");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> addrs = (List<Map<String, Object>>) ifaces.get(0).get("addresses");

        String maskedAddr1 = (String) addrs.get(0).get("address");
        String maskedAddr2 = (String) addrs.get(1).get("address");

        assertThat(maskedAddr1).doesNotContain("192.168.230");
        assertThat(maskedAddr2).doesNotContain("192.168.230");

        // Subnets must match between VIP and member in masked output!
        String sub1 = maskedAddr1.substring(0, maskedAddr1.lastIndexOf('.'));
        String sub2 = maskedAddr2.substring(0, maskedAddr2.lastIndexOf('.'));
        assertThat(sub1).isEqualTo(sub2);
    }

    @Test
    void masksTheJobLogPageForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        JobEvent event = new JobEvent("job-1", "cp_inventory_collect", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "real-gateway-name-7", "COMPLETED", "SUCCESS", null, Instant.now(), null, null);
        var page = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage(List.of(event), 1, 50, 1);

        var result = (com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage)
                advice.beforeBodyWrite(page, null, null, null, serverRequest, null);

        assertThat(result.total()).isEqualTo(1);
        assertThat(result.items().get(0).deviceName()).isNotEqualTo("real-gateway-name-7");
        assertThat(result.items().get(0).targetDeviceId()).isEqualTo("148bd45b-e5b4-490b-95c5-54862e2d63d0");
    }

    @Test
    void masksBothTheDomainAndThePolicyOfAOnePolicyReadJob() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        JobEvent event = new JobEvent("job-3", "cp_policy_collect", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "real-domain-name / real-policy-name", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null,
                "policy", "real-domain-name");

        var result = (JobEvent) advice.beforeBodyWrite(event, null, null, null, serverRequest, null);

        assertThat(result.deviceName()).isEqualTo(topologyPseudonymizer.maskDomainName("real-domain-name") + " / "
                + topologyPseudonymizer.maskPolicyName("policy", "real-policy-name"));
        assertThat(result.deviceName()).doesNotContain("real-domain-name").doesNotContain("real-policy-name");
    }

    @Test
    void theMaskedJobLogPageKeepsWhatItTellsTheUiAboutSortAndSearch() {
        // Security review 2026-11-05 M-2: the masked page says Target is not sortable and search matches ids only; the
        // advice rebuilt the page from four fields and would have dropped both. Cancellation stays off, as before.
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        JobEvent event = new JobEvent("job-1", "cp_inventory_collect", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "real-gateway-name-7", "COMPLETED", "SUCCESS", null, Instant.now(), null, null);
        var page = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage(List.of(event), 1, 50, 1, true,
                false, com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.SEARCH_SCOPE_IDS);

        var result = (com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage)
                advice.beforeBodyWrite(page, null, null, null, serverRequest, null);

        assertThat(result.targetSortable()).isFalse();
        assertThat(result.searchScope()).isEqualTo("ids");
        assertThat(result.canCancel()).isFalse();
        assertThat(result.items().get(0).deviceName()).isNotEqualTo("real-gateway-name-7");
    }

    @Test
    void keepsTheStoredLineCountOfAMaskedJobEvent() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        JobEvent event = new JobEvent("job-2", "cp_system_log_collect", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "real-gateway-name-7", "COMPLETED", "PARTIAL", "COLLECTED", Instant.now(), Instant.now(), 1_000L, true, 1234L);
        var page = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage(List.of(event), 1, 50, 1);

        var result = (com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage)
                advice.beforeBodyWrite(page, null, null, null, serverRequest, null);

        // A count is not an identity: it passes through the mask unchanged, while the transcript flag is stripped.
        assertThat(result.items().get(0).linesStored()).isEqualTo(1234L);
        assertThat(result.items().get(0).hasTranscript()).isFalse();
        assertThat(result.items().get(0).deviceName()).isNotEqualTo("real-gateway-name-7");
    }

    /**
     * Pins the masked Operations > Jobs backup page the e2e probe "aiview: a listed backup job transcript GET is
     * forbidden with HTTP 403" depends on, under the round 6 delimiter-wide name masking: the job id and job type pass
     * through verbatim (the probe reads the listed id), a delimited hostname in the reason is masked, and the transcript
     * flag is stripped so the list never offers a transcript affordance aiview cannot open (the content route stays 403).
     */
    @Test
    void maskedBackupJobPageKeepsTheOpaqueJobIdAndOffersNoTranscript() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        String jobId = "5f0c2a8e-1b7d-4c3e-9a41-0d2b6e8f7a10";
        JobEvent event = new JobEvent(jobId, "backup", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "synthetic-gw-backup", "COMPLETED", "SUCCESS", "archive_synthetic-gw-backup_2026.tgz stored",
                Instant.now(), Instant.now(), 1_000L, true);
        var page = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage(List.of(event), 1, 50, 1);

        var result = (com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage)
                advice.beforeBodyWrite(page, null, null, null, serverRequest, null);

        JobEvent masked = result.items().get(0);
        assertThat(masked.jobId()).isEqualTo(jobId);
        assertThat(masked.jobType()).isEqualTo("backup");
        assertThat(masked.hasTranscript()).isFalse();
        assertThat(masked.deviceName()).isNotEqualTo("synthetic-gw-backup");
        assertThat(masked.terminalReason()).doesNotContain("synthetic-gw-backup");
        assertThat(result.canCancel()).isFalse();
    }

    @Test
    void masksJobEventsForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        JobEvent event = new JobEvent("job-123", "DEVICE_INVENTORY", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "FAILED", "connect_failed to 192.0.2.2: timed out", Instant.now());

        List<JobEvent> jobEvents = List.of(event);

        @SuppressWarnings("unchecked")
        List<JobEvent> result = (List<JobEvent>) advice.beforeBodyWrite(jobEvents, null, null, null, serverRequest, null);

        assertThat(result).hasSize(1);
        JobEvent maskedEvent = result.get(0);
        assertThat(maskedEvent.jobId()).isEqualTo("job-123");
        assertThat(maskedEvent.targetDeviceId()).isEqualTo("148bd45b-e5b4-490b-95c5-54862e2d63d0");
        assertThat(maskedEvent.terminalReason()).doesNotContain("192.0.2.2").contains(adviceIp());
    }

    @Test
    void masksEveryJobTargetKindForReplayViewerWithoutLeakingRawValues() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        var deletedDevice = new JobEvent("j-del", "cp_inventory_collect", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                null, "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "device", null);
        var clusterJob = new JobEvent("j-cls", "pan_failover_readiness", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "raw-cluster-01", "COMPLETED", "READY", null, Instant.now(), null, null, false, null, "cluster", "raw-cluster-01");
        var failoverUnitJob = new JobEvent("j-vs", "cp_cluster_failover", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "VSID 2", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "failover_unit", "raw-cluster-01");
        var containerJob = new JobEvent("j-dom", "cp_policy_collect", "mgr-uuid-1",
                "raw-domain-alpha", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "policy_container", "run-1");
        var sourceJob = new JobEvent("j-src", "pan_policy_collect", "mgr-uuid-2",
                "192.0.2.50", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "policy_source", "run-2");
        var packetJob = new JobEvent("j-pkt", "packet_analysis_run", null,
                "raw-packet-case-title", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "packet_analysis_case", "case-1");
        var fleetJob = new JobEvent("j-flt", "cp_system_log_collect", null,
                "Fleet (24 devices)", "COMPLETED", "SUCCESS", null, Instant.now(), null, null, false, null, "fleet", null);
        var targetlessJob = new JobEvent("j-non", "cp_policy_collect", null,
                null, "FAILED", "FAILURE", null, Instant.now(), null, null, false, null, null, null);

        var page = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage(
                List.of(deletedDevice, clusterJob, failoverUnitJob, containerJob, sourceJob, packetJob, fleetJob, targetlessJob),
                1, 50, 8);
        var result = (com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage)
                advice.beforeBodyWrite(page, null, null, null, serverRequest, null);

        // No hostname recorded: a keyed gap token for the opaque device ID, never an invented FW- name.
        assertThat(result.items().get(0).deviceName()).matches("UNKNOWN-HOST-[0-9a-f]{6}");
        assertThat(result.items().get(1).deviceName()).startsWith("CLS-").doesNotContain("raw-cluster-01");
        assertThat(result.items().get(2).deviceName()).startsWith("VS-");
        assertThat(result.items().get(3).deviceName()).startsWith("DOM-").doesNotContain("raw-domain-alpha");
        assertThat(result.items().get(4).deviceName()).matches("UNKNOWN-HOST-[0-9a-f]{6}").doesNotContain("192.0.2.50");
        assertThat(result.items().get(4).deviceName()).isNotEqualTo(result.items().get(0).deviceName());
        assertThat(result.items().get(5).deviceName()).startsWith("OBJ-").doesNotContain("raw-packet-case-title");
        assertThat(result.items().get(6).deviceName()).isEqualTo("Fleet (24 devices)");
        assertThat(result.items().get(7).deviceName()).isNull();
    }

    @Test
    void masksJobFailureWithBothIpAndRawHostname() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        // Pre-register a device hostname
        advice.maskObject(Map.of("hostname", "FW-CKP-EXAMPLEBANKMOBAPP-AA-1"), null);

        JobEvent event = new JobEvent("job-999", "DEVICE_INVENTORY", "148bd45b-e5b4-490b-95c5-54862e2d63d0",
                "FAILED", "SSH connection to FW-CKP-EXAMPLEBANKMOBAPP-AA-1 at 192.0.2.2 timed out", Instant.now());

        @SuppressWarnings("unchecked")
        List<JobEvent> result = (List<JobEvent>) advice.beforeBodyWrite(List.of(event), null, null, null, serverRequest, null);

        assertThat(result).hasSize(1);
        String reason = result.get(0).terminalReason();
        assertThat(reason).doesNotContain("FW-CKP-EXAMPLEBANKMOBAPP-AA-1");
        assertThat(reason).doesNotContain("192.0.2.2");
        assertThat(reason).contains("FW-");
        assertThat(reason).contains(adviceIp());
    }

    @Test
    void masksClusterInventoryWithBareVipInheritingSlash23() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        Map<String, Object> vipAddr = Map.of("address", "10.230.4.11");
        Map<String, Object> m1Addr = Map.of("address", "10.230.4.12/23");
        Map<String, Object> m2Addr = Map.of("address", "10.230.4.13/23");

        Map<String, Object> iface = Map.of(
                "name", "eth6-01",
                "addresses", List.of(vipAddr),
                "member_addresses", Map.of(
                        "Member-1", List.of(m1Addr),
                        "Member-2", List.of(m2Addr)
                )
        );
        Map<String, Object> context = Map.of("context", "system", "interfaces", List.of(iface), "routes", List.of());
        Map<String, Object> clusterInventory = Map.of(
                "cluster_member_ref", "CLS-EXAMPLEBANK-PROD",
                "contexts", List.of(context)
        );

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(clusterInventory, null, null, null, serverRequest, null);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> contexts = (List<Map<String, Object>>) result.get("contexts");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ifaces = (List<Map<String, Object>>) contexts.get(0).get("interfaces");
        Map<String, Object> maskedIface = ifaces.get(0);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> vips = (List<Map<String, Object>>) maskedIface.get("addresses");
        @SuppressWarnings("unchecked")
        Map<String, List<Map<String, Object>>> memberAddrs = (Map<String, List<Map<String, Object>>>) maskedIface.get("member_addresses");

        String maskedVip = (String) vips.get(0).get("address");
        String maskedM1 = (String) memberAddrs.get("Member-1").get(0).get("address");

        assertThat(maskedVip).doesNotContain("/");
        assertThat(maskedM1).endsWith("/23");

        // Verify that masked VIP and masked member are in the EXACT same /23 subnet
        String[] vipParts = maskedVip.split("\\.");
        String[] m1Parts = maskedM1.substring(0, maskedM1.indexOf('/')).split("\\.");

        assertThat(vipParts[0]).isEqualTo(m1Parts[0]);
        assertThat(vipParts[1]).isEqualTo(m1Parts[1]);
        assertThat(Integer.parseInt(vipParts[2]) & ~1).isEqualTo(Integer.parseInt(m1Parts[2]) & ~1);
        assertThat(vipParts[3]).isEqualTo("11");
        assertThat(m1Parts[3]).isEqualTo("12");
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksManagementDomainsAndVirtualSystemsInTheManagementTree() {
        Map<String, Object> tree = Map.of("domains", List.of(Map.of("domain", "Retail_Banking_CMA",
                "nodes", List.of(Map.of("kind", "STANDALONE_VIRTUAL_SYSTEM", "virtual_system", "vs_payments")))));
        Map<String, Object> masked = (Map<String, Object>) advice.maskObject(tree, null);
        Map<String, Object> domain = ((List<Map<String, Object>>) masked.get("domains")).get(0);
        assertThat((String) domain.get("domain")).startsWith("DOM-").doesNotContain("Retail");
        assertThat(advice.maskObject(Map.of("domain", "Retail_Banking_CMA"), null)).isEqualTo(Map.of("domain", domain.get("domain")));
        Map<String, Object> vs = ((List<Map<String, Object>>) domain.get("nodes")).get(0);
        assertThat((String) vs.get("virtual_system")).doesNotContain("payments");
    }
    @Test
    void numericVsMasksOnlyItsIdentityFieldAndNeverPoisonsLaterResponses() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("virtual_system", "2");
        body.put("generated_at", "2026-10-02T03:50:21Z");
        body.put("date", "2026-10-02");
        body.put("build_id", "build-20261002-123");
        body.put("count", 122);
        body.put("count_text", "2");
        var masked = (Map<?, ?>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat((String) masked.get("virtual_system")).startsWith("VS-");
        for (String field : List.of("generated_at", "date", "build_id", "count", "count_text")) {
            assertThat(masked.get(field)).isEqualTo(body.get(field));
        }
        var later = Map.of("message", "Estate assurance · 122 devices · as of 2026-10-02 06:50:21 GMT+3");
        assertThat(advice.beforeBodyWrite(later, null, null, null, serverRequest, null)).isEqualTo(later);
    }


    /** V148: aiview keeps a link-layer address's vendor prefix only, and sees a stable pseudonym for a zone. */
    @Test
    @SuppressWarnings("unchecked")
    void masksInterfaceMacAddressesAndZonesForTheReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> iface = new LinkedHashMap<>();
        iface.put("name", "ethernet1/1");
        iface.put("mac_address", "00:1b:17:00:01:01");
        iface.put("zone", "synthetic-inside-zone");
        iface.put("member_macs", Map.of("opaque-member", "00:1c:7f:0a:0b:0c"));
        iface.put("member_zones", Map.of("opaque-member", "synthetic-inside-zone"));
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(Map.of("interfaces", List.of(iface)),
                null, null, null, serverRequest, null);
        var masked = ((List<Map<String, Object>>) result.get("interfaces")).get(0);
        assertThat(masked.get("mac_address")).isEqualTo("00:1b:17:**:**:**");
        assertThat(((Map<String, Object>) masked.get("member_macs")).get("opaque-member")).isEqualTo("00:1c:7f:**:**:**");
        String zone = String.valueOf(masked.get("zone"));
        assertThat(zone).startsWith("ZONE-").doesNotContain("synthetic-inside-zone");
        assertThat(((Map<String, Object>) masked.get("member_zones")).get("opaque-member")).isEqualTo(zone);
        assertThat(PrivacyMaskingResponseBodyAdvice.maskMac("garbage")).isEqualTo("[REDACTED_MAC]");
    }
    @Test
    @SuppressWarnings("unchecked")
    void masksTheElementsAMemberDifferenceNamesButKeepsCountsAndProductFacts() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> routes = new LinkedHashMap<>();
        routes.put("key", "routes");
        routes.put("label", "Routes");
        routes.put("note", "Routes by context, destination, next hop and interface.");
        routes.put("status", "DIFFERS");
        routes.put("values", Map.of("dev-a", "2 routes", "dev-b", "1 route"));
        routes.put("detail", List.of("synthetic-ctx|192.0.2.0/24|198.51.100.7|outside-synthetic", "and 3 more"));
        Map<String, Object> interfaces = new LinkedHashMap<>(routes);
        interfaces.put("key", "interfaces");
        interfaces.put("detail", List.of("synthetic-ctx/inside-synthetic"));
        Map<String, Object> version = new LinkedHashMap<>(routes);
        version.put("key", "software_version");
        version.put("values", Map.of("dev-a", "9.18.4", "dev-b", "9.18.3"));
        version.put("detail", List.of());
        Map<String, Object> body = Map.of("cluster_member_ref", "opaque-cluster", "fields", List.of(routes, interfaces, version));

        var masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        var fields = (List<Map<String, Object>>) masked.get("fields");
        String text = fields.toString();
        assertThat(text).doesNotContain("synthetic-ctx", "192.0.2.0", "198.51.100.7", "outside-synthetic", "inside-synthetic");
        List<String> routeDetail = (List<String>) fields.get(0).get("detail");
        assertThat(routeDetail.get(0).split("\\|", -1)).hasSize(4);
        assertThat(routeDetail.get(1)).isEqualTo("and 3 more");
        assertThat(fields.get(0).get("values")).isEqualTo(Map.of("dev-a", "2 routes", "dev-b", "1 route"));
        assertThat(fields.get(0).get("note")).isEqualTo("Routes by context, destination, next hop and interface.");
        assertThat(((List<String>) fields.get(1).get("detail")).get(0)).contains("/");
        assertThat(fields.get(2).get("values")).isEqualTo(Map.of("dev-a", "9.18.4", "dev-b", "9.18.3"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksJacksonJsonNodeObjectsArraysAndTextNodesForReplayViewerAndFailsClosedOnNonPlainNodes() throws Exception {
        byte[] key = "0123456789".repeat(4).substring(0, 32).getBytes(StandardCharsets.UTF_8);
        SubnetPreservingIpMasker ipMasker = new SubnetPreservingIpMasker(key);
        TopologyNamePseudonymizer topo = new TopologyNamePseudonymizer(key);
        String rawHost = "FW-TANGO-04";
        String rawIp = String.join(".", "192", "0", "2", "44");
        String rawPeerIp = String.join(".", "192", "0", "2", "45");
        String rawSerial = "CP" + Integer.toHexString(0x9a4b7c).toUpperCase(java.util.Locale.ROOT);

        var mappers = new com.securityexpert.nexus.ui2.sanitizer.core.Mappers(
                com.securityexpert.nexus.ui2.sanitizer.core.SanitizerKey.of(key),
                com.securityexpert.nexus.ui2.sanitizer.core.KnownNames.NONE);
        var dict = com.securityexpert.nexus.ui2.sanitizer.core.EstateDictionary.build(
                List.of(com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity.serial(rawSerial)), mappers);
        topo.useFreeTextEstate(new FreeTextEstate(() -> dict));
        topo.maskDeviceName(rawHost, null);
        PrivacyMaskingResponseBodyAdvice localAdvice = new PrivacyMaskingResponseBodyAdvice(ipMasker, topo);

        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var prechecks = mapper.readTree(mapper.writeValueAsString(Map.of(
                "cpu_max_core_pct", 28,
                "disk_free_bytes", 15_032_385_536L,
                "cpdata_collector_present", false,
                "address", rawIp + "/24",
                "host_note", "checked " + rawHost + " at " + rawPeerIp + " serial " + rawSerial,
                "nested_array", List.of("peer " + rawHost, Map.of("serial_number", rawSerial)))));
        var binaryNode = com.fasterxml.jackson.databind.node.BinaryNode.valueOf(new byte[] {1, 2, 3});
        var textNode = com.fasterxml.jackson.databind.node.TextNode.valueOf("note for " + rawHost + " at " + rawIp);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", "bundle-1");
        body.put("prechecks", prechecks);
        body.put("text_node", textNode);
        body.put("binary_node", binaryNode);

        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> masked = (Map<String, Object>) localAdvice.beforeBodyWrite(
                body, null, null, null, serverRequest, null);

        String serialized = mapper.writeValueAsString(masked);
        assertThat(serialized).doesNotContain(rawIp, rawPeerIp, rawSerial);
        Map<String, Object> maskedPrechecks = (Map<String, Object>) masked.get("prechecks");
        assertThat(maskedPrechecks.get("cpu_max_core_pct")).isEqualTo(28);
        assertThat(maskedPrechecks.get("disk_free_bytes")).isEqualTo(15_032_385_536L);
        assertThat(maskedPrechecks.get("cpdata_collector_present")).isEqualTo(false);
        assertThat((String) maskedPrechecks.get("host_note")).contains("FW-", "SN-").doesNotContain(rawHost, rawPeerIp, rawSerial);
        assertThat((String) masked.get("text_node")).doesNotContain(rawHost, rawIp);
        assertThat(masked.get("binary_node")).isNull();

        // Non-viewer role keeps original JsonNode body untouched
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        assertThat(localAdvice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }

    private static Map<String, Object> overrideEnd(String deviceId, String context, String interfaceName) {
        Map<String, Object> end = new LinkedHashMap<>();
        end.put("device_id", deviceId);
        end.put("context", context);
        end.put("interface_name", interfaceName);
        return end;
    }

    private static Map<String, Object> override(String id, Map<String, Object> a, Map<String, Object> b) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("override_id", id);
        body.put("override_action", "ADD_LINK");
        body.put("a", a);
        body.put("b", b);
        body.put("override_status", "APPLIED");
        return body;
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksTheBareContextOfEveryTopologyOverrideEndConsistentlyForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        String ctxA = "CTX-TANGO-04";
        String ctxB = "CTX-JULIET-06";
        Map<String, Object> body = Map.of("overrides", List.of(
                override("tlo-1", overrideEnd("dev-a", ctxA, "eth-tango-1"), overrideEnd("dev-b", ctxB, "eth-juliet-2")),
                override("tlo-2", overrideEnd("dev-c", ctxA, "eth-tango-1"), overrideEnd("dev-b", ctxB, "eth-juliet-2"))));

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        List<Map<String, Object>> overrides = (List<Map<String, Object>>) result.get("overrides");
        Map<String, Object> a1 = (Map<String, Object>) overrides.get(0).get("a");
        Map<String, Object> b1 = (Map<String, Object>) overrides.get(0).get("b");
        Map<String, Object> a2 = (Map<String, Object>) overrides.get(1).get("a");
        Map<String, Object> b2 = (Map<String, Object>) overrides.get(1).get("b");

        assertThat(a1.get("context")).isNotEqualTo(ctxA).isEqualTo(a2.get("context"));
        assertThat(b1.get("context")).isNotEqualTo(ctxB).isEqualTo(b2.get("context"));
        assertThat(a1.get("context")).isNotEqualTo(b1.get("context"));
        assertThat(String.valueOf(a1.get("context")) + b1.get("context")).doesNotContain("TANGO-04", "JULIET-06");
        // Same pseudonym kind as the composite path: one name, one pseudonym everywhere.
        assertThat(a1.get("context")).isEqualTo(topologyPseudonymizer.maskPolicyName("context", ctxA));
        // Interface and device fields keep their existing behaviour.
        assertThat(a1.get("interface_name")).isNotEqualTo("eth-tango-1").isEqualTo(a2.get("interface_name"));
        assertThat(a1.get("device_id")).isEqualTo("dev-a");
        assertThat(overrides.get(0).get("override_id")).isEqualTo("tlo-1");
    }

    @Test
    void leavesTopologyOverrideContextsUnchangedForANonReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(null);
        Map<String, Object> body = Map.of("overrides", List.of(
                override("tlo-1", overrideEnd("dev-a", "CTX-TANGO-04", "eth-tango-1"), overrideEnd("dev-b", "CTX-JULIET-06", "eth-juliet-2"))));
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksTheBareContextOfATopologyNodeAndConflictAndKeepsNullAndBlank() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("node_id", "n-1");
        node.put("node_kind", "DEVICE");
        node.put("context", "CTX-TANGO-04");
        Map<String, Object> bareNode = new LinkedHashMap<>();
        bareNode.put("node_id", "n-2");
        bareNode.put("node_kind", "DEVICE");
        bareNode.put("context", null);
        Map<String, Object> conflict = new LinkedHashMap<>();
        conflict.put("conflict_id", "c-1");
        conflict.put("conflict_kind", "OVERLAP");
        conflict.put("context", "CTX-TANGO-04");
        Map<String, Object> blank = new LinkedHashMap<>();
        blank.put("conflict_id", "c-2");
        blank.put("conflict_kind", "OVERLAP");
        blank.put("context", " ");
        Map<String, Object> body = Map.of("nodes", List.of(node, bareNode), "conflicts", List.of(conflict, blank));

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) result.get("nodes");
        List<Map<String, Object>> conflicts = (List<Map<String, Object>>) result.get("conflicts");
        assertThat(nodes.get(0).get("context")).isNotEqualTo("CTX-TANGO-04").isEqualTo(conflicts.get(0).get("context"));
        assertThat(String.valueOf(nodes.get(0).get("context"))).doesNotContain("TANGO-04");
        assertThat(nodes.get(1).get("context")).isNull();
        assertThat(conflicts.get(1).get("context")).isEqualTo(" ");
    }

    @Test
    @SuppressWarnings("unchecked")
    void leavesTheBareContextOfOtherBodiesAloneBecauseAControllerMasksItOrScreensReadIt() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> inventoryContext = new LinkedHashMap<>();
        inventoryContext.put("context", "physical");
        inventoryContext.put("interfaces", List.of());
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(
                inventoryContext, null, null, null, serverRequest, null);
        assertThat(result.get("context")).isEqualTo("physical");
    }

    // ---- aiview_packet_compare_topology_masking_defects (2026-11-29): compare difference items and IPv6 endpoint labels

    private static Map<String, Object> differenceItem(String metric, Object before, Object after, String status) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("metric", metric);
        item.put("before", before);
        item.put("after", after);
        item.put("status", status);
        return item;
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksTheCaptureNamesOfACompareDifferenceItemForReplayViewer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        String capture = "cap-synthetic-edge-07.pcap";
        topologyPseudonymizer.maskDeviceName("synthetic-edge-07", null); // a registered name, as a device list registers it
        Map<String, Object> body = Map.of("diff", Map.of("metrics", List.of(
                differenceItem("$.prefilter_excluded", null, Map.of(capture, 3), "missing"),
                differenceItem("$.prefilter_excluded_by_file." + capture, 1, 2, "changed"),
                differenceItem("$.points.synthetic-edge-07.packet_count", 4, 5, "changed"))));

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        List<Map<String, Object>> items = (List<Map<String, Object>>) ((Map<String, Object>) result.get("diff")).get("metrics");
        String maskedCapture = topologyPseudonymizer.maskDeviceName(capture, null);
        assertThat(maskedCapture).isNotEqualTo(capture);
        assertThat(items.get(0)).containsEntry("metric", "$.prefilter_excluded").containsEntry("status", "missing");
        assertThat(items.get(0).get("before")).isNull();
        assertThat(items.get(0).get("after")).isEqualTo(Map.of(maskedCapture, 3));
        assertThat(items.get(1).get("metric")).isEqualTo("$.prefilter_excluded_by_file." + maskedCapture);
        assertThat(items.get(1)).containsEntry("before", 1).containsEntry("after", 2);
        assertThat((String) items.get(2).get("metric")).startsWith("$.points.").endsWith(".packet_count")
                .doesNotContain("synthetic-edge-07");
        assertThat(result.toString()).doesNotContain("synthetic-edge-07");
    }

    @Test
    void leavesACompareDifferenceItemUnchangedForAnotherRole() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        Map<String, Object> body = Map.of("diff", Map.of("metrics", List.of(
                differenceItem("$.prefilter_excluded", null, Map.of("cap-synthetic-edge-07.pcap", 3), "missing"))));
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksOtherMetricFieldsExactlyAsBefore() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> onset = new LinkedHashMap<>();
        onset.put("metric", "retrans_percent");
        onset.put("reason", "unknown:no_baseline");
        onset.put("status", "unknown");
        Map<String, Object> route = new LinkedHashMap<>();
        route.put("metric", 10);
        route.put("destination_prefix", "198.51.100.0/24");
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(
                Map.of("onsets", List.of(onset), "routes", List.of(route)), null, null, null, serverRequest, null);
        assertThat(((List<Map<String, Object>>) result.get("onsets")).get(0)).isEqualTo(onset);
        Map<String, Object> maskedRoute = ((List<Map<String, Object>>) result.get("routes")).get(0);
        assertThat(maskedRoute.get("metric")).isEqualTo(10);
        assertThat(maskedRoute.get("destination_prefix")).isNotEqualTo("198.51.100.0/24");
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksTheAddressOfAnIpv6EndpointLabelAndKeepsThePort() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> connection = new LinkedHashMap<>();
        connection.put("client", "2001:db8:810d::a2df:41000");
        connection.put("server", "2001:db8:810d::1024:80");
        connection.put("bracketed", "[2001:db8:810d::a2df]:41000");
        connection.put("summary", "stream 2001:db8:810d::1024:443 \u21c4 2001:db8:810d::a2df:52344 at 12:30:45");
        Map<String, Object> flow = new LinkedHashMap<>();
        flow.put("tuple", "TCP 2001:db8:810d::a2df:41000 -> 2001:db8:810d::1024:443");
        flow.put("capture_proves", Map.of("tuple", "2001:db8:810d::a2df:65535"));
        Map<String, Object> body = Map.of(
                "report", Map.of("session_events", Map.of("connections", List.of(connection))),
                "nexus_correlation", Map.of("flows", List.of(flow)));

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        Map<String, Object> c = ((List<Map<String, Object>>) ((Map<String, Object>) ((Map<String, Object>) result.get("report"))
                .get("session_events")).get("connections")).get(0);
        assertThat(c.get("client")).isEqualTo("[REDACTED_IP]:41000");
        // a two-digit port also reads as the last group of a literal: ambiguous, so the whole token is masked (as before)
        assertThat(c.get("server")).isEqualTo("[REDACTED_IP]");
        assertThat(c.get("bracketed")).isEqualTo("[[REDACTED_IP]]:41000");
        assertThat(c.get("summary")).isEqualTo("stream [REDACTED_IP] \u21c4 [REDACTED_IP]:52344 at 12:30:45");
        Map<String, Object> f = ((List<Map<String, Object>>) ((Map<String, Object>) result.get("nexus_correlation")).get("flows")).get(0);
        assertThat(f.get("tuple")).isEqualTo("TCP [REDACTED_IP]:41000 -> [REDACTED_IP]");
        assertThat(((Map<String, Object>) f.get("capture_proves")).get("tuple")).isEqualTo("[REDACTED_IP]:65535");
        assertThat(result.toString()).doesNotContain("2001:db8", "a2df", "810d");
    }

    @Test
    @SuppressWarnings("unchecked")
    void masksAnIpv6LiteralGluedToALabelByThreeColons() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(
                Map.of("note", "peer:::2001:db8:7 unreachable"), null, null, null, serverRequest, null);
        assertThat(result.get("note")).isEqualTo("peer:[REDACTED_IP] unreachable");
    }

    @Test
    @SuppressWarnings("unchecked")
    void leavesIpv6EndpointLookAlikesAsBefore() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        List<String> lookAlikes = List.of("mac aa:bb:cc:dd:ee:ff", "mac 00:11:22:33:44:55", "at 12:30:45 today",
                "clock 10:15:00:12345", "std::string and Foo::bar", "version 1.2.3-r4:10", "ratio 3:1", "bind :: and ::1:41000");
        Map<String, Object> body = Map.of("notes", lookAlikes);
        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(result.get("notes")).isEqualTo(lookAlikes);
        // an IPv4 with a port keeps its relationship-preserving pseudonym and its port
        Map<String, Object> v4 = (Map<String, Object>) advice.beforeBodyWrite(Map.of("client", "192.0.2.1:443"),
                null, null, null, serverRequest, null);
        assertThat((String) v4.get("client")).endsWith(":443").doesNotStartWith("192.0.2.1:");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aLogFindingPeerLineShowsTheDevicePseudonymAndNeverThePlantedRegistryName() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> peer = new LinkedHashMap<>();
        peer.put("device_ref", "opaque-peer-device");
        peer.put("label", "FW-PLANTED-EXAMPLEBANK-AA-2");
        peer.put("cluster_member_ref", "FW-PLANTED-EXAMPLEBANK-AA-CLS");
        peer.put("source", "cp_messages");
        peer.put("marker_id", "hw.edac.ce");
        peer.put("day", "2026-11-24");
        peer.put("state", "COUNT");
        peer.put("lines", 12L);
        peer.put("note", "the peer's own log count; it is not corroboration of this finding");
        Map<String, Object> finding = new LinkedHashMap<>();
        finding.put("finding_id", "a".repeat(32));
        finding.put("device_id", "opaque-self-device");
        finding.put("peer", peer);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("finding", finding);

        var masked = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        var maskedPeer = (Map<String, Object>) ((Map<String, Object>) masked.get("finding")).get("peer");
        assertThat(maskedPeer.get("device_ref")).isEqualTo("opaque-peer-device");
        assertThat((String) maskedPeer.get("label")).startsWith("FW-").doesNotContain("PLANTED", "EXAMPLEBANK");
        assertThat((String) maskedPeer.get("cluster_member_ref")).startsWith("CLS-").doesNotContain("PLANTED", "EXAMPLEBANK");
        assertThat(maskedPeer.get("state")).isEqualTo("COUNT");
        assertThat(maskedPeer.get("lines")).isEqualTo(12L);
        assertThat(maskedPeer.get("marker_id")).isEqualTo("hw.edac.ce");
        assertThat(maskedPeer.get("note")).isEqualTo(peer.get("note"));
        assertThat(masked.toString()).doesNotContain("PLANTED", "EXAMPLEBANK");

        // The label is the one the devices list gives the same member.
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("device_id", "opaque-peer-device");
        row.put("hostname", "FW-PLANTED-EXAMPLEBANK-AA-2");
        row.put("cluster_member_ref", "FW-PLANTED-EXAMPLEBANK-AA-CLS");
        var listed = ((List<Map<String, Object>>) ((Map<String, Object>) advice.beforeBodyWrite(Map.of("devices", List.of(row)), null, null,
                null, serverRequest, null)).get("devices")).get(0);
        assertThat(maskedPeer.get("label")).isEqualTo(listed.get("hostname"));

        // A word outside the closed state and reason vocabularies is masked as text, never passed.
        peer.put("state", "UNKNOWN");
        peer.put("reason", "PEER_AMBIGUOUS FW-PLANTED-EXAMPLEBANK-AA-2");
        var oddBody = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        var odd = (Map<String, Object>) ((Map<String, Object>) oddBody.get("finding")).get("peer");
        assertThat(odd.get("reason").toString()).doesNotContain("PLANTED");
    }

    @Test
    @SuppressWarnings("unchecked")
    void anOperatorSeesTheRegistryNameAndTheDeviceRefOfThePeer() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        Map<String, Object> peer = new LinkedHashMap<>();
        peer.put("device_ref", "opaque-peer-device");
        peer.put("label", "synthetic-peer-name");
        peer.put("source", "cp_messages");
        peer.put("day", "2026-11-24");
        peer.put("state", "COUNT");
        peer.put("note", "n");
        Map<String, Object> body = Map.of("finding", Map.of("peer", peer));
        Object out = advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(((Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>) out).get("finding")).get("peer")).get("label"))
                .isEqualTo("synthetic-peer-name");
    }
}
