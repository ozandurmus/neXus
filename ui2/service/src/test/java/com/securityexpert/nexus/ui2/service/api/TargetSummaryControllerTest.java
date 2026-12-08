package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.DeviceQueryService;
import com.securityexpert.nexus.ui2.service.overview.OverviewService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * {@code GET /api/v2/targets/summary} (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 1, module structure step 2):
 * the narrow target-picker projection carries only its named fields, and the aiview persona gets the masked projection
 * with no planted raw name, cluster reference or address anywhere in the body.
 */
class TargetSummaryControllerTest {

    private static final String RAW_HOST = "planted-raw-host-" + "kilo";
    private static final String RAW_CLUSTER = "planted-raw-cluster-" + "lima";
    private static final String RAW_ADDRESS = "192.0.2." + "77";
    private static final Instant INVENTORY_AT = Instant.parse("2026-12-07T10:00:00Z");
    private static final Set<String> FIELDS = Set.of("device_id", "display_name", "vendor_hint", "role", "cluster_member_ref",
            "ha_peer_unconfirmed", "backup_capable", "backup_target", "enrollment_state", "ha_role", "inventory_collected_at");

    private static DeviceSummaryRecord device(String id, String role, String vendor, DeviceEnrollmentState state, boolean target) {
        return new DeviceSummaryRecord(id, role, vendor, state, Optional.of(RAW_HOST), Optional.of("planted-model"),
                Optional.of("planted-version"), Optional.of("active"), Optional.of(RAW_CLUSTER), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.of("planted-vs"), Optional.of(RAW_ADDRESS),
                Optional.of(RAW_ADDRESS), target, false);
    }

    private static TargetSummaryController controller(List<DeviceSummaryRecord> rows) {
        var devices = mock(DeviceQueryService.class);
        when(devices.listDevices()).thenReturn(rows);
        byte[] key = String.join("-", "synthetic", "target", "summary", "0001").getBytes(StandardCharsets.UTF_8);
        var controller = new TargetSummaryController(devices,
                new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key)));
        var overview = mock(OverviewService.class);
        when(overview.latestInventoryAll()).thenReturn(Map.of("dev-synthetic-1", INVENTORY_AT));
        controller.setOverviewService(overview);
        return controller;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(TargetSummaryController.TargetSummaryResponse body) {
        return (List<Map<String, Object>>) body.body().get("targets");
    }

    @Test
    void anUnmaskedRowCarriesOnlyTheNamedFields() {
        var controller = controller(List.of(device("dev-synthetic-1", "gateway", "check_point", DeviceEnrollmentState.ENROLLED, false)));
        var response = controller.summary(new MockHttpServletRequest()).getBody();
        assertFalse(response.masked());
        assertEquals(1, response.body().get("total"));
        Map<String, Object> row = rows(response).get(0);
        assertEquals(FIELDS, row.keySet(), "no hardware, interface, configuration, address or advisory field");
        assertEquals(RAW_HOST, row.get("display_name"));
        assertEquals(RAW_CLUSTER, row.get("cluster_member_ref"));
        assertEquals("active", row.get("ha_role"));
        assertEquals(INVENTORY_AT.toString(), row.get("inventory_collected_at"), "the age is the age of the inventory read");
        assertEquals(true, row.get("backup_capable"));
    }

    @Test
    void theAiviewProjectionCarriesNoPlantedRawValue() throws Exception {
        var controller = controller(List.of(device("dev-synthetic-1", "gateway", "check_point", DeviceEnrollmentState.ENROLLED, false)));
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        var response = controller.summary(request).getBody();
        assertTrue(response.masked());
        String json = new ObjectMapper().writeValueAsString(response.body());
        for (String raw : List.of(RAW_HOST, RAW_CLUSTER, RAW_ADDRESS, "planted-model", "planted-version", "planted-vs")) {
            assertFalse(json.contains(raw), "aiview target summary leaked " + raw);
        }
        Map<String, Object> row = rows(response).get(0);
        assertTrue(String.valueOf(row.get("display_name")).startsWith("FW-"), String.valueOf(row.get("display_name")));
        assertTrue(String.valueOf(row.get("cluster_member_ref")).startsWith("CLS-"), String.valueOf(row.get("cluster_member_ref")));
        assertEquals("dev-synthetic-1", row.get("device_id"), "the opaque id is kept");
    }

    @Test
    void theBodyAdviceRefusesAnUnmaskedSummaryForAiview() {
        byte[] key = String.join("-", "synthetic", "target", "summary", "0001").getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        var servletRequest = new org.springframework.http.server.ServletServerHttpRequest(request);
        var servletResponse = new org.springframework.http.server.ServletServerHttpResponse(
                new org.springframework.mock.web.MockHttpServletResponse());
        var unmasked = new TargetSummaryController.TargetSummaryResponse(false, Map.of("targets", List.of()));
        assertThrows(IllegalStateException.class,
                () -> advice.beforeBodyWrite(unmasked, null, null, null, servletRequest, servletResponse));
        var masked = new TargetSummaryController.TargetSummaryResponse(true, Map.of("targets", List.of()));
        assertEquals(masked.body(), advice.beforeBodyWrite(masked, null, null, null, servletRequest, servletResponse));
        assertEquals("true", servletResponse.getHeaders().getFirst(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER));
    }

    @Test
    void backupCapableFollowsTheBackupScreensFleetRule() {
        assertTrue(TargetSummaryController.backupCapable(device("d", "firewall", "palo_alto", DeviceEnrollmentState.ENROLLED, false)));
        assertTrue(TargetSummaryController.backupCapable(device("d", "management_server", "check_point", DeviceEnrollmentState.ENROLLED, false)));
        assertFalse(TargetSummaryController.backupCapable(device("d", "management_server", "fortinet", DeviceEnrollmentState.ENROLLED, false)));
        assertTrue(TargetSummaryController.backupCapable(device("d", "management_server", "fortinet", DeviceEnrollmentState.ENROLLED, true)));
        for (DeviceEnrollmentState state : DeviceEnrollmentState.values()) {
            if (state == DeviceEnrollmentState.ENROLLED) continue;
            assertFalse(TargetSummaryController.backupCapable(device("d", "gateway", "check_point", state, true)), state.name());
        }
        var noRole = new DeviceSummaryRecord("d", null, "check_point", DeviceEnrollmentState.ENROLLED, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), false, false);
        assertTrue(TargetSummaryController.backupCapable(noRole));
        var row = controller(List.of(noRole)).summary(new MockHttpServletRequest()).getBody();
        assertNull(rows(row).get(0).get("display_name"), "no observed name reads null, never an invented one");
        assertNull(rows(row).get(0).get("inventory_collected_at"), "never read reads null");
    }
}
