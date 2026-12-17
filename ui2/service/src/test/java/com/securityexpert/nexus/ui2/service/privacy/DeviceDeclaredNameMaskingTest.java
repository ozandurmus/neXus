package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * V401: a device's declared name is masked for aiview exactly like its hostname -- in the registry list rows and in the device
 * detail -- and passes through untouched for every other session. Synthetic names and documentation addresses only.
 */
class DeviceDeclaredNameMaskingTest {

    private static final String DECLARED = "sw-synthetic-tango-07";

    private PrivacyMaskingResponseBodyAdvice advice;
    private TopologyNamePseudonymizer pseudonymizer;
    private HttpServletRequest httpRequest;
    private ServletServerHttpRequest serverRequest;

    @BeforeEach
    void setUp() {
        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        pseudonymizer = new TopologyNamePseudonymizer(key);
        advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), pseudonymizer);
        httpRequest = mock(HttpServletRequest.class);
        serverRequest = mock(ServletServerHttpRequest.class);
        when(serverRequest.getServletRequest()).thenReturn(httpRequest);
    }

    private static Map<String, Object> row(String deviceId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("device_id", deviceId);
        row.put("vendor_hint", "cisco_nxos");
        row.put("enrollment_state", "DRAFT");
        row.put("hostname", null);
        row.put("management_ip", "192.0.2.7");
        row.put("declared_name", DECLARED);
        row.put("declared_name_source", "tufin");
        row.put("name_basis", "declared");
        return row;
    }

    @Test
    @SuppressWarnings("unchecked")
    void theRegistryListMasksTheDeclaredNameForAiviewLikeAHostname() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        Map<String, Object> body = Map.of("devices", List.of(row("opaque-device-7")));

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);

        Map<String, Object> device = ((List<Map<String, Object>>) result.get("devices")).get(0);
        assertThat(device.get("declared_name")).isNotNull().isNotEqualTo(DECLARED);
        assertThat(result.toString()).doesNotContain(DECLARED);
        // the same pseudonym the device's hostname would get, keyed by the row's device ID
        assertThat(device.get("declared_name"))
                .isEqualTo(pseudonymizer.maskDeviceName(DECLARED, null, "opaque-device-7", "192.0.2.7"));
        assertThat(device.get("device_id")).isEqualTo("opaque-device-7");
        assertThat(device.get("name_basis")).isEqualTo("declared");
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDeviceDetailMasksTheDeclaredNameForAiview() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        Map<String, Object> result = (Map<String, Object>) advice.beforeBodyWrite(row("opaque-device-8"), null, null, null,
                serverRequest, null);

        assertThat(result.get("declared_name")).isNotNull().isNotEqualTo(DECLARED);
        assertThat(result.toString()).doesNotContain(DECLARED);
    }

    @Test
    void anyOtherSessionSeesTheDeclaredNameUnchanged() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        Map<String, Object> body = Map.of("devices", List.of(row("opaque-device-9")));

        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }
}
