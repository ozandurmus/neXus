package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccountRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationController;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationCollectService;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationQueryService;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.SecurityWebMvcConfigTestAccess;

/**
 * ADM-01 (V287): {@code GET /devices/{id}/configuration/admin-accounts} and {@code GET /configuration/admin-accounts} give the
 * AIView persona keyed {@code USR-} account tokens and masked device names in the JSON and in the CSV form, give every other
 * session the real names, carry no password, hash or key field, and sit behind {@code device_read}. Synthetic values only.
 */
class AdminAccountsControllerMaskingTest {

    private static final String RAW_HOST = "synthetic-raw-fw-gamma-01";
    private static final String RAW_ACCOUNT = "synthetic-raw-admin-account";
    private static final String RAW_ROLE_DETAIL = "synthetic-raw-group-detail";

    private TopologyNamePseudonymizer names;
    private PrivacyMaskingResponseBodyAdvice advice;
    private ConfigurationController controller;

    @BeforeEach
    void setUp() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 7);
        names = new TopologyNamePseudonymizer(key);
        advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);

        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.listAll()).thenReturn(List.of(new DeviceSummaryRecord("dev-1", "gateway", "fortinet",
                DeviceEnrollmentState.ENROLLED, Optional.of(RAW_HOST), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), false, false)));
        DeviceAdminAccountRepository accounts = new DeviceAdminAccountRepository() {
            private final List<StoredAdminAccount> rows = List.of(new StoredAdminAccount("dev-1", "fortinet",
                    "FORTIOS_SYSTEM_ADMIN", new DeviceAdminAccount(RAW_ACCOUNT, "super_admin", "REMOTE", "YES", "UNKNOWN", "UNKNOWN",
                            "remote_group=" + RAW_ROLE_DETAIL), Instant.parse("2026-11-30T08:00:00Z")));

            @Override
            public void replace(String deviceId, String vendor, AdminAccountSnapshot snapshot, Instant collectedAt,
                    String actor, String action) {
                throw new UnsupportedOperationException("read-only in this test");
            }

            @Override
            public List<StoredAdminAccount> listAll() {
                return rows;
            }

            @Override
            public List<StoredAdminAccount> listForDevice(String deviceId) {
                return "dev-1".equals(deviceId) ? rows : List.of();
            }
        };
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(any(), any(), any())).thenReturn(
                new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty()));
        controller = new ConfigurationController(
                new ConfigurationQueryService(devices, new FakeDeviceConfigurationRepository()).withAdminAccounts(accounts),
                new ConfigurationCollectService(devices, new JobAdmissionService(CapabilityRegistry.of(List.of()),
                        id -> Optional.empty(),
                        mock(com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionRepository.class))),
                new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class), names);
    }

    private static MockHttpServletRequest request(boolean replayViewer) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, replayViewer ? "aiview" : "operator");
        request.setAttribute(GateChainInterceptor.SESSION_ID_ATTRIBUTE, "sess");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, replayViewer);
        return request;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> written(Object body, MockHttpServletRequest request) {
        return (Map<String, Object>) advice.beforeBodyWrite(body, null, null, null, new ServletServerHttpRequest(request), null);
    }

    @Test
    @SuppressWarnings("unchecked")
    void theReplayViewerGetsKeyedUserTokensAndMaskedDeviceNamesOtherSessionsTheRealOnes() {
        MockHttpServletRequest viewer = request(true);
        var masked = controller.getDeviceAdminAccounts("dev-1", null, viewer);
        assertThat(masked.getStatusCode()).isEqualTo(HttpStatus.OK);
        Map<String, Object> maskedBody = written(masked.getBody(), viewer);
        assertThat(maskedBody.toString()).doesNotContain(RAW_HOST, RAW_ACCOUNT, RAW_ROLE_DETAIL, "synthetic-raw");
        assertThat(((List<Map<String, Object>>) maskedBody.get("accounts")).get(0).get("detail").toString())
                .startsWith("remote_group=GRP-");
        List<Map<String, Object>> rows = (List<Map<String, Object>>) maskedBody.get("accounts");
        assertThat((String) rows.get(0).get("account_name")).matches("USR-[0-9A-F]{10}");
        assertThat((String) maskedBody.get("hostname")).startsWith("FW-");
        assertThat(rows.get(0).get("auth_source")).isEqualTo("REMOTE");
        assertThat(rows.get(0).get("two_factor")).isEqualTo("YES");
        assertThat(rows.get(0).get("enabled")).isEqualTo("UNKNOWN");

        MockHttpServletRequest operator = request(false);
        Map<String, Object> rawBody = written(controller.getDeviceAdminAccounts("dev-1", null, operator).getBody(), operator);
        List<Map<String, Object>> rawRows = (List<Map<String, Object>>) rawBody.get("accounts");
        assertThat(rawRows.get(0).get("account_name")).isEqualTo(RAW_ACCOUNT);
        assertThat(rawBody.get("hostname")).isEqualTo(RAW_HOST);
        assertThat(rawRows.get(0).get("detail")).isEqualTo("remote_group=" + RAW_ROLE_DETAIL);
    }

    @Test
    @SuppressWarnings("unchecked")
    void theFleetListFollowsTheSameRule() {
        MockHttpServletRequest viewer = request(true);
        Map<String, Object> body = written(controller.listAdminAccounts(null, viewer).getBody(), viewer);
        assertThat(body.toString()).doesNotContain("synthetic-raw");
        List<Map<String, Object>> devices = (List<Map<String, Object>>) body.get("devices");
        assertThat(devices).hasSize(1);
        assertThat(((List<Map<String, Object>>) devices.get(0).get("accounts")).get(0).get("account_name").toString())
                .startsWith("USR-");
    }

    @Test
    void theCsvFormIsMaskedForTheReplayViewerAndRealForOthersWithTheFormulaGuard() {
        var masked = controller.listAdminAccounts("csv", request(true));
        String maskedCsv = String.valueOf(masked.getBody());
        assertThat(masked.getHeaders().getContentType().toString()).startsWith("text/csv");
        assertThat(maskedCsv).doesNotContain("synthetic-raw").contains("USR-", "FW-");
        assertThat(maskedCsv.lines().findFirst().orElseThrow()).isEqualTo("\"device_id\",\"hostname\",\"vendor\",\"device_kind\","
                + "\"account_name\",\"role\",\"auth_source\",\"two_factor\",\"public_key\",\"password_set\",\"detail\",\"source\","
                + "\"collected_at\",\"enabled\"");
        String rawCsv = String.valueOf(controller.getDeviceAdminAccounts("dev-1", "csv", request(false)).getBody());
        assertThat(rawCsv).contains(RAW_ACCOUNT, RAW_HOST, "Firewall", "FORTIOS_SYSTEM_ADMIN");
        assertThat(String.valueOf(controller.getDeviceAdminAccounts("dev-1", "csv", request(false)).getBody())
                .getBytes(StandardCharsets.UTF_8)).isNotEmpty();
    }

    @Test
    void anUnknownDeviceIs404AndTheBodyNeverCarriesASecretField() {
        assertThat(controller.getDeviceAdminAccounts("no-such-device", null, request(false)).getStatusCode())
                .isEqualTo(HttpStatus.NOT_FOUND);
        String body = String.valueOf(controller.getDeviceAdminAccounts("dev-1", null, request(false)).getBody()).toLowerCase();
        for (String forbidden : List.of("password_hash", "phash", "secret", "private", "token", "realname")) {
            assertThat(body).doesNotContain(forbidden);
        }
    }

    @Test
    void bothRoutesAreGatedByDeviceReadLikeTheConfigurationList() {
        assertThat(SecurityWebMvcConfigTestAccess.actionIdFor("GET /devices/*/configuration/admin-accounts"))
                .isEqualTo(ActionRegistry.DEVICE_READ);
        assertThat(SecurityWebMvcConfigTestAccess.actionIdFor("GET /configuration/admin-accounts"))
                .isEqualTo(ActionRegistry.DEVICE_READ);
        assertThat(SecurityWebMvcConfigTestAccess.actionIdFor("GET /configuration")).isEqualTo(ActionRegistry.DEVICE_READ);
    }
}
