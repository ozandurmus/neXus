package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.policy.LocalFirewallPolicyService;
import com.securityexpert.nexus.ui2.service.policy.LocalFirewallPolicyService.GatewayCoverage;
import com.securityexpert.nexus.ui2.service.policy.LocalFirewallPolicyService.GatewayCoverageDetail;
import com.securityexpert.nexus.ui2.service.policy.LocalFirewallPolicyService.GatewayOutcome;
import com.securityexpert.nexus.ui2.service.policy.PolicyGatewayCoverageController;
import com.securityexpert.nexus.ui2.service.policy.PolicyGatewayCoverageService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

import jakarta.servlet.http.Cookie;

/**
 * {@code GET /api/v2/policy/local-gateways/coverage}: policy_read gate (200 / 401 / 403), masked for the replay viewer, no
 * device id in the body, NOT_READ_YET (never zero) for a vendor whose list has not run, 503 when unreadable.
 */
class PolicyGatewayCoverageControllerTest {
    static final String PATH = "/api/v2/policy/local-gateways/coverage";
    static final String RUN_AT = "2026-11-14T02:00:00Z";
    static final String PLANTED_A = "planted-edge-fw-a01", PLANTED_B = "planted-edge-fw-b01", PLANTED_C = "planted-edge-fw-c01";

    static DeviceSummaryRecord device(String id, String vendor, String host) {
        return new DeviceSummaryRecord(id, "gateway", vendor, DeviceEnrollmentState.ENROLLED, Optional.of(host),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    MockMvc mvc(PolicyGatewayCoverageService service, SessionRepository sessions, RbacEvaluator rbac) {
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(new byte[32]), new TopologyNamePseudonymizer(new byte[32]));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class));
        return MockMvcBuilders.standaloneSetup(new PolicyGatewayCoverageController(service)).setControllerAdvice(advice)
                .addInterceptors(new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE)).build();
    }

    /** A session whose role may (or may not) read policy; the replay viewer role is separate, as in the ha-pairs test. */
    static String session(SessionRepository sessions, RbacEvaluator rbac, String role, boolean mayReadPolicy) {
        String cookie = "synthetic-session-" + role + mayReadPolicy, actor = "synthetic-actor-" + role + mayReadPolicy;
        Instant now = Instant.now();
        var record = new SessionRecord(SessionHasher.hash(cookie), actor, "synthetic-csrf", SessionState.ACTIVE,
                now, now, now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty());
        when(sessions.findBySessionId(eq(record.sessionId()), any(java.time.Instant.class))).thenReturn(Optional.of(record));
        when(rbac.evaluateAny(eq(actor), eq(new ActionRegistry().find(ActionRegistry.POLICY_READ).orElseThrow().requiredRoleTokens()), any()))
                .thenReturn(new RbacEvaluator.Decision(mayReadPolicy ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty()));
        when(rbac.evaluate(eq(actor), eq(Optional.of(RoleToken.REPLAY_VIEWER)), any())).thenReturn(new RbacEvaluator.Decision(
                role.equals(RoleToken.REPLAY_VIEWER) ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty()));
        return cookie;
    }

    /** ASA read with three listed gateways and a stored list; FortiGate never read. */
    private PolicyGatewayCoverageService service() {
        var local = mock(LocalFirewallPolicyService.class);
        when(local.gatewayCoverageDetail()).thenReturn(Map.of("cisco_asa", new GatewayCoverageDetail(new GatewayCoverage(6, 3, 2, 1), List.of(
                new GatewayOutcome("dev-tango-04", LocalFirewallPolicyService.NO_STORED_CONFIGURATION, null),
                new GatewayOutcome("dev-tango-05", LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE, RUN_AT),
                new GatewayOutcome("dev-tango-06", LocalFirewallPolicyService.NO_STORED_CONFIGURATION, null)))));
        var devices = mock(DeviceReadRepository.class);
        when(devices.listAll()).thenReturn(List.of(device("dev-tango-04", "cisco_asa", PLANTED_A),
            device("dev-tango-05", "cisco_asa", PLANTED_B), device("dev-tango-06", "cisco_asa", PLANTED_C)));
        return new PolicyGatewayCoverageService(local, devices);
    }

    @Test void routeUsesThePolicyReadGate() {
        assertEquals(ActionRegistry.POLICY_READ, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("GET " + PATH));
    }

    @Test void answersByRoleAndMasksForTheReplayViewer() throws Exception {
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var mvc = mvc(service(), sessions, rbac);

        mvc.perform(get(PATH).servletPath(PATH)).andExpect(status().isUnauthorized());
        mvc.perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, "synthetic-viewer-without-policy", false))))
                .andExpect(status().isForbidden());

        String admin = mvc.perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.SECURITY_ADMIN, true))))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().doesNotExist(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER))
                .andExpect(jsonPath("$.state").value("READY"))
                .andExpect(jsonPath("$.vendors.cisco_asa.state").value("READY"))
                .andExpect(jsonPath("$.vendors.cisco_asa.enrolled").value(6))
                .andExpect(jsonPath("$.vendors.cisco_asa.listed").value(3))
                .andExpect(jsonPath("$.vendors.cisco_asa.noStoredConfiguration").value(2))
                .andExpect(jsonPath("$.vendors.cisco_asa.notReadable").value(1))
                .andExpect(jsonPath("$.vendors.cisco_asa.more").value(0))
                // Reason first (unreadable before never stored), then name.
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].name").value(PLANTED_B))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].reason").value("STORED_CONFIGURATION_NOT_READABLE"))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].lastRunAt").value(RUN_AT))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[1].name").value(PLANTED_A))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[1].reason").value("NO_STORED_CONFIGURATION"))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[2].name").value(PLANTED_C))
                .andExpect(jsonPath("$.vendors.fortinet.state").value("NOT_READ_YET"))
                .andExpect(jsonPath("$.vendors.fortinet.enrolled").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        assertFalse(admin.contains("dev-tango"), "the body carries no device id");
        assertFalse(admin.contains("deviceId"));

        String masked = mvc.perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.REPLAY_VIEWER, true))))
                .andExpect(status().isOk()).andExpect(header().string(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, "true"))
                .andExpect(jsonPath("$.state").value("READY"))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].reason").value("STORED_CONFIGURATION_NOT_READABLE"))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].lastRunAt").value(RUN_AT))
                .andExpect(jsonPath("$.vendors.cisco_asa.gateways[1].reason").value("NO_STORED_CONFIGURATION"))
                .andExpect(jsonPath("$.vendors.cisco_asa.noStoredConfiguration").value(2))
                .andExpect(jsonPath("$.vendors.fortinet.state").value("NOT_READ_YET"))
                .andReturn().getResponse().getContentAsString();
        for (String planted : List.of(PLANTED_A, PLANTED_B, PLANTED_C, "planted-edge", "dev-tango")) assertFalse(masked.contains(planted), "masked body must not carry " + planted);
        List<String> names = com.jayway.jsonpath.JsonPath.read(masked, "$.vendors.cisco_asa.gateways[*].name");
        assertEquals(3, names.size());
        assertEquals(3, new java.util.HashSet<>(names).size(), "three gateways, three pseudonyms");
    }

    @Test void aListThatNeverRanIsNotReadYetNeverZero() throws Exception {
        var local = mock(LocalFirewallPolicyService.class);
        when(local.gatewayCoverageDetail()).thenReturn(Map.of());
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        String body = mvc(new PolicyGatewayCoverageService(local, mock(DeviceReadRepository.class)), sessions, rbac)
                .perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.SECURITY_ADMIN, true))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.state").value("NOT_READ_YET"))
                .andExpect(jsonPath("$.vendors.cisco_asa.state").value("NOT_READ_YET"))
                .andExpect(jsonPath("$.vendors.fortinet.state").value("NOT_READ_YET")).andReturn().getResponse().getContentAsString();
        assertFalse(body.contains("\"enrolled\""), "an unread vendor carries no count, least of all a zero");
    }

    @Test void moreThanFiftyGatewaysAreCappedAndTheRestIsMore() throws Exception {
        var local = mock(LocalFirewallPolicyService.class);
        List<GatewayOutcome> rows = new ArrayList<>();
        var devices = mock(DeviceReadRepository.class);
        List<DeviceSummaryRecord> inventory = new ArrayList<>();
        for (int i = 0; i < 75; i++) {
            String id = String.format("dev-%03d", i);
            rows.add(new GatewayOutcome(id, LocalFirewallPolicyService.NO_STORED_CONFIGURATION, null));
            inventory.add(device(id, "fortinet", String.format("planted-fgt-%03d", i)));
        }
        when(local.gatewayCoverageDetail()).thenReturn(Map.of("fortinet", new GatewayCoverageDetail(new GatewayCoverage(80, 5, 75, 0), rows)));
        when(devices.listAll()).thenReturn(inventory);
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        mvc(new PolicyGatewayCoverageService(local, devices), sessions, rbac)
                .perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.SECURITY_ADMIN, true))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vendors.fortinet.gateways.length()").value(50))
                .andExpect(jsonPath("$.vendors.fortinet.more").value(25))
                .andExpect(jsonPath("$.vendors.fortinet.noStoredConfiguration").value(75))
                .andExpect(jsonPath("$.vendors.fortinet.gateways[0].name").value("planted-fgt-000"))
                .andExpect(jsonPath("$.vendors.cisco_asa.state").value("NOT_READ_YET"));
    }

    @Test void aGatewayWithoutAHostnameIsUnknownAndUnreadableCoverageIsServiceUnavailable() throws Exception {
        var local = mock(LocalFirewallPolicyService.class);
        when(local.gatewayCoverageDetail()).thenReturn(Map.of("cisco_asa", new GatewayCoverageDetail(new GatewayCoverage(1, 0, 1, 0),
            List.of(new GatewayOutcome("dev-tango-09", LocalFirewallPolicyService.NO_STORED_CONFIGURATION, null)))));
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        mvc(new PolicyGatewayCoverageService(local, mock(DeviceReadRepository.class)), sessions, rbac)
                .perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.REPLAY_VIEWER, true))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.vendors.cisco_asa.gateways[0].name").value("UNKNOWN"));

        var failing = mock(LocalFirewallPolicyService.class);
        when(failing.gatewayCoverageDetail()).thenThrow(new IllegalStateException("LOCAL_POLICY_COVERAGE_UNAVAILABLE"));
        mvc(new PolicyGatewayCoverageService(failing, mock(DeviceReadRepository.class)), sessions, rbac)
                .perform(get(PATH).servletPath(PATH).cookie(new Cookie("ui2_session", session(sessions, rbac, RoleToken.SECURITY_ADMIN, true))))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.error").value("SERVICE_UNAVAILABLE"));
    }
}
