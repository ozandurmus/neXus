package com.securityexpert.nexus.ui2.service.failover;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.failover.CpFailoverController;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The FortiGate prefix: read-only plus the readiness request while execution is not offered (every write entry point refuses);
 * the Palo Alto flow, immediate only, while it is (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md).
 */
class CpFgtFailoverControllerTest {
    private static final String ACTOR = "synthetic-actor";

    private static CpFailoverService.Unit unit() {
        var member = new DeviceSummaryRecord("opaque-1", "gateway", "fortinet", DeviceEnrollmentState.ENROLLED, Optional.empty(),
            Optional.empty(), Optional.empty(), Optional.of("primary"), Optional.of("fgt-single|opaque-1"));
        return new CpFailoverService.Unit("opaque-unit", "opaque-unit", "fgt-single|opaque-1", null, List.of(member));
    }

    @Test void theUnitsReadUsesTheFortinetVendorOffersReadinessOnlyAndSurvivesASingleMember() throws Exception {
        var service = mock(CpFailoverService.class);
        var unit = unit();
        when(service.unitsForMember("opaque-1", ACTOR, "fortinet")).thenReturn(List.of(unit));
        when(service.unitReadiness(ACTOR, List.of(unit))).thenReturn(java.util.Map.of());
        when(service.mayRunReadiness(ACTOR)).thenReturn(true);
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(get("/api/v2/fgt-failover/units").servletPath("/api/v2/fgt-failover/units").param("memberDeviceId", "opaque-1")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].vendor").value("fortinet"))
            .andExpect(jsonPath("$[0].canApprove").value(false))
            .andExpect(jsonPath("$[0].canStart").value(false))
            .andExpect(jsonPath("$[0].canSchedule").value(false))
            .andExpect(jsonPath("$[0].canRunReadiness").value(true))
            .andExpect(jsonPath("$[0].failoverRefusal").value("FAILOVER_VENDOR_NOT_AVAILABLE"))
            .andExpect(jsonPath("$[0].members.length()").value(1));
    }

    @Test void theReadinessRequestIsAskedForTheFortinetVendor() throws Exception {
        var service = mock(CpFailoverService.class);
        when(service.requestReadiness("opaque-unit", "opaque-unit", ACTOR, "fortinet")).thenReturn("run-1");
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(post("/api/v2/fgt-failover/units/opaque-unit/readiness").servletPath("/api/v2/fgt-failover/units/opaque-unit/readiness").contentType(MediaType.APPLICATION_JSON)
                .content("{\"clusterId\":\"opaque-unit\",\"unitId\":\"opaque-unit\"}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.runId").value("run-1"));
    }

    /** Review 2026-12-02 (Neon xhigh, fix 4): approval revoke and incident release are containment actions. With the
     *  FortiGate execution switch OFF they still reach the service; only Cisco ASA is refused before the service. */
    @Test void revokeAndIncidentReleaseStayAvailableWhileTheFortiGateSwitchIsOff() throws Exception {
        var service = mock(CpFailoverService.class);
        when(service.executionOffered("fortinet")).thenReturn(false);
        when(service.revoke("x", ACTOR)).thenReturn(com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository.RevokeResult.REVOKED);
        when(service.releaseIncident("r", null, ACTOR)).thenReturn("RELEASED");
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(post("/api/v2/fgt-failover/approvals/x/revoke").servletPath("/api/v2/fgt-failover/approvals/x/revoke").requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.revoked").value(true));
        mvc.perform(post("/api/v2/fgt-failover/runs/r/incident/release").servletPath("/api/v2/fgt-failover/runs/r/incident/release").contentType(MediaType.APPLICATION_JSON).content("{}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("RELEASED"));
        verify(service).revoke("x", ACTOR);
        verify(service).releaseIncident("r", null, ACTOR);
    }

    @Test void revokeAndIncidentReleaseAreRefusedForCiscoAsaBeforeTheService() throws Exception {
        var service = mock(CpFailoverService.class);
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(post("/api/v2/asa-failover/approvals/x/revoke").servletPath("/api/v2/asa-failover/approvals/x/revoke").requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("FAILOVER_VENDOR_NOT_AVAILABLE"));
        mvc.perform(post("/api/v2/asa-failover/runs/r/incident/release").servletPath("/api/v2/asa-failover/runs/r/incident/release").contentType(MediaType.APPLICATION_JSON).content("{}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("FAILOVER_VENDOR_NOT_AVAILABLE"));
        verify(service, never()).revoke(anyString(), anyString());
        verify(service, never()).releaseIncident(anyString(), any(), anyString());
    }

    // ---- FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md: execution offered ----------------------------------

    @Test void withExecutionOfferedTheUnitHasTheFailoverButtonButNoSchedule() throws Exception {
        var service = mock(CpFailoverService.class);
        var unit = unit();
        when(service.unitsForMember("opaque-1", ACTOR, "fortinet")).thenReturn(List.of(unit));
        when(service.unitReadiness(ACTOR, List.of(unit))).thenReturn(java.util.Map.of());
        when(service.mayApprove(ACTOR)).thenReturn(true);
        when(service.mayStart(ACTOR)).thenReturn(true);
        when(service.executionOffered("fortinet")).thenReturn(true);
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(get("/api/v2/fgt-failover/units").servletPath("/api/v2/fgt-failover/units").param("memberDeviceId", "opaque-1")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].canApprove").value(true))
            .andExpect(jsonPath("$[0].canStart").value(true))
            .andExpect(jsonPath("$[0].canSchedule").value(false))
            .andExpect(jsonPath("$[0].executionOffered").value(true))
            .andExpect(jsonPath("$[0].failoverRefusal").doesNotExist());
    }

    @Test void theStartGoesToTheServiceForTheFortinetVendor() throws Exception {
        var service = mock(CpFailoverService.class);
        when(service.request("opaque-unit", "opaque-unit", null, ACTOR, "fortinet", "request-1", 1L, "nonce-1", true)).thenReturn("run-9");
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(post("/api/v2/fgt-failover/runs").servletPath("/api/v2/fgt-failover/runs").contentType(MediaType.APPLICATION_JSON)
                .content("{\"clusterId\":\"opaque-unit\",\"unitId\":\"opaque-unit\",\"scheduledFor\":null,\"requestId\":\"request-1\","
                    + "\"revision\":1,\"executionNonce\":\"nonce-1\",\"warningConfirmed\":true}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.runId").value("run-9"));
    }

    @Test void theExecutionSwitchIsReadAsOnOffOrUnknownAndChangedThroughTheService() throws Exception {
        var service = mock(CpFailoverService.class);
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        when(service.fgtExecutionSetting(ACTOR)).thenReturn(Optional.empty());
        mvc.perform(get("/api/v2/fgt-failover/execution-switch").servletPath("/api/v2/fgt-failover/execution-switch")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.state").value("UNKNOWN")).andExpect(jsonPath("$.executionOffered").value(false));
        var at = java.time.Instant.parse("2026-12-02T17:00:00Z");
        when(service.fgtExecutionSetting(ACTOR)).thenReturn(Optional.of(
            new com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.Setting(true, "pilot", ACTOR, at)));
        when(service.mayReleaseIncident(ACTOR)).thenReturn(true);
        mvc.perform(get("/api/v2/fgt-failover/execution-switch").servletPath("/api/v2/fgt-failover/execution-switch")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.state").value("ON")).andExpect(jsonPath("$.canChange").value(true))
            .andExpect(jsonPath("$.reason").doesNotExist()).andExpect(jsonPath("$.updatedBy").doesNotExist());
        when(service.setFgtExecution(ACTOR, false, "pilot finished")).thenReturn(
            new com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.Setting(false, "pilot finished", ACTOR, at));
        mvc.perform(post("/api/v2/fgt-failover/execution-switch").servletPath("/api/v2/fgt-failover/execution-switch")
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false,\"reason\":\"pilot finished\"}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk()).andExpect(jsonPath("$.state").value("OFF"));
        verify(service).setFgtExecution(ACTOR, false, "pilot finished");
        when(service.setFgtExecution(ACTOR, true, "x")).thenThrow(new CpFailoverService.Refusal("REASON_REQUIRED"));
        mvc.perform(post("/api/v2/fgt-failover/execution-switch").servletPath("/api/v2/fgt-failover/execution-switch")
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":true,\"reason\":\"x\"}")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("REASON_REQUIRED"));
        mvc.perform(get("/api/v2/cp-failover/execution-switch").servletPath("/api/v2/cp-failover/execution-switch")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("SETTING_NOT_SUPPORTED"));
    }
}
