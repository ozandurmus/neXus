package com.securityexpert.nexus.ui2.service.failover;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.jobs.failover.AsaFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.*;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.service.failover.CpFailoverController;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * FortiGate two-member pair on per-unit ({@code ha-mgmt}) addresses at the service and the controller
 * (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1): the serial-corroborated {@code fgt-ha|} pair is an
 * executable unit beside the single-address unit, both members bound to the request, a trusted host key on EVERY member,
 * immediate start only. Synthetic identities only (FW-TANGO-01 on 192.0.2.11, FW-TANGO-02 on 192.0.2.12).
 */
class CpFgtPairFailoverExecutionTest {
    private static final String DEV_A = "FW-TANGO-01", DEV_B = "FW-TANGO-02";
    private static final String REF = "fgt-ha|0123456789abcdef";
    private static final String CLUSTER_ID = UUID.nameUUIDFromBytes(REF.getBytes(StandardCharsets.UTF_8)).toString();
    private static final String ACTOR = "synthetic-actor";
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class, withSettings().defaultAnswer(CALLS_REAL_METHODS));
    private final JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
    private static final JobWindowPolicy WINDOW = new JobWindowPolicy(
        java.time.Clock.fixed(Instant.parse("2026-10-08T09:10:00Z"), JobWindowPolicy.ZONE_ID), 60);

    private CpFailoverService service(boolean execution) {
        var service = new CpFailoverService(devices, inventory, store, rbac, trust, new FailoverMutationSwitch(true),
            WINDOW, AsaFailoverReadinessSwitch.OFF, new FgtFailoverReadinessSwitch(true));
        service.setFgtExecutionSwitch(() -> execution);
        return service;
    }

    private static DeviceSummaryRecord member(String id, String ref) {
        return new DeviceSummaryRecord(id, "gateway", "fortinet", DeviceEnrollmentState.ENROLLED, Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.empty(), Optional.ofNullable(ref), Optional.empty(), Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.empty(), Optional.empty(), false, false);
    }

    private void pair() {
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(new RbacEvaluator.Decision(
            AuthzOutcome.PERMITTED, Optional.of(RbacEvaluator.ROOT_AUTHORITY), Optional.empty(), Optional.empty()));
        var a = member(DEV_A, REF);
        var b = member(DEV_B, REF);
        when(devices.listAll()).thenReturn(List.of(a, b));
        when(devices.findMembersByClusterRef(REF)).thenReturn(List.of(a, b));
        for (String id : List.of(DEV_A, DEV_B)) {
            when(devices.findSummary(id)).thenReturn(Optional.of(DEV_A.equals(id) ? a : b));
            when(devices.find(id)).thenReturn(Optional.of(new DeviceRecord(id, "gateway", "fortinet", "manual",
                Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "credential-ref-" + id)));
            when(devices.findEndpointByDeviceId(id)).thenReturn(Optional.of(new EndpointRecord("endpoint-" + id, id, "ssh_exec",
                DEV_A.equals(id) ? "192.0.2.11" : "192.0.2.12", Instant.EPOCH)));
        }
        doReturn(true).when(inventory).hasRun(anyString());
        doReturn(List.of()).when(inventory).findLatestContextIds(anyString());
        when(trust.findActiveAlgorithms(anyString(), eq(22))).thenReturn(List.of("ssh-ed25519"));
    }

    private static String refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(CpFailoverService.Refusal.class, call).code();
    }

    @Test void thePairIsAnExecutableUnitBesideTheSingleAddressUnit() {
        var a = member(DEV_A, REF);
        var b = member(DEV_B, REF);
        assertTrue(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", REF, null, List.of(a, b))));
        assertTrue(CpFailoverService.fortigateExecutableUnit(new CpFailoverService.Unit("u", "u", REF, null, List.of(a, b))));
        var single = member(DEV_A, "fgt-single|" + DEV_A);
        assertTrue(CpFailoverService.fortigateExecutableUnit(new CpFailoverService.Unit("u", "u", "fgt-single|" + DEV_A, null, List.of(single))));
        assertFalse(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", "fgt-single|" + DEV_A, null, List.of(single))));
        // A discovery-named pair, two references, one member twice, a virtual system or a pair-shaped prefix alone: never.
        assertFalse(CpFailoverService.fortigateExecutableUnit(new CpFailoverService.Unit("u", "u", "CLS-ROMEO-01", null,
            List.of(member(DEV_A, "CLS-ROMEO-01"), member(DEV_B, "CLS-ROMEO-01")))));
        assertFalse(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", REF, null,
            List.of(a, member(DEV_B, "fgt-ha|fedcba9876543210")))));
        assertFalse(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", REF, null, List.of(a, a))));
        assertFalse(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", REF, "1", List.of(a, b))));
        assertFalse(CpFailoverService.fortigatePairUnit(new CpFailoverService.Unit("u", "u", "fgt-ha|", null,
            List.of(member(DEV_A, "fgt-ha|"), member(DEV_B, "fgt-ha|")))));
    }

    @Test void theApprovalRequestIsBoundToBothMembers() {
        pair();
        var on = service(true);
        String id = UUID.randomUUID().toString();
        Instant from = Instant.now(), until = from.plusSeconds(3600);
        on.createApprovalRequest(id, CLUSTER_ID, CLUSTER_ID, from, until, "pair pilot", "actor-1", "fortinet");
        verify(store).createRequestApproval(eq(id), eq(REF), isNull(), eq(CLUSTER_ID), eq(Set.of(DEV_A, DEV_B)), eq(from), eq(until),
            eq("pair pilot"), eq("actor-1"), eq("fortinet"), eq(JooqCpFailoverRepository.ADMIN_SINGLE),
            eq(JooqCpFailoverRepository.OPERATION_FAILOVER), any());
    }

    @Test void anUntrustedSecondMemberRefusesTheRequestBeforeTheStore() {
        pair();
        when(trust.findActiveAlgorithms(eq("192.0.2.12"), eq(22))).thenReturn(List.of());
        var on = service(true);
        assertEquals("TRUSTED_HOST_KEY_REQUIRED", refusal(() -> on.createApprovalRequest(UUID.randomUUID().toString(), CLUSTER_ID,
            CLUSTER_ID, Instant.now(), Instant.now().plusSeconds(3600), "pair pilot", "actor-1", "fortinet")));
        assertEquals("TRUSTED_HOST_KEY_REQUIRED", refusal(() -> on.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet",
            "request-a", 1, "nonce-a", true)));
        verifyNoInteractions(store);
    }

    @Test void theStartIsImmediateOnlyAndBindsBothMembers() {
        pair();
        var on = service(true);
        assertEquals(CpFailoverService.FGT_SCHEDULE_NOT_OFFERED, refusal(() -> on.request(CLUSTER_ID, CLUSTER_ID,
            Instant.parse("2026-10-08T09:30:00Z"), "actor-1", "fortinet", "request-a", 1, "nonce-a", true)));
        verify(store, never()).requestBound(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any(), anyLong(), any(), anyBoolean(), any());
        when(store.requestBound(eq(REF), isNull(), any(), eq("actor-1"), anyString(), eq(true), eq("fortinet"), eq(Set.of(DEV_A, DEV_B)),
            eq("request-a"), eq(1L), eq("nonce-a"), eq(true), eq(JooqCpFailoverRepository.ADMIN_SINGLE)))
            .thenReturn(new JooqCpFailoverRepository.Decision("ADMITTED", "run-8", null));
        assertEquals("run-8", on.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet", "request-a", 1, "nonce-a", true));
    }

    @Test void theExecutionSwitchOffStillRefusesThePair() {
        pair();
        var off = service(false);
        assertEquals("FAILOVER_VENDOR_NOT_AVAILABLE", refusal(() -> off.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet",
            "request-a", 1, "nonce-a", true)));
        verifyNoInteractions(store);
    }

    // ---- the controller: the pair is offered while execution is on; never scheduled -------------------------------

    private static CpFailoverService.Unit pairUnit() {
        return new CpFailoverService.Unit("opaque-unit", "opaque-unit", REF, null, List.of(member("opaque-1", REF), member("opaque-2", REF)));
    }

    @Test void withExecutionOfferedThePairHasTheFailoverButtonButNoSchedule() throws Exception {
        var service = mock(CpFailoverService.class);
        var unit = pairUnit();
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
            .andExpect(jsonPath("$[0].failoverRefusal").doesNotExist())
            .andExpect(jsonPath("$[0].members.length()").value(2));
    }

    @Test void aDiscoveryNamedFortinetPairStaysListedOnly() throws Exception {
        var service = mock(CpFailoverService.class);
        var unit = new CpFailoverService.Unit("opaque-unit", "opaque-unit", "CLS-ROMEO-01", null,
            List.of(member("opaque-1", "CLS-ROMEO-01"), member("opaque-2", "CLS-ROMEO-01")));
        when(service.unitsForMember("opaque-1", ACTOR, "fortinet")).thenReturn(List.of(unit));
        when(service.unitReadiness(ACTOR, List.of(unit))).thenReturn(java.util.Map.of());
        when(service.mayApprove(ACTOR)).thenReturn(true);
        when(service.mayStart(ACTOR)).thenReturn(true);
        when(service.executionOffered("fortinet")).thenReturn(true);
        var mvc = MockMvcBuilders.standaloneSetup(new CpFailoverController(service)).build();
        mvc.perform(get("/api/v2/fgt-failover/units").servletPath("/api/v2/fgt-failover/units").param("memberDeviceId", "opaque-1")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].canApprove").value(false))
            .andExpect(jsonPath("$[0].canStart").value(false))
            .andExpect(jsonPath("$[0].failoverRefusal").value("FAILOVER_VENDOR_NOT_AVAILABLE"));
    }
}
