package com.securityexpert.nexus.ui2.service.failover;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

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
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * FortiGate failover execution at the service (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2): the vendor gate opens
 * only while FortiGate readiness is on, the database execution switch is ON and the global mutation switch allows; the same
 * request, approval and window flow as Check Point and Palo Alto; immediate starts only; trusted host key required.
 */
class CpFgtFailoverExecutionTest {
    private static final String DEVICE = "FW-TANGO-04", REF = "fgt-single|" + DEVICE;
    private static final String CLUSTER_ID = UUID.nameUUIDFromBytes(REF.getBytes(StandardCharsets.UTF_8)).toString();
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class, withSettings().defaultAnswer(CALLS_REAL_METHODS));
    private final JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
    private static final JobWindowPolicy WINDOW = new JobWindowPolicy(
        java.time.Clock.fixed(Instant.parse("2026-10-08T09:10:00Z"), JobWindowPolicy.ZONE_ID), 60);

    private CpFailoverService service(boolean mutation, boolean readiness, boolean execution) {
        var service = new CpFailoverService(devices, inventory, store, rbac, trust, new FailoverMutationSwitch(mutation),
            WINDOW, AsaFailoverReadinessSwitch.OFF, new FgtFailoverReadinessSwitch(readiness));
        service.setFgtExecutionSwitch(() -> execution);
        return service;
    }

    private void single() {
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(new RbacEvaluator.Decision(
            AuthzOutcome.PERMITTED, Optional.of(RbacEvaluator.ROOT_AUTHORITY), Optional.empty(), Optional.empty()));
        var summary = new DeviceSummaryRecord(DEVICE, "gateway", "fortinet", DeviceEnrollmentState.ENROLLED, Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.of("primary"), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.empty(), Optional.empty(), false, true);
        when(devices.listAll()).thenReturn(List.of(summary));
        when(devices.findSummary(DEVICE)).thenReturn(Optional.of(summary));
        when(devices.find(DEVICE)).thenReturn(Optional.of(new DeviceRecord(DEVICE, "gateway", "fortinet", "manual",
            Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
        when(devices.findEndpointByDeviceId(DEVICE)).thenReturn(Optional.of(new EndpointRecord("endpoint-1", DEVICE, "ssh_exec", "192.0.2.41", Instant.EPOCH)));
        doReturn(true).when(inventory).hasRun(anyString());
        when(trust.findActiveAlgorithms(anyString(), eq(22))).thenReturn(List.of("ssh-ed25519"));
    }
    private static String refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(CpFailoverService.Refusal.class, call).code();
    }

    @Test void theExecutionSwitchOffKeepsEveryWriteRefusedAndListsNoApprovals() {
        single();
        var off = service(true, true, false);
        Instant from = Instant.now(), until = from.plusSeconds(3600);
        assertFalse(off.executionOffered("fortinet"));
        assertEquals("FAILOVER_VENDOR_NOT_AVAILABLE", refusal(() -> off.createApprovalRequest(UUID.randomUUID().toString(), CLUSTER_ID, CLUSTER_ID,
            from, until, "pilot 2026-12-02", "actor-1", "fortinet")));
        assertEquals("FAILOVER_VENDOR_NOT_AVAILABLE", refusal(() -> off.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet", "r", 1, "n", true)));
        assertEquals(List.of(), off.approvals(CLUSTER_ID, CLUSTER_ID, "actor-1", "fortinet"));
        verifyNoInteractions(store);
    }

    @Test void theSwitchOnWithoutFortigateReadinessOffersNothing() {
        single();
        assertFalse(service(true, false, true).executionOffered("fortinet"));
        assertTrue(service(true, false, true).executionOffered("palo_alto"));
        assertFalse(service(true, true, true).executionOffered("cisco_asa"));
    }

    @Test void theSwitchOnOpensTheApprovalRequestBoundToTheOneDevice() {
        single();
        var on = service(true, true, true);
        assertTrue(on.executionOffered("fortinet"));
        String id = UUID.randomUUID().toString();
        Instant from = Instant.now(), until = from.plusSeconds(3600);
        on.createApprovalRequest(id, CLUSTER_ID, CLUSTER_ID, from, until, "pilot 2026-12-02", "actor-1", "fortinet");
        verify(store).createRequestApproval(eq(id), eq(REF), isNull(), eq(CLUSTER_ID), eq(Set.of(DEVICE)), eq(from), eq(until),
            eq("pilot 2026-12-02"), eq("actor-1"), eq("fortinet"), eq(JooqCpFailoverRepository.ADMIN_SINGLE),
            eq(JooqCpFailoverRepository.OPERATION_FAILOVER), any());
    }

    @Test void anUntrustedHostKeyRefusesTheRequestBeforeTheStore() {
        single();
        when(trust.findActiveAlgorithms(anyString(), eq(22))).thenReturn(List.of());
        var on = service(true, true, true);
        assertEquals("TRUSTED_HOST_KEY_REQUIRED", refusal(() -> on.createApprovalRequest(UUID.randomUUID().toString(), CLUSTER_ID, CLUSTER_ID,
            Instant.now(), Instant.now().plusSeconds(3600), "pilot 2026-12-02", "actor-1", "fortinet")));
        verifyNoInteractions(store);
    }

    @Test void theStartIsImmediateOnlyAndGoesToTheRepositoryWithTheOneMember() {
        single();
        var on = service(true, true, true);
        assertEquals(CpFailoverService.FGT_SCHEDULE_NOT_OFFERED, refusal(() -> on.request(CLUSTER_ID, CLUSTER_ID,
            Instant.parse("2026-10-08T09:30:00Z"), "actor-1", "fortinet", "request-a", 1, "nonce-a", true)));
        verify(store, never()).requestBound(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any(), anyLong(), any(), anyBoolean(), any());
        when(store.requestBound(eq(REF), isNull(), any(), eq("actor-1"), eq(DEVICE), eq(true), eq("fortinet"), eq(Set.of(DEVICE)),
            eq("request-a"), eq(1L), eq("nonce-a"), eq(true), eq(JooqCpFailoverRepository.ADMIN_SINGLE)))
            .thenReturn(new JooqCpFailoverRepository.Decision("ADMITTED", "run-7", null));
        assertEquals("run-7", on.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet", "request-a", 1, "nonce-a", true));
    }

    @Test void theGlobalMutationSwitchStillRefusesTheStart() {
        single();
        var noMutation = service(false, true, true);
        assertEquals(FailoverMutationSwitch.DISABLED, refusal(() -> noMutation.request(CLUSTER_ID, CLUSTER_ID, null, "actor-1", "fortinet",
            "request-a", 1, "nonce-a", true)));
        verify(store, never()).requestBound(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any(), anyLong(), any(), anyBoolean(), any());
    }

    @Test void onlyASecurityAdminChangesTheSwitchAndAReasonIsRequired() {
        single();
        var on = service(true, true, true);
        assertEquals(CpFailoverService.FGT_SWITCH_REASON_REQUIRED, refusal(() -> on.setFgtExecution("actor-1", true, "short")));
        // Not wired to a store in this test: a valid change reports the setting unavailable rather than pretending.
        assertEquals("SETTING_UNAVAILABLE", refusal(() -> on.setFgtExecution("actor-1", true, "pilot 2026-12-02 evening")));
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(new RbacEvaluator.Decision(
            AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty()));
        assertEquals("WRONG_ROLE", refusal(() -> on.setFgtExecution("actor-2", true, "pilot 2026-12-02 evening")));
        assertEquals(Optional.empty(), service(true, true, true).fgtExecutionSetting("system:failover-readiness-scheduler"));
    }

    @Test void anUnreadableSwitchIsOff() {
        single();
        var broken = new CpFailoverService(devices, inventory, store, rbac, trust, new FailoverMutationSwitch(true),
            WINDOW, AsaFailoverReadinessSwitch.OFF, new FgtFailoverReadinessSwitch(true));
        broken.setFgtExecutionSwitch(() -> { throw new IllegalStateException("database unavailable"); });
        assertFalse(broken.executionOffered("fortinet"));
    }
}
