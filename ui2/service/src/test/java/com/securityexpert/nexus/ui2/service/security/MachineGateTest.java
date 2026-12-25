package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;

class MachineGateTest {
    @Test
    void machineWritesAreRefusedBeforeCsrfAndControllersWhileHumanSessionIsUnchanged() {
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-09-27T10:00:00Z");
        SessionRepository sessions = mock(SessionRepository.class);
        GateChain gate = new GateChain(sessions, null, null, null);
        SessionRecord machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var request = new GateRequest("POST", Optional.of(cookie), Optional.empty(), Optional.empty(),
                "synthetic-action", Optional.empty());
        var refused = (GateOutcome.Refused) gate.evaluate(request, now);
        assertEquals(403, refused.httpStatus());
        assertEquals("MACHINE_SESSION_READ_ONLY", refused.body().get("error"));
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now).isPresent());
        verify(sessions, times(2)).auditMachineRefusal("machine_session_read_only");

        SessionRecord human = new SessionRecord(machine.sessionId(), machine.actorFingerprint(), machine.csrfSecret(),
                machine.state(), machine.createdAt(), machine.lastSeenAt(), machine.idleDeadlineAt(),
                machine.absoluteExpiresAt(), machine.supersededBySessionId(), machine.endedByActorFingerprint(),
                machine.endReason());
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(human));
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now).isEmpty());
    }
    @Test
    void onlyDiagnosticPostCanPassMachineGuardAndStillNeedsCsrfAndRbac() {
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-10-04T10:00:00Z");
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var decisions = mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class);
        var machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, decisions);
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.FMG_DIAGNOSTIC_RUN).isEmpty());
        var missingCsrf = new GateRequest("POST", Optional.of(cookie), Optional.empty(), Optional.of("https://example.invalid"),
                ActionRegistry.FMG_DIAGNOSTIC_RUN, Optional.empty());
        assertEquals(401, ((GateOutcome.Refused)gate.evaluate(missingCsrf, now)).httpStatus());
        verifyNoInteractions(rbac);
        var request = new GateRequest("POST", Optional.of(cookie), Optional.of("synthetic-csrf"), Optional.of("https://example.invalid"),
                ActionRegistry.FMG_DIAGNOSTIC_RUN, Optional.empty());
        when(rbac.evaluateAny(eq("synthetic-actor"), anySet(), eq(now))).thenReturn(
                new RbacEvaluator.Decision(com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED,
                        Optional.empty(), Optional.empty(), Optional.empty()));
        assertEquals(403, ((GateOutcome.Refused)gate.evaluate(request, now)).httpStatus());
        when(rbac.evaluateAny(eq("synthetic-actor"), anySet(), eq(now))).thenReturn(
                new RbacEvaluator.Decision(com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED,
                        Optional.empty(), Optional.empty(), Optional.empty()));
        assertInstanceOf(GateOutcome.Proceed.class, gate.evaluate(request, now));
        for (String action : new String[]{ActionRegistry.CP_FAILOVER_APPROVE, ActionRegistry.CP_FAILOVER_START, "failover_schedule"}) {
            assertEquals(403, ((GateOutcome.Refused)gate.evaluate(new GateRequest("POST", Optional.of(cookie),
                    Optional.of("synthetic-csrf"), Optional.of("https://example.invalid"), action, Optional.empty()), now)).httpStatus());
        }
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "DELETE", now, ActionRegistry.FMG_DIAGNOSTIC_RUN).isPresent());
    }

    @Test
    void packetAnalysisRunPostsPassTheMachineGuardButItsPutAndDeleteRoutesDoNot() {
        // PO decision 2026-10-18: the aiview machine session may create a case, upload and request an analysis (POST);
        // changing a case afterwards (PUT) and deleting (DELETE) stay human-session actions.
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-10-18T10:00:00Z");
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var decisions = mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class);
        var machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, decisions);
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.PACKET_ANALYSIS_RUN).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "PUT", now, ActionRegistry.PACKET_ANALYSIS_RUN).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "DELETE", now, ActionRegistry.PACKET_ANALYSIS_RUN).isPresent());
        // the raw-view action is a read method (GET) only, and no other POST action is opened by this grant
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.PACKET_ANALYSIS_RAW_VIEW).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DATA_SANITIZE_RUN).isPresent());
        // the gate chain itself: CSRF is still required, then RBAC decides
        var missingCsrf = new GateRequest("POST", Optional.of(cookie), Optional.empty(), Optional.of("https://example.invalid"),
                ActionRegistry.PACKET_ANALYSIS_RUN, Optional.empty());
        assertEquals(401, ((GateOutcome.Refused) gate.evaluate(missingCsrf, now)).httpStatus());
        var put = new GateRequest("PUT", Optional.of(cookie), Optional.of("synthetic-csrf"), Optional.of("https://example.invalid"),
                ActionRegistry.PACKET_ANALYSIS_RUN, Optional.empty());
        assertEquals("MACHINE_SESSION_READ_ONLY", ((GateOutcome.Refused) gate.evaluate(put, now)).body().get("error"));
    }

    @Test
    void reportPreviewAndGeneratePostsPassTheMachineGuardButNothingElseOpens() {
        // Reports R1 (FROZEN, amendment A1): aiview previews and generates masked reports; RAW is refused by the service.
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-11-05T12:00:00Z");
        var sessions = mock(SessionRepository.class);
        var machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var gate = new GateChain(sessions, new ActionRegistry(), mock(RbacEvaluator.class),
                mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class));
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.REPORT_READ).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.REPORT_GENERATE).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "PUT", now, ActionRegistry.REPORT_GENERATE).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "DELETE", now, ActionRegistry.REPORT_GENERATE).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.REPORT_RAW_VIEW).isPresent());
    }

    @Test
    void collectAndDiscoveryStartPostsPassTheMachineGuardButImportRegisterAndDeleteStayRefused() {
        // PO 2026-11-05 evening, item 5: aiview starts the read-only inventory collection (one device or all).
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-11-05T21:00:00Z");
        var sessions = mock(SessionRepository.class);
        var machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var registry = new ActionRegistry();
        var gate = new GateChain(sessions, registry, mock(RbacEvaluator.class),
                mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class));
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DEVICE_INVENTORY_COLLECT).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "PUT", now, ActionRegistry.DEVICE_INVENTORY_COLLECT).isPresent());
        // PO 2026-11-11: configuration collection and discovery run start are allowed too; their other methods and
        // the discovery import, the configuration text read and device writes stay refused.
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DEVICE_CONFIGURATION_COLLECT).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "PUT", now, ActionRegistry.DEVICE_CONFIGURATION_COLLECT).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DISCOVERY_RUN_START).isEmpty());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "DELETE", now, ActionRegistry.DISCOVERY_RUN_START).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DISCOVERY_RUN_IMPORT).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DISCOVERY_ACKNOWLEDGE).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DEVICE_REGISTER).isPresent());
        assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, ActionRegistry.DEVICE_DELETE).isPresent());
    }

    @Test
    void theApprovedReadStartsPassTheMachineGuardButTheConfigurationTextAndTufinRunsStayRefused() {
        // PO 2026-12-25: aiview starts the approved device reads and the stored path comparison.
        String cookie = "synthetic-cookie";
        Instant now = Instant.parse("2026-12-25T21:00:00Z");
        var sessions = mock(SessionRepository.class);
        var machine = new SessionRecord(SessionHasher.hash(cookie), "synthetic-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now.minusSeconds(10), now.plusSeconds(600),
                now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), true);
        when(sessions.findBySessionId(anyString(), eq(now))).thenReturn(Optional.of(machine));
        var gate = new GateChain(sessions, new ActionRegistry(), mock(RbacEvaluator.class),
                mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class));
        for (String open : new String[] {ActionRegistry.FMG_DIAGNOSTIC_RUN, ActionRegistry.GENERIC_DEVICE_READ_RUN,
                ActionRegistry.ACCESS_PATH_COMPARISON_RUN}) {
            assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, open).isEmpty(), open);
            assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "DELETE", now, open).isPresent(), open);
        }
        for (String closed : new String[] {ActionRegistry.GENERIC_DEVICE_CONFIGURATION_READ_RUN,
                ActionRegistry.ACCESS_PATH_REPORT_RUN}) {
            assertTrue(gate.machineWriteRefusal(Optional.of(cookie), "POST", now, closed).isPresent(), closed);
        }
    }
}
