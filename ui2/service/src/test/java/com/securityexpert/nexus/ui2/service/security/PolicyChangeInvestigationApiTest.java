package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.securityexpert.nexus.ui2.persistence.identity.*;
import com.securityexpert.nexus.ui2.platform.*;
import com.securityexpert.nexus.ui2.service.changes.PolicyChangesController;
import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * The route and role matrix of the Policy Change Investigation (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 4,
 * FROZEN; PO PCI-1, PCI-Q1, PCI-Q2) through the real GateChain and ActionRegistry: security_admin gets the run raw, the CSV and
 * the candidates; aiview (replay_viewer) gets the run masked and is refused the CSV and the candidates; every other role is
 * refused. The access row is written before the body, and a failed access row refuses the call.
 */
class PolicyChangeInvestigationApiTest {
    private static final String RUN = "/api/v2/policy/change-investigation";
    private static final String CSV = "/api/v2/policy/change-investigation.csv";
    private static final String CANDIDATES = "/api/v2/policy/change-investigation/actor-candidates";

    private final SessionRepository sessions = mock(SessionRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final PolicyChangeInvestigationService service = mock(PolicyChangeInvestigationService.class);
    private final Map<String, Set<String>> rolesByActor = new HashMap<>();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    private MockMvc mvc() {
        when(rbac.evaluate(anyString(), any(), any())).thenAnswer(call -> {
            Optional<String> token = call.getArgument(1);
            boolean ok = token.isPresent() && rolesByActor.getOrDefault((String) call.getArgument(0), Set.of()).contains(token.get());
            return new RbacEvaluator.Decision(ok ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        });
        when(rbac.evaluateAny(anyString(), any(), any())).thenAnswer(call -> {
            Set<String> tokens = call.getArgument(1);
            boolean ok = rolesByActor.getOrDefault((String) call.getArgument(0), Set.of()).stream().anyMatch(tokens::contains);
            return new RbacEvaluator.Decision(ok ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        });
        return MockMvcBuilders.standaloneSetup(new PolicyChangesController(mock(PolicyChangesService.class), service))
            .setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(new byte[32]), names))
            .addInterceptors(new GateChainInterceptor(new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class)),
                SecurityWebMvcConfig.ACTION_ID_BY_ROUTE)).build();
    }

    private Cookie session(String role) {
        String cookie = "synthetic-session-" + role, actor = "synthetic-actor-" + role;
        Instant now = Instant.now();
        var record = new SessionRecord(SessionHasher.hash(cookie), actor, "synthetic-csrf", SessionState.ACTIVE,
            now, now, now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty());
        when(sessions.findBySessionId(eq(record.sessionId()), any(Instant.class))).thenReturn(Optional.of(record));
        rolesByActor.put(actor, Set.of(role));
        return new Cookie("ui2_session", cookie);
    }

    private void stubService() throws Exception {
        var result = new PolicyChangeInvestigationService.Result(PolicyChangeInvestigation.parse("2026-06-01T00:00", "2026-06-02T00:00", "UTC",
            List.of("p-cp"), List.of(), null, null, null, null, null, false), Map.of(), List.of());
        when(service.run(any())).thenReturn(result);
        when(service.respond(any(), eq(false))).thenReturn(new PolicyChangeInvestigationResponse(Map.of("projection", "RAW", "actor", "ADMIN-X", "hypotheses", Map.of("status", "EVALUATED")), false));
        when(service.respond(any(), eq(true))).thenReturn(new PolicyChangeInvestigationResponse(Map.of("projection", "MASKED", "actor", "ADMIN-X", "hypotheses", Map.of("status", "EVALUATED")), true));
        when(service.actorCandidates(anyLong())).thenReturn(List.of("ADMIN-X", "ADMIN-Y"));
        doAnswer(call -> { ((java.io.OutputStream) call.getArgument(1)).write("Revision,Actor\r\n1,ADMIN-X".getBytes(java.nio.charset.StandardCharsets.UTF_8)); return null; })
            .when(service).csv(any(), any());
    }

    private static final String QUERY = "?start=2026-06-01T00:00&end=2026-06-02T00:00&zone=UTC&policy=p-cp";

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder run(String start, String end, String zone) {
        return get(RUN).servletPath(RUN).param("start", start).param("end", end).param("zone", zone).param("policy", "p-cp");
    }

    @Test void theRoleMatrix() throws Exception {
        stubService();
        MockMvc mvc = mvc();
        for (String path : List.of(RUN + QUERY, CSV + QUERY, CANDIDATES + "?revision=7")) {
            mvc.perform(get(path).servletPath(path.substring(0, path.indexOf('?')))).andExpect(status().isUnauthorized());
        }
        // security_admin: everything, raw
        Cookie admin = session(RoleToken.SECURITY_ADMIN);
        String body = mvc.perform(get(RUN + QUERY).servletPath(RUN).cookie(admin)).andExpect(status().isOk())
            .andExpect(header().string("Cache-Control", "no-store")).andReturn().getResponse().getContentAsString();
        assertTrue(body.contains("\"projection\":\"RAW\""));
        assertTrue(body.contains("\"hypotheses\":{\"status\":\"EVALUATED\"}"), "the hypotheses key is part of the run response");
        verify(service).respond(any(), eq(false));
        var csv = mvc.perform(get(CSV + QUERY).servletPath(CSV).cookie(admin)).andReturn();
        csv.getAsyncResult(5000);
        var csvResponse = mvc.perform(asyncDispatch(csv)).andExpect(status().isOk()).andReturn().getResponse();
        assertEquals("text/csv;charset=UTF-8", csvResponse.getContentType());
        assertEquals("false", csvResponse.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER));
        mvc.perform(get(CANDIDATES + "?revision=7").servletPath(CANDIDATES).cookie(admin)).andExpect(status().isOk())
            .andExpect(jsonPath("$.candidates[1]").value("ADMIN-Y"));

        // aiview: the run, masked (administrator names shown per PCI-Q2); never the CSV, never the candidates
        Cookie aiview = session(RoleToken.REPLAY_VIEWER);
        var masked = mvc.perform(get(RUN + QUERY).servletPath(RUN).cookie(aiview)).andExpect(status().isOk()).andReturn().getResponse();
        assertEquals("true", masked.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER));
        assertTrue(masked.getContentAsString().contains("\"projection\":\"MASKED\""));
        assertTrue(masked.getContentAsString().contains("\"hypotheses\":{\"status\":\"EVALUATED\"}"), "the hypotheses key reaches aiview");
        assertTrue(masked.getContentAsString().contains("\"actor\":\"ADMIN-X\""), "the advice does not re-mask the self-projected body");
        verify(service).respond(any(), eq(true));
        mvc.perform(get(CSV + QUERY).servletPath(CSV).cookie(aiview)).andExpect(status().isForbidden());
        mvc.perform(get(CANDIDATES + "?revision=7").servletPath(CANDIDATES).cookie(aiview)).andExpect(status().isForbidden());

        // every other role: refused on all three routes, never served
        for (String role : List.of(RoleToken.POLICY_ENGINEER, RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN,
                RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.BACKUP_ADMIN)) {
            Cookie other = session(role);
            mvc.perform(get(RUN + QUERY).servletPath(RUN).cookie(other)).andExpect(status().isForbidden());
            mvc.perform(get(CSV + QUERY).servletPath(CSV).cookie(other)).andExpect(status().isForbidden());
            mvc.perform(get(CANDIDATES + "?revision=7").servletPath(CANDIDATES).cookie(other)).andExpect(status().isForbidden());
        }
        verify(service, times(1)).recordCandidates(anyString(), eq(7L));
        verify(service, times(2)).recordRun(anyString(), eq(PolicyChangeInvestigationService.RUN), anyBoolean(), any());
        verify(service, times(1)).recordRun(anyString(), eq(PolicyChangeInvestigationService.EXPORT_CSV), eq(false), any());
    }

    @Test void theActionsAreTheirOwnAndNeverPolicyRead() {
        var registry = new ActionRegistry();
        assertEquals(ActionRegistry.POLICY_CHANGE_INVESTIGATION_READ, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("GET " + RUN));
        assertEquals(ActionRegistry.POLICY_CHANGE_INVESTIGATION_EXPORT, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("GET " + CSV));
        assertEquals(ActionRegistry.POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("GET " + CANDIDATES));
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER),
            registry.find(ActionRegistry.POLICY_CHANGE_INVESTIGATION_READ).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(ActionRegistry.POLICY_CHANGE_INVESTIGATION_EXPORT).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(ActionRegistry.POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES).orElseThrow().requiredRoleTokens());
    }

    @Test void theAccessRowIsWrittenBeforeTheBodyAndItsFailureRefusesTheCall() throws Exception {
        stubService();
        MockMvc mvc = mvc();
        Cookie admin = session(RoleToken.SECURITY_ADMIN);
        mvc.perform(get(RUN + QUERY).servletPath(RUN).cookie(admin)).andExpect(status().isOk());
        InOrder order = inOrder(service);
        order.verify(service).run(any());
        order.verify(service).recordRun(eq("synthetic-actor-" + RoleToken.SECURITY_ADMIN), eq(PolicyChangeInvestigationService.RUN), eq(false), any());
        order.verify(service).respond(any(), eq(false));

        doThrow(new PolicyChangeInvestigationService.AccessAuditUnavailable(new IllegalStateException("synthetic")))
            .when(service).recordRun(anyString(), anyString(), anyBoolean(), any());
        doThrow(new PolicyChangeInvestigationService.AccessAuditUnavailable(new IllegalStateException("synthetic")))
            .when(service).recordCandidates(anyString(), anyLong());
        clearInvocations(service);
        mvc.perform(get(RUN + QUERY).servletPath(RUN).cookie(admin)).andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.error").value("ACCESS_AUDIT_UNAVAILABLE"));
        mvc.perform(get(CSV + QUERY).servletPath(CSV).cookie(admin)).andExpect(status().isServiceUnavailable());
        mvc.perform(get(CANDIDATES + "?revision=7").servletPath(CANDIDATES).cookie(admin)).andExpect(status().isServiceUnavailable());
        verify(service, never()).respond(any(), anyBoolean());
        verify(service, never()).csv(any(), any());
        verify(service, never()).actorCandidates(anyLong());
    }

    @Test void refusedParametersAnswerTheirClosedCode() throws Exception {
        stubService();
        MockMvc mvc = mvc();
        Cookie admin = session(RoleToken.SECURITY_ADMIN);
        mvc.perform(run("2026-03-29T02:30", "2026-03-30T00:00", "Europe/Berlin").cookie(admin))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("LOCAL_TIME_NOT_IN_ZONE"));
        mvc.perform(run("2026-10-25T02:30", "2026-10-26T00:00", "Europe/Berlin").cookie(admin))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("LOCAL_TIME_AMBIGUOUS"));
        mvc.perform(run("2026-01-01T00:00", "2026-03-01T00:00", "UTC").cookie(admin))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("RANGE_EXCEEDS_BUDGET"));
        mvc.perform(run("2026-06-01T00:00", "2026-06-02T00:00", "UTC").param("grade", "GUESSED").cookie(admin))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("INVALID_INVESTIGATION_FILTERS"));
        mvc.perform(run("2026-06-01T00:00", "2026-06-02T00:00", "+03:00").cookie(admin))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("INVALID_INVESTIGATION_FILTERS"));
        verify(service, never()).run(any());
        verify(service, never()).recordRun(anyString(), anyString(), anyBoolean(), any());
        // an actor value with a comma stays one exact value
        mvc.perform(run("2026-06-01T00:00", "2026-06-02T00:00", "UTC").param("actor", "ADMIN-X, ops").param("actor", "ADMIN-Z").cookie(admin))
            .andExpect(status().isOk());
        verify(service).run(argThat(r -> r.actors().equals(List.of("ADMIN-X, ops", "ADMIN-Z"))));
    }
}
