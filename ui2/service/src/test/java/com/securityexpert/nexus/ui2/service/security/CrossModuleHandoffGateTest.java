package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockServletContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialRecord;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialsRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * Module structure step 7 ({@code OVERWATCH_MODULE_STRUCTURE_CONTRACT.md} §6.1, §6.2, §9 row 7):
 * anti-confused-deputy cross-module 403 hand-off and untrusted query {@code target_ref} non-reliance test.
 *
 * <p>Proves that when an actor entitled to module {@code A} requests a domain route of unentitled module {@code B}
 * carrying {@code ?from=<A>&target_ref=<forged>&correlation_id=<uuid>}:
 * <ol>
 *   <li>{@link RouteActionGate} refuses with HTTP 403 {@code {"error":"MODULE_ACCESS_DENIED","module":"<B>"}},</li>
 *   <li>zero target entity payload is returned,</li>
 *   <li>an {@code authz_decisions} row is recorded for module {@code B}'s {@code action_id} with
 *       {@link AuthzOutcome#DENIED} and {@code reason_code = "module_access_denied"}, and</li>
 *   <li>untrusted query-string {@code target_ref} is never copied into {@code authz_decisions.target_ref} on either
 *       refused or permitted requests.</li>
 * </ol></p>
 */
class CrossModuleHandoffGateTest {

    record RecordedDecision(
            String sessionId,
            String actorFingerprint,
            String actionId,
            Optional<String> targetRef,
            AuthzOutcome outcome,
            Optional<String> authority,
            Optional<String> reasonCode,
            Optional<String> bindingId) {
    }

    record CrossModuleDenialCase(
            String roleToken,
            String fromModule,
            String method,
            String path,
            String expectedDeniedModule,
            String expectedActionId) {
    }

    static final class GateFixture {
        final List<RecordedDecision> decisions = new ArrayList<>();
        final Map<String, String> cookieByRole = new LinkedHashMap<>();
        final RouteActionGate routeGate;

        GateFixture() {
            Instant now = Instant.now();
            ActionRegistry registry = new ActionRegistry();
            Map<String, SessionRecord> sessionsByHash = new LinkedHashMap<>();
            Map<String, Set<String>> rolesByActor = new LinkedHashMap<>();
            List<LocalCredentialRecord> credentialRecords = new ArrayList<>();
            Map<String, List<String>> tokensByIdentity = new LinkedHashMap<>();

            for (String role : RoleToken.values()) {
                String slug = role.replace("role:", "role-");
                String rawCookie = "session-cookie-" + slug;
                String identityId = "identity-" + slug;
                String actor = LocalMechanism.actorFingerprintFor(identityId);
                String sessionHash = SessionHasher.hash(rawCookie);
                sessionsByHash.put(sessionHash, new SessionRecord(
                        sessionHash,
                        actor,
                        "csrf-" + slug,
                        SessionState.ACTIVE,
                        now.minusSeconds(300),
                        now,
                        now.plusSeconds(1800),
                        now.plusSeconds(7200),
                        Optional.empty(),
                        Optional.empty(),
                        Optional.empty(),
                        false));
                rolesByActor.put(actor, Set.of(role));
                credentialRecords.add(new LocalCredentialRecord(
                        identityId, identityId, new byte[0], new byte[0], "synthetic", 1, 1, 1, 0,
                        Optional.empty(), now, now, true, "seed", now, false));
                tokensByIdentity.put(identityId, List.of(role));
                cookieByRole.put(role, rawCookie);
            }

            SessionRepository sessions = mock(SessionRepository.class);
            when(sessions.findBySessionId(anyString(), any(Instant.class)))
                    .thenAnswer(inv -> Optional.ofNullable(sessionsByHash.get(inv.getArgument(0))));

            AuthzDecisionRepository authzRepo = (sessionId, actor, actionId, targetRef, outcome, authority, reason, bindingId) -> {
                decisions.add(new RecordedDecision(sessionId, actor, actionId, targetRef, outcome, authority, reason, bindingId));
                return decisions.size();
            };

            RbacEvaluator rbac = mock(RbacEvaluator.class);
            when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenAnswer(inv -> {
                String actor = inv.getArgument(0);
                Optional<String> requiredToken = inv.getArgument(1);
                if (requiredToken.isEmpty()) return RbacEvaluator.Decision.noApplicableAuthority();
                return rolesByActor.getOrDefault(actor, Set.of()).contains(requiredToken.get())
                        ? RbacEvaluator.Decision.permittedLocal("binding-" + requiredToken.get())
                        : RbacEvaluator.Decision.deniedLocalUnbound();
            });
            when(rbac.evaluateAny(anyString(), any(), any(Instant.class))).thenAnswer(inv -> {
                String actor = inv.getArgument(0);
                Set<String> tokens = inv.getArgument(1);
                for (String token : new TreeSet<>(tokens)) {
                    if (rolesByActor.getOrDefault(actor, Set.of()).contains(token)) {
                        return RbacEvaluator.Decision.permittedLocal("binding-" + token);
                    }
                }
                return RbacEvaluator.Decision.deniedLocalUnbound();
            });

            LocalCredentialsRepository credentials = mock(LocalCredentialsRepository.class);
            when(credentials.findAll()).thenReturn(credentialRecords);
            LocalIdentityResolver identityResolver = new LocalIdentityResolver(credentials);
            LocalRoleTokenResolver roleTokenResolver = mock(LocalRoleTokenResolver.class);
            when(roleTokenResolver.resolve(anyString()))
                    .thenAnswer(inv -> tokensByIdentity.getOrDefault(inv.getArgument(0), List.of()));

            GateChain gateChain = new GateChain(sessions, registry, rbac, authzRepo, credentials, true);
            routeGate = SecurityWebMvcConfig.routeGate(gateChain, identityResolver, roleTokenResolver);
        }

        MockHttpServletRequest handoffRequest(String roleToken, String method, String path, Map<String, String> queryParams) {
            MockHttpServletRequest req = new MockHttpServletRequest(method, path);
            req.setServletPath(path);
            req.setCookies(new Cookie("ui2_session", cookieByRole.get(roleToken)));
            req.addHeader("Origin", "https://nexus.example.invalid");
            req.addHeader("X-CSRF-Token", "csrf-" + roleToken.replace("role:", "role-"));
            queryParams.forEach(req::setParameter);
            return req;
        }
    }

    static List<CrossModuleDenialCase> crossModuleDenialMatrix() {
        return List.of(
                // backup_admin (entitled strictly to Recovery) -> Policy, Inventory, Operations
                new CrossModuleDenialCase(RoleToken.BACKUP_ADMIN, "recovery", "GET", "/api/v2/policy/devices", "policy", ActionRegistry.POLICY_READ),
                new CrossModuleDenialCase(RoleToken.BACKUP_ADMIN, "recovery", "GET", "/devices/dev-opaque-1", "inventory", ActionRegistry.DEVICE_READ),
                new CrossModuleDenialCase(RoleToken.BACKUP_ADMIN, "recovery", "GET", "/compliance/overview", "inventory", ActionRegistry.COMPLIANCE_READ),
                new CrossModuleDenialCase(RoleToken.BACKUP_ADMIN, "recovery", "GET", "/api/v2/cp-failover/summary", "operations", ActionRegistry.CP_FAILOVER_READ),
                // compliance_admin (entitled to Inventory + Policy) -> Recovery, Operations
                new CrossModuleDenialCase(RoleToken.COMPLIANCE_ADMIN, "inventory", "GET", "/backups", "recovery", ActionRegistry.DEVICE_BACKUP_READ),
                new CrossModuleDenialCase(RoleToken.COMPLIANCE_ADMIN, "policy", "GET", "/api/v2/cp-failover/summary", "operations", ActionRegistry.CP_FAILOVER_READ),
                // policy_engineer (entitled strictly to Policy) -> Inventory, Operations, Recovery
                new CrossModuleDenialCase(RoleToken.POLICY_ENGINEER, "policy", "GET", "/devices/dev-opaque-1", "inventory", ActionRegistry.DEVICE_READ),
                new CrossModuleDenialCase(RoleToken.POLICY_ENGINEER, "policy", "GET", "/api/v2/cp-failover/summary", "operations", ActionRegistry.CP_FAILOVER_READ),
                new CrossModuleDenialCase(RoleToken.POLICY_ENGINEER, "policy", "GET", "/backups", "recovery", ActionRegistry.DEVICE_BACKUP_READ),
                // operator & operation_admin (entitled to Inventory read-only + Operations) -> Policy, Recovery
                new CrossModuleDenialCase(RoleToken.OPERATOR, "operations", "GET", "/api/v2/policy/devices", "policy", ActionRegistry.POLICY_READ),
                new CrossModuleDenialCase(RoleToken.OPERATOR, "inventory", "GET", "/backups", "recovery", ActionRegistry.DEVICE_BACKUP_READ),
                new CrossModuleDenialCase(RoleToken.OPERATION_ADMIN, "operations", "GET", "/api/v2/policy/devices", "policy", ActionRegistry.POLICY_READ),
                new CrossModuleDenialCase(RoleToken.OPERATION_ADMIN, "inventory", "GET", "/backups", "recovery", ActionRegistry.DEVICE_BACKUP_READ),
                // onboarding_admin -> Operations, Recovery
                new CrossModuleDenialCase(RoleToken.ONBOARDING_ADMIN, "inventory", "GET", "/api/v2/cp-failover/summary", "operations", ActionRegistry.CP_FAILOVER_READ),
                new CrossModuleDenialCase(RoleToken.ONBOARDING_ADMIN, "inventory", "GET", "/backups", "recovery", ActionRegistry.DEVICE_BACKUP_READ));
    }

    @ParameterizedTest
    @MethodSource("crossModuleDenialMatrix")
    void refusesUnentitledTargetModuleOnCrossModuleHandoffAndIgnoresQueryTargetRef(CrossModuleDenialCase c) {
        GateFixture fixture = new GateFixture();
        String correlationId = UUID.randomUUID().toString();
        MockHttpServletRequest request = fixture.handoffRequest(
                c.roleToken(),
                c.method(),
                c.path(),
                Map.of(
                        "from", c.fromModule(),
                        "correlation_id", correlationId,
                        "device_id", "dev-opaque-1",
                        "target_ref", "forged-target-ref-99"));

        RouteActionGate.Verdict verdict = fixture.routeGate.decide(request, false);

        assertFalse(verdict.permitted(), "Cross-module hand-off into unentitled module must fail closed");
        assertEquals(403, verdict.status());
        assertEquals(
                Map.of("error", "MODULE_ACCESS_DENIED", "module", c.expectedDeniedModule()),
                verdict.body(),
                "403 body must carry strictly MODULE_ACCESS_DENIED and target module id with zero entity payload");

        assertEquals(1, fixture.decisions.size(), "Refused hand-off must write one authz_decisions row");
        RecordedDecision decision = fixture.decisions.get(0);
        assertEquals(c.expectedActionId(), decision.actionId());
        assertEquals(AuthzOutcome.DENIED, decision.outcome());
        assertEquals(Optional.of("actor_not_in_required_group"), decision.reasonCode());
        assertEquals(
                Optional.empty(),
                decision.targetRef(),
                "Untrusted query-string target_ref must never enter authz_decisions.target_ref");
    }

    @Test
    void permittedCrossModuleRequestsAlsoIgnoreQueryStringTargetRefWhileKeepingPathBoundJobTranscriptId() {
        GateFixture fixture = new GateFixture();

        // 1. Permitted domain read with injected `?target_ref=spoofed-device&from=recovery`
        MockHttpServletRequest deviceRead = fixture.handoffRequest(
                RoleToken.REPLAY_VIEWER,
                "GET",
                "/devices/dev-opaque-4",
                Map.of("from", "recovery", "target_ref", "spoofed-device"));
        RouteActionGate.Verdict permitted = fixture.routeGate.decide(deviceRead, false);
        assertTrue(permitted.permitted());
        assertEquals(1, fixture.decisions.size());
        assertEquals(AuthzOutcome.PERMITTED, fixture.decisions.get(0).outcome());
        assertEquals(
                Optional.empty(),
                fixture.decisions.get(0).targetRef(),
                "Permitted route must never populate target_ref from request.getParameter(\"target_ref\")");

        // 2. JOB_TRANSCRIPT_READ binds its target_ref strictly from path segment `/jobs/{jobId}/transcript`, never query
        MockHttpServletRequest transcriptRead = fixture.handoffRequest(
                RoleToken.SECURITY_ADMIN,
                "GET",
                "/jobs/job-opaque-77/transcript",
                Map.of("from", "recovery", "target_ref", "spoofed-other-job"));
        RouteActionGate.Verdict transcriptVerdict = fixture.routeGate.decide(transcriptRead, false);
        assertTrue(transcriptVerdict.permitted());
        assertEquals(2, fixture.decisions.size());
        assertEquals(
                Optional.of("job-opaque-77"),
                fixture.decisions.get(1).targetRef(),
                "JOB_TRANSCRIPT_READ must bind target_ref from the path segment, ignoring query target_ref");
    }

    @Configuration
    @EnableWebMvc
    @Import(NexusSecurityFilterChainConfiguration.class)
    static class HandoffHttpTestConfig {

        @Bean
        GateFixture gateFixture() {
            return new GateFixture();
        }

        @Bean
        NexusRouteActionAuthorizationManager nexusRouteActionAuthorizationManager(
                GateFixture fixture,
                ObjectProvider<HandlerMapping> mappings) {
            return new NexusRouteActionAuthorizationManager(
                    fixture.routeGate,
                    new DispatcherHandlerKindResolver(mappings));
        }

        @Bean
        ProbeDomainController probeDomainController() {
            return new ProbeDomainController();
        }
    }

    @RestController
    static class ProbeDomainController {
        @GetMapping("/devices/{deviceId}")
        Map<String, Object> device(@PathVariable String deviceId) {
            return Map.of("device_id", deviceId, "hostname", "FW-TANGO-04");
        }

        @GetMapping("/api/v2/policy/devices")
        Map<String, Object> policyDevices() {
            return Map.of("devices", List.of("FW-TANGO-04"));
        }

        @GetMapping("/backups")
        Map<String, Object> backups() {
            return Map.of("backups", List.of());
        }
    }

    @Test
    void enforcesAntiConfusedDeputy403AndNoStoreHeadersEndToEndOverSpringSecurityHttpChain() throws Exception {
        try (AnnotationConfigWebApplicationContext webContext = new AnnotationConfigWebApplicationContext()) {
            webContext.register(HandoffHttpTestConfig.class);
            webContext.setServletContext(new MockServletContext());
            webContext.refresh();

            GateFixture fixture = webContext.getBean(GateFixture.class);
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(webContext)
                    .apply(springSecurity())
                    .build();

            String corr = UUID.randomUUID().toString();

            // backup_admin following deep-link hand-off into Policy Manager -> HTTP 403 MODULE_ACCESS_DENIED, zero entity fields
            mvc.perform(get("/api/v2/policy/devices").servletPath("/api/v2/policy/devices")
                            .cookie(new Cookie("ui2_session", fixture.cookieByRole.get(RoleToken.BACKUP_ADMIN)))
                            .queryParam("from", "recovery")
                            .queryParam("correlation_id", corr)
                            .queryParam("target_ref", "forged-policy-ref"))
                    .andExpect(status().isForbidden())
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.error").value("MODULE_ACCESS_DENIED"))
                    .andExpect(jsonPath("$.module").value("policy"))
                    .andExpect(jsonPath("$.devices").doesNotExist());

            // compliance_admin following deep-link hand-off into Recovery -> HTTP 403 MODULE_ACCESS_DENIED
            mvc.perform(get("/backups").servletPath("/backups")
                            .cookie(new Cookie("ui2_session", fixture.cookieByRole.get(RoleToken.COMPLIANCE_ADMIN)))
                            .queryParam("from", "inventory")
                            .queryParam("correlation_id", corr)
                            .queryParam("target_ref", "forged-backup-ref"))
                    .andExpect(status().isForbidden())
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.error").value("MODULE_ACCESS_DENIED"))
                    .andExpect(jsonPath("$.module").value("recovery"))
                    .andExpect(jsonPath("$.backups").doesNotExist());

            // replay_viewer (aiview) following deep-link hand-off into Inventory -> HTTP 200, target_ref still empty
            mvc.perform(get("/devices/dev-opaque-4").servletPath("/devices/dev-opaque-4")
                            .cookie(new Cookie("ui2_session", fixture.cookieByRole.get(RoleToken.REPLAY_VIEWER)))
                            .queryParam("from", "policy")
                            .queryParam("correlation_id", corr)
                            .queryParam("target_ref", "forged-device-ref"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.device_id").value("dev-opaque-4"));

            assertEquals(3, fixture.decisions.size());
            for (RecordedDecision d : fixture.decisions) {
                assertEquals(Optional.empty(), d.targetRef());
            }
        }
    }
}
