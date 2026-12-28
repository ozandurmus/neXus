package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.*;
import com.securityexpert.nexus.ui2.platform.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisController;
import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import java.io.ByteArrayInputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/**
 * ROU-6 of the Rule object usage contract ("aiview sees masked observed values; a raw-view role sees real ones; neither
 * sees the file"), the two thirds {@link OfflineAnalysisApiTest} does not prove. Same real gate chain, same input for every
 * role: the replay viewer is masked and every other role that holds {@code policy_read} gets the real values, so the raw
 * answer cannot be a vacuous pass. The role set is read from the {@link ActionRegistry}, not written by hand.
 */
class OfflineAnalysisRawViewApiTest {
    static final String READ = "/api/v2/policy/offline-analyses/analysis-1", LIST = "/api/v2/policy/policies/p1/offline-analyses";
    static final String FILE = "synthetic-private.csv", SOURCE = "192.0.2.8", UPLOADER = "synthetic-uploader";
    static final String VIEWER_ACTOR = "synthetic-viewer";
    static final ObjectMapper JSON = new ObjectMapper();

    final SessionRepository sessions = mock(SessionRepository.class);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final OfflineAnalysisService analyses = mock(OfflineAnalysisService.class);
    final Map<String, Set<String>> rolesByActor = new HashMap<>();
    final Set<String> rootActors = new HashSet<>();
    final Map<String, String> cookieByActor = new HashMap<>();
    Map<String, Object> detail;
    MockMvc mvc;

    /** A real one-rule analysis of synthetic rows: its keys, rule name and object usage are what the detail route returns. */
    static Map<String, Object> realOneRuleResult() throws Exception {
        var any = new PolicySnapshot.PolicyObject("any", "any", "any", List.of(), List.of(), "RESOLVED");
        var host = new PolicySnapshot.PolicyObject("host", "OBJ-SYNTHETIC-HOST", "address", List.of(), List.of("ipv4-address: " + SOURCE), "RESOLVED");
        var group = new PolicySnapshot.PolicyObject("group", "GRP-SYNTHETIC-SOURCES", "group", List.of("host"), List.of(), "RESOLVED");
        var port = new PolicySnapshot.PolicyObject("port", "SVC-SYNTHETIC-HTTPS", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED");
        var rule = new PolicySnapshot.Rule("r1", "uuid-r1", 1, "RULE-SYNTHETIC-ONE", true, new PolicySnapshot.Cell(List.of("group"), false),
            new PolicySnapshot.Cell(List.of("any"), false), new PolicySnapshot.Cell(List.of("port"), false), new PolicySnapshot.Cell(List.of("any"), false),
            "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any")));
        var snapshot = new PolicySnapshot(new PolicySnapshot.Metadata("p1", "s1", "MGR-BRAVO-01", "PAN", "c1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-10-09T12:00:00Z", "a1", List.of()), List.of(new PolicySnapshot.Section("s1", "Pre rules", "Shared", null, List.of(rule))),
            new HashMap<>(Map.of("any", any, "host", host, "group", group, "port", port)));
        var csv = "src,dst,port,proto,n\n" + SOURCE + ",198.51.100.8,443,tcp,1\n";
        return OfflineAnalysis.analyze(snapshot, new ByteArrayInputStream(csv.getBytes(StandardCharsets.UTF_8)),
            Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "count", "n"), "r1");
    }

    void setUp() throws Exception {
        var result = new LinkedHashMap<>(realOneRuleResult());
        result.put("id", "analysis-1"); result.put("fileName", FILE); result.put("uploader", UPLOADER); result.put("observedSource", List.of(SOURCE));
        detail = result;
        when(analyses.find("analysis-1")).thenReturn(Optional.of(detail));
        when(analyses.list(eq("p1"), anyInt())).thenReturn(List.of(Map.of("id", "analysis-1", "fileName", FILE, "uploader", UPLOADER, "flowCount", 1)));
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(inv -> {
            String actor = inv.getArgument(0); Set<?> required = inv.getArgument(1);
            if (rootActors.contains(actor)) return decision(AuthzOutcome.PERMITTED, RbacEvaluator.ROOT_AUTHORITY);
            return rolesByActor.getOrDefault(actor, Set.of()).stream().anyMatch(required::contains) ? decision(AuthzOutcome.PERMITTED, "test") : decision(AuthzOutcome.DENIED, "test");
        });
        when(rbac.evaluate(anyString(), any(), any())).thenAnswer(inv -> {
            String actor = inv.getArgument(0); Optional<?> required = inv.getArgument(1);
            if (rootActors.contains(actor)) return decision(AuthzOutcome.PERMITTED, RbacEvaluator.ROOT_AUTHORITY);
            return required.isEmpty() || rolesByActor.getOrDefault(actor, Set.of()).contains(required.get()) ? decision(AuthzOutcome.PERMITTED, "test") : decision(AuthzOutcome.DENIED, "test");
        });
        var controller = new OfflineAnalysisController(mock(PolicyQueryService.class), analyses, rbac);
        mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(
            new SubnetPreservingIpMasker(new byte[32]), new TopologyNamePseudonymizer(new byte[32])))
            .addInterceptors(new GateChainInterceptor(new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class)),
                SecurityWebMvcConfig.ACTION_ID_BY_ROUTE)).build();
    }
    static RbacEvaluator.Decision decision(AuthzOutcome outcome, String authority) {
        return new RbacEvaluator.Decision(outcome, Optional.of(authority), Optional.empty(), Optional.empty());
    }
    /** Registers one actor with a session and returns its cookie; {@code root} marks the break-glass identity. */
    String actor(String name, boolean root, String... roles) {
        rolesByActor.put(name, Set.of(roles)); if (root) rootActors.add(name);
        String cookie = "cookie-" + name; Instant now = Instant.now(); cookieByActor.put(name, cookie);
        var session = new SessionRecord(SessionHasher.hash(cookie), name, "synthetic-csrf", SessionState.ACTIVE, now, now,
            now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty(), false);
        when(sessions.findBySessionId(eq(session.sessionId()), any())).thenReturn(Optional.of(session));
        return name;
    }
    org.springframework.test.web.servlet.ResultActions fetch(String actor, String path) throws Exception {
        return mvc.perform(get(path).servletPath(path).cookie(new Cookie("ui2_session", cookieByActor.get(actor))));
    }
    static Set<String> rawReadRoles() {
        var tokens = new ActionRegistry().find(ActionRegistry.POLICY_READ).orElseThrow().requiredRoleTokens();
        assertTrue(tokens.contains(RoleToken.REPLAY_VIEWER));
        var raw = new TreeSet<>(tokens); raw.remove(RoleToken.REPLAY_VIEWER);
        return raw;
    }
    static void assertRealValues(String body, boolean list) throws Exception {
        assertTrue(body.contains(FILE), "file name"); assertTrue(body.contains(UPLOADER), "uploader");
        if (list) return;
        assertTrue(body.contains(SOURCE), "observed address");
        for (String name : List.of("RULE-SYNTHETIC-ONE", "OBJ-SYNTHETIC-HOST", "GRP-SYNTHETIC-SOURCES"))
            assertTrue(body.contains(name), name);
        assertTrue(body.contains("\"objectId\":\"host\"") || body.contains("\"objectId\":\"group\""), "object id");
    }
    static void assertNoRealValues(String body, boolean list) {
        assertFalse(body.contains(FILE), "file name"); assertFalse(body.contains(UPLOADER), "uploader");
        if (list) return;
        assertFalse(body.contains(SOURCE), "observed address");
        for (String name : List.of("RULE-SYNTHETIC-ONE", "OBJ-SYNTHETIC-HOST", "GRP-SYNTHETIC-SOURCES", "\"objectId\":\"host\"", "\"objectId\":\"group\""))
            assertFalse(body.contains(name), name);
    }

    @Test void everyRoleWithPolicyReadExceptTheReplayViewerSeesRealObservedValuesAndTheReplayViewerSeesMaskedOnes() throws Exception {
        setUp();
        // Roles that hold policy_read, read from the registry: since module structure step 2 (contract section 4.4)
        // security_admin, policy_engineer, compliance_admin and viewer, plus the replay viewer (masked).
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER),
                rawReadRoles());
        var rawActors = new ArrayList<String>();
        for (String role : rawReadRoles()) rawActors.add(actor("raw-" + role, false, role));
        rawActors.add(actor("root-identity", true, RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN));
        actor(VIEWER_ACTOR, false, RoleToken.REPLAY_VIEWER);
        String maskedBody = fetch(VIEWER_ACTOR, READ).andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk())
            .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("X-Nexus-Masked", "true"))
            .andReturn().getResponse().getContentAsString();
        assertNoRealValues(maskedBody, false);
        assertTrue(maskedBody.contains("\"flowCount\":1"));
        for (String rawActor : rawActors) {
            var response = fetch(rawActor, READ).andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk()).andReturn().getResponse();
            assertNull(response.getHeader("X-Nexus-Masked"), rawActor);
            String body = response.getContentAsString();
            assertRealValues(body, false);
            assertNotEquals(maskedBody, body, "same input, different answer for " + rawActor);
            // The raw answer is the stored document, unchanged.
            assertEquals(JSON.readTree(JSON.writeValueAsString(detail)), JSON.readTree(body), rawActor);
        }
    }

    @Test void theListRouteGivesTheSameRawAndMaskedPair() throws Exception {
        setUp();
        var rawActors = new ArrayList<String>();
        for (String role : rawReadRoles()) rawActors.add(actor("raw-" + role, false, role));
        rawActors.add(actor("root-identity", true, RoleToken.REPLAY_VIEWER));
        actor(VIEWER_ACTOR, false, RoleToken.REPLAY_VIEWER);
        var status = org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk();
        var viewerResponse = fetch(VIEWER_ACTOR, LIST).andExpect(status).andReturn().getResponse();
        assertEquals("true", viewerResponse.getHeader("X-Nexus-Masked"));
        String masked = viewerResponse.getContentAsString();
        assertNoRealValues(masked, true);
        assertFalse(JSON.readTree(masked).get("canManage").asBoolean());
        for (String rawActor : rawActors) {
            var response = fetch(rawActor, LIST).andExpect(status).andReturn().getResponse();
            assertNull(response.getHeader("X-Nexus-Masked"), rawActor);
            String body = response.getContentAsString();
            assertRealValues(body, true);
            assertNotEquals(masked, body, rawActor);
            // Managing an upload is policy_offline_write (security_admin, policy_engineer); the read-only policy roles read.
            boolean manages = rawActor.equals("root-identity") || rawActor.endsWith(RoleToken.SECURITY_ADMIN)
                    || rawActor.endsWith(RoleToken.POLICY_ENGINEER);
            assertEquals(manages, JSON.readTree(body).get("canManage").asBoolean(), rawActor);
        }
    }

    /** Pinned as observed, not decided: an identity that holds the replay viewer role alongside a raw-view role is masked. */
    @Test void OBSERVED_anIdentityHoldingReplayViewerAndARawViewRoleIsMasked() throws Exception {
        setUp();
        actor("mixed", false, RoleToken.REPLAY_VIEWER, RoleToken.ONBOARDING_ADMIN);
        var response = fetch("mixed", READ).andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isOk()).andReturn().getResponse();
        assertEquals("true", response.getHeader("X-Nexus-Masked"));
        assertNoRealValues(response.getContentAsString(), false);
    }

    @Test void aRoleWithoutPolicyReadAndAnAnonymousCallerGetNoAnswerAtAll() throws Exception {
        setUp();
        // Since module structure step 2 the viewer reads policy; onboarding_admin is the role that no longer does (Option P1).
        assertFalse(new ActionRegistry().find(ActionRegistry.POLICY_READ).orElseThrow().requiredRoleTokens().contains(RoleToken.ONBOARDING_ADMIN));
        actor("plain-viewer", false, RoleToken.ONBOARDING_ADMIN);
        for (String path : List.of(READ, LIST)) {
            var denied = fetch("plain-viewer", path).andReturn().getResponse();
            assertEquals(403, denied.getStatus(), path);
            assertNoRealValues(denied.getContentAsString(), false);
            var anonymous = mvc.perform(get(path).servletPath(path)).andReturn().getResponse();
            assertEquals(401, anonymous.getStatus(), path);
            assertNoRealValues(anonymous.getContentAsString(), false);
        }
    }

    @Test void noRouteReturnsTheUploadedFileAndTheStoredResultCarriesNoFileKey() throws Exception {
        // Every mapping of every controller that mentions an offline analysis: exactly the ones the gate table knows.
        var scanner = new ClassPathScanningCandidateComponentProvider(false);
        scanner.addIncludeFilter(new AnnotationTypeFilter(org.springframework.stereotype.Controller.class));
        var routes = new TreeSet<String>(); var offlineMethods = new ArrayList<Method>();
        for (BeanDefinition candidate : scanner.findCandidateComponents("com.securityexpert.nexus.ui2.service")) {
            Class<?> type = Class.forName(candidate.getBeanClassName());
            for (Method method : type.getDeclaredMethods()) {
                var mapping = AnnotatedElementUtils.findMergedAnnotation(method, RequestMapping.class);
                if (mapping == null) continue;
                var base = AnnotatedElementUtils.findMergedAnnotation(type, RequestMapping.class);
                var paths = new ArrayList<String>();
                for (String prefix : base == null || base.path().length == 0 ? new String[] {""} : base.path())
                    for (String path : mapping.path()) paths.add(prefix + path);
                for (String path : paths) {
                    if (!path.contains("offline-analyses") && type != OfflineAnalysisController.class) continue;
                    routes.add(Arrays.toString(mapping.method()) + " " + path); offlineMethods.add(method);
                    assertEquals(0, mapping.produces().length, "a file download names its content type: " + method);
                }
            }
        }
        assertEquals(new TreeSet<>(List.of("[GET] /api/v2/policy/policies/{id}/offline-analyses", "[GET] /api/v2/policy/offline-analyses/{id}",
            "[DELETE] /api/v2/policy/offline-analyses/{id}", "[POST] /api/v2/policy/policies/{id}/offline-analyses",
            "[POST] /api/v2/policy/offline-analyses", "[GET] /api/v2/policy/offline-analyses",
            // Reads an uploaded log too; answers with the proposed rules, never with the file, and stores nothing.
            "[POST] /api/v2/policy/policies/{id}/rule-tightening",
            // Computes the same result and keeps only the chosen rules, for one cleanup run; never the file.
            "[POST] /api/v2/policy/policies/{id}/rule-tightening/cleanup-run",
            // Computes the same result and answers with what writing the chosen rules would do; stores nothing.
            "[POST] /api/v2/policy/policies/{id}/rule-tightening/write-preview",
            // Computes the same result and keeps the order of the chosen rules as one rule change job; never the file.
            "[POST] /api/v2/policy/policies/{id}/rule-tightening/write-job")), routes);
        assertEquals(Set.of("GET /api/v2/policy/policies/*/offline-analyses", "GET /api/v2/policy/offline-analyses/*",
            "DELETE /api/v2/policy/offline-analyses/*", "POST /api/v2/policy/policies/*/offline-analyses",
            "POST /api/v2/policy/offline-analyses", "GET /api/v2/policy/offline-analyses"),
            SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet().stream().filter(r -> r.contains("offline")).collect(java.util.stream.Collectors.toSet()));
        for (Method method : offlineMethods) {
            assertEquals(ResponseEntity.class, method.getReturnType(), method.getName());
            for (Class<?> parameter : method.getParameterTypes())
                assertFalse(jakarta.servlet.http.HttpServletResponse.class.isAssignableFrom(parameter) || java.io.OutputStream.class.isAssignableFrom(parameter)
                    || java.io.Writer.class.isAssignableFrom(parameter), method.getName() + " could write a body of its own");
        }
        // The stored result of a real analysis names no row, file content, mapping or header, at any depth, and its
        // top-level keys are the allowlist OfflineAnalysisTest pins (that test holds the set inline, so it is repeated here).
        var result = realOneRuleResult();
        assertEquals(Set.of("mode", "ruleId", "otherRuleRows", "policyId", "collectedAt", "rowCount", "invalidRows", "flowCount", "attributedFlows", "periodStart", "periodEnd",
            "parseStats", "unknownStats", "verdictStats", "agreementCount", "disagreementCount", "comparisonUnknownCount", "comparisonEnabled",
            "comparisonNote", "attributionNote", "limitations", "caution", "rules"), result.keySet());
        var keys = new TreeSet<String>(); collectKeys(JSON.readTree(JSON.writeValueAsString(result)), keys);
        for (String forbidden : List.of("rows", "raw", "file", "csv", "mapping", "headers", "content", "bytes", "data")) assertFalse(keys.contains(forbidden), forbidden);
        // The detail document the route serves adds only identifying columns of the stored row, never file content.
        setUp(); actor("raw-admin", false, RoleToken.SECURITY_ADMIN);
        var served = new TreeSet<String>(); collectKeys(JSON.readTree(fetch("raw-admin", READ).andReturn().getResponse().getContentAsString()), served);
        served.removeAll(keys);
        assertEquals(Set.of("id", "fileName", "uploader", "observedSource"), served);
        // Probing for a download route finds nothing, for a raw-view role as well.
        for (String probe : List.of(READ + "/file", READ + "/download", READ + "/csv", READ + "/content", READ + ".csv", LIST + "/analysis-1/file")) {
            var response = fetch("raw-admin", probe).andReturn().getResponse();
            assertTrue(response.getStatus() >= 400 && response.getStatus() < 500, probe + " answered " + response.getStatus());
            assertFalse(String.valueOf(response.getContentType()).contains("csv"), probe);
        }
        verify(analyses, never()).delete(anyString(), anyString()); verify(analyses, never()).save(anyString(), anyString(), anyString(), anyMap());
    }

    private static void collectKeys(JsonNode node, Set<String> keys) {
        if (node.isObject()) node.fields().forEachRemaining(entry -> { keys.add(entry.getKey()); collectKeys(entry.getValue(), keys); });
        else if (node.isArray()) node.forEach(child -> collectKeys(child, keys));
    }
}
