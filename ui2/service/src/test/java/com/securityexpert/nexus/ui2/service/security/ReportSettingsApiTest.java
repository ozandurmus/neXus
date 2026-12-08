package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.InMemoryReportSettings;
import com.securityexpert.nexus.ui2.service.report.ReportSettingsService;
import com.securityexpert.nexus.ui2.service.report.ReportTestSupport;
import com.securityexpert.nexus.ui2.service.report.ReportsController;

/**
 * {@code GET/PUT /api/v2/reports/settings} (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05) through the real gate chain:
 * the route map, security_admin only for the write, the masked persona refused (also when it holds the role), the body
 * validation with its range, the plain warning on lowering, and the literal path {@code settings} never read as a run id.
 */
class ReportSettingsApiTest {

    private static final String BASE = "/api/v2/reports";
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T09:00:00Z"), ZoneOffset.UTC);
    private final SessionRepository sessions = mock(SessionRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final Map<String, Set<String>> roles = Map.of(
            "synthetic-secadmin", Set.of(RoleToken.SECURITY_ADMIN),
            "synthetic-opadmin", Set.of(RoleToken.OPERATION_ADMIN),
            "synthetic-operator", Set.of(RoleToken.OPERATOR),
            "synthetic-viewer", Set.of(RoleToken.VIEWER),
            "synthetic-aiview", Set.of(RoleToken.REPLAY_VIEWER),
            "synthetic-aiview-and-secadmin", Set.of(RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN));
    @TempDir Path root;
    private final InMemoryReportSettings store = new InMemoryReportSettings();
    private MockMvc mvc;
    private final ObjectMapper json = new ObjectMapper();

    @BeforeEach
    void setUp() {
        Instant now = Instant.now();
        for (String actor : roles.keySet()) {
            var session = new SessionRecord(SessionHasher.hash("cookie-" + actor), actor, "csrf-" + actor, SessionState.ACTIVE,
                    now, now, now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty(), false);
            when(sessions.findBySessionId(eq(session.sessionId()), any())).thenReturn(Optional.of(session));
        }
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any())).thenAnswer(call -> {
            Optional<?> token = call.getArgument(1);
            return token.isPresent() && roles.getOrDefault(call.getArgument(0), Set.of()).contains(token.get()) ? permitted : denied;
        });
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> {
            Set<?> wanted = call.getArgument(1);
            return roles.getOrDefault(call.getArgument(0), Set.of()).stream().anyMatch(wanted::contains) ? permitted : denied;
        });
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var addresses = new SubnetPreservingIpMasker(new byte[32]);
        var service = ReportTestSupport.service(rbac, root, names, addresses, new ReportSettingsService(store, CLOCK), CLOCK);
        mvc = MockMvcBuilders.standaloneSetup(new ReportsController(service))
                .setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(addresses, names))
                .addInterceptors(new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE)).build();
    }

    private static Cookie cookie(String actor) {
        return new Cookie("ui2_session", "cookie-" + actor);
    }

    private static MockHttpServletRequestBuilder read(String path, String actor) {
        return get(path).servletPath(path).cookie(cookie(actor));
    }

    private static MockHttpServletRequestBuilder put(String actor, String body) {
        return request(HttpMethod.PUT, BASE + "/settings").servletPath(BASE + "/settings").cookie(cookie(actor))
                .header("X-CSRF-Token", "csrf-" + actor).header("Origin", "https://example.invalid")
                .contentType("application/json").content(body);
    }

    private JsonNode jsonOf(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString());
    }

    @Test
    void theRouteMapNamesTheTwoRoutesAndTheWriteActionIsSecurityAdminOnly() {
        var map = SecurityWebMvcConfig.ACTION_ID_BY_ROUTE;
        assertEquals(ActionRegistry.REPORT_READ, map.get("GET /api/v2/reports/settings"));
        assertEquals(ActionRegistry.REPORT_SETTINGS_WRITE, map.get("PUT /api/v2/reports/settings"));
        var action = new ActionRegistry().find(ActionRegistry.REPORT_SETTINGS_WRITE).orElseThrow();
        assertEquals("report_settings_write", action.actionId());
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
        assertFalse(action.requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
    }

    @Test
    void getAnswersTheDaysTheDefaultTheBoundsAndTheCallersWriteRight() throws Exception {
        store.row = InMemoryReportSettings.withDays(14).row;
        JsonNode admin = jsonOf(mvc.perform(read(BASE + "/settings", "synthetic-secadmin")).andExpect(status().isOk()).andReturn());
        assertEquals(14, admin.path("retention_days").asInt());
        assertEquals(30, admin.path("default_days").asInt());
        assertEquals(1, admin.path("min_days").asInt());
        assertEquals(365, admin.path("max_days").asInt());
        assertTrue(admin.path("can_write").asBoolean());
        assertEquals("2026-12-05T08:00:00Z", admin.path("updated_at").asText());
        // Module structure step 2 (contract section 4.4): every built-in role reads reports, so the viewer reads the days too; none of them writes.
        for (String actor : new String[] {"synthetic-opadmin", "synthetic-operator", "synthetic-viewer", "synthetic-aiview", "synthetic-aiview-and-secadmin"}) {
            JsonNode other = jsonOf(mvc.perform(read(BASE + "/settings", actor)).andExpect(status().isOk()).andReturn());
            assertEquals(14, other.path("retention_days").asInt(), actor);
            assertFalse(other.path("can_write").asBoolean(), actor);
        }
    }

    @Test
    void theCatalogueAnswersTheStoredDays() throws Exception {
        store.row = InMemoryReportSettings.withDays(45).row;
        JsonNode catalogue = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-operator")).andExpect(status().isOk()).andReturn());
        assertEquals(45, catalogue.path("retention_days").asInt());
        store.row = null;
        // the cache of this service is per instance and not yet expired at the pinned clock: still the first answer
        JsonNode again = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-operator")).andReturn());
        assertEquals(45, again.path("retention_days").asInt());
    }

    @Test
    void settingsIsARouteOfItsOwnNotARunId() throws Exception {
        JsonNode settings = jsonOf(mvc.perform(read(BASE + "/settings", "synthetic-operator")).andExpect(status().isOk()).andReturn());
        assertTrue(settings.has("retention_days"));
        assertFalse(settings.has("run_id"));
        // the same word where a run id belongs is refused as an id, never answered as the settings
        JsonNode asRun = jsonOf(mvc.perform(read(BASE + "/runs/settings", "synthetic-operator")).andExpect(status().isBadRequest()).andReturn());
        assertEquals("INVALID_ID", asRun.path("error").asText());
    }

    @Test
    void aSecurityAdminStoresAValidNumberAndTheAnswerIsTheNewSetting() throws Exception {
        JsonNode r = jsonOf(mvc.perform(put("synthetic-secadmin", "{\"retention_days\":90}")).andExpect(status().isOk()).andReturn());
        assertEquals(90, r.path("retention_days").asInt());
        assertTrue(r.path("changed").asBoolean());
        assertFalse(r.has("warning"), "a raise carries no warning");
        assertEquals(java.util.List.of("synthetic-secadmin:90"), store.writes);
    }

    @Test
    void loweringStoresAndWarnsInPlainWords() throws Exception {
        JsonNode r = jsonOf(mvc.perform(put("synthetic-secadmin", "{\"retention_days\":7}")).andExpect(status().isOk()).andReturn());
        assertEquals(7, r.path("retention_days").asInt());
        assertTrue(r.path("warning").asText().contains("Files already stored keep the expiry they were created with"));
        assertEquals(7, store.row.retentionDays());
    }

    @Test
    void theSameValueIsANoOp200() throws Exception {
        JsonNode r = jsonOf(mvc.perform(put("synthetic-secadmin", "{\"retention_days\":30}")).andExpect(status().isOk()).andReturn());
        assertFalse(r.path("changed").asBoolean());
        assertEquals(0, store.writes.size());
    }

    @Test
    void everyInvalidBodyIs400NamingTheRangeAndWritesNothing() throws Exception {
        for (String body : new String[] {"{\"retention_days\":0}", "{\"retention_days\":366}", "{\"retention_days\":-5}",
                "{\"retention_days\":\"abc\"}", "{\"retention_days\":\"7\"}", "{\"retention_days\":null}", "{\"retention_days\":7.5}",
                "{\"retention_days\":true}", "{\"retention_days\":7,\"extra\":1}", "{}", "{\"days\":7}"}) {
            MvcResult result = mvc.perform(put("synthetic-secadmin", body)).andExpect(status().isBadRequest()).andReturn();
            JsonNode answer = jsonOf(result);
            assertTrue(answer.path("reason").asText().contains("1") && answer.path("reason").asText().contains("365"), body);
            assertTrue(answer.path("error").asText().matches("[A-Z][A-Z0-9_]+"), body);
        }
        assertEquals(0, store.writes.size());
        assertEquals(30, store.row.retentionDays());
    }

    @Test
    void everyoneButSecurityAdminIsRefusedAtTheGateAndNothingIsWritten() throws Exception {
        for (String actor : new String[] {"synthetic-opadmin", "synthetic-operator", "synthetic-viewer", "synthetic-aiview"}) {
            mvc.perform(put(actor, "{\"retention_days\":7}")).andExpect(status().isForbidden());
        }
        assertEquals(0, store.writes.size());
    }

    @Test
    void theMaskedPersonaIsRefusedEvenWhenTheSessionAlsoHoldsSecurityAdmin() throws Exception {
        mvc.perform(put("synthetic-aiview-and-secadmin", "{\"retention_days\":7}")).andExpect(status().isForbidden());
        assertEquals(0, store.writes.size());
        assertEquals(30, store.row.retentionDays());
    }

    @Test
    void aStoreFailureOnWriteIs503AndNothingChanges() throws Exception {
        store.writeFailure = new IllegalStateException("database unavailable");
        mvc.perform(put("synthetic-secadmin", "{\"retention_days\":7}")).andExpect(status().isServiceUnavailable());
        assertEquals(30, store.row.retentionDays());
    }
}
