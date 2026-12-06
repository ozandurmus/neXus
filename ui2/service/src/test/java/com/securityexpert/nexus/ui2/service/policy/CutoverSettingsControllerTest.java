package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.CutoverRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.Clock;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.CutoverPathTargets;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.routes.PolicyRoutes;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * The cutover settings routes (PO 2026-12-02 configurable-not-constant): the read answers the live days, the default and the
 * range; the write is security_admin only, refuses with a fixed sentence that names the range and never the input, and an
 * equal value is a no-op 200. The literal {@code /settings} path is served by this controller, not by a cutover path pattern.
 */
class CutoverSettingsControllerTest {
    static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
    static final String ADMIN = "synthetic-admin-fingerprint";
    final CutoverRepository repository = mock(CutoverRepository.class);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final Clock clock = () -> NOW;
    final CutoverFlowRetention retention = new CutoverFlowRetention(repository, true, clock);
    MockMvc mvc;

    @BeforeEach void setUp() {
        var assessments = new CutoverAssessmentController(new CutoverAssessmentService(repository, mock(PolicyQueryService.class), new ObjectMapper()),
            mock(CutoverPathTargets.class), rbac, new TopologyNamePseudonymizer("k".repeat(32).getBytes(StandardCharsets.UTF_8)),
            new SubnetPreservingIpMasker("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8)), new PolicyBulkhead(), retention);
        mvc = MockMvcBuilders.standaloneSetup(new CutoverSettingsController(retention, rbac, clock), assessments).build();
        when(repository.settings()).thenReturn(Optional.of(new CutoverRepository.Settings(30, true, Instant.parse("2026-12-01T08:00:00Z"), ADMIN)));
        when(repository.writeSettings(any(), any(), anyString())).thenReturn(new CutoverRepository.Settings(30, true, NOW, ADMIN));
    }

    private void grant(boolean permitted) {
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenReturn(new RbacEvaluator.Decision(
            permitted ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty()));
    }

    private MockHttpServletRequestBuilder as(MockHttpServletRequestBuilder builder, boolean aiview) {
        return builder.requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ADMIN)
            .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, aiview).accept(MediaType.APPLICATION_JSON);
    }

    private MockHttpServletRequestBuilder write(String json, boolean aiview) {
        return as(put("/api/v2/cutover/settings"), aiview).contentType(MediaType.APPLICATION_JSON).content(json);
    }

    @Test void theLiteralSettingsPathAnswersTheLiveValuesWithDefaultAndRange() throws Exception {
        grant(true);
        mvc.perform(as(get("/api/v2/cutover/settings"), false)).andExpect(status().isOk())
            .andExpect(jsonPath("$.flow_retention_days").value(30)).andExpect(jsonPath("$.default_flow_retention_days").value(90))
            .andExpect(jsonPath("$.min_flow_retention_days").value(7)).andExpect(jsonPath("$.max_flow_retention_days").value(1825))
            .andExpect(jsonPath("$.retention_enabled").value(true)).andExpect(jsonPath("$.deployment_enabled").value(true))
            .andExpect(jsonPath("$.source").value("STORED")).andExpect(jsonPath("$.updated_at").value("2026-12-01T08:00:00Z"))
            .andExpect(jsonPath("$.can_write").value(true));
        // Another cutover path is not swallowed by the literal one.
        when(repository.listSegments()).thenReturn(java.util.List.of());
        mvc.perform(as(get("/api/v2/cutover/segments"), false)).andExpect(status().isOk());
        verify(repository).listSegments();
    }

    @Test void withNothingStoredTheReadIsTheDefaultAndSaysSo() throws Exception {
        grant(false);
        when(repository.settings()).thenReturn(Optional.empty());
        mvc.perform(as(get("/api/v2/cutover/settings"), false)).andExpect(status().isOk())
            .andExpect(jsonPath("$.flow_retention_days").value(90)).andExpect(jsonPath("$.retention_enabled").value(true))
            .andExpect(jsonPath("$.source").value("DEFAULT")).andExpect(jsonPath("$.updated_at").doesNotExist())
            .andExpect(jsonPath("$.can_write").value(false));
    }

    @Test void theReadNeverCarriesTheActorOfTheLastChange() throws Exception {
        grant(true);
        String body = mvc.perform(as(get("/api/v2/cutover/settings"), false)).andReturn().getResponse().getContentAsString();
        assertFalse(body.contains(ADMIN), body);
        assertFalse(body.contains("updated_by"), body);
    }

    @Test void aSecurityAdminChangesEitherKeyOrBothAndTheCacheFollowsAtOnce() throws Exception {
        grant(true);
        when(repository.writeSettings(eq(45), isNull(), eq(ADMIN))).thenReturn(new CutoverRepository.Settings(45, true, NOW, ADMIN));
        when(repository.settings()).thenReturn(Optional.of(new CutoverRepository.Settings(30, true, null, null)),
            Optional.of(new CutoverRepository.Settings(45, true, NOW, ADMIN)));
        assertEquals(30, retention.retentionDays());
        mvc.perform(write("{\"flow_retention_days\":45}", false)).andExpect(status().isOk()).andExpect(jsonPath("$.flow_retention_days").value(45));
        verify(repository).writeSettings(45, null, ADMIN);
        mvc.perform(write("{\"retention_enabled\":false}", false)).andExpect(status().isOk());
        verify(repository).writeSettings(null, false, ADMIN);
        mvc.perform(write("{\"flow_retention_days\":7,\"retention_enabled\":true}", false)).andExpect(status().isOk());
        verify(repository).writeSettings(7, true, ADMIN);
        mvc.perform(write("{\"flow_retention_days\":1825}", false)).andExpect(status().isOk());
        verify(repository).writeSettings(1825, null, ADMIN);
    }

    @Test void anEqualValueIsAnOkNoOpThatReturnsTheStoredRow() throws Exception {
        grant(true);
        mvc.perform(write("{\"flow_retention_days\":30,\"retention_enabled\":true}", false)).andExpect(status().isOk())
            .andExpect(jsonPath("$.flow_retention_days").value(30));
    }

    @Test void everyRefusalIsAFixedSentenceWithTheRangeAndNeverTheInput() throws Exception {
        grant(true);
        String marker = "SYNTHETIC-INPUT-MARKER-4711";
        String[][] cases = {
            {"{\"flow_retention_days\":6}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":1826}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":0}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":-30}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":30.5}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":30.0}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":\"30\"}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":\"" + marker + "\"}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":true}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":null}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":[30]}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"flow_retention_days\":99999999999999999999}", CutoverSettingsController.DAYS_REFUSAL},
            {"{\"retention_enabled\":\"" + marker + "\"}", CutoverSettingsController.ENABLED_REFUSAL},
            {"{\"retention_enabled\":1}", CutoverSettingsController.ENABLED_REFUSAL},
            {"{\"retention_enabled\":null}", CutoverSettingsController.ENABLED_REFUSAL},
            {"{\"" + marker + "\":30}", CutoverSettingsController.KEYS_REFUSAL},
            {"{\"flow_retention_days\":30,\"" + marker + "\":1}", CutoverSettingsController.KEYS_REFUSAL},
            {"{}", CutoverSettingsController.KEYS_REFUSAL},
        };
        for (String[] each : cases) {
            var result = mvc.perform(write(each[0], false)).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("CUTOVER_SETTINGS_INVALID")).andExpect(jsonPath("$.message").value(each[1])).andReturn();
            String body = result.getResponse().getContentAsString();
            assertFalse(body.contains(marker), each[0] + " echoed in " + body);
            assertFalse(body.contains("30.5") || body.contains("99999"), each[0] + " echoed in " + body);
        }
        assertTrue(CutoverSettingsController.DAYS_REFUSAL.contains("7") && CutoverSettingsController.DAYS_REFUSAL.contains("1825"));
        verify(repository, never()).writeSettings(any(), any(), anyString());
    }

    @Test void aMissingBodyIsRefusedTheSameWay() throws Exception {
        grant(true);
        mvc.perform(as(put("/api/v2/cutover/settings"), false).contentType(MediaType.APPLICATION_JSON)).andExpect(status().isBadRequest());
        verify(repository, never()).writeSettings(any(), any(), anyString());
    }

    @Test void aRoleWithoutSecurityAdminAndTheAiviewPersonaCannotWrite() throws Exception {
        grant(false);
        mvc.perform(write("{\"flow_retention_days\":30}", false)).andExpect(status().isForbidden())
            .andExpect(jsonPath("$.error").value("CUTOVER_SETTINGS_NOT_PERMITTED"));
        grant(true);
        mvc.perform(write("{\"flow_retention_days\":30}", true)).andExpect(status().isForbidden());
        verify(repository, never()).writeSettings(any(), any(), anyString());
        // The aiview persona still reads, and is told it cannot write.
        mvc.perform(as(get("/api/v2/cutover/settings"), true)).andExpect(status().isOk()).andExpect(jsonPath("$.can_write").value(false));
    }

    @Test void theRouteMapGivesTheReadToTheReadActionAndTheWriteToSecurityAdminOnly() {
        assertEquals(ActionRegistry.CUTOVER_ASSESSMENT_READ, PolicyRoutes.ACTION_ID_BY_ROUTE.get("GET /api/v2/cutover/settings"));
        assertEquals(ActionRegistry.CUTOVER_SETTINGS_WRITE, PolicyRoutes.ACTION_ID_BY_ROUTE.get("PUT /api/v2/cutover/settings"));
        var write = new ActionRegistry().find(ActionRegistry.CUTOVER_SETTINGS_WRITE).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), write.requiredRoleTokens(), "never onboarding_admin, never aiview");
        var read = new ActionRegistry().find(ActionRegistry.CUTOVER_ASSESSMENT_READ).orElseThrow();
        assertTrue(read.requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER) && read.requiredRoleTokens().contains(RoleToken.SECURITY_ADMIN));
    }
}
