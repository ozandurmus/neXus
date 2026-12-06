package com.securityexpert.nexus.ui2.service.script;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptExecutionSettings;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * {@code GET} / {@code PUT /api/v2/scripts/settings} (V310): the output retention days. Who may call is decided by the
 * route table ({@code script_read} / {@code script_write}, pinned in the route decision-table golden); the controller
 * refuses the replay viewer and an anonymous caller again as defence in depth. The literal {@code settings} segment wins
 * over {@code /api/v2/scripts/{id}}.
 */
class ScriptExecutionSettingsRouteTest {

    private static final byte[] KEY = "settings-route-test-key-0123456!".getBytes(StandardCharsets.UTF_8);
    private static final Instant T0 = Instant.parse("2026-12-05T09:00:00Z");
    private static final String ACTOR = "actor-admin-synthetic";

    private ScriptRepository repo;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings())
                .thenReturn(Optional.of(new ScriptExecutionSettings(30, T0.minusSeconds(86_400), ACTOR)));
        when(repo.writeOutputRetentionDays(anyInt(), anyString())).thenAnswer(inv ->
                new ScriptExecutionSettings(inv.getArgument(0), T0, ACTOR));
        ScriptExecutionService service = new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null,
                null, Clock.fixed(T0, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);
        ScriptExecutionController controller = new ScriptExecutionController(service,
                new TopologyNamePseudonymizer(KEY), new SubnetPreservingIpMasker(KEY));
        mvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    private static MockHttpServletRequestBuilder asAdmin(MockHttpServletRequestBuilder builder) {
        return builder.requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR);
    }

    private MockHttpServletRequestBuilder putBody(String json) {
        return asAdmin(put("/api/v2/scripts/settings").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void getReturnsTheDaysTheDefaultTheRangeAndWhenItWasChanged() throws Exception {
        mvc.perform(get("/api/v2/scripts/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.output_retention_days").value(30))
                .andExpect(jsonPath("$.default_output_retention_days").value(30))
                .andExpect(jsonPath("$.min_output_retention_days").value(1))
                .andExpect(jsonPath("$.max_output_retention_days").value(365))
                .andExpect(jsonPath("$.stored").value(true))
                .andExpect(jsonPath("$.updated_at").value("2026-12-04T09:00:00Z"));
    }

    @Test
    void theLiteralSettingsPathIsNotReadAsAScriptId() throws Exception {
        mvc.perform(get("/api/v2/scripts/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.output_retention_days").exists())
                .andExpect(jsonPath("$.script_id").doesNotExist());
        // a real id still reaches the id route (and is not found here), proving the pattern is still in place
        mvc.perform(get("/api/v2/scripts/scr-does-not-exist"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("SCRIPT_NOT_FOUND"));
    }

    @Test
    void getFallsBackToTheDefaultAndSaysItIsNotStoredWhenTheReadFails() throws Exception {
        when(repo.readExecutionSettings()).thenThrow(new IllegalStateException("database unavailable"));

        mvc.perform(get("/api/v2/scripts/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.output_retention_days").value(30))
                .andExpect(jsonPath("$.stored").value(false))
                .andExpect(jsonPath("$.updated_at").doesNotExist());
    }

    @Test
    void aValidPutStoresTheValueAndAnswersWithIt() throws Exception {
        mvc.perform(putBody("{\"output_retention_days\": 7}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.output_retention_days").value(7))
                .andExpect(jsonPath("$.changed").value(true));
        verify(repo).writeOutputRetentionDays(7, ACTOR);
    }

    @Test
    void theBoundariesOneAnd365AreAccepted() throws Exception {
        mvc.perform(putBody("{\"output_retention_days\": 1}")).andExpect(status().isOk());
        mvc.perform(putBody("{\"output_retention_days\": 365}")).andExpect(status().isOk());
        verify(repo).writeOutputRetentionDays(1, ACTOR);
        verify(repo).writeOutputRetentionDays(365, ACTOR);
    }

    @Test
    void zeroThreeHundredSixtySixNonIntegersAndAMissingFieldAreRefusedWithTheRangeInTheWords() throws Exception {
        for (String body : new String[] {"{\"output_retention_days\": 0}", "{\"output_retention_days\": 366}",
                "{\"output_retention_days\": -3}", "{\"output_retention_days\": \"abc\"}",
                "{\"output_retention_days\": \"7\"}", "{\"output_retention_days\": 7.5}",
                "{\"output_retention_days\": true}", "{\"output_retention_days\": null}", "{}",
                "{\"other\": 7}"}) {
            mvc.perform(putBody(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_OUTPUT_RETENTION_DAYS"))
                    .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("1 to 365")));
        }
        verify(repo, never()).writeOutputRetentionDays(anyInt(), any());
    }

    @Test
    void aPutEqualToTheStoredValueIsANoOpTwoHundred() throws Exception {
        mvc.perform(putBody("{\"output_retention_days\": 30}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.output_retention_days").value(30))
                .andExpect(jsonPath("$.changed").value(false));
        verify(repo, never()).writeOutputRetentionDays(anyInt(), any());
    }

    @Test
    void theReplayViewerAndAnAnonymousCallerAreRefusedBeforeAnythingIsWritten() throws Exception {
        mvc.perform(asAdmin(put("/api/v2/scripts/settings").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"output_retention_days\": 7}"))
                        .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN_FOR_VIEWER"));
        mvc.perform(put("/api/v2/scripts/settings").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"output_retention_days\": 7}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTHENTICATION_REQUIRED"));
        verify(repo, never()).writeOutputRetentionDays(anyInt(), any());
    }

    @Test
    void aFailingWriteIsAFiveHundredWithAClosedCode() throws Exception {
        when(repo.writeOutputRetentionDays(anyInt(), anyString())).thenThrow(new IllegalStateException("database unavailable"));

        mvc.perform(putBody("{\"output_retention_days\": 7}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("SETTINGS_WRITE_FAILED"));
    }
}
