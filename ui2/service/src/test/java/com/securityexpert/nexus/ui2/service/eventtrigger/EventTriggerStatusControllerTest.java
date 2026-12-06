package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.PendingDeferState;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitKind;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.ExporterHealth;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.TrafficCounters;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * The status route is read-only, never cached and, for the aiview persona (replay viewer), projects every name before it
 * is written. Role refusal (operator and above, aiview included, everyone else refused) is the route authorization golden.
 */
class EventTriggerStatusControllerTest {

    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final byte[] SYNTHETIC_HMAC_KEY =
            "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
    private static final String RAW_UNIT = "corp-edge-cma-prod";
    private static final String RAW_DEVICE = "fw-perimeter-east-01";
    private static final String RAW_SOURCE = "src-raw-ident-7";
    private static final String ADDRESS = "192.0.2.77";

    private MockMvc mvc;
    private TopologyNamePseudonymizer names;
    private EventTriggerStatusService service;

    @BeforeEach
    void setUp() {
        names = new TopologyNamePseudonymizer(SYNTHETIC_HMAC_KEY);
        EventTriggerStatusSource source = new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                return List.of(new SourceStatus(RAW_SOURCE, "checkpoint", Transport.TLS_MUTUAL, 1, null, false, null,
                        ExporterHealth.OK, false, NOW));
            }

            @Override
            public List<UnitActivity> units() {
                return List.of(
                        new UnitActivity(UnitKind.DOMAIN, RAW_UNIT, "checkpoint", "CONNECTED", NOW, NOW, NOW,
                                PendingDeferState.NONE, null),
                        new UnitActivity(UnitKind.DEVICE, RAW_DEVICE, "checkpoint", "CONNECTED", NOW, NOW, NOW,
                                PendingDeferState.NONE, null),
                        new UnitActivity(UnitKind.DEVICE, ADDRESS, "checkpoint", "CONNECTED", NOW, NOW, NOW,
                                PendingDeferState.NONE, null));
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return Optional.of(new TrafficCounters(NOW, 1, 2, 3, 4, 5, 6));
            }
        };
        SettingsSnapshot snapshot = new SettingsSnapshot(true, Map.of("checkpoint", true), Map.of(RAW_SOURCE, true));
        service = new EventTriggerStatusService(
                () -> snapshot, source, names, Clock.fixed(NOW, ZoneOffset.UTC));
        ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        mvc = MockMvcBuilders.standaloneSetup(new EventTriggerStatusController(service,
                        new EventTriggerWriteGuard(new com.securityexpert.nexus.ui2.service.security.ActionRegistry(),
                                org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.service.security.RbacEvaluator.class), Clock.fixed(NOW, ZoneOffset.UTC))))
                .setMessageConverters(new MappingJackson2HttpMessageConverter(mapper)).build();
    }

    @Test
    void operatorReadsTheStatusUnmaskedAndNeverCached() throws Exception {
        String body = mvc.perform(get("/api/v2/event-trigger/status"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.masked").value(false))
                .andExpect(jsonPath("$.killSwitch.failClosedUnknown").value(false))
                .andExpect(jsonPath("$.eventSourceConfigured").value(true))
                .andExpect(jsonPath("$.sources[0].livenessState").value("CONNECTED"))
                .andExpect(jsonPath("$.sources[0].sourceRef").value(RAW_SOURCE))
                .andExpect(jsonPath("$.projection.masked").value(false))
                .andExpect(jsonPath("$.projection.units[?(@.displayName == '" + RAW_UNIT + "')]").isNotEmpty())
                .andExpect(jsonPath("$.traffic.unenrolledRfc1918").value(1))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).contains("fallbackMessage");
    }

    @Test
    void replayViewerGetsPseudonymsAndTokensOnly() throws Exception {
        String body = mvc.perform(get("/api/v2/event-trigger/status")
                        .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.masked").value(true))
                .andExpect(jsonPath("$.projection.masked").value(true))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(RAW_UNIT).doesNotContain(RAW_DEVICE).doesNotContain(RAW_SOURCE).doesNotContain(ADDRESS);
        assertThat(body).contains("DOM-").contains("FW-").contains("EVSRC-");
    }

    @Test
    void theRouteIsReadOnly() throws Exception {
        mvc.perform(post("/api/v2/event-trigger/status")).andExpect(status().isMethodNotAllowed());
    }

    @Test
    void advicePreservesProjectedTokensAndRefusesUnmaskedStatusForReplayViewer() {
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(
                new SubnetPreservingIpMasker(SYNTHETIC_HMAC_KEY), names);
        MockHttpServletRequest aiviewReq = new MockHttpServletRequest();
        aiviewReq.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);

        EventTriggerStatusResponse masked = service.status(true);
        MockHttpServletResponse maskedResp = new MockHttpServletResponse();
        Object written = advice.beforeBodyWrite(
                masked,
                null,
                MediaType.APPLICATION_JSON,
                MappingJackson2HttpMessageConverter.class,
                new ServletServerHttpRequest(aiviewReq),
                new ServletServerHttpResponse(maskedResp));
        assertThat(maskedResp.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isEqualTo("true");
        assertThat(written).isSameAs(masked);
        EventTriggerStatusResponse afterAdvice = (EventTriggerStatusResponse) written;
        assertThat(afterAdvice.sources().get(0).sourceRef()).startsWith("EVSRC-");
        assertThat(afterAdvice.projection().units())
                .anySatisfy(unit -> assertThat(unit.displayName()).startsWith("DOM-"))
                .anySatisfy(unit -> assertThat(unit.displayName()).startsWith("FW-"))
                .anySatisfy(unit -> assertThat(unit.displayName()).isEqualTo(TopologyNamePseudonymizer.GAP));

        EventTriggerStatusResponse unmasked = service.status(false);
        IllegalStateException thrown = assertThrows(IllegalStateException.class, () -> advice.beforeBodyWrite(
                unmasked,
                null,
                MediaType.APPLICATION_JSON,
                MappingJackson2HttpMessageConverter.class,
                new ServletServerHttpRequest(aiviewReq),
                new ServletServerHttpResponse(new MockHttpServletResponse())));
        assertThat(thrown).hasMessage("event trigger status projection required");

        MockHttpServletResponse operatorResp = new MockHttpServletResponse();
        Object operatorWritten = advice.beforeBodyWrite(
                unmasked,
                null,
                MediaType.APPLICATION_JSON,
                MappingJackson2HttpMessageConverter.class,
                new ServletServerHttpRequest(new MockHttpServletRequest()),
                new ServletServerHttpResponse(operatorResp));
        assertThat(operatorWritten).isSameAs(unmasked);
        assertThat(operatorResp.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)).isNull();
    }
}
