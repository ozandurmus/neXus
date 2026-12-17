package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.servlet.HandlerMapping;

import com.securityexpert.nexus.ui2.service.api.JobTranscriptController.TranscriptHealth;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * PO decision 2026-12-15 (Mythos M-04): a response body type the advice does not list is neither returned as it is nor
 * refused for the replay viewer; it passes the generic masking pass and raises the notification once per endpoint and
 * type per hour. Every value here is synthetic.
 */
class PrivacyMaskingUnmappedBodyTest {

    /** A type no branch of the advice knows: an address, a hostname, a serial and a count. */
    record UnknownThing(String ip, String host, String serial, int count) {
    }

    /** Another unlisted type with a serial-shaped value under a name no rule knows. */
    record UnknownUnit(String label, String unit) {
    }

    /** A getter that fails: the body cannot be serialized. */
    static final class Unserializable {
        public String getValue() {
            throw new IllegalStateException("synthetic");
        }
    }

    private static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-15T10:00:00Z");

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }

        void advanceMinutes(long minutes) {
            now = now.plusSeconds(minutes * 60);
        }
    }

    private record Raised(String endpoint, String type) {
    }

    private static final String RAW_IP = "192.0.2.44";
    private static final String RAW_HOST = "edge-sw.lab.example.test";
    private static final String RAW_SERIAL = "SYNSERIAL01";

    private PrivacyMaskingResponseBodyAdvice advice;
    private TopologyNamePseudonymizer names;
    private HttpServletRequest httpRequest;
    private ServletServerHttpRequest serverRequest;
    private final List<Raised> raised = new ArrayList<>();
    private final MutableClock clock = new MutableClock();

    @BeforeEach
    void setUp() {
        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        names = new TopologyNamePseudonymizer(key);
        advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        advice.setUnmappedBodyListener((endpoint, type) -> raised.add(new Raised(endpoint, type)));
        advice.setClock(clock);
        httpRequest = mock(HttpServletRequest.class);
        serverRequest = mock(ServletServerHttpRequest.class);
        when(serverRequest.getServletRequest()).thenReturn(httpRequest);
        when(httpRequest.getMethod()).thenReturn("GET");
        when(httpRequest.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE)).thenReturn("/api/v2/things/{id}");
    }

    private void asReplayViewer(boolean replayViewer) {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(replayViewer);
    }

    @Test
    @SuppressWarnings("unchecked")
    void anUnknownTypeReachesTheReplayViewerMaskedAndTheNotifierFiresOnce() {
        asReplayViewer(true);
        UnknownThing body = new UnknownThing(RAW_IP, RAW_HOST, RAW_SERIAL, 7);

        Object result = advice.beforeBodyWrite(body, null, null, null, serverRequest, null);

        assertThat(result).isInstanceOf(Map.class);
        Map<String, Object> tree = (Map<String, Object>) result;
        assertThat(tree.toString()).doesNotContain(RAW_IP, RAW_HOST, RAW_SERIAL);
        // PO decision 2026-12-17 (B): a hostname the product does not hold gets a keyed token, never a registry name.
        assertThat(tree.get("host")).isEqualTo(names.maskFreeTextHost(RAW_HOST));
        assertThat((String) tree.get("host")).startsWith(TopologyNamePseudonymizer.UNKNOWN_HOST_PREFIX);
        assertThat(tree.get("serial")).isEqualTo(names.maskSerial(RAW_SERIAL));
        assertThat(tree.get("ip")).isNotEqualTo(RAW_IP);
        assertThat(tree.get("count")).isEqualTo(7);
        assertThat(raised).containsExactly(new Raised("GET /api/v2/things/{id}", UnknownThing.class.getName()));
    }

    @Test
    void dottedIdentifiersAreNotTakenForHostnames() {
        asReplayViewer(true);
        Object result = advice.beforeBodyWrite(new java.util.LinkedHashMap<>(java.util.Map.of("note", "devices.read job.failed")),
                null, null, null, serverRequest, null);
        assertThat(result.toString()).contains("devices.read", "job.failed");
        assertThat(new GenericBodyMasker(names, new com.fasterxml.jackson.databind.ObjectMapper()).maskHostnames("see " + RAW_HOST))
                .doesNotContain(RAW_HOST);
    }

    @Test
    void theNotifierNeverCarriesAValueAndFiresOncePerEndpointAndTypePerHour() {
        asReplayViewer(true);
        UnknownThing body = new UnknownThing(RAW_IP, RAW_HOST, RAW_SERIAL, 1);
        advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        clock.advanceMinutes(59);
        advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(raised).hasSize(1);
        assertThat(raised.toString()).doesNotContain(RAW_IP, RAW_HOST, RAW_SERIAL);

        // Another type on the same endpoint is its own work item.
        advice.beforeBodyWrite(new UnknownUnit("x", "007012345678"), null, null, null, serverRequest, null);
        assertThat(raised).hasSize(2);

        clock.advanceMinutes(2);
        advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(raised).hasSize(3);
    }

    @Test
    @SuppressWarnings("unchecked")
    void aSerialShapedValueUnderAnyNameIsTokenized() {
        asReplayViewer(true);
        Map<String, Object> tree = (Map<String, Object>) advice.beforeBodyWrite(
                new UnknownUnit("front", "007012345678"), null, null, null, serverRequest, null);
        assertThat(tree.get("unit")).isEqualTo(names.maskSerial("007012345678"));
        assertThat(tree.get("label")).isEqualTo("front");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aListOfUnknownTypesIsMaskedElementByElement() {
        asReplayViewer(true);
        List<UnknownThing> body = List.of(new UnknownThing(RAW_IP, RAW_HOST, RAW_SERIAL, 1));
        List<Map<String, Object>> result =
                (List<Map<String, Object>>) advice.beforeBodyWrite(body, null, null, null, serverRequest, null);
        assertThat(result).hasSize(1);
        assertThat(result.toString()).doesNotContain(RAW_IP, RAW_HOST, RAW_SERIAL);
        assertThat(raised).hasSize(1);
    }

    @Test
    void aNonReplayViewerGetsTheBodyUnchangedAndNothingIsRaised() {
        asReplayViewer(false);
        UnknownThing body = new UnknownThing(RAW_IP, RAW_HOST, RAW_SERIAL, 7);
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
        assertThat(raised).isEmpty();
    }

    @Test
    void aListedIdentityFreeBodyPassesAsItIsWithoutANotification() {
        asReplayViewer(true);
        TranscriptHealth body = new TranscriptHealth(true, true, 3, "jsonl", null);
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
        assertThat(raised).isEmpty();
    }

    @Test
    void aBodyThatCannotBeSerializedAnswersAnEmptyObjectNeverTheBody() {
        asReplayViewer(true);
        Object result = advice.beforeBodyWrite(new Unserializable(), null, null, null, serverRequest, null);
        assertThat(result).isEqualTo(Map.of());
        assertThat(raised).hasSize(1);
    }

    @Test
    void aFailingListenerNeverBreaksTheResponse() {
        asReplayViewer(true);
        advice.setUnmappedBodyListener((endpoint, type) -> {
            throw new IllegalStateException("synthetic");
        });
        Object result = advice.beforeBodyWrite(new UnknownThing(RAW_IP, RAW_HOST, RAW_SERIAL, 1), null, null, null,
                serverRequest, null);
        assertThat(result.toString()).doesNotContain(RAW_IP, RAW_HOST, RAW_SERIAL);
    }
}
