package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Map;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The rule activity list route: never for the replay viewer, 2 to 100 characters, never cached. */
class PolicyRuleActivityControllerTest {

    private final PolicyRuleActivityService service = mock(PolicyRuleActivityService.class);
    private final PolicyRuleActivityController controller = new PolicyRuleActivityController(service);

    private static MockHttpServletRequest request(boolean replayViewer) {
        var request = new MockHttpServletRequest("GET", PolicyRuleActivityController.PATH);
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, replayViewer);
        return request;
    }

    @Test
    void theReplayViewerIsRefusedBeforeAnySearch() {
        var response = controller.search("marker", request(true));
        assertEquals(403, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verifyNoInteractions(service);
    }

    @Test
    void aTextTooShortTooLongOrMissingIsRefused() {
        for (String text : new String[] {null, "", " a ", "x".repeat(101), "a\0b"}) {
            var response = controller.search(text, request(false));
            assertEquals(400, response.getStatusCode().value());
            assertEquals("TEXT_LENGTH", response.getBody().get("error"));
        }
        verifyNoInteractions(service);
    }

    @Test
    void theTextIsTrimmedAndTheAnswerIsNotCached() {
        when(service.search("ab", Map.of())).thenReturn(Map.of("text", "ab"));
        var response = controller.search("  ab ", request(false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verify(service).search("ab", Map.of());
    }

    private static MockHttpServletRequest installed(String... values) {
        var request = request(false);
        request.addParameter("installed", values);
        return request;
    }

    @Test
    void typedInstallTimesArePassedOnByPolicy() {
        when(service.search(any(), any())).thenReturn(Map.of("text", "ab"));
        var response = controller.search("ab", installed("policy,1|2025-01-02T03:04:05Z", "p2|2025-02-03T00:00:00.000Z"));
        assertEquals(200, response.getStatusCode().value());
        verify(service).search("ab", Map.of("policy,1", Instant.parse("2025-01-02T03:04:05Z"),
                "p2", Instant.parse("2025-02-03T00:00:00Z")));
    }

    @Test
    void aWrongTypedInstallTimeIsRefused() {
        String good = "|2025-01-02T03:04:05Z";
        Map<String, String[]> wrong = Map.of(
                "INSTALLED_INVALID", new String[] {"p1"},
                "INSTALLED_IN_FUTURE", new String[] {"p1|2999-01-01T00:00:00Z"},
                "INSTALLED_DUPLICATE", new String[] {"p1" + good, "p1|2025-01-03T00:00:00Z"},
                "INSTALLED_TOO_MANY", IntStream.range(0, 51).mapToObj(i -> "p" + i + good).toArray(String[]::new));
        wrong.forEach((error, values) -> {
            var response = controller.search("ab", installed(values));
            assertEquals(400, response.getStatusCode().value(), error);
            assertEquals(error, response.getBody().get("error"));
            assertNotNull(response.getBody().get("message"));
        });
        for (String value : new String[] {"", good, "p1|", "p1|yesterday"}) {
            assertEquals("INSTALLED_INVALID", controller.search("ab", installed(value)).getBody().get("error"), value);
        }
        verifyNoInteractions(service);
    }
}
