package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Map;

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
        when(service.search("ab")).thenReturn(Map.of("text", "ab"));
        var response = controller.search("  ab ", request(false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verify(service).search("ab");
    }
}
