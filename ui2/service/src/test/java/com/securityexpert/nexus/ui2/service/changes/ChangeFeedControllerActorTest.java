package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** The {@code actor} parameter of {@code GET /api/v2/changes/feed} reaches the service for plain and masked callers. */
class ChangeFeedControllerActorTest {
    private final ChangeFeedServiceTest.FakeRepository repository = new ChangeFeedServiceTest.FakeRepository();
    private final PolicyChangesService policy = mock(PolicyChangesService.class);
    private final ChangeFeedService service = new ChangeFeedService(repository, policy, new ChunkTextReader(mock(ArtefactStore.class)),
            FeedFixtures::plain, FeedFixtures::masked, new FakeDeviceConfigurationRepository());
    private final ChangeFeedController controller = new ChangeFeedController(service, mock(ActionRegistry.class), mock(RbacEvaluator.class));

    private void seed() {
        Instant now = Instant.now();
        Map<String, Object> known = ChangeFeedServiceTest.policyRow(2, now.minusSeconds(3600).toString(), "alice");
        Map<String, Object> unknown = ChangeFeedServiceTest.policyRow(1, now.minusSeconds(7200).toString(), "UNKNOWN (observed by collection)");
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(known, unknown));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> events(Object body) {
        return (List<Map<String, Object>>) ((Map<String, Object>) ((ChangeFeedResponse) body).body()).get("events");
    }

    @Test
    void theActorParameterNarrowsTheListForAPlainCaller() {
        seed();
        var response = controller.feed("", "", "", "", "", "", 0, "unknown", new MockHttpServletRequest());
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals(List.of("policy:1"), events(response.getBody()).stream().map(e -> e.get("key")).toList());
        var known = controller.feed("", "", "", "", "", "", 0, "known", new MockHttpServletRequest());
        assertEquals(List.of("policy:2"), events(known.getBody()).stream().map(e -> e.get("key")).toList());
    }

    @Test
    void aMaskedCallerGetsTheSameFilterResult() {
        seed();
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        assertTrue(PrivacyMaskingResponseBodyAdvice.isReplayViewer(request));
        var response = controller.feed("", "", "", "", "", "", 0, "unknown", request);
        assertTrue(response.getBody().masked());
        assertEquals(List.of("policy:1"), events(response.getBody()).stream().map(e -> e.get("key")).toList());
    }

    @Test
    void aBadActorIsARefusalTheRouteAnswersWith400() {
        var refused = assertThrows(ChangeFeedService.RefusedException.class,
                () -> controller.feed("", "", "", "", "", "", 0, "nobody", new MockHttpServletRequest()));
        var response = controller.refused(refused);
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals("ACTOR_INVALID", response.getBody().get("code"));
    }
}
