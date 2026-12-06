package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotification;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotificationRepository;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** {@code POST /notifications/read}: the request shape, the replay-viewer refusal before any write, and the answer. */
class NotificationControllerTest {

    private static final Instant FIRST_READ = Instant.parse("2026-12-01T10:00:00Z");

    private FakeRepository repository;
    private NotificationController controller;

    @BeforeEach
    void setUp() {
        repository = new FakeRepository();
        repository.add("ntf-1", Optional.empty());
        repository.add("ntf-2", Optional.of(FIRST_READ));
        repository.add("ntf-3", Optional.empty());
        controller = new NotificationController(repository, new TopologyNamePseudonymizer(new byte[32]));
    }

    private static MockHttpServletRequest operator() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "abcdef012345");
        return request;
    }

    private static MockHttpServletRequest replayViewer() {
        MockHttpServletRequest request = operator();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> ids(Object... ids) {
        return Map.of("notification_ids", List.of(ids));
    }

    private void assertInvalid(Map<String, Object> body) {
        ResponseEntity<Map<String, Object>> answer = controller.markRead(body, operator());
        assertEquals(400, answer.getStatusCode().value(), String.valueOf(body));
        assertEquals("INVALID_REQUEST", answer.getBody().get("error"));
        assertEquals(0, repository.markReadCalls, "a refused request writes nothing");
    }

    @Test
    void theIdsPathMarksOnlyUnreadRowsAndAnswersThreeCounts() {
        ResponseEntity<Map<String, Object>> answer = controller.markRead(ids("ntf-1", "ntf-2", "ntf-missing"), operator());
        assertEquals(200, answer.getStatusCode().value());
        assertEquals(List.of("marked", "already_read", "unknown"), List.copyOf(answer.getBody().keySet()));
        assertEquals(1, answer.getBody().get("marked"));
        assertEquals(1, answer.getBody().get("already_read"));
        assertEquals(1, answer.getBody().get("unknown"));
        assertEquals(ActionRegistry.NOTIFICATIONS_MARK_READ, repository.lastActionId);
        assertEquals("abcdef012345", repository.lastActor);
        assertEquals(FIRST_READ, repository.readAt.get("ntf-2"), "an already read row keeps its first time");
        assertTrue(repository.readAt.get("ntf-1") != null);
    }

    @Test
    void aRepeatIsIdempotent() {
        controller.markRead(ids("ntf-1"), operator());
        Instant first = repository.readAt.get("ntf-1");
        ResponseEntity<Map<String, Object>> again = controller.markRead(ids("ntf-1"), operator());
        assertEquals(0, again.getBody().get("marked"));
        assertEquals(1, again.getBody().get("already_read"));
        assertEquals(first, repository.readAt.get("ntf-1"));
    }

    @Test
    void theAllPathMarksEveryUnreadRow() {
        ResponseEntity<Map<String, Object>> answer = controller.markRead(Map.of("all", true), operator());
        assertEquals(200, answer.getStatusCode().value());
        assertEquals(2, answer.getBody().get("marked"));
        assertEquals(1, answer.getBody().get("already_read"));
        assertEquals(0, answer.getBody().get("unknown"));
        assertTrue(repository.all);
        assertEquals(FIRST_READ, repository.readAt.get("ntf-2"));
        assertTrue(repository.readAt.values().stream().noneMatch(t -> t == null));
    }

    @Test
    void exactlyOneOfIdsAndAllIsRequired() {
        Map<String, Object> both = new LinkedHashMap<>();
        both.put("notification_ids", List.of("ntf-1"));
        both.put("all", true);
        assertInvalid(both);
        assertInvalid(Map.of());
        assertInvalid(Map.of("all", false));
        assertInvalid(Map.of("all", "true"));
        assertInvalid(Map.of("notification_ids", List.of()));
        assertInvalid(Map.of("notification_ids", "ntf-1"));
        assertInvalid(Map.of("notification_ids", List.of("ntf-1"), "extra", 1));
        ResponseEntity<Map<String, Object>> nobody = controller.markRead(null, operator());
        assertEquals(400, nobody.getStatusCode().value());
    }

    @Test
    void oneHundredIdsPassAndOneHundredAndOneAreRefused() {
        List<Object> hundred = new ArrayList<>(IntStream.range(0, 100).mapToObj(i -> "ntf-x" + i).toList());
        assertEquals(200, controller.markRead(Map.of("notification_ids", hundred), operator()).getStatusCode().value());
        assertEquals(100, ((Map<?, ?>) controller.markRead(Map.of("notification_ids", hundred), operator()).getBody()).get("unknown"));
        List<Object> tooMany = new ArrayList<>(hundred);
        tooMany.add("ntf-x100");
        int calls = repository.markReadCalls;
        assertEquals(400, controller.markRead(Map.of("notification_ids", tooMany), operator()).getStatusCode().value());
        assertEquals(calls, repository.markReadCalls);
    }

    @Test
    void blankDuplicateAndNonTextIdsAreRefused() {
        assertInvalid(ids("ntf-1", " "));
        assertInvalid(ids(""));
        assertInvalid(ids("ntf-1", "ntf-1"));
        assertInvalid(ids("ntf-1", 7));
        List<Object> withNull = new ArrayList<>();
        withNull.add(null);
        assertInvalid(Map.of("notification_ids", withNull));
    }

    @Test
    void theReplayViewerIsRefusedBeforeAnyWrite() {
        ResponseEntity<Map<String, Object>> answer = controller.markRead(ids("ntf-1"), replayViewer());
        assertEquals(403, answer.getStatusCode().value());
        assertEquals("WRONG_ROLE", answer.getBody().get("error"));
        ResponseEntity<Map<String, Object>> allAnswer = controller.markRead(Map.of("all", true), replayViewer());
        assertEquals(403, allAnswer.getStatusCode().value());
        assertEquals(0, repository.markReadCalls, "no repository call for a replay viewer");
    }

    @Test
    void aRequestWithoutAnActorIsRefusedBeforeAnyWrite() {
        ResponseEntity<Map<String, Object>> answer = controller.markRead(ids("ntf-1"), new MockHttpServletRequest());
        assertEquals(403, answer.getStatusCode().value());
        assertEquals(0, repository.markReadCalls);
    }

    private static final class FakeRepository implements ConfigurationNotificationRepository {
        final Map<String, Instant> readAt = new LinkedHashMap<>();
        int markReadCalls;
        boolean all;
        String lastActor;
        String lastActionId;

        void add(String id, Optional<Instant> read) {
            readAt.put(id, read.orElse(null));
        }

        @Override
        public void record(String deviceId, String runId, String summary, List<String> overridePaths,
                String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<ConfigurationNotification> listRecent(int limit) {
            throw new UnsupportedOperationException();
        }

        @Override
        public MarkReadResult markRead(List<String> ids, boolean markAll, String actorFingerprint, String actionId) {
            markReadCalls++;
            all = markAll;
            lastActor = actorFingerprint;
            lastActionId = actionId;
            int marked = 0;
            int already = 0;
            int unknown = 0;
            Instant now = Instant.parse("2026-12-05T12:00:00Z");
            if (markAll) {
                for (var entry : readAt.entrySet()) {
                    if (entry.getValue() == null) {
                        entry.setValue(now);
                        marked++;
                    } else {
                        already++;
                    }
                }
                return new MarkReadResult(marked, already, 0);
            }
            for (String id : ids) {
                if (!readAt.containsKey(id)) {
                    unknown++;
                } else if (readAt.get(id) == null) {
                    readAt.put(id, now);
                    marked++;
                } else {
                    already++;
                }
            }
            return new MarkReadResult(marked, already, unknown);
        }
    }
}
