package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeRetentionSettingStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The event-retention routes' own checks, behind the gate chain's: only a security_admin session that is not the aiview persona
 * writes; every refusal is a closed code with a fixed sentence that never echoes the input; a lowering carries the warning; a
 * same-value write is a no-op; an unreadable store is UNKNOWN (503), never a default shown as truth.
 */
class EventTriggerRetentionControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-91";
    private static final String REASON = "pilot gateway retention";

    private static final class Store implements EventIntakeRetentionSettingStore {
        Row row;
        boolean failing;
        final List<String> writes = new ArrayList<>();

        @Override
        public Optional<Row> read() {
            if (failing) throw new IllegalStateException("db down");
            return Optional.ofNullable(row);
        }

        @Override
        public Row write(String actor, int days, String reason) {
            if (failing) throw new IllegalStateException("db down");
            writes.add(RETENTION_SET_ACTION + "|" + actor + "|" + days + "|" + reason);
            row = new Row(days, reason, actor, Instant.parse("2026-12-05T09:00:00Z"));
            return row;
        }
    }

    private final Store store = new Store();

    private EventTriggerRetentionController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        return new EventTriggerRetentionController(new EventIntakeRetentionSettingsService(store, CLOCK),
                new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK));
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/event-retention");
        if (signedIn) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-synthetic");
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private static MockHttpServletRequest admin() {
        return request(false, true);
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    private static void assertRefusal(ResponseEntity<Map<String, Object>> response, int status, String code) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, response.getBody().get("code"));
        assertEquals(2, response.getBody().size(), "code and message only");
        String message = String.valueOf(response.getBody().get("message"));
        assertFalse(message.isBlank());
        assertFalse(message.contains(MARKER), "a refusal never echoes the input");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> view(ResponseEntity<Map<String, Object>> response) {
        return (Map<String, Object>) response.getBody().get("event_retention");
    }

    @Test
    void theGetAnswersWithTheDefaultTheBoundsAndTheCallersWriteRight() {
        var response = controller(true).get(admin());
        assertEquals(200, response.getStatusCode().value());
        var view = view(response);
        assertEquals(List.of("days", "default", "min", "max", "source", "updated_at", "may_write"), List.copyOf(view.keySet()));
        assertEquals(90, view.get("days"));
        assertEquals(90, view.get("default"));
        assertEquals(2, view.get("min"));
        assertEquals(90, view.get("max"));
        assertEquals("DEFAULT", view.get("source"));
        assertNull(view.get("updated_at"));
        assertEquals(true, view.get("may_write"));
        assertEquals(false, view(controller(false).get(admin())).get("may_write"), "an operator may read but not write");
        assertEquals(false, view(controller(true).get(request(true, true))).get("may_write"), "the aiview persona never writes");
    }

    @Test
    void aSecurityAdminSetsTheWindowAndTheGetShowsTheStoredValue() {
        var response = controller(true).set(map("days", 30, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(30, view(response).get("days"));
        assertEquals("STORED", view(response).get("source"));
        assertEquals("2026-12-05T09:00:00Z", view(response).get("updated_at"));
        assertEquals(true, response.getBody().get("changed"));
        assertEquals(List.of("event_intake_retention_set|actor-synthetic|30|" + REASON), store.writes);
        assertEquals(30, view(controller(true).get(admin())).get("days"));
    }

    @Test
    void loweringWarnsRaisingAndTheSameValueDoNot() {
        var lowered = controller(true).set(map("days", 30, "reason", REASON), admin());
        assertEquals(EventIntakeRetentionSettingsService.LOWERED_WARNING, lowered.getBody().get("warning"));
        assertEquals(200, lowered.getStatusCode().value(), "a warning never refuses");
        var same = controller(true).set(map("days", 30, "reason", "a different reason"), admin());
        assertEquals(200, same.getStatusCode().value());
        assertEquals(false, same.getBody().get("changed"));
        assertFalse(same.getBody().containsKey("warning"));
        var raised = controller(true).set(map("days", 60, "reason", REASON), admin());
        assertEquals(true, raised.getBody().get("changed"));
        assertFalse(raised.getBody().containsKey("warning"));
        assertEquals(2, store.writes.size());
    }

    @Test
    void everyRefusalIsAClosedCodeWithAFixedSentenceThatNeverEchoesTheInput() {
        var c = controller(true);
        assertRefusal(c.set(map("days", 1, "reason", REASON), admin()), 400, "RETENTION_BELOW_MINIMUM");
        assertRefusal(c.set(map("days", 91, "reason", REASON), admin()), 400, "RETENTION_ABOVE_CEILING");
        assertRefusal(c.set(map("days", MARKER, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(c.set(map("days", 30.5, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(c.set(map("days", null, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(c.set(map("days", 30, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.set(map("days", 30), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.set(map("days", 30, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertRefusal(c.set(null, admin()), 400, "BODY_INVALID");
        assertRefusal(c.set(map("reason", REASON), admin()), 400, "BODY_INVALID");
        assertRefusal(c.set(map("days", 30, "reason", 12345), admin()), 400, "BODY_INVALID");
        assertRefusal(c.set(map("days", 30, "reason", REASON, MARKER, "x"), admin()), 400, "BODY_INVALID");
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void onlyASecurityAdminThatIsNotTheAiviewPersonaMayWrite() {
        assertRefusal(controller(true).set(map("days", 30, "reason", REASON), request(true, true)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(false).set(map("days", 30, "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(map("days", 30, "reason", REASON), request(false, false)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void anUnreadableStoreIsUnavailableNeverADefaultShownAsTruth() {
        store.failing = true;
        assertRefusal(controller(true).get(admin()), 503, "STORE_UNAVAILABLE");
        assertRefusal(controller(true).set(map("days", 30, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
    }

    @Test
    void theWriteIsASecurityAdminActionAndTheReadIsTheStatusRoutesAction() {
        var action = new ActionRegistry().find(ActionRegistry.EVENT_TRIGGER_RETENTION_SET).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }
}
