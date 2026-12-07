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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The counter retention routes: the read answers the effective value, its source and whether this session may write; the write is
 * security_admin only (never the masked persona), every refusal is a closed code with a fixed sentence that never echoes the
 * input, the same value is a no-op and lowering carries a plain warning.
 */
class EventIntakeCounterRetentionControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-91";
    private static final String REASON = "pilot record kept short";

    private final InMemoryEventIntakeCounterSettingStore store = new InMemoryEventIntakeCounterSettingStore();

    private EventIntakeCounterRetentionController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        return new EventIntakeCounterRetentionController(new EventIntakeCounterSettingsService(store, CLOCK),
                new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK));
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/counter-retention");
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

    @SuppressWarnings("unchecked")
    private static Map<String, Object> inner(ResponseEntity<Map<String, Object>> response) {
        return (Map<String, Object>) response.getBody().get("counter_retention");
    }

    private static void assertRefusal(ResponseEntity<Map<String, Object>> response, int status, String code) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, response.getBody().get("code"));
        assertEquals(2, response.getBody().size(), "code and message only");
        String message = String.valueOf(response.getBody().get("message"));
        assertFalse(message.isBlank());
        assertFalse(message.contains(MARKER), "a refusal never echoes the input");
    }

    @Test
    void theReadAnswersTheDefaultAndTheLimitsAndWhetherTheSessionMayWrite() {
        var asAdmin = controller(true).read(admin());
        assertEquals(200, asAdmin.getStatusCode().value());
        assertEquals(List.of("days", "default", "min", "max", "source", "updated_at", "may_write"), List.copyOf(inner(asAdmin).keySet()));
        assertEquals(90, inner(asAdmin).get("days"));
        assertEquals(90, inner(asAdmin).get("default"));
        assertEquals(14, inner(asAdmin).get("min"));
        assertEquals(90, inner(asAdmin).get("max"));
        assertEquals("DEFAULT", inner(asAdmin).get("source"));
        assertNull(inner(asAdmin).get("updated_at"));
        assertEquals(true, inner(asAdmin).get("may_write"));
        assertEquals("no-store", asAdmin.getHeaders().getCacheControl());
        assertEquals(false, inner(controller(false).read(admin())).get("may_write"), "an operator may read but not write");
        assertEquals(false, inner(controller(true).read(request(true, true))).get("may_write"), "the masked persona never writes");
    }

    @Test
    void theReadShowsTheStoredValueWithItsTime() {
        store.row = new SettingRow(30, REASON, "actor-synthetic", Instant.parse("2026-12-04T08:00:00Z"));
        var response = controller(true).read(admin());
        assertEquals(30, inner(response).get("days"));
        assertEquals("STORED", inner(response).get("source"));
        assertEquals("2026-12-04T08:00:00Z", inner(response).get("updated_at"));
        assertFalse(response.getBody().toString().contains(REASON), "the reason and the actor are not part of the read");
    }

    @Test
    void anUnreadableStoreIsA503NotTheDefault() {
        store.failReads = true;
        assertRefusal(controller(true).read(admin()), 503, "STORE_UNAVAILABLE");
    }

    @Test
    void aSecurityAdminLowersItWithAWarningAndTheWriteIsAudited() {
        var response = controller(true).set(map("days", 30, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(30, inner(response).get("days"));
        assertEquals("STORED", inner(response).get("source"));
        assertEquals(true, response.getBody().get("changed"));
        assertEquals("The next hourly pass removes counters older than 30 days; this cannot be undone.", response.getBody().get("warning"));
        assertEquals(List.of("event_intake_counter_retention_set|actor-synthetic|30|" + REASON), store.writes);
    }

    @Test
    void raisingHasNoWarningAndTheSameValueIsAnOkNoOp() {
        var admin = controller(true);
        admin.set(map("days", 30, "reason", REASON), admin());
        var raised = admin.set(map("days", 60, "reason", REASON), admin());
        assertEquals(true, raised.getBody().get("changed"));
        assertFalse(raised.getBody().containsKey("warning"));
        var same = admin.set(map("days", 60, "reason", REASON), admin());
        assertEquals(200, same.getStatusCode().value());
        assertEquals(false, same.getBody().get("changed"));
        assertFalse(same.getBody().containsKey("warning"));
        assertEquals(2, store.writes.size());
    }

    @Test
    void everyRefusalIsAClosedCodeWithAFixedSentence() {
        var admin = controller(true);
        assertRefusal(admin.set(map("days", 13, "reason", REASON), admin()), 400, "RETENTION_BELOW_MINIMUM");
        assertRefusal(admin.set(map("days", 91, "reason", REASON), admin()), 400, "RETENTION_ABOVE_CEILING");
        assertRefusal(admin.set(map("days", MARKER, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("days", 30.5, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("days", null, "reason", REASON), admin()), 400, "RETENTION_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("days", 30, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(admin.set(map("days", 30), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(admin.set(map("days", 30, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertRefusal(admin.set(map("days", 30, "reason", 7), admin()), 400, "BODY_INVALID");
        assertRefusal(admin.set(map("days", 30, "reason", REASON, MARKER, 1), admin()), 400, "BODY_INVALID");
        assertRefusal(admin.set(null, admin()), 400, "BODY_INVALID");
        store.failWrites = true;
        assertRefusal(admin.set(map("days", 30, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
        assertEquals(List.of(), store.writes);
    }

    @Test
    void aNonAdminTheMaskedPersonaAndNoSessionAreRefusedBeforeAnyCheckOfTheBody() {
        assertRefusal(controller(false).set(map("days", 30, "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(map("days", 30, "reason", REASON), request(true, true)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(map("days", 30, "reason", REASON), request(false, false)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(false).set(null, admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void theWriteActionIsSecurityAdminOnly() {
        var action = new ActionRegistry().find(ActionRegistry.EVENT_TRIGGER_COUNTER_RETENTION_SET).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }
}
