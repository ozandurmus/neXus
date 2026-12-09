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

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The timing routes behind the gate chain's own checks: only a security_admin session that is not the aiview persona writes; a value
 * on the loosening side is a 400 with its closed code and the shipped value; a stricter write answers with a plain warning; a refusal
 * is a closed code that never echoes the input.
 */
class EventTriggerTimingControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-09T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-77";
    private static final String REASON = "tighten during the pilot";

    private final InMemoryEventTriggerTimingStore store = new InMemoryEventTriggerTimingStore();

    private EventTriggerTimingController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        // The route's guard decides the role; the service's own check agrees with it here.
        var service = new EventTriggerTimingService(store, actor -> securityAdmin, CLOCK);
        return new EventTriggerTimingController(service, new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK));
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/timing");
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
    private static Map<String, Object> timing(ResponseEntity<Map<String, Object>> response) {
        return (Map<String, Object>) response.getBody().get("timing");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> setting(ResponseEntity<Map<String, Object>> response, String key) {
        return (Map<String, Object>) ((Map<String, Object>) timing(response).get("settings")).get(key);
    }

    @Test
    void theReadListsPerKeyTheValueInForceTheShippedValueTheBoundAndTheSource() {
        var response = controller(true).read(admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("DEFAULT", timing(response).get("source"));
        assertEquals(Boolean.TRUE, timing(response).get("may_write"));
        var start = setting(response, "blackout_start_minute");
        assertEquals(105, start.get("value"));
        assertEquals(105, start.get("shipped"));
        assertEquals(0, start.get("min"));
        assertEquals(105, start.get("max"));
        assertEquals("DEFAULT", start.get("source"));
        assertEquals("LOWER", start.get("stricter"));
        var quiet = setting(response, "quiet_debounce_seconds");
        assertEquals(90, quiet.get("value"));
        assertEquals(600, quiet.get("max"));
        assertEquals("HIGHER", quiet.get("stricter"));
        assertEquals(8, ((Map<?, ?>) timing(response).get("settings")).size());
        assertNull(timing(response).get("warning"));
    }

    @Test
    void theReadIsOpenToANonAdminSessionButShowsItCannotWrite() {
        var response = controller(false).read(request(true, true));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(Boolean.FALSE, timing(response).get("may_write"));
    }

    @Test
    void anUnreadableStoreShowsUnknownNeverADefaultItDidNotRead() {
        store.readFailure = new IllegalStateException("db down");
        var response = controller(true).read(admin());
        assertEquals("UNKNOWN", timing(response).get("source"));
        assertNull(setting(response, "unit_hourly_cap").get("value"));
        assertEquals("UNKNOWN", setting(response, "unit_hourly_cap").get("source"));
        assertEquals(6, setting(response, "unit_hourly_cap").get("shipped"));
    }

    @Test
    void aSecurityAdminTightensAndTheAnswerWarnsAndSourcesFollowTheValues() {
        var c = controller(true);
        var response = c.write(map("blackout_start_minute", 60, "unit_hourly_cap", 3, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals("SETTING", timing(response).get("source"));
        assertEquals(60, setting(response, "blackout_start_minute").get("value"));
        assertEquals("SETTING", setting(response, "blackout_start_minute").get("source"));
        assertEquals("DEFAULT", setting(response, "quiet_debounce_seconds").get("source"), "an untouched key is still the shipped value");
        assertEquals(Boolean.TRUE, timing(response).get("changed"));
        assertEquals(EventTriggerTimingService.STRICTER_WARNING, timing(response).get("warning"));
        assertEquals(List.of("event_trigger_timing_set|actor-synthetic|60|180|45|90|600|600|3|30|" + REASON), store.calls);
        assertEquals(3, setting(c.read(admin()), "unit_hourly_cap").get("value"));
    }

    @Test
    void useShippedValuesWritesThemBackThroughTheDefaultKey() {
        var c = controller(true);
        assertEquals(200, c.write(map("unit_cooldown_seconds", 1200, "reason", REASON), admin()).getStatusCode().value());
        var response = c.write(map("default", true, "reason", "back to the shipped values"), admin());
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(600, setting(response, "unit_cooldown_seconds").get("value"));
        assertEquals("DEFAULT", setting(response, "unit_cooldown_seconds").get("source"));
        assertCode(c.write(map("default", false, "reason", REASON), admin()), 400, "BODY_INVALID");
        assertCode(c.write(map("default", true, "unit_hourly_cap", 2, "reason", REASON), admin()), 400, "BODY_INVALID");
    }

    @Test
    void aSameValueWriteIsA200NoOp() {
        var response = controller(true).write(map("quiet_debounce_seconds", 90, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(Boolean.FALSE, timing(response).get("changed"));
        assertNull(timing(response).get("warning"));
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void onlyASecurityAdminWritesAndNeitherAiviewNorAnotherRoleNorAnAnonymousCallerDoes() {
        var body = map("unit_hourly_cap", 3, "reason", REASON);
        for (var refused : List.of(controller(true).write(body, request(true, true)),
                controller(false).write(body, admin()),
                controller(true).write(body, request(false, false)))) {
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("EVENT_TRIGGER_NOT_PERMITTED", refused.getBody().get("code"));
        }
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void aLooserValueIsA400WithItsClosedCodeNamingTheShippedValueAndWhy() {
        var response = controller(true).write(map("fleet_hourly_cap", 31, "reason", REASON), admin());
        assertEquals(400, response.getStatusCode().value());
        assertEquals("TIMING_LOOSENING_NEEDS_PO", response.getBody().get("code"));
        assertEquals("fleet_hourly_cap", response.getBody().get("key"));
        assertEquals(30, response.getBody().get("shipped"));
        String message = String.valueOf(response.getBody().get("message"));
        assertTrue(message.contains("30") && message.contains("Product Owner decision"), message);
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void everyOtherRefusalIsItsClosedWordAndNeverEchoesTheInput() {
        var c = controller(true);
        assertCode(c.write(map(MARKER, 5, "reason", REASON), admin()), 400, "TIMING_UNKNOWN_KEY");
        assertCode(c.write(map("unit_hourly_cap", MARKER, "reason", REASON), admin()), 400, "TIMING_NOT_A_WHOLE_NUMBER");
        assertCode(c.write(map("unit_hourly_cap", 2.5, "reason", REASON), admin()), 400, "TIMING_NOT_A_WHOLE_NUMBER");
        assertCode(c.write(map("unit_hourly_cap", 0, "reason", REASON), admin()), 400, "TIMING_OUT_OF_BOUNDS");
        assertCode(c.write(map("fleet_hourly_cap", 3, "reason", REASON), admin()), 400, "TIMING_FLEET_CAP_BELOW_UNIT_CAP");
        assertCode(c.write(map("unit_hourly_cap", 2, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertCode(c.write(map("unit_hourly_cap", 2, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertCode(c.write(map("unit_hourly_cap", 2, "reason", 7), admin()), 400, "BODY_INVALID");
        assertCode(c.write(map("reason", REASON), admin()), 400, "BODY_INVALID");
        assertCode(c.write(null, admin()), 400, "BODY_INVALID");
        store.writeFailure = new IllegalStateException("db down");
        assertCode(c.write(map("unit_hourly_cap", 2, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
        assertTrue(store.calls.isEmpty());
    }

    private static void assertCode(ResponseEntity<Map<String, Object>> response, int status, String code) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, response.getBody().get("code"));
        String message = String.valueOf(response.getBody().get("message"));
        assertFalse(message.isBlank());
        assertFalse(message.contains(MARKER), "a refusal never echoes the input");
    }

    @Test
    void theActionIsSecurityAdminOnly() {
        var action = new ActionRegistry().find(ActionRegistry.EVENT_TRIGGER_TIMING_SET).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }
}
