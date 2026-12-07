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

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The rate-cap routes behind the gate chain's own checks: only a security_admin session that is not the aiview persona
 * writes; a value above its ceiling is a 400 naming the ceiling; a lowering write answers with a plain warning; a refusal is a
 * closed code that never echoes the input.
 */
class EventTriggerLimitsControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-77";
    private static final String REASON = "tighten during the pilot";

    private final InMemoryEventIntakeLimitStore store = new InMemoryEventIntakeLimitStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new ArrayList<>();

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private EventTriggerLimitsController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        return new EventTriggerLimitsController(new EventIntakeReceiverLimitsService(store, runtime),
                new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK));
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/receiver-limits");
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
    private static Map<String, Object> limits(ResponseEntity<Map<String, Object>> response) {
        return (Map<String, Object>) response.getBody().get("limits");
    }

    @Test
    void theReadShowsStoredValuesCeilingsAndTheCapsInForce() {
        var response = controller(true).read(admin());
        assertEquals(200, response.getStatusCode().value());
        var limits = limits(response);
        assertEquals("DEFAULT", limits.get("source"));
        assertEquals(50, limits.get("per_source_rate_per_sec"));
        assertEquals(500, limits.get("per_source_burst"));
        assertEquals(2000, limits.get("global_rate_per_sec"));
        assertEquals(2000, limits.get("global_burst"));
        assertEquals(50, limits.get("effective_per_source_rate_per_sec"));
        assertEquals(2000, limits.get("effective_global_burst"));
        assertEquals(Map.of("per_source_rate_per_sec", 50, "per_source_burst", 500, "global_rate_per_sec", 2000, "global_burst", 2000),
                limits.get("ceilings"));
        assertEquals(Boolean.TRUE, limits.get("may_write"));
        assertNull(limits.get("warning"));
    }

    @Test
    void theReadIsOpenToANonAdminSessionButShowsItCannotWrite() {
        var response = controller(false).read(request(true, true));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(Boolean.FALSE, limits(response).get("may_write"));
    }

    @Test
    void anUnreadableStoreShowsUnknownNeverADefaultItDidNotRead() {
        store.readFailure = new IllegalStateException("db down");
        var limits = limits(controller(true).read(admin()));
        assertEquals("UNKNOWN", limits.get("source"));
        assertNull(limits.get("per_source_rate_per_sec"));
        assertEquals(50, limits.get("effective_per_source_rate_per_sec"), "the live receiver is still on the shipped values");
    }

    @Test
    void aSecurityAdminTightensAndTheAnswerWarnsAndShowsTheCapsInForce() {
        var c = controller(true);
        var response = c.write(map("per_source_rate_per_sec", 5, "per_source_burst", 10, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        var limits = limits(response);
        assertEquals("STORED", limits.get("source"));
        assertEquals(5, limits.get("per_source_rate_per_sec"));
        assertEquals(5, limits.get("effective_per_source_rate_per_sec"));
        assertEquals(10, limits.get("effective_per_source_burst"));
        assertEquals(2000, limits.get("effective_global_rate_per_sec"));
        assertEquals(Boolean.TRUE, limits.get("changed"));
        assertTrue(String.valueOf(limits.get("warning")).contains("RATE_LIMITED"));
        assertEquals(List.of("event_intake_limits_set|actor-synthetic|5|10|2000|2000|" + REASON), store.calls);
        assertEquals(5, limits(c.read(admin())).get("effective_per_source_rate_per_sec"));
    }

    @Test
    void aSameValueWriteIsA200NoOp() {
        var response = controller(true).write(map("per_source_rate_per_sec", 50, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(Boolean.FALSE, limits(response).get("changed"));
        assertNull(limits(response).get("warning"));
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void onlyASecurityAdminWritesAndNeitherAiviewNorAnotherRoleNorAnAnonymousCallerDoes() {
        var body = map("per_source_rate_per_sec", 5, "reason", REASON);
        for (var refused : List.of(controller(true).write(body, request(true, true)),
                controller(false).write(body, admin()),
                controller(true).write(body, request(false, false)))) {
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("EVENT_TRIGGER_NOT_PERMITTED", refused.getBody().get("code"));
        }
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void aValueAboveItsCeilingIsA400NamingTheCeilingAndWhy() {
        var response = controller(true).write(map("per_source_rate_per_sec", 51, "reason", REASON), admin());
        assertEquals(400, response.getStatusCode().value());
        assertEquals("LIMIT_ABOVE_CEILING", response.getBody().get("code"));
        assertEquals("per_source_rate_per_sec", response.getBody().get("key"));
        assertEquals(50, response.getBody().get("ceiling"));
        String message = String.valueOf(response.getBody().get("message"));
        assertTrue(message.contains("50") && message.contains("Product Owner decision"), message);
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void everyOtherRefusalIsItsClosedWordAndNeverEchoesTheInput() {
        var c = controller(true);
        assertCode(c.write(map(MARKER, 5, "reason", REASON), admin()), 400, "LIMIT_UNKNOWN_KEY");
        assertCode(c.write(map("global_burst", MARKER, "reason", REASON), admin()), 400, "LIMIT_NOT_A_WHOLE_NUMBER");
        assertCode(c.write(map("global_burst", null, "reason", REASON), admin()), 400, "LIMIT_NOT_A_WHOLE_NUMBER");
        assertCode(c.write(map("global_burst", 5.5, "reason", REASON), admin()), 400, "LIMIT_NOT_A_WHOLE_NUMBER");
        assertCode(c.write(map("global_burst", 0, "reason", REASON), admin()), 400, "LIMIT_BELOW_MINIMUM");
        assertCode(c.write(map("global_burst", 5, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertCode(c.write(map("global_burst", 5, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertCode(c.write(map("global_burst", 5, "reason", 7), admin()), 400, "BODY_INVALID");
        assertCode(c.write(map("reason", REASON), admin()), 400, "BODY_INVALID");
        assertCode(c.write(null, admin()), 400, "BODY_INVALID");
        store.writeFailure = new IllegalStateException("db down");
        assertCode(c.write(map("global_burst", 5, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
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
    void theRoutesAndTheActionAreInTheAuthorizationTables() {
        var actions = new ActionRegistry();
        var action = actions.find(ActionRegistry.EVENT_TRIGGER_RECEIVER_LIMITS_SET).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }
}
