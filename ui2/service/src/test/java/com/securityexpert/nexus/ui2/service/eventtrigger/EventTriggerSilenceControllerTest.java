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

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The silent-source notice routes: the read answers the effective value, its source and whether this session may write; the write is
 * security_admin only (never the masked persona), every refusal is a closed code with a fixed sentence that never echoes the
 * input, the same value is a no-op and a value above 30 carries a plain warning.
 */
class EventTriggerSilenceControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-91";
    private static final String REASON = "quiet domain, shorter notice";

    private final InMemoryEventTriggerSilenceSettingStore store = new InMemoryEventTriggerSilenceSettingStore();

    private EventTriggerSilenceController controller(boolean securityAdmin) {
        return new EventTriggerSilenceController(new EventTriggerSilenceSettingsService(store, CLOCK), guard(securityAdmin));
    }

    private static EventTriggerWriteGuard guard(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        return new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK);
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/silence-days");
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
        return (Map<String, Object>) response.getBody().get("silence_setting");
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
        assertEquals(List.of("silence_days", "default", "min", "max", "warn_above",
                "heartbeat_window_minutes", "heartbeat_window_default", "heartbeat_window_min", "heartbeat_window_max", "heartbeat_window_warn_above",
                "reconnect_grace_minutes", "reconnect_grace_default", "reconnect_grace_min", "reconnect_grace_max", "reconnect_grace_warn_above",
                "degraded_lookback_days", "degraded_lookback_default", "degraded_lookback_min", "degraded_lookback_max",
                "degraded_lookback_effective_days", "degraded_lookback_limited_by_retention",
                "source", "updated_at", "may_write"), List.copyOf(inner(asAdmin).keySet()));
        assertEquals(15, inner(asAdmin).get("heartbeat_window_minutes"));
        assertEquals(15, inner(asAdmin).get("heartbeat_window_default"));
        assertEquals(2, inner(asAdmin).get("heartbeat_window_min"));
        assertEquals(120, inner(asAdmin).get("heartbeat_window_max"));
        assertEquals(5, inner(asAdmin).get("reconnect_grace_minutes"));
        assertEquals(5, inner(asAdmin).get("reconnect_grace_default"));
        assertEquals(1, inner(asAdmin).get("reconnect_grace_min"));
        assertEquals(60, inner(asAdmin).get("reconnect_grace_max"));
        assertEquals(14, inner(asAdmin).get("silence_days"));
        assertEquals(14, inner(asAdmin).get("default"));
        assertEquals(1, inner(asAdmin).get("min"));
        assertEquals(90, inner(asAdmin).get("max"));
        assertEquals(30, inner(asAdmin).get("warn_above"));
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
        assertEquals(30, inner(response).get("silence_days"));
        assertEquals("STORED", inner(response).get("source"));
        assertEquals("2026-12-04T08:00:00Z", inner(response).get("updated_at"));
        assertFalse(response.getBody().toString().contains(REASON), "the reason and the actor are not part of the read");
    }

    @Test
    void anUnreadableStoreAnswersTheShippedDefaultsAndSaysSoNeverAStoredValue() {
        store.failReads = true;
        var response = controller(true).read(admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("DEFAULT_UNREADABLE", inner(response).get("source"));
        assertEquals(14, inner(response).get("silence_days"));
        assertEquals(15, inner(response).get("heartbeat_window_minutes"));
        assertEquals(5, inner(response).get("reconnect_grace_minutes"));
        assertNull(inner(response).get("updated_at"));
    }

    @Test
    void theReadShowsTheStoredLivenessWindowsToAViewerAndTheMaskedPersonaWithoutWriteRights() {
        store.row = new SettingRow(14, 30, 2, REASON, "actor-synthetic", Instant.parse("2026-12-04T08:00:00Z"));
        var viewer = controller(false).read(admin());
        assertEquals(30, inner(viewer).get("heartbeat_window_minutes"));
        assertEquals(2, inner(viewer).get("reconnect_grace_minutes"));
        assertEquals(false, inner(viewer).get("may_write"));
        var aiview = controller(true).read(request(true, true));
        assertEquals(30, inner(aiview).get("heartbeat_window_minutes"), "the numbers are not secret");
        assertEquals(false, inner(aiview).get("may_write"));
    }

    @Test
    void aSecurityAdminChangesTheLivenessWindowsAloneAndTheWriteIsAuditedOnce() {
        var response = controller(true).set(map("heartbeat_window_minutes", 30, "reconnect_grace_minutes", 10, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(30, inner(response).get("heartbeat_window_minutes"));
        assertEquals(10, inner(response).get("reconnect_grace_minutes"));
        assertEquals(14, inner(response).get("silence_days"), "a number the body leaves out stays");
        assertEquals("STORED", inner(response).get("source"));
        assertEquals(true, response.getBody().get("changed"));
        assertFalse(response.getBody().containsKey("warning"));
        assertEquals(List.of("14/30/10/7"), store.numbers);
        assertEquals(1, store.writes.size());
    }

    @Test
    void aWindowWriteKeepsTheStoredDaysAndTheSameWindowsAreAnOkNoOp() {
        store.row = new SettingRow(21, 15, 5, REASON, "actor-synthetic", Instant.parse("2026-12-04T08:00:00Z"));
        var admin = controller(true);
        var first = admin.set(map("heartbeat_window_minutes", 45, "reason", REASON), admin());
        assertEquals(21, inner(first).get("silence_days"));
        assertEquals(45, inner(first).get("heartbeat_window_minutes"));
        assertEquals(5, inner(first).get("reconnect_grace_minutes"));
        var same = admin.set(map("heartbeat_window_minutes", 45, "reason", REASON), admin());
        assertEquals(false, same.getBody().get("changed"));
        assertEquals(1, store.writes.size(), "an unchanged value writes and audits nothing");
    }

    @Test
    void aLongWindowOrGraceWarnsAndNeverRefuses() {
        var response = controller(true).set(map("heartbeat_window_minutes", 90, "reconnect_grace_minutes", 45, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        String warning = String.valueOf(response.getBody().get("warning"));
        assertTrue(warning.contains("heartbeat window above 60 minutes"), warning);
        assertTrue(warning.contains("reconnect grace above 30 minutes"), warning);
    }

    @Test
    void anOutOfRangeWindowIsAClosedRefusalThatWritesNoAuditRow() {
        var admin = controller(true);
        assertRefusal(admin.set(map("heartbeat_window_minutes", 1, "reason", REASON), admin()), 400, "HEARTBEAT_WINDOW_BELOW_MINIMUM");
        assertRefusal(admin.set(map("heartbeat_window_minutes", 121, "reason", REASON), admin()), 400, "HEARTBEAT_WINDOW_ABOVE_CEILING");
        assertRefusal(admin.set(map("heartbeat_window_minutes", MARKER, "reason", REASON), admin()), 400, "HEARTBEAT_WINDOW_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("heartbeat_window_minutes", null, "reason", REASON), admin()), 400, "HEARTBEAT_WINDOW_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("reconnect_grace_minutes", 0, "reason", REASON), admin()), 400, "RECONNECT_GRACE_BELOW_MINIMUM");
        assertRefusal(admin.set(map("reconnect_grace_minutes", 61, "reason", REASON), admin()), 400, "RECONNECT_GRACE_ABOVE_CEILING");
        assertRefusal(admin.set(map("reconnect_grace_minutes", 2.5, "reason", REASON), admin()), 400, "RECONNECT_GRACE_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("silence_days", 30, "heartbeat_window_minutes", 1, "reason", REASON), admin()), 400, "HEARTBEAT_WINDOW_BELOW_MINIMUM");
        assertRefusal(admin.set(map("heartbeat_window_minutes", 30, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertEquals(List.of(), store.writes, "a refused write reaches the store and the audit log never");
    }

    @Test
    void aViewerAndTheMaskedPersonaCannotWriteTheWindows() {
        var body = map("heartbeat_window_minutes", 30, "reason", REASON);
        assertRefusal(controller(false).set(body, admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(body, request(true, true)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void aSecurityAdminShortensItWithoutAWarningAndTheWriteIsAudited() {
        var response = controller(true).set(map("silence_days", 10, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(10, inner(response).get("silence_days"));
        assertEquals("STORED", inner(response).get("source"));
        assertEquals(true, response.getBody().get("changed"));
        assertFalse(response.getBody().containsKey("warning"));
        assertEquals(List.of("event_trigger_silence_days_set|actor-synthetic|10|" + REASON), store.writes);
    }

    @Test
    void raisingPastThirtyWarnsAndTheSameValueIsAnOkNoOp() {
        var admin = controller(true);
        admin.set(map("silence_days", 30, "reason", REASON), admin());
        var raised = admin.set(map("silence_days", 60, "reason", REASON), admin());
        assertEquals(200, raised.getStatusCode().value());
        assertEquals(true, raised.getBody().get("changed"));
        assertEquals("A value above 30 days hides a silent source for longer before the notice appears.", raised.getBody().get("warning"));
        var same = admin.set(map("silence_days", 60, "reason", REASON), admin());
        assertEquals(200, same.getStatusCode().value());
        assertEquals(false, same.getBody().get("changed"));
        assertEquals(2, store.writes.size());
    }

    @Test
    void everyRefusalIsAClosedCodeWithAFixedSentence() {
        var admin = controller(true);
        assertRefusal(admin.set(map("silence_days", 0, "reason", REASON), admin()), 400, "SILENCE_DAYS_BELOW_MINIMUM");
        assertRefusal(admin.set(map("silence_days", 91, "reason", REASON), admin()), 400, "SILENCE_DAYS_ABOVE_CEILING");
        assertRefusal(admin.set(map("silence_days", MARKER, "reason", REASON), admin()), 400, "SILENCE_DAYS_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("silence_days", 30.5, "reason", REASON), admin()), 400, "SILENCE_DAYS_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("reason", REASON), admin()), 400, "NO_SETTING_GIVEN");
        assertRefusal(admin.set(map("silence_days", null, "reason", REASON), admin()), 400, "SILENCE_DAYS_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("silence_days", 30, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(admin.set(map("silence_days", 30), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(admin.set(map("silence_days", 30, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertRefusal(admin.set(map("silence_days", 30, "reason", 7), admin()), 400, "BODY_INVALID");
        assertRefusal(admin.set(map("silence_days", 30, "reason", REASON, MARKER, 1), admin()), 400, "BODY_INVALID");
        assertRefusal(admin.set(null, admin()), 400, "BODY_INVALID");
        store.failWrites = true;
        assertRefusal(admin.set(map("silence_days", 30, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
        assertEquals(List.of(), store.writes);
    }

    @Test
    void aNonAdminTheMaskedPersonaAndNoSessionAreRefusedBeforeAnyCheckOfTheBody() {
        assertRefusal(controller(false).set(map("silence_days", 30, "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(map("silence_days", 30, "reason", REASON), request(true, true)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(map("silence_days", 30, "reason", REASON), request(false, false)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(false).set(null, admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void theWriteActionIsSecurityAdminOnly() {
        var action = new ActionRegistry().find(ActionRegistry.EVENT_TRIGGER_SILENCE_SET).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }

    @Test
    void theReadAnswersTheDegradedLookbackItsLimitsAndWhatTheStatusReadReallyUses() {
        var response = controller(true).read(admin());
        assertEquals(7, inner(response).get("degraded_lookback_days"));
        assertEquals(7, inner(response).get("degraded_lookback_default"));
        assertEquals(1, inner(response).get("degraded_lookback_min"));
        assertEquals(14, inner(response).get("degraded_lookback_max"));
        assertEquals(7, inner(response).get("degraded_lookback_effective_days"));
        assertEquals(false, inner(response).get("degraded_lookback_limited_by_retention"));
        store.row = new SettingRow(14, 15, 5, 14, REASON, "actor-synthetic", Instant.parse("2026-12-04T08:00:00Z"));
        var cut = new EventTriggerSilenceController(new EventTriggerSilenceSettingsService(store, CLOCK, () -> 10), guard(true))
                .read(admin());
        assertEquals(14, inner(cut).get("degraded_lookback_days"), "the stored number is shown as stored");
        assertEquals(10, inner(cut).get("degraded_lookback_effective_days"));
        assertEquals(true, inner(cut).get("degraded_lookback_limited_by_retention"));
        store.failReads = true;
        var unreadable = controller(true).read(admin());
        assertEquals("DEFAULT_UNREADABLE", inner(unreadable).get("source"));
        assertEquals(7, inner(unreadable).get("degraded_lookback_days"));
    }

    @Test
    void aSecurityAdminChangesTheDegradedLookbackAloneAndTheWriteIsAuditedOnce() {
        var response = controller(true).set(map("degraded_lookback_days", 14, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(14, inner(response).get("degraded_lookback_days"));
        assertEquals(14, inner(response).get("silence_days"), "a number the body leaves out stays");
        assertEquals(15, inner(response).get("heartbeat_window_minutes"));
        assertEquals(true, response.getBody().get("changed"));
        assertFalse(response.getBody().containsKey("warning"));
        assertEquals(List.of("14/15/5/14"), store.numbers);
        assertEquals(1, store.writes.size());
        assertEquals(false, controller(true).set(map("degraded_lookback_days", 14, "reason", REASON), admin()).getBody().get("changed"));
        assertEquals(1, store.writes.size(), "the same value audits nothing");
    }

    @Test
    void anOutOfRangeDegradedLookbackIsAClosedRefusalThatWritesNoAuditRow() {
        var admin = controller(true);
        assertRefusal(admin.set(map("degraded_lookback_days", 0, "reason", REASON), admin()), 400, "DEGRADED_LOOKBACK_BELOW_MINIMUM");
        assertRefusal(admin.set(map("degraded_lookback_days", 15, "reason", REASON), admin()), 400, "DEGRADED_LOOKBACK_ABOVE_CEILING");
        assertRefusal(admin.set(map("degraded_lookback_days", MARKER, "reason", REASON), admin()), 400, "DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("degraded_lookback_days", 2.5, "reason", REASON), admin()), 400, "DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER");
        assertRefusal(admin.set(map("degraded_lookback_days", null, "reason", REASON), admin()), 400, "DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER");
        assertEquals(List.of(), store.writes);
    }

    @Test
    void aViewerAndTheMaskedPersonaCannotWriteTheDegradedLookback() {
        var body = map("degraded_lookback_days", 3, "reason", REASON);
        assertRefusal(controller(false).set(body, admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(controller(true).set(body, request(true, true)), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(store.writes.isEmpty());
    }
}
