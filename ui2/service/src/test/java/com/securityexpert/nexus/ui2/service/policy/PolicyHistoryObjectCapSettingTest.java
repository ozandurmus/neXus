package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.Settings;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The history object cap (V407; contract 2026-12-16 section 10.3, PCI-Q5) beside the other policy schedule settings: the view's
 * default and range, valid values at both bounds, the refused ones with the range in the words, whole-body validation, the no-op
 * write, and the controller's refusal of every caller but a security_admin session (never aiview), on the one write action that audits
 * every column of the row. Pinned instants only; synthetic actors.
 */
class PolicyHistoryObjectCapSettingTest {
    private static final Instant T0 = Instant.parse("2026-12-17T12:00:00Z");
    private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    private Settings stored;
    private final List<String> writes = new ArrayList<>();
    private PolicyScheduleSettingsService service;
    private PolicyScheduleSettingsController controller;
    private String role;

    @BeforeEach
    void setUp() {
        stored = new Settings(14, 180, 24, 7, 200, T0.minusSeconds(3600), "policy-schedule-settings-migration");
        service = new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() { return stored; }
            @Override public Settings write(String actor, Integer horizon, Integer unused, Integer stale, Integer old) {
                return write(actor, horizon, unused, stale, old, null);
            }
            @Override public Settings write(String actor, Integer horizon, Integer unused, Integer stale, Integer old, Integer cap) {
                writes.add(actor + ":" + horizon + ":" + unused + ":" + stale + ":" + old + ":" + cap);
                stored = new Settings(horizon == null ? stored.expiringHorizonDays() : horizon, unused == null ? stored.unusedDays() : unused,
                    stale == null ? stored.snapshotStaleHours() : stale, old == null ? stored.snapshotOldDays() : old,
                    cap == null ? stored.historyObjectCap() : cap, T0, actor);
                return stored;
            }
        }, clock);
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
            ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        controller = new PolicyScheduleSettingsController(service, new ActionRegistry(), rbac);
    }

    private MockHttpServletRequest request(String roleToken, boolean replayViewer) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    @Test void theViewCarriesTheCapItsDefaultAndItsRange() {
        var view = service.view(true);
        assertEquals(200, view.get("history_object_cap"));
        assertEquals(200, view.get("history_object_cap_default"));
        assertEquals(1, view.get("history_object_cap_min"));
        assertEquals(2000, view.get("history_object_cap_max"));
        assertEquals(24, view.get("snapshot_stale_hours"), "the older keys are unchanged");
    }

    @Test void validValuesAtBothBoundsAreStoredAndTheOtherKeysAreKept() {
        for (int cap : new int[] {1, 2, 200, 2000}) {
            var result = service.update("actor-synthetic", body("history_object_cap", cap));
            assertTrue(result.isOk(), String.valueOf(cap));
            assertEquals(cap, result.body().get("history_object_cap"));
        }
        assertEquals(180, stored.unusedDays());
        assertEquals(14, stored.expiringHorizonDays());
        assertEquals("actor-synthetic:null:null:null:null:1", writes.get(0));
    }

    @Test void oneBelowAndOneAboveTheRangeAreRefusedWithTheRangeInTheWords() {
        for (Object bad : new Object[] {0, 2001, -1, 100000}) {
            var result = service.update("actor-synthetic", body("history_object_cap", bad));
            assertFalse(result.isOk(), String.valueOf(bad));
            assertEquals(400, result.refusal().status());
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
            assertTrue(result.refusal().message().contains("objects from 1 to 2000"), result.refusal().message());
        }
        for (Object bad : new Object[] {"abc", "200", 12.5, true, null, List.of(200)}) {
            assertFalse(service.update("actor-synthetic", body("history_object_cap", bad)).isOk(), String.valueOf(bad));
        }
        assertTrue(writes.isEmpty(), "a refused body stores nothing");
    }

    @Test void theWholeBodyIsValidatedBeforeAnythingIsStoredAndTheSameValueIsAnUnwrittenNoOp() {
        assertFalse(service.update("actor-synthetic", body("expiring_horizon_days", 30, "history_object_cap", 0)).isOk());
        assertTrue(writes.isEmpty(), "the valid key of a refused body is not stored either");
        assertTrue(service.update("actor-synthetic", body("history_object_cap", 200)).isOk());
        assertTrue(writes.isEmpty(), "the stored value again writes nothing, so no audit row");
        assertTrue(service.update("actor-synthetic", body("expiring_horizon_days", 30, "history_object_cap", 500)).isOk());
        assertEquals(1, writes.size(), "two keys, one statement, one audit row");
        assertEquals(500, stored.historyObjectCap());
        assertEquals(30, stored.expiringHorizonDays());
    }

    @Test void onlyTheSecurityAdminMayWriteAndNeverAiviewOnTheAuditedAction() {
        for (var denied : List.<java.util.function.Supplier<MockHttpServletRequest>>of(() -> request(RoleToken.OPERATOR, false),
                () -> request(RoleToken.OPERATION_ADMIN, false), () -> request(RoleToken.SECURITY_ADMIN, true))) {
            var refused = controller.write(body("history_object_cap", 50), denied.get());
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        }
        assertEquals(403, controller.write(body("history_object_cap", 50), new MockHttpServletRequest()).getStatusCode().value());
        assertTrue(writes.isEmpty());
        var action = new ActionRegistry().find(ActionRegistry.POLICY_SCHEDULE_SETTINGS_WRITE).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens(), "the same write action as the other four settings");
        var allowed = controller.write(body("history_object_cap", 50), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, allowed.getStatusCode().value());
        assertEquals(50, allowed.getBody().get("history_object_cap"));
        assertTrue(writes.get(0).startsWith("actor-" + RoleToken.SECURITY_ADMIN + ":") && writes.get(0).endsWith(":50"),
            "the write carries the caller's actor fingerprint, which the audited transaction records: " + writes.get(0));
    }
}
