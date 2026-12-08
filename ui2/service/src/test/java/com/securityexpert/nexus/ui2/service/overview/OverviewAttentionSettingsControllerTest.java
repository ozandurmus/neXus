package com.securityexpert.nexus.ui2.service.overview;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.changes.OverviewAttentionSettingsRepository.Settings;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Home attention thresholds behind the gate: the read answers the stored values, the defaults, the ranges and the caller's own
 * can_write; the write is security_admin only and never aiview, validates the whole body before storing anything, takes any
 * subset of the three keys, and the same values are a no-op. Pinned instants only.
 */
class OverviewAttentionSettingsControllerTest {
    private static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");
    private Settings stored;
    private boolean failReads, failWrites;
    private final List<String> writes = new ArrayList<>();
    private String role;
    private OverviewAttentionSettingsController controller;

    @BeforeEach
    void setUp() {
        stored = new Settings(7, 30, 7, T0.minusSeconds(3600), "overview-attention-settings-migration");
        var service = new OverviewAttentionSettingsService(new OverviewAttentionSettingsService.Store() {
            @Override public Settings read() {
                if (failReads) throw new IllegalStateException("database unavailable");
                return stored;
            }
            @Override public Settings write(String actor, int backup, int license, int changes) {
                if (failWrites) throw new IllegalStateException("database unavailable");
                writes.add(actor + ":" + backup + "/" + license + "/" + changes);
                stored = new Settings(backup, license, changes, T0, actor);
                return stored;
            }
        });
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        controller = new OverviewAttentionSettingsController(service, new ActionRegistry(), rbac);
    }

    private MockHttpServletRequest request(String roleToken, boolean replayViewer) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(Object backup, Object license, Object changes) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (backup != null) body.put("backup_stale_days", backup);
        if (license != null) body.put("license_soon_days", license);
        if (changes != null) body.put("change_window_days", changes);
        return body;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

    @Test void theReadAnswersTheStoredValuesTheRangesAndTheCallersOwnWriteRight() {
        var view = controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody();
        assertEquals(7, view.get("backup_stale_days"));
        assertEquals(30, view.get("license_soon_days"));
        assertEquals(7, view.get("change_window_days"));
        assertEquals(Map.of("backup_stale_days", 7, "license_soon_days", 30, "change_window_days", 7), map(view.get("defaults")));
        assertEquals(Map.of("backup_stale_days", 1, "license_soon_days", 1, "change_window_days", 1), map(view.get("min")));
        assertEquals(Map.of("backup_stale_days", 90, "license_soon_days", 59, "change_window_days", 31), map(view.get("max")));
        assertEquals(T0.minusSeconds(3600).toString(), view.get("updated_at"));
        assertEquals(true, view.get("can_write"));
        assertFalse(view.toString().contains("migration"), "the writer's fingerprint is not part of the answer");
        assertEquals(false, controller.read(request(RoleToken.OPERATOR, false)).getBody().get("can_write"));
        assertEquals(false, controller.read(request(RoleToken.SECURITY_ADMIN, true)).getBody().get("can_write"), "never aiview");
    }

    @Test void anUnreadableRowAnswersTheDefaultsAndNeverFailsTheRead() {
        failReads = true;
        var view = controller.read(request(RoleToken.OPERATOR, false)).getBody();
        assertEquals(7, view.get("backup_stale_days"));
        assertEquals(30, view.get("license_soon_days"));
        assertEquals(7, view.get("change_window_days"));
    }

    @Test void aValidWriteStoresAndAnswersTheNewValuesAndAKeyNotSentKeepsItsValue() {
        var answer = controller.write(body(14, 45, 3), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, answer.getStatusCode().value());
        assertEquals(14, answer.getBody().get("backup_stale_days"));
        assertEquals(45, answer.getBody().get("license_soon_days"));
        assertEquals(3, answer.getBody().get("change_window_days"));
        var partial = controller.write(body(null, 59, null), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(59, partial.getBody().get("license_soon_days"));
        assertEquals(14, partial.getBody().get("backup_stale_days"));
        assertEquals(List.of("actor-" + RoleToken.SECURITY_ADMIN + ":14/45/3", "actor-" + RoleToken.SECURITY_ADMIN + ":14/59/3"), writes);
        for (int[] edge : new int[][] {{1, 1, 1}, {90, 59, 31}}) {
            assertEquals(200, controller.write(body(edge[0], edge[1], edge[2]), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        }
    }

    @Test void theWholeBodyIsCheckedFirstAndAnyProblemStoresNothing() {
        for (Object bad : new Object[] {0, 91, -1, 1000000, "abc", "14", 14.5, true, List.of(14)}) {
            var refused = controller.write(body(bad, 30, 7), request(RoleToken.SECURITY_ADMIN, false));
            assertEquals(400, refused.getStatusCode().value(), String.valueOf(bad));
            assertEquals("OVERVIEW_ATTENTION_SETTINGS_INVALID", refused.getBody().get("code"));
            assertTrue(String.valueOf(refused.getBody().get("message")).contains("1 to 90"), "the range is in the words");
        }
        // 60 is the Lifecycle window, not a possible "soon": the upper bound is 59 and the message says so.
        var sixty = controller.write(body(7, 60, 7), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(400, sixty.getStatusCode().value());
        assertTrue(String.valueOf(sixty.getBody().get("message")).contains("1 to 59"));
        assertEquals(400, controller.write(body(7, 30, 32), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        // one good key and one bad key: the good one is not stored either
        assertEquals(400, controller.write(body(14, 0, null), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(400, controller.write(Map.of(), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(400, controller.write(null, request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(400, controller.write(Map.of("backup_stale_days", 10, "colour", "red"), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        Map<String, Object> withNull = new LinkedHashMap<>();
        withNull.put("backup_stale_days", null);
        assertEquals(400, controller.write(withNull, request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertTrue(writes.isEmpty());
        assertEquals(7, stored.backupStaleDays());
        assertEquals(30, stored.licenseSoonDays());
    }

    @Test void anIntegralDecimalIsAWholeNumberAndTheSameValuesAreAnUnwrittenNoOp() {
        assertEquals(200, controller.write(body(30.0, null, null), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(30, stored.backupStaleDays());
        writes.clear();
        var same = controller.write(body(30, 30, 7), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, same.getStatusCode().value());
        assertEquals(30, same.getBody().get("backup_stale_days"));
        assertTrue(writes.isEmpty(), "the same values write nothing, so no audit row");
    }

    @Test void onlyTheSecurityAdminMayWriteAndNeverAiview() {
        for (var denied : List.<java.util.function.Supplier<MockHttpServletRequest>>of(() -> request(RoleToken.OPERATOR, false),
                () -> request(RoleToken.OPERATION_ADMIN, false), () -> request(RoleToken.SECURITY_ADMIN, true))) {
            var refused = controller.write(body(14, null, null), denied.get());
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("OVERVIEW_ATTENTION_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        }
        assertEquals(403, controller.write(body(14, null, null), new MockHttpServletRequest()).getStatusCode().value());
        assertTrue(writes.isEmpty());
        var action = new ActionRegistry().find(ActionRegistry.OVERVIEW_ATTENTION_SETTINGS_WRITE).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }

    @Test void aStorageFailureIsRefusedAndNothingIsClaimed() {
        failWrites = true;
        var refused = controller.write(body(14, null, null), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(503, refused.getStatusCode().value());
        assertEquals("OVERVIEW_ATTENTION_SETTINGS_UNAVAILABLE", refused.getBody().get("code"));
        failWrites = false;
        failReads = true;
        assertEquals(503, controller.write(body(14, null, null), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertTrue(writes.isEmpty());
    }
}
