package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.PathContainer;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.util.pattern.PathPatternParser;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** The ledger upload limits routes: shape, bounds, the warning, who may write, the literal path, and the summary's limits. Synthetic values only. */
class RuleUsageLedgerSettingsControllerTest {
    final MutableTestClock clock = new MutableTestClock(Instant.parse("2026-12-05T10:00:00Z"));
    final FakeRouLedgerSettingsRepository store = new FakeRouLedgerSettingsRepository(clock);
    final RouLedgerSettingsService service = new RouLedgerSettingsService(store, clock);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final RuleUsageLedgerSettingsController controller = new RuleUsageLedgerSettingsController(service, rbac);

    static RbacEvaluator.Decision decision(AuthzOutcome outcome) { return new RbacEvaluator.Decision(outcome, Optional.of("test"), Optional.empty(), Optional.empty()); }

    MockHttpServletRequest request(boolean masked) {
        var request = new MockHttpServletRequest("PUT", RuleUsageLedgerSettingsController.PATH);
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        return request;
    }
    @org.junit.jupiter.api.BeforeEach void securityAdminByDefault() {
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
    }
    void roleIs(Set<String> allowedSet) {
        when(rbac.evaluateAny(anyString(), any(), any())).thenAnswer(call -> decision(call.<Set<String>>getArgument(1) != null && allowedSet.containsAll(call.<Set<String>>getArgument(1)) ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED));
    }
    @SuppressWarnings("unchecked")
    static Map<String, Object> body(org.springframework.http.ResponseEntity<?> response) {
        Object body = response.getBody();
        return body instanceof PolicyResponse p ? p.body() : (Map<String, Object>) body;
    }
    static Map<String, Object> put(Object rows, Object bytes) {
        var body = new LinkedHashMap<String, Object>();
        if (rows != null) body.put("max_rows", rows);
        if (bytes != null) body.put("max_bytes", bytes);
        return body;
    }

    @Test void theReadAnswersTheStoredValuesTheDefaultsTheBoundsAndTheSource() {
        var response = controller.read(request(false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        var body = body(response);
        assertEquals(10_000_000L, body.get("max_rows")); assertEquals(1_000_000_000L, body.get("max_bytes")); assertEquals(250_000_000L, body.get("max_compressed_bytes"));
        assertEquals("DEFAULT", body.get("source"));
        assertEquals(Map.of("max_rows", 10_000_000L, "max_bytes", 1_000_000_000L, "max_compressed_bytes", 250_000_000L,
            "value_set_retention_days", 90, "removal_retention_days", 400,
            "unattributable_tolerance_bp", 0, "value_set_max_entries", 200, "min_value_set_days", 30), body.get("defaults"));
        assertEquals(Map.ofEntries(Map.entry("min_rows", 100_000L), Map.entry("max_rows", 20_000_000L), Map.entry("min_bytes", 10_000_000L),
            Map.entry("max_bytes", 1_000_000_000L), Map.entry("min_value_set_retention_days", 1), Map.entry("max_value_set_retention_days", 90),
            Map.entry("min_removal_retention_days", 100), Map.entry("max_removal_retention_days", 800),
            Map.entry("min_unattributable_tolerance_bp", 0), Map.entry("max_unattributable_tolerance_bp", 10_000),
            Map.entry("min_value_set_max_entries", 10), Map.entry("max_value_set_max_entries", 1000),
            Map.entry("min_min_value_set_days", 7), Map.entry("max_min_value_set_days", 90)), body.get("bounds"));
        assertEquals(90, body.get("value_set_retention_days")); assertEquals(400, body.get("removal_retention_days")); assertEquals("DEFAULT", body.get("retention_source"));
        assertNull(body.get("updated_at")); assertEquals(true, body.get("can_set"));
    }

    @Test void theReadSaysAMaskedViewerAndAnotherRoleCannotSetAndAFailingReadIs503() {
        assertEquals(false, body(controller.read(request(true))).get("can_set"));
        roleIs(Set.of(RoleToken.ONBOARDING_ADMIN));
        assertEquals(false, body(controller.read(request(false))).get("can_set"));
        store.failReads = true;
        var failed = controller.read(request(false));
        assertEquals(503, failed.getStatusCode().value());
        assertTrue(((String) body(failed).get("error")).startsWith("SETTINGS_UNAVAILABLE"));
    }

    @Test void aValidPutStoresBothValuesAndAnswersThemWithTheTimeAndNoWarningBelowTheDefault() {
        var response = controller.write(put(2_000_000L, 50_000_000L), request(false));
        assertEquals(200, response.getStatusCode().value());
        var body = body(response);
        assertEquals(2_000_000L, body.get("max_rows")); assertEquals(50_000_000L, body.get("max_bytes")); assertEquals(12_500_000L, body.get("max_compressed_bytes"));
        assertEquals("SETTING", body.get("source")); assertEquals(true, body.get("changed")); assertFalse(body.containsKey("warning"));
        assertEquals(clock.instant().toString(), body.get("updated_at"));
        assertEquals(java.util.List.of("synthetic-actor:2000000:50000000:90:400"), store.writes, "the signed-in actor reaches the audited write");
        assertEquals(2_000_000L, body(controller.read(request(false))).get("max_rows"));
    }

    @Test void theEvidenceThresholdsAreWrittenAndAnAboveRetentionMinimumIsA400WithItsNamedCode() {
        var body = new LinkedHashMap<String, Object>();
        body.put("unattributable_tolerance_bp", 250); body.put("value_set_max_entries", 400); body.put("min_value_set_days", 21);
        var ok = controller.write(body, request(false));
        assertEquals(200, ok.getStatusCode().value());
        assertEquals(250, body(ok).get("unattributable_tolerance_bp")); assertEquals("SETTING", body(ok).get("evidence_source"));
        assertEquals(java.util.List.of("250:400:21"), store.evidenceWrites, "the signed-in actor's write carries the three thresholds");
        var tooMany = new LinkedHashMap<String, Object>();
        tooMany.put("value_set_retention_days", 14); tooMany.put("min_value_set_days", 30);
        var refused = controller.write(tooMany, request(false));
        assertEquals(400, refused.getStatusCode().value());
        assertTrue(((String) body(refused).get("error")).startsWith("MIN_VALUE_SET_DAYS_ABOVE_RETENTION"));
        var outside = new LinkedHashMap<String, Object>();
        outside.put("unattributable_tolerance_bp", 10_001);
        assertTrue(((String) body(controller.write(outside, request(false))).get("error")).startsWith("INVALID_UNATTRIBUTABLE_TOLERANCE_BP"));
        assertEquals(1, store.writes.size(), "a refused write changes nothing");
    }

    @Test void eitherKeyAloneIsAccepted() {
        assertEquals(200, controller.write(put(3_000_000L, null), request(false)).getStatusCode().value());
        assertEquals(200, controller.write(put(null, 80_000_000L), request(false)).getStatusCode().value());
        var read = body(controller.read(request(false)));
        assertEquals(3_000_000L, read.get("max_rows")); assertEquals(80_000_000L, read.get("max_bytes"));
    }

    @Test void outOfBoundsAndNonIntegerValuesAre400NamingTheBoundAndStoreNothing() {
        Object[][] bad = {{99_999L, null, "100000 to 20000000"}, {20_000_001L, null, "100000 to 20000000"}, {null, 9_999_999L, "10000000 to 1000000000"},
            {null, 1_000_000_001L, "10000000 to 1000000000"}, {"abc", null, "max_rows must be a whole number"}, {null, 2.5d, "max_bytes must be a whole number"}};
        for (Object[] row : bad) {
            var response = controller.write(put(row[0], row[1]), request(false));
            assertEquals(400, response.getStatusCode().value(), String.valueOf(row[2]));
            String error = (String) body(response).get("error");
            assertTrue(error.contains((String) row[2]), error);
        }
        assertEquals(400, controller.write(null, request(false)).getStatusCode().value());
        assertEquals(400, controller.write(Map.of(), request(false)).getStatusCode().value());
        assertTrue(store.writes.isEmpty());
    }

    @Test void theSameValuesAreA200NoOp() {
        controller.write(put(2_000_000L, 50_000_000L), request(false));
        var again = controller.write(put(2_000_000L, 50_000_000L), request(false));
        assertEquals(200, again.getStatusCode().value());
        assertEquals(false, body(again).get("changed"));
        assertEquals(1, store.writes.size());
    }

    @Test void theWarningSentenceIsOnlyForARowLimitAboveTheDefaultAndNeverRefuses() {
        assertFalse(body(controller.write(put(10_000_000L, null), request(false))).containsKey("warning"));
        var warned = controller.write(put(15_000_000L, null), request(false));
        assertEquals(200, warned.getStatusCode().value());
        String warning = (String) body(warned).get("warning");
        assertTrue(warning.contains("about 11 million rows") && warning.contains("20-minute"), warning);
        assertEquals(15_000_000L, body(warned).get("max_rows"));
        assertFalse(body(controller.write(put(8_000_000L, null), request(false))).containsKey("warning"));
    }

    @Test void onlyASecurityAdminWritesNeverAnOnboardingAdminNorTheMaskedViewer() {
        roleIs(Set.of(RoleToken.ONBOARDING_ADMIN));
        var onboarding = controller.write(put(2_000_000L, null), request(false));
        assertEquals(403, onboarding.getStatusCode().value());
        assertTrue(((String) body(onboarding).get("error")).startsWith("SECURITY_ADMIN_REQUIRED"));
        roleIs(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.ONBOARDING_ADMIN));
        assertEquals(403, controller.write(put(2_000_000L, null), request(true)).getStatusCode().value(), "never aiview, whatever role it holds");
        assertTrue(store.writes.isEmpty());
        assertEquals(200, controller.write(put(2_000_000L, null), request(false)).getStatusCode().value());
    }

    @Test void theSecurityAdminRoleIsAskedByItself() {
        controller.write(put(2_000_000L, null), request(false));
        org.mockito.Mockito.verify(rbac, org.mockito.Mockito.atLeastOnce()).evaluateAny(eq("synthetic-actor"), eq(Set.of(RoleToken.SECURITY_ADMIN)), any());
    }

    static Map<String, Object> windows(Object valueSetDays, Object removalDays) {
        var body = new LinkedHashMap<String, Object>();
        if (valueSetDays != null) body.put("value_set_retention_days", valueSetDays);
        if (removalDays != null) body.put("removal_retention_days", removalDays);
        return body;
    }

    @Test void aWindowPutStoresItAnswersBothWindowsAndKeepsTheLimits() {
        controller.write(put(2_000_000L, null), request(false));
        var response = controller.write(windows(null, 150), request(false));
        assertEquals(200, response.getStatusCode().value());
        var body = body(response);
        assertEquals(90, body.get("value_set_retention_days")); assertEquals(150, body.get("removal_retention_days")); assertEquals(2_000_000L, body.get("max_rows"));
        assertEquals("SETTING", body.get("retention_source")); assertEquals(true, body.get("can_set"));
        assertEquals("synthetic-actor:2000000:1000000000:90:150", store.writes.get(1), "the signed-in actor reaches the audited write");
        assertEquals(150, body(controller.read(request(false))).get("removal_retention_days"));
    }

    @Test void windowsOutsideTheirBoundsNonIntegersAndUnknownKeysAre400() {
        Object[][] bad = {{0, null, "1 to 90"}, {91, null, "1 to 90"}, {null, 99, "100 to 800"}, {null, 801, "100 to 800"}, {"30", null, "whole number"}, {2.5d, null, "whole number"}};
        for (Object[] row : bad) {
            var response = controller.write(windows(row[0], row[1]), request(false));
            assertEquals(400, response.getStatusCode().value(), String.valueOf(row[2]));
            String error = (String) body(response).get("error");
            assertTrue(error.contains((String) row[2]), error);
        }
        var nullWindow = new LinkedHashMap<String, Object>(); nullWindow.put("removal_retention_days", null);
        assertEquals(400, controller.write(nullWindow, request(false)).getStatusCode().value());
        assertEquals(400, controller.write(new LinkedHashMap<>(Map.of("removal_retention_days", 200, "retention", 1)), request(false)).getStatusCode().value());
        assertTrue(store.writes.isEmpty());
    }

    @Test void aSameWindowIsA200NoOpAndOnlyALoweringCarriesTheWarning() {
        var first = body(controller.write(windows(30, 150), request(false)));
        assertTrue(((String) first.get("warning")).contains("this cannot be undone"), "from the default to 30 and 150 is a lowering");
        var again = controller.write(windows(30, 150), request(false));
        assertEquals(200, again.getStatusCode().value());
        assertEquals(false, body(again).get("changed")); assertFalse(body(again).containsKey("warning"));
        var raised = body(controller.write(windows(60, 200), request(false)));
        assertEquals(true, raised.get("changed")); assertFalse(raised.containsKey("warning"));
        assertEquals(2, store.writes.size());
    }

    @Test void aWindowWriteIsRefusedForTheMaskedViewerAndForARoleThatIsNotSecurityAdmin() {
        roleIs(Set.of(RoleToken.ONBOARDING_ADMIN));
        assertEquals(403, controller.write(windows(30, null), request(false)).getStatusCode().value());
        roleIs(Set.of(RoleToken.SECURITY_ADMIN));
        assertEquals(403, controller.write(windows(30, null), request(true)).getStatusCode().value());
        assertTrue(store.writes.isEmpty());
    }

    @Test void theLiteralPathIsNotReadAsAPolicyIdOfThePolicyRoutes() {
        var policyRoute = PathPatternParser.defaultInstance.parse("/api/v2/policy/policies/{id}/rule-usage-ledger");
        assertFalse(policyRoute.matches(PathContainer.parsePath(RuleUsageLedgerSettingsController.PATH)));
        assertFalse(PathPatternParser.defaultInstance.parse("/api/v2/policy/policies/{id}").matches(PathContainer.parsePath(RuleUsageLedgerSettingsController.PATH)));
        assertEquals("/api/v2/policy/rule-usage-ledger-settings", RuleUsageLedgerSettingsController.PATH);
        assertFalse(RuleUsageLedgerSettingsController.PATH.contains("{"), "a literal path, no wildcard");
    }

    @Test void theSummaryAndTheUploadReadTheStoredLimits() {
        var policies = mock(PolicyQueryService.class);
        var admin = mock(RouLedgerAdmin.class);
        when(admin.summary("pol-synth-1")).thenReturn(new LinkedHashMap<>(Map.of("days", java.util.List.of())));
        when(policies.find("pol-synth-1")).thenReturn(Optional.of(mock(com.securityexpert.nexus.ui2.policy.PolicySnapshot.class)));
        var ledger = new RuleUsageLedgerController(policies, mock(RouLedgerDayIntake.class), admin, rbac, new PolicyBulkhead());
        @SuppressWarnings("unchecked") Map<String, Object> defaults = (Map<String, Object>) body(ledger.summary("pol-synth-1", request(false))).get("limits");
        assertEquals(10_000_000L, defaults.get("maxRows")); assertEquals(1_000_000_000L, defaults.get("maxBytes")); assertEquals(250_000_000L, defaults.get("maxCompressedBytes"));
        assertEquals("DEFAULT", defaults.get("source"));
        ledger.setSettings(service);
        service.set("synthetic-actor", put(2_000_000L, 50_000_000L));
        @SuppressWarnings("unchecked") Map<String, Object> stored = (Map<String, Object>) body(ledger.summary("pol-synth-1", request(false))).get("limits");
        assertEquals(2_000_000L, stored.get("maxRows")); assertEquals(50_000_000L, stored.get("maxBytes")); assertEquals(12_500_000L, stored.get("maxCompressedBytes"));
        assertEquals("SETTING", stored.get("source"));
    }
}
