package com.securityexpert.nexus.ui2.service.logdetect;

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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.logdetect.LogSuppressionService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The suppression routes' own checks, behind the gate chain's: the actor must hold the security_admin action and must not be the
 * aiview persona, so a request that reached the controller by another path is still refused. Refusals carry a closed code only.
 */
class LogSuppressionControllerTest {
    private static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");

    private static final class Store implements LogSuppressionRepository {
        final List<SuppressionRow> rows = new java.util.ArrayList<>();
        Map<String, Integer> vendorsOfSource = new java.util.LinkedHashMap<>();

        @Override
        public SuppressionRow create(String actor, SuppressionRow row) {
            rows.add(row);
            return row;
        }

        @Override
        public Optional<SuppressionRow> find(String id) {
            return rows.stream().filter(r -> r.suppressionId().equals(id)).findFirst();
        }

        @Override
        public Optional<SuppressionRow> revoke(String actor, String id, String reason, Instant at) {
            return find(id).map(r -> new SuppressionRow(r.suppressionId(), r.ruleKind(), r.ruleKey(), r.deviceIds(), r.reason(), r.createdBy(),
                    r.createdAt(), r.expiresAt(), at, actor, reason));
        }

        @Override
        public List<SuppressionRow> list(boolean includeInactive, Instant now) {
            return rows;
        }

        @Override
        public Optional<String> deviceVendor(String deviceId) {
            return Optional.empty();
        }

        @Override
        public int cohortDevices(String vendor, String sourceKey) {
            return 0;
        }

        @Override
        public Map<String, Integer> cohortVendors(String sourceKey) {
            return vendorsOfSource;
        }

        @Override
        public Map<String, Reference> referencesFor(java.util.Collection<String> findingIds) {
            return Map.of();
        }
    }

    private final Store store = new Store();

    private LogSuppressionController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        return new LogSuppressionController(new LogSuppressionService(store, Clock.fixed(NOW, ZoneOffset.UTC)), new ActionRegistry(), rbac);
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("POST", "/api/v2/log-suppressions");
        if (signedIn) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-synthetic");
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private static Map<String, Object> body() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_key", "hw.edac.ce");
        m.put("device_ids", List.of("FW-TANGO-04"));
        m.put("days", 7);
        m.put("reason", "known noise");
        return m;
    }

    @Test
    void aSecurityAdminCreatesAndRevokes() {
        var created = controller(true).create(body(), request(false, true));
        assertEquals(200, created.getStatusCode().value());
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) created.getBody().get("suppression");
        assertEquals("hw.edac.ce", s.get("rule_key"));
        var revoked = controller(true).revoke((String) s.get("suppression_id"), Map.of("reason", "done"), request(false, true));
        assertEquals(200, revoked.getStatusCode().value());
    }

    @Test
    void aSessionWithoutTheActionIsRefusedBeforeAnythingIsWritten() {
        var response = controller(false).create(body(), request(false, true));
        assertEquals(403, response.getStatusCode().value());
        assertEquals("SUPPRESSION_NOT_PERMITTED", response.getBody().get("code"));
        assertTrue(store.rows.isEmpty());
        var revoke = controller(false).revoke("00000000-0000-0000-0000-000000000001", Map.of("reason", "x"), request(false, true));
        assertEquals(403, revoke.getStatusCode().value());
    }

    @Test
    void theAiviewPersonaNeverSuppressesNorRevokesEvenWithTheRoleHeld() {
        var response = controller(true).create(body(), request(true, true));
        assertEquals(403, response.getStatusCode().value());
        assertTrue(store.rows.isEmpty());
        assertEquals(403, controller(true).revoke("00000000-0000-0000-0000-000000000001", Map.of("reason", "x"), request(true, true))
                .getStatusCode().value());
    }

    @Test
    void noSessionIsRefused() {
        assertEquals(403, controller(true).create(body(), request(false, false)).getStatusCode().value());
    }

    @Test
    void errorsCarryTheClosedCodeAndNeverTheInput() {
        Map<String, Object> bad = body();
        bad.put("rule_key", "hw.edac.ue");
        var response = controller(true).create(bad, request(false, true));
        assertEquals(409, response.getStatusCode().value());
        assertEquals("MARKER_NOT_SUPPRESSIBLE", response.getBody().get("code"));
        assertFalse(response.getBody().toString().contains("hw.edac.ue"));
        Map<String, Object> cohort = body();
        cohort.put("scope", "GALAXY");
        assertEquals("SCOPE_NOT_SUPPORTED", controller(true).create(cohort, request(false, true)).getBody().get("code"));
        cohort.put("scope", "COHORT");
        assertEquals("SUPPRESSION_INVALID", controller(true).create(cohort, request(false, true)).getBody().get("code"),
                "a cohort suppression names a vendor and a source, not devices");
        var missing = controller(true).revoke("11111111-1111-1111-1111-111111111111", Map.of("reason", "x"), request(false, true));
        assertEquals(404, missing.getStatusCode().value());
    }

    @Test
    void aCardIdIsSuppressedBySecurityAdminOnlyAndAnUnderivedCardIsRefusedWithAClosedCode() {
        Map<String, Object> card = body();
        card.put("rule_key", "card.memory.dimm");
        var created = controller(true).create(card, request(false, true));
        assertEquals(200, created.getStatusCode().value());
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) created.getBody().get("suppression");
        assertEquals("card.memory.dimm", s.get("rule_key"));
        assertEquals("MARKER", s.get("rule_kind"));
        assertEquals(1, store.rows.size());
        Map<String, Object> underived = body();
        underived.put("rule_key", "card.reboot.unexpected");
        var refused = controller(true).create(underived, request(false, true));
        assertEquals(400, refused.getStatusCode().value());
        assertEquals("CARD_NOT_DERIVED", refused.getBody().get("code"));
        assertFalse(refused.getBody().toString().contains("card.reboot.unexpected"));
        // a session without the action, and aiview, never suppress a card either
        assertEquals(403, controller(false).create(card, request(false, true)).getStatusCode().value());
        assertEquals(403, controller(true).create(card, request(true, true)).getStatusCode().value());
        assertEquals(1, store.rows.size());
    }

    @Test
    void theListSaysWhetherThisSessionMayWrite() {
        assertEquals(true, controller(true).list(null, null, null, request(false, true)).getBody().get("may_write"));
        assertEquals(false, controller(false).list(null, null, null, request(false, true)).getBody().get("may_write"), "a session without the action");
        assertEquals(false, controller(true).list(null, null, null, request(true, true)).getBody().get("may_write"), "aiview never writes");
        assertEquals(false, controller(true).list(null, null, null, request(false, false)).getBody().get("may_write"), "no session");
    }

    @Test
    void theListTakesOnlyIncludeExpired() {
        assertEquals(200, controller(true).list(null, null, null, request(false, true)).getStatusCode().value());
        assertEquals(200, controller(true).list("expired", null, null, request(false, true)).getStatusCode().value());
        var bad = controller(true).list("everything", null, null, request(false, true));
        assertEquals(400, bad.getStatusCode().value());
        assertEquals("SUPPRESSION_INCLUDE_INVALID", bad.getBody().get("code"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theSourceOnlyCohortPreviewIsReadableAndAnInvalidSourceKeyIs400() {
        store.vendorsOfSource.put("check_point", 2);
        var ok = controller(false).list(null, null, "cp_messages", request(true, true));
        assertEquals(200, ok.getStatusCode().value());
        var preview = (Map<String, Object>) ok.getBody().get("cohort_preview");
        assertEquals(true, preview.get("available"));
        assertEquals("check_point", preview.get("vendor"));
        var bad = controller(true).list(null, null, "Bad Source", request(false, true));
        assertEquals(400, bad.getStatusCode().value());
        assertEquals("SUPPRESSION_COHORT_INVALID", bad.getBody().get("code"));
        assertEquals("SUPPRESSION_COHORT_INVALID", controller(true).list(null, "FW-TANGO-04", null, request(false, true)).getBody().get("code"));
    }
}
