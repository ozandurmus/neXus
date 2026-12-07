package com.securityexpert.nexus.ui2.service.logdetect;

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
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.Candidate;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The review sample routes' own checks, behind the gate chain's: the role of the signed-in actor decides draw (security_admin) and
 * label (operation_admin and above), aiview never writes whatever role it holds, a label is the caller's own, and the other
 * labeller's label stays hidden until the caller has labelled that item. Refusals carry a closed code only.
 */
class LogReviewSampleControllerTest {
    private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");
    private final InMemoryLogReviewSampleRepository samples = new InMemoryLogReviewSampleRepository();
    private final ReviewSampleService service = new ReviewSampleService(samples, new InMemoryLogDetectionRepository(),
            Clock.fixed(NOW, ZoneOffset.UTC), () -> 1L);

    private LogReviewSampleController controller(String role) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        return new LogReviewSampleController(service, new ActionRegistry(), rbac);
    }

    private static MockHttpServletRequest request(String actor, boolean aiview) {
        var request = new MockHttpServletRequest("GET", "/api/v2/log-findings/review-samples");
        if (actor != null) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, actor);
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private static Map<String, Object> period() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("period_from", "2026-11-08");
        m.put("period_to", "2026-12-05");
        m.put("seed", 3);
        return m;
    }

    private static Map<String, Object> label(String findingId, String word) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("finding_id", findingId);
        m.put("label", word);
        return m;
    }

    private String drawnSample() {
        for (int i = 1; i <= 60; i++) samples.pool.add(new Candidate(String.format("%032x", i), "A", i % 7 == 0 ? "CRITICAL" : "INFO", i));
        var response = controller(RoleToken.SECURITY_ADMIN).draw(period(), request("actor-po", false));
        assertEquals(200, response.getStatusCode().value());
        @SuppressWarnings("unchecked")
        var sample = (Map<String, Object>) response.getBody().get("sample");
        return (String) sample.get("sample_id");
    }

    @Test
    void onlyASecurityAdminDrawsAndTheAiviewPersonaNeverDoesEvenWithTheRoleHeld() {
        samples.pool.add(new Candidate(String.format("%032x", 1), "A", "INFO", 5));
        for (String role : new String[] {RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER}) {
            var denied = controller(role).draw(period(), request("actor-x", false));
            assertEquals(403, denied.getStatusCode().value(), role);
            assertEquals("REVIEW_SAMPLE_NOT_PERMITTED", denied.getBody().get("code"));
        }
        assertEquals(403, controller(RoleToken.SECURITY_ADMIN).draw(period(), request("actor-x", true)).getStatusCode().value());
        assertEquals(403, controller(RoleToken.SECURITY_ADMIN).draw(period(), request(null, false)).getStatusCode().value());
        assertTrue(samples.samples.isEmpty());
        assertEquals(200, controller(RoleToken.SECURITY_ADMIN).draw(period(), request("actor-x", false)).getStatusCode().value());
        assertEquals(1, samples.samples.size());
    }

    @Test
    void anOperationAdminLabelsButViewerAndAiviewCannotAndNothingIsStoredByARefusal() {
        String sample = drawnSample();
        String finding = samples.items(sample).get(0).findingId();
        assertEquals(200, controller(RoleToken.OPERATION_ADMIN).label(sample, label(finding, "NOISE"), request("actor-agent", false))
                .getStatusCode().value());
        var viewer = controller(RoleToken.VIEWER).label(sample, label(finding, "NOISE"), request("actor-v", false));
        assertEquals(403, viewer.getStatusCode().value());
        assertEquals("REVIEW_LABEL_NOT_PERMITTED", viewer.getBody().get("code"));
        assertEquals(403, controller(RoleToken.SECURITY_ADMIN).label(sample, label(finding, "NOISE"), request("actor-po", true))
                .getStatusCode().value());
        assertEquals(1, samples.labels(sample).size());
    }

    @Test
    void aiviewReadsTheListTheItemsAndTheResultAndIsToldItMayNotWrite() {
        String sample = drawnSample();
        var aiview = request("actor-aiview", true);
        var list = controller(RoleToken.REPLAY_VIEWER).list(aiview);
        assertEquals(200, list.getStatusCode().value());
        assertEquals(false, list.getBody().get("may_draw"));
        assertEquals(false, list.getBody().get("may_label"));
        var one = controller(RoleToken.REPLAY_VIEWER).one(sample, aiview);
        assertEquals(200, one.getStatusCode().value());
        assertEquals(false, one.getBody().get("may_label"));
        assertEquals(200, controller(RoleToken.REPLAY_VIEWER).result(sample, aiview).getStatusCode().value());
        // a security admin is offered both
        var admin = controller(RoleToken.SECURITY_ADMIN).list(request("actor-po", false));
        assertEquals(true, admin.getBody().get("may_draw"));
        assertEquals(true, admin.getBody().get("may_label"));
        assertEquals(true, controller(RoleToken.OPERATION_ADMIN).list(request("actor-agent", false)).getBody().get("may_label"));
        assertEquals(false, controller(RoleToken.OPERATION_ADMIN).list(request("actor-agent", false)).getBody().get("may_draw"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theOtherLabellersLabelIsHiddenUntilTheCallerHasLabelledThatItemAndOneActorNeverChangesAnothersLabel() {
        String sample = drawnSample();
        String finding = samples.items(sample).get(0).findingId();
        controller(RoleToken.OPERATION_ADMIN).label(sample, label(finding, "NOISE"), request("actor-agent", false));

        var before = (List<Map<String, Object>>) controller(RoleToken.SECURITY_ADMIN).one(sample, request("actor-po", false)).getBody().get("items");
        var item = before.stream().filter(i -> i.get("finding_id").equals(finding)).findFirst().orElseThrow();
        assertNull(item.get("other_label"));
        assertNull(item.get("my_label"));
        assertEquals(1, item.get("labelled_by_count"));

        controller(RoleToken.SECURITY_ADMIN).label(sample, label(finding, "ACTIONABLE"), request("actor-po", false));
        var after = (List<Map<String, Object>>) controller(RoleToken.SECURITY_ADMIN).one(sample, request("actor-po", false)).getBody().get("items");
        var seen = after.stream().filter(i -> i.get("finding_id").equals(finding)).findFirst().orElseThrow();
        assertEquals("NOISE", seen.get("other_label"));
        assertEquals("ACTIONABLE", seen.get("my_label"));
        // the agent's own label is still its own, and a third actor cannot label this sample at all
        assertEquals("NOISE", samples.labels(sample).stream().filter(l -> l.labeller().equals("actor-agent")).findFirst().orElseThrow().label());
        var third = controller(RoleToken.SECURITY_ADMIN).label(sample, label(finding, "NOISE"), request("actor-third", false));
        assertEquals(409, third.getStatusCode().value());
        assertEquals("REVIEW_SAMPLE_LABELLERS_FULL", third.getBody().get("code"));
    }

    @Test
    void aBodyWithExtraTextIsRejectedAndEchoesNothingOfIt() {
        String sample = drawnSample();
        String finding = samples.items(sample).get(0).findingId();
        Map<String, Object> body = label(finding, "NOISE");
        body.put("note", "the raw line said FW-REAL-HOST rebooted");
        var response = controller(RoleToken.OPERATION_ADMIN).label(sample, body, request("actor-agent", false));
        assertEquals(400, response.getStatusCode().value());
        assertEquals("REVIEW_LABEL_BODY_INVALID", response.getBody().get("code"));
        assertFalse(response.getBody().toString().contains("FW-REAL-HOST"));
        assertTrue(samples.labels(sample).isEmpty());
        var drawExtra = period();
        drawExtra.put("note", "free text");
        assertEquals(400, controller(RoleToken.SECURITY_ADMIN).draw(drawExtra, request("actor-po", false)).getStatusCode().value());
    }
}
