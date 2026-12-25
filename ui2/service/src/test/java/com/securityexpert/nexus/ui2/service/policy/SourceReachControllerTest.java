package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The source reach endpoint: its refusals, one computation per user, the time limit and the masked projection. */
class SourceReachControllerTest {

    private static final String SOURCE = "192.0.2.177";
    private final AtomicLong clock = new AtomicLong();
    /** Run when the catalog is read, inside a computation. */
    private Runnable during = () -> { };

    private final SourceReachReportBuilder.Source estate = new SourceReachReportBuilder.Source() {
        @Override
        public List<PolicySnapshot.Metadata> catalog() {
            during.run();
            return List.of();
        }

        @Override
        public Optional<PolicySnapshot> find(String policyId) {
            return Optional.empty();
        }

        @Override
        public List<InventoryRun> latestInventory(List<String> deviceIds) {
            return List.of();
        }

        @Override
        public SourceReachReportBuilder.Masking masking() {
            return SourceReachReportBuilder.Masking.of(new TopologyNamePseudonymizer(new byte[32]),
                    new SubnetPreservingIpMasker(new byte[32]));
        }
    };

    private final SourceReachController controller = new SourceReachController(() -> estate, List::of, new PolicyBulkhead(),
            Duration.ofSeconds(30), clock::get);

    private static MockHttpServletRequest request(String user, boolean masked) {
        var request = new MockHttpServletRequest("POST", SourceReachController.PATH);
        if (user != null) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, user);
        if (masked) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private static String error(ResponseEntity<?> response) {
        return String.valueOf(((Map<?, ?>) response.getBody()).get("error"));
    }

    private ResponseEntity<?> ask(Map<String, Object> body) {
        return controller.reach(body, request("synthetic-actor", false));
    }

    @Test
    void theAnswerIsNotCachedAndSaysWhichProjectionItIs() {
        ResponseEntity<?> raw = ask(Map.of("sources", SOURCE));
        assertEquals(200, raw.getStatusCode().value());
        assertEquals("no-store", raw.getHeaders().getCacheControl());
        assertFalse(((SourceReachResponse) raw.getBody()).masked());
        assertEquals(SOURCE, ((Map<?, ?>) ((List<?>) ((SourceReachResponse) raw.getBody()).body().get("unresolved")).get(0))
                .get("source"));

        var masked = (SourceReachResponse) controller.reach(Map.of("sources", SOURCE), request("synthetic-actor", true))
                .getBody();
        assertTrue(masked.masked());
        assertFalse(masked.body().toString().contains(SOURCE));
    }

    @Test
    void badInputAndAnUnknownEntryPolicyAreRefused() {
        assertEquals("SOURCE_ADDRESSES_REQUIRED", error(ask(Map.of("sources", "  "))));
        assertEquals("INVALID_SOURCE_ADDRESSES", error(ask(Map.of("sources", "1".repeat(5000)))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "other", "x"))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", 7))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "allFirewalls", "true"))));
        assertEquals(200, ask(Map.of("sources", SOURCE, "allFirewalls", true)).getStatusCode().value());
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "allFirewalls", true, "resume", "v1"))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "allFirewalls", true, "answeredPolicies", "id",
                "resume", "v1"))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "allFirewalls", true, "answeredPolicies",
                List.of(7), "resume", "v1"))));
        assertEquals("BAD_REQUEST", error(ask(Map.of("sources", SOURCE, "allFirewalls", true, "answeredPolicies",
                List.of("id"), "resume", "not one"))));
        ResponseEntity<?> unknown = ask(Map.of("sources", SOURCE, "policyId", "no-such-id"));
        assertEquals(404, unknown.getStatusCode().value());
        assertEquals("POLICY_NOT_FOUND", error(unknown));
        assertEquals(401, controller.reach(Map.of("sources", SOURCE), request(null, false)).getStatusCode().value());
    }

    @Test
    void oneComputationAtATimePerUser() {
        ResponseEntity<?>[] inner = new ResponseEntity<?>[2];
        during = () -> {
            during = () -> { };
            inner[0] = ask(Map.of("sources", SOURCE));
            inner[1] = controller.reach(Map.of("sources", SOURCE), request("another-actor", false));
        };

        assertEquals(200, ask(Map.of("sources", SOURCE)).getStatusCode().value());

        assertEquals(429, inner[0].getStatusCode().value());
        assertEquals("SOURCE_REACH_RUNNING", error(inner[0]));
        assertEquals(200, inner[1].getStatusCode().value());
        assertEquals(200, ask(Map.of("sources", SOURCE)).getStatusCode().value(), "the place is free again");
    }

    @Test
    void pastTheTimeLimitTheRefusalNamesTheReportAndNoPartAnswerIsGiven() {
        during = () -> clock.addAndGet(Duration.ofSeconds(31).toNanos());

        ResponseEntity<?> late = ask(Map.of("sources", SOURCE));

        assertEquals(503, late.getStatusCode().value());
        assertEquals("SOURCE_REACH_TIME_LIMIT", error(late));
        assertTrue(String.valueOf(((Map<?, ?>) late.getBody()).get("message")).contains("SRC-01"));
    }

    @Test
    void storedEvidenceThatCannotBeReadIsUnavailableNotEmpty() {
        during = () -> {
            throw new IllegalStateException("synthetic");
        };
        assertEquals("SOURCE_REACH_UNAVAILABLE", error(ask(Map.of("sources", SOURCE))));
    }
}
