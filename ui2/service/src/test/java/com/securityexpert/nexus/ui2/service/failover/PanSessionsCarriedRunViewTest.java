package com.securityexpert.nexus.ui2.service.failover;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository.Check;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** The run view's session line per vendor: Palo Alto carries its own check 6, the others keep "not evaluated". */
class PanSessionsCarriedRunViewTest {
    private static final Instant AT = Instant.EPOCH;

    private static Map<?, ?> view(String vendor, String prefix, List<Check> checks) {
        var service = mock(CpFailoverService.class);
        var run = new JooqCpFailoverRepository.Run("run-opaque", "CLS-ROMEO-01", null, "request-opaque", "principal-opaque", AT,
            "job-opaque", "STOPPED", "POSTCHECK", "UNKNOWN", "1", "UNKNOWN", vendor, "FAILOVER", null);
        when(service.detail("run-opaque", "principal-opaque")).thenReturn(Optional.of(new JooqCpFailoverRepository.Detail(run, checks)));
        var request = new MockHttpServletRequest();
        request.setServletPath(prefix + "/runs/run-opaque");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "principal-opaque");
        return (Map<?, ?>) new CpFailoverController(service).detail("run-opaque", request).getBody();
    }

    private static Map<?, ?> pan(List<Check> checks) { return view("palo_alto", "/api/v2/pan-failover", checks); }

    private static Check role(String phase, String member, String role) {
        return new Check(phase, member, null, 1, "PASS", "{\"role\":\"" + role + "\"}", AT);
    }
    private static Check sessions(String phase, String member, String status, String derived) {
        return new Check(phase, member, null, 6, status, derived, AT);
    }
    private static String counted(long count, String source) {
        return source == null ? "{\"count\":" + count + "}" : "{\"count\":" + count + ",\"source\":\"" + source + "\"}";
    }
    /** Pre: m1 active with {@code pre} sessions, m2 passive; post: m2 active with {@code post} sessions, m1 suspended. */
    private static List<Check> failover(String status, long pre, long post, String source) {
        List<Check> checks = new ArrayList<>(List.of(role("pre", "m1", "active"), role("pre", "m2", "passive"),
            sessions("pre", "m1", "PASS", counted(pre, source)), sessions("pre", "m2", "PASS", counted(7, source))));
        checks.addAll(List.of(role("post", "m1", "suspended"), role("post", "m2", "active"),
            sessions("post", "m1", status, counted(900, source)), sessions("post", "m2", status, counted(post, source))));
        return checks;
    }
    private static Map<?, ?> carried(Map<?, ?> view) { return (Map<?, ?>) view.get("sessionsCarried"); }

    @Test
    void passCarriesBothCountsAndTheSessionMeterSource() {
        var view = pan(failover("PASS", 1000, 900, "session meter"));
        assertEquals(Map.of("status", "PASS", "preCount", 1000L, "postCount", 900L, "source", "session meter"),
            withoutReason(carried(view)));
        assertNull(carried(view).get("reason"));
        assertFalse(view.containsKey("sessionContinuity"));
    }

    @Test
    void aBareCountIsTheShowSessionInfoRead() {
        var carried = carried(pan(failover("PASS", 50, 50, null)));
        assertEquals("session info", carried.get("source"));
        assertEquals(50L, carried.get("preCount"));
        assertEquals(50L, carried.get("postCount"));
    }

    @Test
    void failIsTheStoredResultWithItsCountsPostBelowEightyPercent() {
        var carried = carried(pan(failover("FAIL", 1000, 100, "session meter")));
        assertEquals("FAIL", carried.get("status"));
        assertEquals(1000L, carried.get("preCount"));
        assertEquals(100L, carried.get("postCount"));
    }

    @Test
    void unknownKeepsItsClosedReasonAndNeverACount() {
        for (String reason : List.of("not_collected", "mixed_sources", "field not found", "unrecognised field value")) {
            var checks = new ArrayList<>(List.of(role("pre", "m1", "active"), role("pre", "m2", "passive"),
                sessions("pre", "m1", "UNKNOWN", "{\"reason\":\"" + reason + "\"}"),
                sessions("pre", "m2", "UNKNOWN", "{\"reason\":\"" + reason + "\"}")));
            var carried = carried(pan(checks));
            assertEquals(Map.of("status", "UNKNOWN", "reason", reason), keep(carried, "status", "reason"), reason);
            assertNull(carried.get("preCount"));
            assertNull(carried.get("postCount"));
            assertNull(carried.get("source"));
        }
    }

    @Test
    void anUnlistedStoredReasonIsNotInventedIntoAWord() {
        var checks = List.of(role("pre", "m1", "active"), sessions("pre", "m1", "UNKNOWN", "{\"reason\":\"something else\"}"));
        var carried = carried(pan(checks));
        assertEquals("UNKNOWN", carried.get("status"));
        assertNull(carried.get("reason"));
    }

    @Test
    void aPassWhoseEvidenceCannotBeReadBackIsUnknownWithNullCounts() {
        var missing = failover("PASS", 1000, 900, "session meter");
        missing.set(7, sessions("post", "m2", "PASS", "{}"));
        var carried = carried(pan(missing));
        assertEquals("UNKNOWN", carried.get("status"));
        assertEquals("evidence_unreadable", carried.get("reason"));
        assertNull(carried.get("preCount"));
        assertNull(carried.get("postCount"));

        var notANumber = failover("PASS", 1000, 900, "session meter");
        notANumber.set(2, sessions("pre", "m1", "PASS", "{\"count\":\"1000\",\"source\":\"session meter\"}"));
        assertEquals("UNKNOWN", carried(pan(notANumber)).get("status"));

        var noRoles = failover("PASS", 1000, 900, "session meter");
        noRoles.remove(0);
        assertEquals("UNKNOWN", carried(pan(noRoles)).get("status"));
    }

    @Test
    void countsFromDifferentReadsAreNeverCompared() {
        var checks = failover("PASS", 1000, 900, "session meter");
        checks.set(6, sessions("post", "m1", "PASS", counted(900, null)));
        checks.set(7, sessions("post", "m2", "PASS", counted(900, null)));
        var carried = carried(pan(checks));
        assertEquals("UNKNOWN", carried.get("status"));
        assertEquals("mixed_sources", carried.get("reason"));
        assertNull(carried.get("preCount"));
        assertNull(carried.get("postCount"));
    }

    @Test
    void notRunWhenNothingWasComparedYet() {
        var none = carried(pan(List.of()));
        assertEquals("NOT_RUN", none.get("status"));
        assertNull(none.get("preCount"));
        var preOnly = carried(pan(failover("PASS", 10, 10, null).subList(0, 4)));
        assertEquals("NOT_RUN", preOnly.get("status"));
        assertNull(preOnly.get("postCount"));
    }

    @Test
    void checkPointAndFortigateKeepNotEvaluatedAndCarryNoSessionsCarried() {
        var checks = failover("PASS", 1000, 900, "session meter");
        for (var vendor : List.of(List.of("check_point", "/api/v2/cp-failover"), List.of("fortinet", "/api/v2/fgt-failover"),
                List.of("cisco_asa", "/api/v2/asa-failover"))) {
            var view = view(vendor.get(0), vendor.get(1), checks);
            assertEquals("NOT_EVALUATED", view.get("sessionContinuity"), vendor.get(0));
            assertFalse(view.containsKey("sessionsCarried"), vendor.get(0));
        }
    }

    private static Map<?, ?> withoutReason(Map<?, ?> carried) { return keep(carried, "status", "preCount", "postCount", "source"); }
    private static Map<?, ?> keep(Map<?, ?> from, String... keys) {
        var out = new java.util.LinkedHashMap<Object, Object>();
        for (String k : keys) out.put(k, from.get(k));
        return out;
    }
}
