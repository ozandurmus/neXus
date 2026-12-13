package com.securityexpert.nexus.ui2.service.failover;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** The run view, the list rows and the history carry the stored release and end stamps and the duration between them. */
class CpFailoverRunTimesTest {
    private static final Instant RELEASED = Instant.parse("2026-12-01T10:00:00Z");

    private static MockHttpServletRequest actor() {
        var request = new MockHttpServletRequest();
        request.setServletPath("/api/v2/cp-failover/runs");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "principal-opaque");
        return request;
    }

    private static JooqCpFailoverRepository.Run run(String id, String state, String step, Instant startedAt, Instant finishedAt) {
        return new JooqCpFailoverRepository.Run(id, "CLS-ROMEO-01", null, "request-opaque", "principal-opaque",
            RELEASED.minusSeconds(60), "job-opaque", state, step, "DONE".equals(state) ? "OK" : null, null, null,
            "check_point", "FAILOVER", null, startedAt, finishedAt);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listed(JooqCpFailoverRepository.Run... runs) {
        var service = mock(CpFailoverService.class);
        when(service.runs(any(), any(), any(), any())).thenReturn(List.of(runs));
        return (List<Map<String, Object>>) new CpFailoverController(service).runs("cluster-opaque", "unit-opaque", actor()).getBody();
    }

    @Test
    void aDoneRunAnswersBothStampsAndTheDifference() {
        var row = listed(run("run-done", "DONE", "DONE", RELEASED, RELEASED.plusSeconds(95))).get(0);
        assertEquals(RELEASED, row.get("startedAt"));
        assertEquals(RELEASED.plusSeconds(95), row.get("finishedAt"));
        assertEquals(95L, row.get("durationSeconds"));
    }

    @Test
    void aStoppedRunAnswersItsStampsToo() {
        var row = listed(run("run-stopped", "STOPPED", "POSTCHECK", RELEASED, RELEASED.plusSeconds(7))).get(0);
        assertEquals(RELEASED.plusSeconds(7), row.get("finishedAt"));
        assertEquals(7L, row.get("durationSeconds"));
    }

    @Test
    void aPlannedOrQueuedRunHasNoEndAndNoDuration() {
        var rows = listed(run("run-planned", "PLANNED", "PLANNED", null, null), run("run-queued", "RUNNING", "QUEUED", RELEASED, null));
        assertNull(rows.get(0).get("startedAt"));
        assertNull(rows.get(0).get("durationSeconds"));
        assertEquals(RELEASED, rows.get(1).get("startedAt"));
        assertNull(rows.get(1).get("finishedAt"));
        assertNull(rows.get(1).get("durationSeconds"));
        assertTrue(rows.get(1).containsKey("durationSeconds"), "the key is always answered");
    }

    @Test
    void aRunEndedBeforeItsReleaseHasNoDuration() {
        var row = listed(run("run-odd", "DONE", "DONE", RELEASED, RELEASED.minusSeconds(5))).get(0);
        assertEquals(RELEASED.minusSeconds(5), row.get("finishedAt"));
        assertNull(row.get("durationSeconds"), "never negative");
    }

    @Test
    void aRunStoppedBeforeItsReleaseHasAnEndButNoStartAndNoDuration() {
        var row = listed(run("run-expired", "STOPPED", "PLANNED", null, RELEASED)).get(0);
        assertNull(row.get("startedAt"));
        assertEquals(RELEASED, row.get("finishedAt"));
        assertNull(row.get("durationSeconds"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDetailCarriesTheSameThreeKeys() {
        var service = mock(CpFailoverService.class);
        var done = run("run-done", "DONE", "DONE", RELEASED, RELEASED.plusSeconds(60));
        when(service.detail("run-done", "principal-opaque")).thenReturn(java.util.Optional.of(new JooqCpFailoverRepository.Detail(done, List.of())));
        var view = (Map<String, Object>) new CpFailoverController(service).detail("run-done", actor()).getBody();
        assertEquals(RELEASED, view.get("startedAt"));
        assertEquals(RELEASED.plusSeconds(60), view.get("finishedAt"));
        assertEquals(60L, view.get("durationSeconds"));
    }

    @Test
    void theDurationIsComputedFromTheTwoStampsOnly() {
        assertEquals(0L, CpFailoverController.durationSeconds(RELEASED, RELEASED));
        assertNull(CpFailoverController.durationSeconds(null, RELEASED));
        assertNull(CpFailoverController.durationSeconds(RELEASED, null));
    }
}
