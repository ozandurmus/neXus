package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.eventtrigger.PendingScheduledRunLatch.CollectionMode;
import com.securityexpert.nexus.ui2.platform.eventtrigger.PendingScheduledRunLatch.NextDispatch;
import com.securityexpert.nexus.ui2.platform.eventtrigger.PendingScheduledRunLatch.NextDispatchKind;
import com.securityexpert.nexus.ui2.platform.eventtrigger.PendingScheduledRunLatch.PendingRun;
import java.util.List;
import org.junit.jupiter.api.Test;

class PendingScheduledRunLatchTest {

    @Test
    void fullModeIsStickyOverChangedOnlyInBothMergeDirections() {
        PendingScheduledRunLatch latch = PendingScheduledRunLatch.empty()
                .recordPending("src-1", "run-0000", CollectionMode.FULL);
        assertEquals(CollectionMode.FULL, latch.pendingFor("src-1").orElseThrow().mode());

        // Merging CHANGED_ONLY onto FULL MUST keep FULL.
        PendingScheduledRunLatch afterChangedOnly = latch
                .recordPending("src-1", "run-0600", CollectionMode.CHANGED_ONLY);
        PendingRun keptFull = afterChangedOnly.pendingFor("src-1").orElseThrow();
        assertEquals(CollectionMode.FULL, keptFull.mode());
        assertEquals("run-0600", keptFull.runId());

        // Merging FULL onto CHANGED_ONLY MUST promote to FULL.
        PendingScheduledRunLatch promoted = PendingScheduledRunLatch.empty()
                .recordPending("src-2", "run-1800", CollectionMode.CHANGED_ONLY)
                .recordPending("src-2", "run-0000", CollectionMode.FULL);
        assertEquals(CollectionMode.FULL, promoted.pendingFor("src-2").orElseThrow().mode());

        // CHANGED_ONLY + CHANGED_ONLY remains CHANGED_ONLY.
        PendingScheduledRunLatch staysChangedOnly = PendingScheduledRunLatch.empty()
                .recordPending("src-3", "run-0600", CollectionMode.CHANGED_ONLY)
                .recordPending("src-3", "run-1200", CollectionMode.CHANGED_ONLY);
        assertEquals(CollectionMode.CHANGED_ONLY, staysChangedOnly.pendingFor("src-3").orElseThrow().mode());
    }

    @Test
    void pendingScheduledRunAlwaysDispatchesAheadOfDeferredEventScopes() {
        PendingScheduledRunLatch latch = PendingScheduledRunLatch.empty()
                .recordPending("src-mds-1", "run-0000", CollectionMode.FULL);

        NextDispatch next = latch.selectNextWhenIdle("src-mds-1", List.of("DOM-ALPHA-01", "DOM-BRAVO-02"));
        assertEquals(NextDispatchKind.SCHEDULED_RUN, next.kind());
        assertEquals("run-0000", next.scheduledRun().runId());
        assertEquals(CollectionMode.FULL, next.scheduledRun().mode());
        assertNull(next.deferredEventScopeRef());

        // Another source with no latched scheduled run dispatches its deferred event scope normally.
        NextDispatch otherSource = latch.selectNextWhenIdle("src-mds-2", List.of("DOM-CHARLIE-03"));
        assertEquals(NextDispatchKind.DEFERRED_EVENT_SCOPE, otherSource.kind());
        assertEquals("DOM-CHARLIE-03", otherSource.deferredEventScopeRef());

        // Once the latched scheduled run is cleared, deferred event scopes on src-mds-1 become eligible.
        PendingScheduledRunLatch cleared = latch.clear("src-mds-1");
        assertFalse(cleared.hasPending("src-mds-1"));
        NextDispatch afterClear = cleared.selectNextWhenIdle("src-mds-1", List.of("DOM-ALPHA-01"));
        assertEquals(NextDispatchKind.DEFERRED_EVENT_SCOPE, afterClear.kind());
        assertEquals("DOM-ALPHA-01", afterClear.deferredEventScopeRef());

        // When neither scheduled latch nor deferred scopes exist, NONE is returned.
        assertEquals(NextDispatchKind.NONE, cleared.selectNextWhenIdle("src-mds-1", List.of()).kind());
        assertTrue(cleared.allPending().isEmpty());
    }
}
