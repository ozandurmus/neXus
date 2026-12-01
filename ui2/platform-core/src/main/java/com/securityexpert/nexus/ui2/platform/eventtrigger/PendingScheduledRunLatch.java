package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Pure immutable durable-latch model guaranteeing non-starvation of {@code 00/06/12/18} scheduled
 * policy collections and the {@code 00:00} daily {@code FULL} run (PO decision 2026-11-26, Q3/Q6; design §6.4).
 *
 * <p>When {@code PolicyCollectionJobExecutor.afterDiscovery()} encounters a busy {@code sourceId},
 * it records {@code (sourceId, runId, mode)} in this latch. {@link CollectionMode#FULL} is sticky
 * over {@link CollectionMode#CHANGED_ONLY}. When {@code sourceId} becomes idle, any pending scheduled
 * run in this latch ALWAYS dispatches ahead of any {@code DEFERRED_SOURCE_BUSY} event-triggered scopes.
 */
public final class PendingScheduledRunLatch {

    public enum CollectionMode {
        CHANGED_ONLY,
        FULL;

        /**
         * Sticky mode merge: {@link #FULL} is never downgraded to {@link #CHANGED_ONLY}.
         */
        public CollectionMode merge(CollectionMode incoming) {
            Objects.requireNonNull(incoming, "incoming");
            return (this == FULL || incoming == FULL) ? FULL : CHANGED_ONLY;
        }
    }

    public record PendingRun(String sourceId, String runId, CollectionMode mode) {
        public PendingRun {
            if (sourceId == null || sourceId.isBlank()) {
                throw new IllegalArgumentException("sourceId must not be blank");
            }
            if (runId == null || runId.isBlank()) {
                throw new IllegalArgumentException("runId must not be blank");
            }
            Objects.requireNonNull(mode, "mode");
        }
    }

    public enum NextDispatchKind {
        SCHEDULED_RUN,
        DEFERRED_EVENT_SCOPE,
        NONE
    }

    public record NextDispatch(
            NextDispatchKind kind,
            PendingRun scheduledRun,
            String deferredEventScopeRef) {

        public static NextDispatch ofScheduledRun(PendingRun run) {
            Objects.requireNonNull(run, "run");
            return new NextDispatch(NextDispatchKind.SCHEDULED_RUN, run, null);
        }

        public static NextDispatch ofDeferredEventScope(String scopeRef) {
            if (scopeRef == null || scopeRef.isBlank()) {
                throw new IllegalArgumentException("scopeRef must not be blank");
            }
            return new NextDispatch(NextDispatchKind.DEFERRED_EVENT_SCOPE, null, scopeRef);
        }

        public static NextDispatch none() {
            return new NextDispatch(NextDispatchKind.NONE, null, null);
        }
    }

    private static final PendingScheduledRunLatch EMPTY = new PendingScheduledRunLatch(Map.of());

    private final Map<String, PendingRun> pendingBySource;

    private PendingScheduledRunLatch(Map<String, PendingRun> pendingBySource) {
        this.pendingBySource = pendingBySource;
    }

    public static PendingScheduledRunLatch empty() {
        return EMPTY;
    }

    /**
     * Records a pending scheduled run for {@code sourceId} when {@code afterDiscovery()} encounters
     * an active job on that source. If a pending run already exists for {@code sourceId}, applies
     * sticky mode promotion ({@code FULL} sticky over {@code CHANGED_ONLY}).
     */
    public PendingScheduledRunLatch recordPending(String sourceId, String runId, CollectionMode mode) {
        PendingRun incoming = new PendingRun(sourceId, runId, mode);
        Map<String, PendingRun> copy = new LinkedHashMap<>(pendingBySource);
        PendingRun existing = copy.get(sourceId);
        if (existing != null) {
            CollectionMode effectiveMode = existing.mode().merge(incoming.mode());
            copy.put(sourceId, new PendingRun(sourceId, runId, effectiveMode));
        } else {
            copy.put(sourceId, incoming);
        }
        return new PendingScheduledRunLatch(Collections.unmodifiableMap(copy));
    }

    public Optional<PendingRun> pendingFor(String sourceId) {
        Objects.requireNonNull(sourceId, "sourceId");
        return Optional.ofNullable(pendingBySource.get(sourceId));
    }

    public boolean hasPending(String sourceId) {
        Objects.requireNonNull(sourceId, "sourceId");
        return pendingBySource.containsKey(sourceId);
    }

    /**
     * Clears the latched scheduled run for {@code sourceId} once it has been enqueued.
     */
    public PendingScheduledRunLatch clear(String sourceId) {
        Objects.requireNonNull(sourceId, "sourceId");
        if (!pendingBySource.containsKey(sourceId)) {
            return this;
        }
        Map<String, PendingRun> copy = new LinkedHashMap<>(pendingBySource);
        copy.remove(sourceId);
        return copy.isEmpty() ? EMPTY : new PendingScheduledRunLatch(Collections.unmodifiableMap(copy));
    }

    /**
     * Strict dispatch-priority selector when {@code sourceId} becomes idle:
     * a latched scheduled run ALWAYS dispatches ahead of any {@code DEFERRED_SOURCE_BUSY} event scopes.
     */
    public NextDispatch selectNextWhenIdle(String sourceId, List<String> deferredSourceBusyScopeRefs) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(deferredSourceBusyScopeRefs, "deferredSourceBusyScopeRefs");

        PendingRun scheduled = pendingBySource.get(sourceId);
        if (scheduled != null) {
            return NextDispatch.ofScheduledRun(scheduled);
        }
        for (String scopeRef : deferredSourceBusyScopeRefs) {
            if (scopeRef != null && !scopeRef.isBlank()) {
                return NextDispatch.ofDeferredEventScope(scopeRef);
            }
        }
        return NextDispatch.none();
    }

    public Map<String, PendingRun> allPending() {
        return pendingBySource;
    }
}
