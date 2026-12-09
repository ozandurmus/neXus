package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * In-memory record of the submit decisions of the last 24 hours ({@code EventTriggerSubmitDecisionService}), kept only to
 * count events per closed outcome for the status panel. It holds the outcome word and the decision time and nothing else:
 * no event, target or source identity. It restarts with the pod ({@link #countedSince()}); there is no durable table for
 * decisions yet, so a count is "since the pod started", never a stored 24-hour total.
 */
public final class EventTriggerDecisionLog {

    public static final Duration WINDOW = Duration.ofHours(24);

    private record Entry(Instant at, EventTriggerSubmitDecisionService.Outcome outcome) { }

    private final Instant countedSince;
    private final Deque<Entry> entries = new ArrayDeque<>();

    public EventTriggerDecisionLog(Instant countedSince) {
        this.countedSince = Objects.requireNonNull(countedSince, "countedSince");
    }

    public Instant countedSince() {
        return countedSince;
    }

    public synchronized void record(EventTriggerSubmitDecisionService.Outcome outcome, Instant at) {
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(at, "at");
        entries.addLast(new Entry(at, outcome));
        prune(at);
    }

    /** Events per outcome in the 24 hours up to {@code now}; every outcome is present, a count of 0 is a measured 0. */
    public synchronized Map<String, Long> countsLast24h(Instant now) {
        Objects.requireNonNull(now, "now");
        prune(now);
        Instant from = now.minus(WINDOW);
        EnumMap<EventTriggerSubmitDecisionService.Outcome, Long> counts =
                new EnumMap<>(EventTriggerSubmitDecisionService.Outcome.class);
        for (var outcome : EventTriggerSubmitDecisionService.Outcome.values()) counts.put(outcome, 0L);
        for (Entry entry : entries) {
            if (!entry.at().isBefore(from) && !entry.at().isAfter(now)) counts.merge(entry.outcome(), 1L, Long::sum);
        }
        Map<String, Long> out = new LinkedHashMap<>();
        counts.forEach((outcome, n) -> out.put(outcome.name(), n));
        return out;
    }

    private void prune(Instant now) {
        Instant from = now.minus(WINDOW);
        while (!entries.isEmpty() && entries.peekFirst().at().isBefore(from)) entries.pollFirst();
    }
}
