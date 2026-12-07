package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Makes the live direct syslog receiver of this pod follow the stored setting and sources: once at start, then every
 * {@value #PERIOD_SECONDS} seconds, so every service pod converges on the stored value (a write applies at once in the pod that
 * served it). It runs on its own daemon thread, independent of the scheduling switch of the other jobs, because the receiver is
 * a per-pod listener. A failed pass leaves the receiver as it was and is tried again at the next tick; it never throws.
 */
public final class EventIntakeReceiverSync implements AutoCloseable {

    public static final long PERIOD_SECONDS = 30L;

    private final EventIntakeReceiverService service;
    private final EventIntakeReceiverLimitsService limits;
    private ScheduledExecutorService executor;

    public EventIntakeReceiverSync(EventIntakeReceiverService service) {
        this(service, null);
    }

    /** {@code limits} (may be null) makes the rate caps follow the stored value in the same pass, before the listener is bound. */
    public EventIntakeReceiverSync(EventIntakeReceiverService service, EventIntakeReceiverLimitsService limits) {
        this.service = Objects.requireNonNull(service, "service");
        this.limits = limits;
    }

    /** Starts the first pass at once and the periodic passes after it; a second call does nothing. */
    public synchronized void start() {
        if (executor != null) {
            return;
        }
        executor = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "event-intake-receiver-sync");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(this::tick, 0L, PERIOD_SECONDS, TimeUnit.SECONDS);
    }

    void tick() {
        if (limits != null) {
            try {
                limits.sync();
            } catch (RuntimeException ignored) {
                // sync() reports its own failure and never stops the listener sync below.
            }
        }
        try {
            service.sync();
        } catch (RuntimeException ignored) {
            // sync() reports its own failure; a scheduled task that throws would stop the schedule.
        }
    }

    @Override
    public synchronized void close() {
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }
}
