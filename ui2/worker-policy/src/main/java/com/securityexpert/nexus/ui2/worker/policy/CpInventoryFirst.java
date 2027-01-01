package com.securityexpert.nexus.ui2.worker.policy;

import java.time.Duration;
import java.util.*;

/**
 * State of one run's object reads that happen before a domain's policies are mapped (PO 2026-12-31), shared by the serial
 * and the parallel read. Each domain/type is asked once per run. A read that failed keeps the stored list in place until
 * the policies are mapped; its failure record is written by {@link #finish}. Not thread safe: the coordinator owns it.
 */
final class CpInventoryFirst {
    private final Set<String> claimed = new HashSet<>();
    private final List<Runnable> records = new ArrayList<>();
    private final long budgetNanos;
    private long spentNanos;

    /** The reads ahead of the policies get half of the run's time between them; what is left is read after the policies. */
    CpInventoryFirst(Duration runTime) { budgetNanos = runTime.toNanos() / 2; }

    boolean open() { return spentNanos < budgetNanos; }
    void spent(long nanos) { spentNanos += nanos; }

    /** True once for a domain/type: the caller is then the one to look at it in this run. */
    boolean claim(String container, String type) { return claimed.add(container + "/" + type); }
    void release(String container, String type) { claimed.remove(container + "/" + type); }
    boolean claimed(String container, String type) { return claimed.contains(container + "/" + type); }

    /** A failure record that replaces the stored list, so it waits until no policy is left to map from that list. */
    void record(Runnable write) { records.add(write); }

    /** After the last policy: the held failure records. */
    void finish() {
        records.forEach(Runnable::run);
        records.clear();
    }
}
