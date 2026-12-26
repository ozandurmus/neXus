package com.securityexpert.nexus.ui2.worker.transcript;

import java.util.function.Consumer;

/** The live recorder of the job running on this thread; every call is a no-op without one. */
public final class JobLiveScope implements AutoCloseable {
    private static final ThreadLocal<JobLiveRecorder> ACTIVE = new ThreadLocal<>();
    private final JobLiveRecorder previous;

    private JobLiveScope(JobLiveRecorder recorder) {
        previous = ACTIVE.get();
        ACTIVE.set(recorder);
    }

    public static JobLiveScope open(JobLiveRecorder recorder) { return new JobLiveScope(recorder); }
    public static JobLiveRecorder current() { return ACTIVE.get(); }

    public static void record(Consumer<JobLiveRecorder> line) {
        JobLiveRecorder recorder = ACTIVE.get();
        if (recorder != null) line.accept(recorder);
    }

    @Override public void close() {
        if (previous == null) ACTIVE.remove();
        else ACTIVE.set(previous);
    }
}
