package com.securityexpert.nexus.ui2.worker;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/**
 * One hourly cycle of the policy storage cleanup: first the checkpoints of ended jobs (PO 2026-12-28), so the generations
 * they named can be stamped, then the two policy chunk collectors (V262, PO 2026-11-23: outside the job windows).
 *
 * <p>The cycle holds back only at the start of each job slot, for the configured window but never more than
 * {@link #MAX_HELD_BACK_MINUTES}. The configured window alone cannot be the test: with
 * {@code UI2_JOB_WINDOW_MINUTES=360} it covers the whole six-hour slot, nothing is "outside", and the cleanup never ran.
 * A cycle that does not reach a collector says why in one INFO line.</p>
 */
final class PolicyChunkGcCycle implements Runnable {

    static final int MAX_HELD_BACK_MINUTES = 60;

    /** {@code ModuleRuntimeRepository.runTask} for this worker: it runs the action only when the task lease is granted. */
    @FunctionalInterface
    interface TaskAdmission {
        void runTask(String task, Runnable action);
    }

    private final JobWindowPolicy window;
    private final TaskAdmission admission;
    private final Runnable checkpoints;
    private final Runnable checkPoint;
    private final Runnable paloAlto;
    private final Consumer<String> info;

    PolicyChunkGcCycle(JobWindowPolicy window, TaskAdmission admission, Runnable checkpoints, Runnable checkPoint,
            Runnable paloAlto, Consumer<String> info) {
        this.window = Objects.requireNonNull(window, "window");
        this.admission = Objects.requireNonNull(admission, "admission");
        this.checkpoints = Objects.requireNonNull(checkpoints, "checkpoints");
        this.checkPoint = Objects.requireNonNull(checkPoint, "checkPoint");
        this.paloAlto = Objects.requireNonNull(paloAlto, "paloAlto");
        this.info = Objects.requireNonNull(info, "info");
    }

    @Override
    public void run() {
        if (heldBack(window, window.now())) {
            info.accept("[POLICY_CHUNK_GC] not run: the start of a job slot (first " + heldBackMinutes(window)
                    + " minutes) is left to device jobs");
            return;
        }
        admitted("[POLICY_CHECKPOINT_CLEANUP]", "PolicyUnitCheckpointCleanup.runOnce", checkpoints);
        admitted("[POLICY_CHUNK_GC]", "PolicyChunkGarbageCollector.runOnce", checkPoint);
        admitted("[PAN_POLICY_CHUNK_GC]", "PanPolicyChunkGarbageCollector.runOnce", paloAlto);
    }

    /** The job states that are final: terminal with no further transition, so OUTCOME_UNKNOWN is not one of them. */
    static List<String> endedJobStates() {
        return Arrays.stream(JobState.values())
                .filter(state -> state.isTerminal() && Arrays.stream(JobState.values()).noneMatch(state::canTransitionTo))
                .map(JobState::name)
                .toList();
    }

    static boolean heldBack(JobWindowPolicy window, Instant at) {
        return at.isBefore(window.slotStart(at).plusMinutes(heldBackMinutes(window)).toInstant());
    }

    private static int heldBackMinutes(JobWindowPolicy window) {
        return Math.min(window.windowMinutes(), MAX_HELD_BACK_MINUTES);
    }

    private void admitted(String tag, String task, Runnable collector) {
        var ran = new AtomicBoolean();
        admission.runTask(task, () -> {
            ran.set(true);
            collector.run();
        });
        if (!ran.get()) {
            info.accept(tag + " not run: the task lease was refused (module owner, drain or a lease still held)");
        }
    }
}
