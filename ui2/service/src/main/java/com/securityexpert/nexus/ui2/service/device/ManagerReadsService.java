package com.securityexpert.nexus.ui2.service.device;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository;
import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository.Manager;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobCancellationRepository;

/**
 * V458: one switch that stops every read of a manager, and starts it again. Enforcement is the database guard on
 * {@code jobs}; this service only sets the state, cancels the open jobs when asked to, and reports who paused what, when
 * and why. No other switch is read or written, so a resume restores exactly what was there.
 */
public final class ManagerReadsService {

    static final int MIN_REASON = 5;
    static final int MAX_REASON = 500;
    /** After this long a pause is reminded of on every screen that shows it. */
    static final Duration REMIND_AFTER = Duration.ofHours(24);

    public sealed interface Change {
        /**
         * @param changed       managers whose state changed
         * @param unchanged     managers that were already in the asked state
         * @param cancelledJobs open jobs cancelled (or asked to stop) by a pause
         */
        record Done(int changed, int unchanged, int cancelledJobs) implements Change {
        }

        record NotAManager() implements Change {
        }

        record InvalidReason() implements Change {
        }
    }

    private final ManagerReadPauseRepository pauses;
    private final JobCancellationRepository cancellations;
    private final Clock clock;

    public ManagerReadsService(ManagerReadPauseRepository pauses, JobCancellationRepository cancellations, Clock clock) {
        this.pauses = Objects.requireNonNull(pauses, "pauses");
        this.cancellations = Objects.requireNonNull(cancellations, "cancellations");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Every manager's count and each paused one with since, by whom and why. */
    public Map<String, Object> state() {
        List<Manager> managers = pauses.managers();
        List<Map<String, Object>> paused = new ArrayList<>();
        for (Manager m : managers) {
            if (!m.paused()) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", m.deviceId());
            row.put("vendor_hint", m.vendorHint());
            row.put("hostname", m.observedHostname());
            row.put("paused_at", m.pausedAt().toString());
            row.put("paused_by", m.pausedBy());
            row.put("reason", m.reason());
            row.put("reminder", Duration.between(m.pausedAt(), clock.instant()).compareTo(REMIND_AFTER) >= 0);
            paused.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("managers_total", managers.size());
        body.put("paused", paused);
        return body;
    }

    /** Pauses one manager ({@code deviceId}) or, with a null id, every manager. */
    public Change pause(String deviceId, String reason, boolean cancelRunning, String actor) {
        String why = reason == null ? "" : reason.strip();
        if (why.length() < MIN_REASON || why.length() > MAX_REASON) {
            return new Change.InvalidReason();
        }
        List<String> targets = targets(deviceId);
        if (targets == null) return new Change.NotAManager();
        int changed = 0;
        for (String target : targets) {
            if (pauses.pause(target, why, actor)) changed++;
        }
        // After every manager is paused: nothing new can be queued, so one pass over the open jobs is complete. A manager
        // that was already paused is included -- an earlier pause may have let its running jobs finish.
        int cancelled = 0;
        if (cancelRunning) {
            for (String target : targets) {
                for (String jobId : pauses.openJobIds(target)) {
                    if (cancellations.request(jobId, actor).isPresent()) cancelled++;
                }
            }
        }
        return new Change.Done(changed, targets.size() - changed, cancelled);
    }

    /** Resumes one manager ({@code deviceId}) or, with a null id, every manager. */
    public Change resume(String deviceId, String actor) {
        List<String> targets = targets(deviceId);
        if (targets == null) return new Change.NotAManager();
        int changed = 0;
        for (String target : targets) {
            if (pauses.resume(target, actor)) changed++;
        }
        return new Change.Done(changed, targets.size() - changed, 0);
    }

    private List<String> targets(String deviceId) {
        List<String> managers = pauses.managers().stream().map(Manager::deviceId).toList();
        if (deviceId == null) return managers;
        return managers.contains(deviceId) ? List.of(deviceId) : null;
    }
}
