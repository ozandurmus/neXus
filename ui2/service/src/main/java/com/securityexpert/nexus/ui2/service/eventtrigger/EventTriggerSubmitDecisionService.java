package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The submit-side guard of event-triggered policy collection (PO 2026-11-26 Q6 safeguard 3; design
 * {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} section 6.4): given a parsed event, a target and an explicit
 * {@code now}, it answers one closed {@link Outcome} and starts nothing. It submits no job itself and the kill switch is
 * not decided here ({@link EventTriggerKillSwitch} does that first); a caller that gets anything but {@code SUBMIT} keeps
 * the scope dirty and asks again later, so a deferred event is held, never dropped.
 *
 * <p>Order of the checks (the first that applies wins): backup blackout, pre-window guard, busy source, debounce.
 * Fail closed: a job-activity read that fails answers the deferral of its own question (backup read fails: backup window;
 * source read fails: source busy), never {@code SUBMIT}. {@code now} is always a parameter, never read from a clock here.</p>
 *
 * <p><b>Non-starvation.</b> A scheduled 00/06/12/18 run (and the 00:00 FULL run) that finds its source busy is latched with
 * {@link #latchScheduledRun}; {@code FULL} is sticky over {@code CHANGED_ONLY} and a latched run is never lowered. While a
 * run is latched for a source, every event for that source answers {@code DEFERRED_SOURCE_BUSY}, so the scheduled run is
 * enqueued first by whoever calls {@link #takePendingScheduledRun}. The latch is in memory only: V291 carries no column for
 * {@code pending_scheduled_run}, so it does not survive a pod restart (a recorded gap; the scheduled runs themselves stay
 * authoritative).</p>
 */
public final class EventTriggerSubmitDecisionService {

    private static final Logger LOG = Logger.getLogger(EventTriggerSubmitDecisionService.class.getName());

    public static final ZoneId ZONE = ZoneId.of("Europe/Istanbul");

    /** Closed set of answers. */
    public enum Outcome {
        SUBMIT,
        DEFERRED_BACKUP_WINDOW,
        DEFERRED_WINDOW_GUARD,
        DEFERRED_SOURCE_BUSY,
        DEBOUNCED
    }

    /** Scheduled run mode; {@code FULL} wins over {@code CHANGED_ONLY}. */
    public enum ScheduledMode {
        CHANGED_ONLY,
        FULL
    }

    /** The collection unit an event would submit for: its source (MDS / Panorama) and the opaque target token. */
    public record Target(String sourceId, String targetRef) {
        public Target {
            Objects.requireNonNull(sourceId, "sourceId");
            Objects.requireNonNull(targetRef, "targetRef");
        }
    }

    /**
     * The blackout and guard values, runtime settings. Defaults: blackout 01:45 to the end of the scheduled backup window (start inclusive, end exclusive),
     * guard minutes 45 to 59 before each scheduled hour.
     */
    public record WindowSettings(LocalTime blackoutStart, LocalTime blackoutEnd, int guardStartMinute) {
        public static final WindowSettings DEFAULTS = new WindowSettings(
                EventTriggerWindowGuard.BACKUP_BLACKOUT_START, EventTriggerWindowGuard.BACKUP_BLACKOUT_END, 45);

        public WindowSettings {
            Objects.requireNonNull(blackoutStart, "blackoutStart");
            Objects.requireNonNull(blackoutEnd, "blackoutEnd");
            if (guardStartMinute < 0 || guardStartMinute > 59) throw new IllegalArgumentException("guardStartMinute");
        }
    }

    /** What the job tables and the debounce scope say; each method may throw, which the service treats as "yes, defer". */
    public interface JobActivity {
        /** Any cp_mds_export or backup job of that target/source in REQUESTED, CLAIMED or EXECUTING. */
        boolean backupJobNonTerminal(Target target);

        /** Any job of that source (policy collection or scheduled run) in a non-terminal state. */
        boolean sourceJobNonTerminal(Target target);

        /** Whether the unit's debounce is already running or cooling down for an earlier event. */
        boolean debounceOpen(ParsedPolicyChangeEvent event, Target target, Instant now);
    }

    private static final int[] SCHEDULED_HOURS = {0, 6, 12, 18};

    private final JobActivity activity;
    private final Supplier<WindowSettings> windows;
    private final EventTriggerDecisionLog log;
    private final Map<String, ScheduledMode> pending = new HashMap<>();

    public EventTriggerSubmitDecisionService(
            JobActivity activity, Supplier<WindowSettings> windows, EventTriggerDecisionLog log) {
        this.activity = Objects.requireNonNull(activity, "activity");
        this.windows = Objects.requireNonNull(windows, "windows");
        this.log = Objects.requireNonNull(log, "log");
    }

    public Outcome decide(ParsedPolicyChangeEvent event, Target target, Instant now) {
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(now, "now");
        if (event.eventClass() == EventClass.HEARTBEAT) {
            throw new IllegalArgumentException("a heartbeat is not a policy change and is never decided");
        }
        Outcome outcome = evaluate(event, target, now);
        log.record(outcome, now);
        return outcome;
    }

    private Outcome evaluate(ParsedPolicyChangeEvent event, Target target, Instant now) {
        WindowSettings settings = readWindows();
        LocalTime local = now.atZone(ZONE).toLocalTime();
        if (inBlackout(local, settings) || guarded(activity::backupJobNonTerminal, target)) {
            return Outcome.DEFERRED_BACKUP_WINDOW;
        }
        if (inGuardBand(local, settings)) return Outcome.DEFERRED_WINDOW_GUARD;
        if (hasPending(target.sourceId()) || guarded(activity::sourceJobNonTerminal, target)) {
            return Outcome.DEFERRED_SOURCE_BUSY;
        }
        boolean debounced;
        try {
            debounced = activity.debounceOpen(event, target, now);
        } catch (RuntimeException unreadable) {
            warn("debounce", unreadable);
            debounced = true;
        }
        return debounced ? Outcome.DEBOUNCED : Outcome.SUBMIT;
    }

    private WindowSettings readWindows() {
        try {
            WindowSettings read = windows.get();
            return read == null ? WindowSettings.DEFAULTS : read;
        } catch (RuntimeException unreadable) {
            warn("window settings", unreadable);
            return WindowSettings.DEFAULTS;
        }
    }

    private static boolean inBlackout(LocalTime t, WindowSettings s) {
        if (s.blackoutStart().isBefore(s.blackoutEnd())) {
            return !t.isBefore(s.blackoutStart()) && t.isBefore(s.blackoutEnd());
        }
        return !t.isBefore(s.blackoutStart()) || t.isBefore(s.blackoutEnd()); // wraps midnight
    }

    private static boolean inGuardBand(LocalTime t, WindowSettings s) {
        if (t.getMinute() < s.guardStartMinute()) return false;
        int next = (t.getHour() + 1) % 24;
        for (int h : SCHEDULED_HOURS) if (h == next) return true;
        return false;
    }

    private boolean guarded(java.util.function.Predicate<Target> question, Target target) {
        try {
            return question.test(target);
        } catch (RuntimeException unreadable) {
            warn("job activity", unreadable);
            return true;
        }
    }

    private static void warn(String what, RuntimeException e) {
        LOG.log(Level.WARNING, "[EVENT_TRIGGER_DECISION] " + what + " unreadable (" + e.getClass().getSimpleName()
                + "); deferring");
    }

    /** Latches a scheduled run that found its source busy; FULL stays FULL, CHANGED_ONLY never lowers it. */
    public synchronized void latchScheduledRun(String sourceId, ScheduledMode mode) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(mode, "mode");
        pending.merge(sourceId, mode, (old, added) -> old == ScheduledMode.FULL || added == ScheduledMode.FULL
                ? ScheduledMode.FULL : ScheduledMode.CHANGED_ONLY);
    }

    /** The latched run of a source, if any, without taking it. */
    public synchronized Optional<ScheduledMode> pendingScheduledRun(String sourceId) {
        return Optional.ofNullable(pending.get(sourceId));
    }

    /** Takes (and clears) the latched run once the source is idle: the caller enqueues it before any deferred event. */
    public synchronized Optional<ScheduledMode> takePendingScheduledRun(String sourceId) {
        return Optional.ofNullable(pending.remove(sourceId));
    }

    private synchronized boolean hasPending(String sourceId) {
        return pending.containsKey(sourceId);
    }
}
