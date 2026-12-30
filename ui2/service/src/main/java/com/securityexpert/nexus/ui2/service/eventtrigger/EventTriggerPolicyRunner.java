package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Checkpoint;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Outcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.WindowSettings;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

/**
 * Turns a due debounce scope into one policy read (PO 2026-11-26 Q6; PO 2026-12-28). One pass takes every dirty scope whose
 * due time has passed, asks {@link EventTriggerKillSwitch} and then {@link EventTriggerSubmitDecisionService}, and either
 * makes exactly one job or keeps the scope dirty with a closed reason word. It reads no device and holds no state of its
 * own: every cap is counted from stored job rows, so a restart changes nothing.
 *
 * <p>The vendor part is {@link VendorRead}; Check Point is the only one. With the switches as seeded (OFF) a pass only
 * stores the reason.</p>
 */
public final class EventTriggerPolicyRunner {

    private static final Logger LOG = Logger.getLogger(EventTriggerPolicyRunner.class.getName());

    /** Bound of one pass; one scope exists per enrolled source. */
    static final int MAX_SCOPES_PER_PASS = 500;

    private static final Duration HOUR = Duration.ofHours(1);

    /**
     * What differs per vendor.
     *
     * @param eventVendor the vendor word of the enrolled source and of the job's {@code trigger_vendor}
     * @param policySourceVendor the vendor word of the policy sources the source may be bound to
     * @param commandsApproved whether the collector's gate rows are all present; asked once per pass
     */
    public record VendorRead(Vendor eventVendor, String policySourceVendor, BooleanSupplier commandsApproved) {
        public VendorRead {
            Objects.requireNonNull(eventVendor, "eventVendor");
            Objects.requireNonNull(policySourceVendor, "policySourceVendor");
            Objects.requireNonNull(commandsApproved, "commandsApproved");
        }

        public static VendorRead checkPoint(BooleanSupplier commandsApproved) {
            return new VendorRead(Vendor.CHECK_POINT, "check_point", commandsApproved);
        }
    }

    /** What one scope came to: the stored reason ({@code null} with a job) and the submit decision, if one was taken. */
    record Result(String reason, Outcome decision, boolean changed) { }

    private final PolicyEventTriggerRepository triggers;
    private final Supplier<SettingsSnapshot> settings;
    private final Supplier<EventTriggerTiming> timing;
    private final Supplier<WindowSettings> windows;
    private final EventTriggerDecisionLog decisions;
    private final VendorRead vendor;

    public EventTriggerPolicyRunner(PolicyEventTriggerRepository triggers, Supplier<SettingsSnapshot> settings,
            Supplier<EventTriggerTiming> timing, Supplier<WindowSettings> windows, EventTriggerDecisionLog decisions,
            VendorRead vendor) {
        this.triggers = Objects.requireNonNull(triggers, "triggers");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.timing = Objects.requireNonNull(timing, "timing");
        this.windows = Objects.requireNonNull(windows, "windows");
        this.decisions = Objects.requireNonNull(decisions, "decisions");
        this.vendor = Objects.requireNonNull(vendor, "vendor");
    }

    /** One pass at {@code now}. A scope that fails is left as it was and does not stop the others. */
    public void runOnce(Instant now) {
        Objects.requireNonNull(now, "now");
        withdrawSwitchedOff();
        List<String> due = triggers.dueSources(now, MAX_SCOPES_PER_PASS);
        if (due.isEmpty()) return;
        SettingsSnapshot snapshot = settings.get();
        EventTriggerTiming inForce = timing.get() == null ? EventTriggerTiming.DEFAULTS : timing.get();
        WindowSettings blackout = windows.get();
        boolean approved = vendor.commandsApproved().getAsBoolean();
        for (String sourceId : due) {
            try {
                triggers.inDueScope(sourceId, now, scope -> decide(scope, snapshot, inForce, blackout, approved, now))
                        .filter(result -> result.decision() != null && result.changed())
                        // Recorded after the commit, and only when the answer changed: a held scope is asked again every pass.
                        .ifPresent(result -> decisions.record(result.decision(), now));
            } catch (RuntimeException failed) {
                LOG.log(Level.WARNING, "[EVENT_TRIGGER_RUNNER] scope failed ({0})", failed.getClass().getSimpleName());
            }
        }
    }

    /** An unclaimed event job whose switch has been turned off is cancelled, so it does not hold the other reads back. */
    private void withdrawSwitchedOff() {
        var queued = triggers.queued();
        if (queued.isEmpty()) return;
        SettingsSnapshot snapshot = settings.get();
        for (var job : queued) {
            Decision decision = EventTriggerKillSwitch.evaluate(snapshot, Checkpoint.UNCLAIMED_EXEMPTION_CLAIM,
                    job.vendor(), job.eventSourceId());
            if (decision == Decision.KILL_SWITCH_GLOBAL_OFF || decision == Decision.KILL_SWITCH_VENDOR_OFF
                    || decision == Decision.KILL_SWITCH_SOURCE_OFF) {
                triggers.withdraw(job.jobId());
            }
        }
    }

    private Result decide(PolicyEventTriggerRepository.Scope scope, SettingsSnapshot snapshot, EventTriggerTiming inForce,
            WindowSettings blackout, boolean approved, Instant now) {
        var source = scope.source().orElse(null);
        if (source == null) return close(scope, "SOURCE_REMOVED");
        if (scope.eventId() == null) return close(scope, "EVENT_MISSING");
        Decision allowed = EventTriggerKillSwitch.evaluateNewSubmission(snapshot, source.vendor(), scope.sourceId());
        if (!allowed.isPermitted()) return defer(scope, allowed.name(), null);
        if (!vendor.eventVendor().name().equals(source.vendor())) return defer(scope, "VENDOR_NOT_SUPPORTED", null);
        if (source.managerDeviceId() == null) return defer(scope, "NO_BINDING", null);
        PolicyCollectionRepository.Source manager =
                scope.manager(source.managerDeviceId(), vendor.policySourceVendor()).orElse(null);
        if (manager == null) return defer(scope, "MANAGER_NOT_ELIGIBLE", null);
        if (scope.readsPaused(manager.sourceId())) return defer(scope, "MANAGER_READS_PAUSED", null);
        if (!approved) return defer(scope, "POLICY_GATES_UNAVAILABLE", null);
        String domain = source.domainRef() == null ? "" : source.domainRef();
        scope.lockManager(manager.sourceId());
        String[] cap = new String[1];
        var activity = activity(scope, manager.sourceId(), domain, inForce, cap);
        // A scope is dirtied by a succeeded policy change only (FAILED and UNKNOWN never reach it); the decision needs no more.
        var event = new ParsedPolicyChangeEvent(vendor.eventVendor(), EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED,
                null, null, null, null, "0".repeat(64));
        Outcome outcome = new EventTriggerSubmitDecisionService(activity, () -> blackout, new EventTriggerDecisionLog(now))
                .decide(event, new EventTriggerSubmitDecisionService.Target(scope.sourceId(), manager.sourceId()), now);
        if (outcome == Outcome.DEBOUNCED) return defer(scope, cap[0] == null ? outcome.name() : cap[0], outcome);
        if (outcome != Outcome.SUBMIT) return defer(scope, outcome.name(), outcome);
        // A changed-only read compares with a stored policy; without one it would fail, and only a first full read helps.
        if (!scope.hasStoredPolicy(manager.sourceId(), domain)) return close(scope, "NO_BASELINE_SNAPSHOT");
        boolean made = scope.submit(manager, domain, now).isPresent();
        return new Result(null, outcome, made);
    }

    /**
     * What the stored job rows say about a unit (a manager and one of its domains, or '' for all of it); {@code cap} takes the
     * word of the cap that answered "debounce open".
     */
    static EventTriggerSubmitDecisionService.JobActivity activity(PolicyEventTriggerRepository.Scope scope,
            String managerId, String domain, EventTriggerTiming inForce, String[] cap) {
        return new EventTriggerSubmitDecisionService.JobActivity() {
            @Override public boolean backupJobNonTerminal(EventTriggerSubmitDecisionService.Target target) {
                return scope.backupActive(managerId);
            }

            @Override public boolean sourceJobNonTerminal(EventTriggerSubmitDecisionService.Target target) {
                return scope.sourceBusy(managerId);
            }

            @Override public boolean debounceOpen(ParsedPolicyChangeEvent event, EventTriggerSubmitDecisionService.Target target,
                    Instant at) {
                var reads = scope.reads(managerId, domain, at.minus(inForce.unitCooldown()), at.minus(HOUR));
                if (reads.unitSinceCooldown() > 0) cap[0] = "UNIT_COOLDOWN";
                else if (reads.unitTriggersLastHour() >= inForce.unitHourlyCap()) cap[0] = "UNIT_HOURLY_CAP";
                else if (reads.fleetTriggersLastHour() >= inForce.fleetHourlyCap()) cap[0] = "FLEET_HOURLY_CAP";
                return cap[0] != null;
            }
        };
    }

    private static Result defer(PolicyEventTriggerRepository.Scope scope, String reason, Outcome decision) {
        scope.defer(reason);
        return new Result(reason, decision, !reason.equals(scope.storedReason()));
    }

    private static Result close(PolicyEventTriggerRepository.Scope scope, String reason) {
        scope.close(reason);
        return new Result(reason, null, true);
    }
}
