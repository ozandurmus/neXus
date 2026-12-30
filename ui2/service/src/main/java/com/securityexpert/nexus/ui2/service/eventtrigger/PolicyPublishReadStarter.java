package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository.PendingPublish;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository.Scope;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Outcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.WindowSettings;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

/**
 * Starts the read of only the changed policy after a publish (PO 2026-12-28, step 2). It takes the publish results that name a
 * policy list ({@link PolicyPublishTrialRunner}) and either starts one changed-only read of one listed policy, keeps them
 * waiting with a closed reason word, or closes them as not started. It applies what the other event-started reads apply: the
 * three kill-switch levels, the backup blackout and pre-window guard, a busy management server, paused reads, the collector's
 * gate rows, the unit cooldown and the hourly caps.
 *
 * <p>With a switch off the waiting result is closed, never held: turning the switch on later starts nothing for an old
 * publish. All results of a source that wait for one policy are answered by one read, so publishes during a running read lead
 * to one more read after it, not to a queue of them.</p>
 */
public final class PolicyPublishReadStarter {

    private static final Logger LOG = Logger.getLogger(PolicyPublishReadStarter.class.getName());

    static final int MAX_SOURCES_PER_PASS = 500;
    /** A result not read after this long is closed: the scheduled reads run at least this often. */
    static final Duration MAX_WAIT = Duration.ofHours(6);

    private static final String PENDING = "PENDING", STARTED = "STARTED", NOT_STARTED = "NOT_STARTED";

    private final PolicyEventTriggerRepository triggers;
    private final Supplier<SettingsSnapshot> settings;
    private final Supplier<EventTriggerTiming> timing;
    private final Supplier<WindowSettings> windows;
    private final EventTriggerDecisionLog decisions;
    private final BooleanSupplier commandsApproved;
    /** The last recorded wait word per source, so a held read is logged once and not on every pass. */
    private final Map<String, String> logged = new ConcurrentHashMap<>();

    public PolicyPublishReadStarter(PolicyEventTriggerRepository triggers, Supplier<SettingsSnapshot> settings,
            Supplier<EventTriggerTiming> timing, Supplier<WindowSettings> windows, EventTriggerDecisionLog decisions,
            BooleanSupplier commandsApproved) {
        this.triggers = Objects.requireNonNull(triggers, "triggers");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.timing = Objects.requireNonNull(timing, "timing");
        this.windows = Objects.requireNonNull(windows, "windows");
        this.decisions = Objects.requireNonNull(decisions, "decisions");
        this.commandsApproved = Objects.requireNonNull(commandsApproved, "commandsApproved");
    }

    /** One pass at {@code now}: at most one read per source. A source that fails is left as it was. */
    public void runOnce(Instant now) {
        Objects.requireNonNull(now, "now");
        List<String> sources = triggers.publishPendingSources(MAX_SOURCES_PER_PASS);
        if (sources.isEmpty()) return;
        SettingsSnapshot snapshot = settings.get();
        EventTriggerTiming inForce = timing.get() == null ? EventTriggerTiming.DEFAULTS : timing.get();
        boolean approved = commandsApproved.getAsBoolean();
        for (String sourceId : sources) {
            try {
                triggers.inPublishSource(sourceId, scope -> {
                    decide(scope, snapshot, inForce, approved, now);
                    return true;
                });
            } catch (RuntimeException failed) {
                LOG.log(Level.WARNING, "[PUBLISH_READ] source failed ({0})", failed.getClass().getSimpleName());
            }
        }
    }

    private void decide(Scope scope, SettingsSnapshot snapshot, EventTriggerTiming inForce, boolean approved, Instant now) {
        List<PendingPublish> waiting = scope.pendingPublishes();
        if (waiting.isEmpty()) return;
        var source = scope.source().orElse(null);
        if (source == null) {
            waiting.forEach(p -> close(scope, p, "SOURCE_REMOVED"));
            return;
        }
        Decision allowed = EventTriggerKillSwitch.evaluateNewSubmission(snapshot, source.vendor(), scope.sourceId());
        if (!allowed.isPermitted()) {
            waiting.forEach(p -> close(scope, p, allowed.name()));
            return;
        }

        List<PendingPublish> open = new ArrayList<>();
        for (PendingPublish publish : waiting) {
            if (!publish.managerDeviceId().equals(source.managerDeviceId())
                    || !publish.domainRef().equals(source.domainRef())) {
                close(scope, publish, "BINDING_CHANGED");
            } else if (publish.judgedAt().plus(MAX_WAIT).isBefore(now)) {
                close(scope, publish, "WAITED_TOO_LONG");
            } else {
                // A read that completed after the publish (the scheduled one, or a person's) already answers it.
                List<String> left = publish.pending().stream().filter(policy -> !scope.readAfter(publish.managerDeviceId(),
                        publish.domainRef(), policy, publish.lastPublishedAt())).toList();
                if (left.isEmpty()) close(scope, publish, "ALREADY_READ");
                else open.add(new PendingPublish(publish.trialId(), publish.managerDeviceId(), publish.domainRef(),
                        publish.lastPublishedAt(), publish.judgedAt(), left, publish.jobs()));
            }
        }
        if (open.isEmpty()) return;

        PendingPublish first = open.get(0);
        String domain = first.domainRef(), policyId = first.pending().get(0);
        PolicyCollectionRepository.Source manager =
                scope.manager(first.managerDeviceId(), "check_point").orElse(null);
        if (manager == null) {
            hold(scope, open, "MANAGER_NOT_ELIGIBLE");
            return;
        }
        if (scope.readsPaused(manager.sourceId())) {
            hold(scope, open, "MANAGER_READS_PAUSED");
            return;
        }
        if (!approved) {
            hold(scope, open, "POLICY_GATES_UNAVAILABLE");
            return;
        }
        if (!scope.storedPolicy(manager.sourceId(), domain, policyId)) {
            for (PendingPublish publish : open) {
                List<String> left = without(publish, policyId);
                if (left.size() == publish.pending().size()) continue;
                if (left.isEmpty()) close(scope, publish, "POLICY_NOT_STORED");
                else scope.savePublish(publish.trialId(), PENDING, null, left, publish.jobs());
            }
            return;
        }
        scope.lockManager(manager.sourceId());
        String[] cap = new String[1];
        var event = new ParsedPolicyChangeEvent(Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED,
                null, null, null, null, "0".repeat(64));
        Outcome outcome = new EventTriggerSubmitDecisionService(
                EventTriggerPolicyRunner.activity(scope, manager.sourceId(), domain, inForce, cap), windows,
                new EventTriggerDecisionLog(now))
                .decide(event, new EventTriggerSubmitDecisionService.Target(scope.sourceId(), manager.sourceId()), now);
        if (outcome != Outcome.SUBMIT) {
            String word = cap[0] == null ? outcome.name() : cap[0];
            hold(scope, open, word);
            if (!word.equals(logged.put(scope.sourceId(), word))) decisions.record(outcome, now);
            return;
        }
        var job = scope.submitPolicy(manager, domain, policyId, first.trialId(), now);
        for (PendingPublish publish : open) {
            List<String> left = without(publish, policyId);
            if (left.size() == publish.pending().size()) continue;
            List<String> jobs = new ArrayList<>(publish.jobs());
            job.ifPresent(jobs::add);
            scope.savePublish(publish.trialId(), !left.isEmpty() ? PENDING : jobs.isEmpty() ? NOT_STARTED : STARTED,
                    left.isEmpty() && jobs.isEmpty() ? "ONE_JOB_PER_RESULT" : null, left, jobs);
        }
        logged.remove(scope.sourceId());
        decisions.record(outcome, now);
    }

    private static List<String> without(PendingPublish publish, String policyId) {
        return publish.pending().stream().filter(policy -> !policy.equals(policyId)).toList();
    }

    private static void hold(Scope scope, List<PendingPublish> open, String reason) {
        open.forEach(p -> scope.savePublish(p.trialId(), PENDING, reason, p.pending(), p.jobs()));
    }

    /** Nothing more will be started for this result: STARTED when a read was, else NOT_STARTED with the reason. */
    private static void close(Scope scope, PendingPublish publish, String reason) {
        boolean started = !publish.jobs().isEmpty();
        scope.savePublish(publish.trialId(), started ? STARTED : NOT_STARTED, started ? null : reason, List.of(), publish.jobs());
    }
}
