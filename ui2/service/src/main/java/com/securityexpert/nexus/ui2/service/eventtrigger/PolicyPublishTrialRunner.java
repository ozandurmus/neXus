package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies;
import com.securityexpert.nexus.ui2.persistence.policy.CpPolicyRuleTimes;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Binding;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Result;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Session;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Step;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.StoredChange;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.StoredPolicy;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Waiting;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;

/**
 * The judgement of "read at publish" (PO 2026-12-28): it records which policies a published change names for a read, or why
 * that is not determined, and after those policies were read again whether the changed rules really were in them. It starts no
 * read, submits no job, marks no trigger scope, sends nothing to a manager and reads no switch; the read of a listed policy is
 * {@link PolicyPublishReadStarter}'s.
 *
 * <p>Publishes of one source close together form one result: each within the quiet debounce time of the one before, and none
 * later than the longest debounce wait less that quiet time after the first. It is judged when its newest message is the quiet
 * time old, or at the latest the longest wait after its first publish. Both times are the event trigger timing values
 * ({@link EventTriggerTiming#quietDebounceSeconds} and {@link EventTriggerTiming#maxDebounceWaitSeconds}, shipped 90 s and
 * 600 s). One result is one short transaction; policy documents are read one at a time, so the memory of a result is that of
 * its largest single policy.</p>
 *
 * <p>The comparison uses each rule's own {@code last-modified} time, so a read of the listed policy alone is enough.</p>
 */
public final class PolicyPublishTrialRunner {

    private static final Logger LOG = Logger.getLogger(PolicyPublishTrialRunner.class.getName());

    static final int MAX_SOURCES_PER_PASS = 20;
    static final int MAX_CHECKS_PER_PASS = 10;
    static final int MAX_SESSIONS_PER_RESULT = 100;
    /** Above this many changes in one result nothing is narrowed (the cap one session already has). */
    static final int MAX_CHANGES_PER_RESULT = 2_000;
    /** How long before its publish an announced rule may have been edited and still count as changed by it. */
    static final Duration ANNOUNCED_LOOKBACK = Duration.ofHours(24);
    /** The same for a rule no message names, found in a policy that is not listed; never back past the publish before. */
    static final Duration UNANNOUNCED_LOOKBACK = Duration.ofMinutes(60);
    /** Allowance between the manager's clock (rule times) and ours (publish receive times). */
    static final Duration CLOCK_TOLERANCE = Duration.ofMinutes(5);

    private static final String ACCESS_RULE = "ACCESS_CONTROL_RULE";

    static final String NOT_BOUND = "NOT_BOUND";
    static final String MATCH = "MATCH", MISSED = "MISSED", EXTRA = "EXTRA", NOT_EVALUABLE = "NOT_EVALUABLE";
    static final String READ_INCOMPLETE = "READ_INCOMPLETE", NOT_READ_AGAIN = "NOT_READ_AGAIN", NO_RULE_TIMES = "NO_RULE_TIMES";

    private final PolicyPublishTrialRepository trials;
    private final Supplier<EventTriggerTiming> timing;

    public PolicyPublishTrialRunner(PolicyPublishTrialRepository trials) {
        this(trials, () -> EventTriggerTiming.DEFAULTS);
    }

    public PolicyPublishTrialRunner(PolicyPublishTrialRepository trials, Supplier<EventTriggerTiming> timing) {
        this.trials = Objects.requireNonNull(trials, "trials");
        this.timing = Objects.requireNonNull(timing, "timing");
    }

    /** One bounded pass at {@code now}: judges quiet publishes, then checks results whose policies were read again. */
    public void runOnce(Instant now) {
        Objects.requireNonNull(now, "now");
        EventTriggerTiming inForce = timing.get() == null ? EventTriggerTiming.DEFAULTS : timing.get();
        Duration quiet = inForce.quietDebounce(), maxWait = inForce.maxDebounceWait();
        for (String sourceId : trials.quietSources(now.minus(quiet), now.minus(maxWait), MAX_SOURCES_PER_PASS)) {
            attempt(() -> trials.exclusive(step -> {
                judge(step, sourceId, now, quiet, maxWait);
                return true;
            }));
        }
        List<Waiting> waiting = trials.exclusive(step -> step.readable(MAX_CHECKS_PER_PASS)).orElse(List.of());
        for (Waiting result : waiting) {
            attempt(() -> trials.exclusive(step -> {
                check(step, result, now);
                return true;
            }));
        }
    }

    private static void attempt(Runnable step) {
        try {
            step.run();
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[PUBLISH_TRIAL] step failed ({0})", failed.getClass().getSimpleName());
        }
    }

    /**
     * The first group of {@code pending} (in publish order): each session published within {@code quiet} of the one before and
     * within {@code maxWait - quiet} of the first. Empty when there is none, or when a message of it is younger than
     * {@code quiet} and the first publish is younger than {@code maxWait}.
     */
    static List<Session> quietGroup(List<Session> pending, Instant now, Duration quiet, Duration maxWait) {
        List<Session> group = new ArrayList<>();
        for (Session session : pending) {
            if (!group.isEmpty()
                    && (Duration.between(group.get(group.size() - 1).publishedAt(), session.publishedAt()).compareTo(quiet) > 0
                    || Duration.between(group.get(0).publishedAt(), session.publishedAt()).compareTo(maxWait.minus(quiet)) > 0)) {
                break;
            }
            group.add(session);
        }
        if (group.isEmpty() || !group.get(0).publishedAt().isAfter(now.minus(maxWait))) return group;
        return group.stream().anyMatch(s -> s.lastSeenAt().isAfter(now.minus(quiet))) ? List.of() : group;
    }

    private void judge(Step step, String sourceId, Instant now, Duration quiet, Duration maxWait) {
        List<Session> group = quietGroup(step.pending(sourceId, MAX_SESSIONS_PER_RESULT), now, quiet, maxWait);
        if (group.isEmpty()) return;
        List<String> uids = group.stream().map(Session::sessionUid).toList();
        Instant first = group.get(0).publishedAt(), last = group.get(group.size() - 1).publishedAt();
        Binding binding = step.binding(sourceId).orElse(null);
        if (binding == null) {
            step.save(new Result(UUID.randomUUID(), sourceId, null, uids, first, last, now, NOT_BOUND, List.of(), null, null,
                    null));
            return;
        }

        Map<String, List<StoredChange>> bySession = step.changes(sourceId, uids, MAX_CHANGES_PER_RESULT + 1);
        List<StoredChange> changes = bySession.values().stream().flatMap(List::stream).toList();
        boolean tooMany = changes.size() > MAX_CHANGES_PER_RESULT || group.stream().anyMatch(Session::tooMany);
        Set<String> changedRules = accessRules(changes), changedOthers = new HashSet<>();
        changes.stream().map(StoredChange::objectUid).filter(uid -> !changedRules.contains(uid)).forEach(changedOthers::add);
        Set<String> changedUids = new HashSet<>(changedRules);
        changedUids.addAll(changedOthers);
        List<StoredPolicy> domain = step.policies(binding);

        Map<String, List<String>> known = new LinkedHashMap<>();
        Set<String> found = new HashSet<>();
        Set<String> loaded = new HashSet<>();
        java.util.function.Function<String, Optional<String>> load = policyId -> {
            Optional<String> document = step.document(policyId);
            if (loaded.add(policyId)) {
                document.flatMap(CpPolicyRuleTimes::of).ifPresent(rules -> {
                    List<String> held = changedUids.stream().filter(rules.uids()::contains).sorted().toList();
                    if (!held.isEmpty()) known.put(policyId, held);
                    found.addAll(held);
                });
            }
            return document;
        };

        CpChangedPolicies.Answer answer;
        if (!tooMany && uids.stream().anyMatch(uid -> !bySession.containsKey(uid))) {
            // One published session whose changes were not seen leaves the whole group undetermined.
            answer = new CpChangedPolicies.NotDetermined(CpChangedPolicies.Reason.NO_CHANGES_SEEN);
        } else {
            answer = CpChangedPolicies.calculate(new CpChangedPolicies.Session(changedRules, changedOthers, tooMany),
                    domain.stream().map(p -> new CpChangedPolicies.StoredPolicy(p.policyId(), () -> load.apply(p.policyId())))
                            .toList());
        }
        // The calculation stops early; the uid count needs every stored policy once.
        domain.stream().filter(p -> !loaded.contains(p.policyId())).forEach(p -> load.apply(p.policyId()));
        int uidFound = found.size(), uidNotFound = changedUids.size() - found.size();

        if (answer instanceof CpChangedPolicies.NotDetermined undetermined) {
            step.save(new Result(UUID.randomUUID(), sourceId, binding, uids, first, last, now, undetermined.reason().name(),
                    List.of(), uidFound, uidNotFound, null));
            return;
        }
        var read = (CpChangedPolicies.Read) answer;
        // A policy outside the list is kept only for a changed object it stores; that is what the status card tells from it.
        known.keySet().retainAll(read.policyIds());
        known.putAll(read.othersElsewhere());
        step.save(new Result(UUID.randomUUID(), sourceId, binding, uids, first, last, now, null, read.policyIds(), uidFound,
                uidNotFound, known));
    }

    private static Set<String> accessRules(List<StoredChange> changes) {
        Set<String> uids = new HashSet<>();
        changes.stream().filter(c -> ACCESS_RULE.equals(c.objectType())).forEach(c -> uids.add(c.objectUid()));
        return uids;
    }

    /**
     * MISSED: a changed rule is outside the list (in a policy read since the publish, or a changed access rule found nowhere; an
     * object found nowhere is no rule and proves nothing). EXTRA: a listed policy shows no changed rule, unless it is listed only
     * for rules it shares with another listed policy and one of the listed policies did change. Only policies read since the
     * publish can be looked at beside the listed ones.
     */
    private void check(Step step, Waiting result, Instant now) {
        Instant first = result.firstPublishedAt(), last = result.lastPublishedAt();
        Instant announcedSince = first.minus(ANNOUNCED_LOOKBACK);
        Map<String, StoredPolicy> stored = new LinkedHashMap<>();
        step.policies(result.binding()).forEach(p -> stored.put(p.policyId(), p));

        Map<String, CpPolicyRuleTimes.Result> listed = new LinkedHashMap<>();
        for (String policyId : result.policyIds()) {
            StoredPolicy policy = stored.get(policyId);
            if (policy != null && !policy.collectedAt().isAfter(last)) {
                notEvaluable(step, result, step.reusedSince(result.binding(), last) ? NOT_READ_AGAIN : READ_INCOMPLETE, now);
                return;
            }
            var rules = policy == null ? Optional.<CpPolicyRuleTimes.Result>empty()
                    : step.document(policyId).flatMap(CpPolicyRuleTimes::of);
            if (rules.isEmpty() || !rules.get().complete()) {
                notEvaluable(step, result, READ_INCOMPLETE, now);
                return;
            }
            listed.put(policyId, rules.get());
        }

        List<StoredChange> changes = step.changes(result.sourceId(), result.sessionUids(), MAX_CHANGES_PER_RESULT)
                .values().stream().flatMap(List::stream).toList();
        Set<String> announced = new HashSet<>();
        changes.forEach(c -> announced.add(c.objectUid()));
        Set<String> announcedRules = accessRules(changes);
        Set<String> unaccounted = new HashSet<>(announcedRules);
        result.knownUids().values().forEach(unaccounted::removeAll);

        List<String> unchanged = new ArrayList<>();
        boolean untimed = false, anyChanged = false;
        for (var policy : listed.entrySet()) {
            CpPolicyRuleTimes.Result rules = policy.getValue();
            unaccounted.removeAll(rules.uids());
            boolean changed = result.knownUids().getOrDefault(policy.getKey(), List.of()).stream()
                    .anyMatch(uid -> !rules.uids().contains(uid)) // removed
                    || announced.stream().anyMatch(uid -> modifiedSince(rules, uid, announcedSince));
            anyChanged |= changed;
            if (changed) continue;
            if (announced.stream().anyMatch(uid -> rules.uids().contains(uid) && !rules.modified().containsKey(uid))) {
                untimed = true;
            } else {
                unchanged.add(policy.getKey());
            }
        }
        boolean sharedAllowed = anyChanged;
        int extra = (int) unchanged.stream()
                .filter(policyId -> !sharedAllowed || !listedOnlyForSharedRules(result, policyId, announcedRules)).count();

        int missed = 0;
        Set<String> elsewhere = step.changedElsewhere(result.binding(), result.sessionUids(), announcedSince);
        Instant lookback = first.minus(UNANNOUNCED_LOOKBACK), until = last.plus(CLOCK_TOLERANCE);
        // A rule changed before the publish before belongs to that one.
        Instant unannouncedSince = step.publishBefore(result.binding(), first, result.sessionUids())
                .filter(previous -> previous.isAfter(lookback)).orElse(lookback);
        for (StoredPolicy policy : stored.values()) {
            if (listed.containsKey(policy.policyId()) || !policy.collectedAt().isAfter(last)) continue;
            var rules = step.document(policy.policyId()).flatMap(CpPolicyRuleTimes::of).orElse(null);
            if (rules == null) continue;
            unaccounted.removeAll(rules.uids());
            boolean changed = rules.modified().entrySet().stream().anyMatch(rule -> announced.contains(rule.getKey())
                    ? rule.getValue().isAfter(announcedSince)
                    : !elsewhere.contains(rule.getKey()) && rule.getValue().isAfter(unannouncedSince)
                            && !rule.getValue().isAfter(until));
            if (changed) missed++;
        }
        if (missed == 0 && !unaccounted.isEmpty()) missed = 1;

        if (missed == 0 && untimed) {
            notEvaluable(step, result, NO_RULE_TIMES, now);
            return;
        }
        step.checked(result.trialId(), missed > 0 ? MISSED : extra > 0 ? EXTRA : MATCH, null, missed, extra, now);
    }

    /** Whether every changed access rule the policy held when it was listed is also held by another listed policy. */
    private static boolean listedOnlyForSharedRules(Waiting result, String policyId, Set<String> announcedRules) {
        List<String> held = result.knownUids().getOrDefault(policyId, List.of()).stream().filter(announcedRules::contains).toList();
        return !held.isEmpty() && held.stream().allMatch(uid -> result.policyIds().stream().anyMatch(other ->
                !other.equals(policyId) && result.knownUids().getOrDefault(other, List.of()).contains(uid)));
    }

    private static boolean modifiedSince(CpPolicyRuleTimes.Result rules, String uid, Instant since) {
        Instant at = rules.modified().get(uid);
        return at != null && at.isAfter(since);
    }

    private static void notEvaluable(Step step, Waiting result, String reason, Instant now) {
        step.checked(result.trialId(), NOT_EVALUABLE, reason, null, null, now);
    }
}
