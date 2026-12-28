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
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies;
import com.securityexpert.nexus.ui2.persistence.policy.CpPolicyContentDigest;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Binding;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Result;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Session;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Step;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.StoredChange;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.StoredPolicy;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Waiting;

/**
 * The silent trial of "read at publish" (PO 2026-12-28): it records which policies a published change WOULD have read, or why
 * that is not determined, and after the next completed read of the domain whether the policies that really changed were among
 * them. It starts no read, submits no job, marks no trigger scope, sends nothing to a manager and reads no switch.
 *
 * <p>Sessions of one source published within {@link #QUIET} of each other form one result, judged when the newest message of
 * them is that old. One result is one short transaction; policy documents are read one at a time, so the memory of a result is
 * that of its largest single policy plus one digest per rule.</p>
 */
public final class PolicyPublishTrialRunner {

    private static final Logger LOG = Logger.getLogger(PolicyPublishTrialRunner.class.getName());

    /** The quiet time of the trigger (design: 90 s). */
    static final Duration QUIET = Duration.ofSeconds(90);
    static final int MAX_SOURCES_PER_PASS = 20;
    static final int MAX_CHECKS_PER_PASS = 10;
    static final int MAX_SESSIONS_PER_RESULT = 100;
    /** Above this many changes in one result nothing is narrowed (the cap one session already has). */
    static final int MAX_CHANGES_PER_RESULT = 2_000;

    static final String NOT_BOUND = "NOT_BOUND";
    static final String MATCH = "MATCH", MISSED = "MISSED", EXTRA = "EXTRA", NOT_EVALUABLE = "NOT_EVALUABLE";
    static final String NO_EARLIER_COPY = "NO_EARLIER_COPY", READ_OVERLAPPED = "READ_OVERLAPPED",
            ANOTHER_PUBLISH = "ANOTHER_PUBLISH", READ_INCOMPLETE = "READ_INCOMPLETE", NOT_READ_AGAIN = "NOT_READ_AGAIN";

    private final PolicyPublishTrialRepository trials;

    public PolicyPublishTrialRunner(PolicyPublishTrialRepository trials) {
        this.trials = Objects.requireNonNull(trials, "trials");
    }

    /** One bounded pass at {@code now}: judges quiet publishes, then checks results whose domain was read again. */
    public void runOnce(Instant now) {
        Objects.requireNonNull(now, "now");
        for (String sourceId : trials.quietSources(now.minus(QUIET), MAX_SOURCES_PER_PASS)) {
            attempt(() -> trials.exclusive(step -> {
                judge(step, sourceId, now);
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
     * The first group of {@code pending} (in publish order): the sessions published within {@link #QUIET} of the one before.
     * Empty when there is none or a message of the group is younger than {@link #QUIET}.
     */
    static List<Session> quietGroup(List<Session> pending, Instant now) {
        List<Session> group = new ArrayList<>();
        for (Session session : pending) {
            if (!group.isEmpty() && Duration.between(group.get(group.size() - 1).publishedAt(), session.publishedAt())
                    .compareTo(QUIET) > 0) break;
            group.add(session);
        }
        return group.stream().anyMatch(s -> s.lastSeenAt().isAfter(now.minus(QUIET))) ? List.of() : group;
    }

    private void judge(Step step, String sourceId, Instant now) {
        List<Session> group = quietGroup(step.pending(sourceId, MAX_SESSIONS_PER_RESULT), now);
        if (group.isEmpty()) return;
        List<String> uids = group.stream().map(Session::sessionUid).toList();
        Instant first = group.get(0).publishedAt(), last = group.get(group.size() - 1).publishedAt();
        Binding binding = step.binding(sourceId).orElse(null);
        if (binding == null) {
            step.save(new Result(UUID.randomUUID(), sourceId, null, uids, first, last, now, NOT_BOUND, List.of(), null, null,
                    null, null, null));
            return;
        }

        Map<String, List<StoredChange>> bySession = step.changes(sourceId, uids, MAX_CHANGES_PER_RESULT + 1);
        List<StoredChange> changes = bySession.values().stream().flatMap(List::stream).toList();
        boolean tooMany = changes.size() > MAX_CHANGES_PER_RESULT || group.stream().anyMatch(Session::tooMany);
        Set<String> changedUids = new HashSet<>();
        changes.forEach(c -> changedUids.add(c.objectUid()));
        List<StoredPolicy> domain = step.policies(binding);

        Map<String, String> digests = new LinkedHashMap<>();
        Set<String> found = new HashSet<>();
        Set<String> loaded = new HashSet<>();
        java.util.function.Function<String, Optional<String>> load = policyId -> {
            Optional<String> document = step.document(policyId);
            if (loaded.add(policyId)) {
                document.flatMap(text -> CpPolicyContentDigest.of(text, changedUids)).ifPresent(digest -> {
                    digests.put(policyId, digest.sha256());
                    found.addAll(digest.foundRuleUids());
                });
            }
            return document;
        };

        CpChangedPolicies.Answer answer;
        if (!tooMany && uids.stream().anyMatch(uid -> !bySession.containsKey(uid))) {
            // One published session whose changes were not seen leaves the whole group undetermined.
            answer = new CpChangedPolicies.NotDetermined(CpChangedPolicies.Reason.NO_CHANGES_SEEN);
        } else {
            answer = CpChangedPolicies.calculate(
                    new CpChangedPolicies.Session(changes.stream().map(PolicyPublishTrialRunner::change).toList(), tooMany),
                    domain.stream().map(p -> new CpChangedPolicies.StoredPolicy(p.policyId(), () -> load.apply(p.policyId())))
                            .toList());
        }
        // The calculation stops early; the uid count and the earlier copy need every stored policy once.
        domain.stream().filter(p -> !loaded.contains(p.policyId())).forEach(p -> load.apply(p.policyId()));
        int uidFound = found.size(), uidNotFound = changedUids.size() - found.size();

        if (answer instanceof CpChangedPolicies.NotDetermined undetermined) {
            step.save(new Result(UUID.randomUUID(), sourceId, binding, uids, first, last, now, undetermined.reason().name(),
                    List.of(), uidFound, uidNotFound, null, null, null));
            return;
        }
        List<String> wouldRead = ((CpChangedPolicies.Read) answer).policyIds();
        String unusable = earlierCopyProblem(step, binding, domain, digests, uids, first);
        step.save(new Result(UUID.randomUUID(), sourceId, binding, uids, first, last, now, null, wouldRead, uidFound,
                uidNotFound, unusable == null ? digests : null, unusable == null ? null : NOT_EVALUABLE, unusable));
    }

    /** Null when the stored copies are proven to be from before the publish, else the closed reason they are not. */
    private static String earlierCopyProblem(Step step, Binding binding, List<StoredPolicy> domain,
            Map<String, String> digests, List<String> uids, Instant first) {
        if (digests.size() != domain.size() || domain.stream().anyMatch(p -> !p.collectedAt().isBefore(first))
                || step.readSince(binding, first)) {
            return NO_EARLIER_COPY;
        }
        if (step.readOverlapped(binding, first)) return READ_OVERLAPPED;
        Instant lastRead = step.lastCompleteReadBefore(binding, first).orElse(null);
        if (lastRead == null) return NO_EARLIER_COPY;
        // A publish between that read and this one is already missing from the copy.
        return step.otherPublish(binding, lastRead, first, uids) ? ANOTHER_PUBLISH : null;
    }

    private static CpChangedPolicies.Change change(StoredChange stored) {
        return new CpChangedPolicies.Change(
                "MODIFY_RULE".equals(stored.operation()) ? CpChangedPolicies.Operation.MODIFY : CpChangedPolicies.Operation.OTHER,
                "ACCESS_CONTROL_RULE".equals(stored.objectType()) ? CpChangedPolicies.ObjectKind.RULE
                        : CpChangedPolicies.ObjectKind.OTHER,
                stored.objectUid());
    }

    private void check(Step step, Waiting result, Instant now) {
        var read = step.nextRead(result.binding(), result.lastPublishedAt()).orElse(null);
        if (read == null) return;
        Instant finished = read.finishedAt() == null ? now : read.finishedAt();
        if (step.otherPublish(result.binding(), result.firstPublishedAt().minusMillis(1), finished, result.sessionUids())) {
            notEvaluable(step, result, ANOTHER_PUBLISH, now);
            return;
        }
        if ("REUSED".equals(read.status())) {
            notEvaluable(step, result, NOT_READ_AGAIN, now);
            return;
        }
        if (!"COLLECTED".equals(read.status()) || !read.complete()) {
            notEvaluable(step, result, READ_INCOMPLETE, now);
            return;
        }
        Map<String, String> current = new LinkedHashMap<>();
        for (StoredPolicy policy : step.policies(result.binding())) {
            var digest = step.document(policy.policyId()).flatMap(text -> CpPolicyContentDigest.of(text, Set.of()));
            if (digest.isEmpty()) {
                notEvaluable(step, result, READ_INCOMPLETE, now);
                return;
            }
            current.put(policy.policyId(), digest.get().sha256());
        }
        if (result.earlierDigests() == null) {
            notEvaluable(step, result, NO_EARLIER_COPY, now);
            return;
        }
        Set<String> differing = new HashSet<>(current.keySet());
        differing.addAll(result.earlierDigests().keySet());
        differing.removeIf(id -> Objects.equals(current.get(id), result.earlierDigests().get(id)));
        Set<String> predicted = new HashSet<>(result.policyIds());
        int missed = (int) differing.stream().filter(id -> !predicted.contains(id)).count();
        int extra = (int) predicted.stream().filter(id -> !differing.contains(id)).count();
        step.checked(result.trialId(), missed > 0 ? MISSED : extra > 0 ? EXTRA : MATCH, null, missed, extra, now);
    }

    private static void notEvaluable(Step step, Waiting result, String reason, Instant now) {
        step.checked(result.trialId(), NOT_EVALUABLE, reason, null, null, now);
    }
}
