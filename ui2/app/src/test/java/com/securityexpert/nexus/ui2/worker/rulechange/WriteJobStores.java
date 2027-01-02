package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;

/**
 * The four stores of a write job kept in memory, for the end-to-end tests of both vendors: the service and the change
 * program work on the same jobs, as they do on the database.
 */
public final class WriteJobStores {

    /** One job as the database would hold it. */
    private static final class Held {
        private RuleChangeJobRepository.Job job;
        private RuleChangeJobRepository.Part part;
        private RuleChangeJobRepository.Write write;
        private String state = "CHECKED";
        private String reason;
        private String batch = "PLANNED";
        private final Map<Integer, RuleChangeRunRepository.WriteItem> items = new LinkedHashMap<>();
        private RuleChangeRunRepository.NewApproval approval;
        private boolean used;
        /** Of a take back: the write job it is made from. */
        private String source;
        private RuleChangeRunRepository.TakenValidationAnswer answer;
        private boolean answerTaken;
    }

    public final RuleChangeJobRepository jobs = mock(RuleChangeJobRepository.class);
    public final RuleChangeRunRepository runs = mock(RuleChangeRunRepository.class);
    public final RuleChangeSettingsRepository settings = mock(RuleChangeSettingsRepository.class);
    public final RuleChangeCopyStore copies = mock(RuleChangeCopyStore.class);
    private final String target;
    private final Instant now;
    private final Map<String, Held> held = new LinkedHashMap<>();
    private final List<RuleChangeRunRepository.Request> requests = new ArrayList<>();
    private final Map<String, RuleChangeCopyStore.Stored> stored = new LinkedHashMap<>();
    /** What a person does while a run waits for the answer to a validation warning; gets the job id. */
    public Consumer<String> whenAsked = jobId -> {
    };
    /** By job id: what its rehearsal observed, by {@code "T6 PLACED_ABOVE"}. */
    private final Map<String, Map<String, String>> facts = new LinkedHashMap<>();

    /** @param now when every run of the tests happened */
    public WriteJobStores(String manager, String target, String credential, Instant now) {
        this.target = target;
        this.now = now;
        when(settings.dailyRuleLimit(manager)).thenReturn(200);
        when(settings.jobRuleLimit(manager)).thenReturn(3);
        when(settings.accountExists(credential)).thenReturn(true);
        when(settings.accountAllowed(credential, manager)).thenReturn(true);
        records();
        run();
        copies();
        answers();
    }

    private void records() {
        doAnswer(call -> {
            Held one = new Held();
            one.job = call.getArgument(0);
            one.part = call.getArgument(1);
            one.write = call.getArgument(2);
            for (var item : one.write.items()) {
                one.items.put(item.seq(), new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(), item.name(),
                        item.state(), item.note(), null, item.requestLine(), null));
            }
            held.put(one.job.jobId(), one);
            return null;
        }).when(jobs).createWrite(any(), any(), any(), anyString());
        doAnswer(call -> {
            Held one = new Held();
            one.job = call.getArgument(0);
            one.part = call.getArgument(1);
            one.write = call.getArgument(2);
            one.source = call.getArgument(3);
            Map<Integer, String> uids = call.getArgument(4);
            for (var item : one.write.items()) {
                one.items.put(item.seq(), new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(), item.name(),
                        item.state(), item.note(), uids.get(item.seq()), item.requestLine(), null));
            }
            held.put(one.job.jobId(), one);
            return null;
        }).when(jobs).createTakeBack(any(), any(), any(), anyString(), any(), anyString());
        when(jobs.find(anyString())).thenAnswer(call -> Optional.ofNullable(held.get(call.<String>getArgument(0)))
                .map(one -> new RuleChangeJobRepository.Stored(current(one), List.of(one.part), List.of())));
        when(jobs.findWrite(anyString())).thenAnswer(call -> Optional.ofNullable(held.get(call.<String>getArgument(0)))
                .map(one -> new RuleChangeJobRepository.Write(one.write.rehearsal(), one.write.header(),
                        one.write.items().stream().map(item -> {
                            var now = one.items.get(item.seq());
                            return new RuleChangeJobRepository.WriteItem(item.seq(), item.kind(), item.name(),
                                    item.requestLine(), item.requestBodyJson(), now.state(), now.note(),
                                    now.usedName());
                        }).toList())));
        when(jobs.rehearsal(anyString(), any(), any(), any()))
                .thenAnswer(call -> rehearsal(call.getArgument(0), call.getArgument(2), call.getArgument(3)));
    }

    private void run() {
        when(runs.job(anyString())).thenAnswer(call -> Optional.ofNullable(held.get(call.<String>getArgument(0)))
                .map(one -> new RuleChangeRunRepository.RunJob(one.job.jobId(), one.job.action(), one.state, 1,
                        one.job.digest(), 0, 100, "", "GO_ON", 30, 1, null, one.job.selectedRules(),
                        one.part.managerId(), one.source, false, one.reason)));
        when(runs.approveWrite(any(), any(), anyString(), anyString(), anyString())).thenAnswer(call -> {
            Held one = held.get(call.<RuleChangeRunRepository.RunJob>getArgument(0).jobId());
            one.approval = call.getArgument(1);
            one.state = "APPROVED";
            return RuleChangeRunRepository.Approved.DONE;
        });
        when(runs.approvalOfEngineJob(anyString())).thenAnswer(call -> held.values().stream()
                .filter(one -> one.approval != null && one.approval.engineJobId().equals(call.getArgument(0)))
                .findFirst().map(this::approval));
        when(runs.latestApproval(anyString())).thenAnswer(call -> Optional
                .ofNullable(held.get(call.<String>getArgument(0))).filter(one -> one.approval != null)
                .map(this::approval));
        when(runs.engineRuns(anyString())).thenAnswer(call -> Optional
                .ofNullable(held.get(call.<String>getArgument(0))).filter(one -> one.approval != null)
                .map(one -> List.of(new RuleChangeRunRepository.EngineRun(one.approval.engineJobId(), "RUN", now,
                        "COMPLETED")))
                .orElse(List.of()));
        when(runs.writeOrder(anyString())).thenAnswer(call -> Optional.ofNullable(held.get(call.<String>getArgument(0)))
                .map(one -> new RuleChangeRunRepository.WriteOrder(one.write.rehearsal(), one.write.header().layer(),
                        one.write.header().anchorUid(), one.write.header().anchorName(),
                        one.write.header().requestLines(), one.write.header().planJson(), one.part.managerId(),
                        one.part.target(), one.part.policyName(), List.copyOf(one.items.values()), one.part.vendor())));
        when(runs.writeItems(anyString())).thenAnswer(call -> List.copyOf(held.get(call.<String>getArgument(0)).items
                .values()));
        doAnswer(call -> {
            item(call.getArgument(0), call.getArgument(1), call.getArgument(2), call.getArgument(3),
                    call.getArgument(4), null);
            return null;
        }).when(runs).setWriteItem(anyString(), anyInt(), anyString(), any(), any());
        doAnswer(call -> {
            item(call.getArgument(0), call.getArgument(1), "SKIPPED", call.getArgument(2), call.getArgument(3),
                    call.getArgument(4));
            return null;
        }).when(runs).reuseWriteItem(anyString(), anyInt(), anyString(), anyString(), anyString());
        doAnswer(call -> {
            item(call.getArgument(0), call.getArgument(1), "TAKEN_BACK", call.getArgument(2), null, null);
            return null;
        }).when(runs).takenBack(anyString(), anyInt(), anyString());
        when(runs.moveJob(anyString(), anyString(), anyString(), any(), anyString())).thenAnswer(call -> {
            Held one = held.get(call.<String>getArgument(0));
            if (!one.state.equals(call.getArgument(1))) {
                return false;
            }
            assertTrue(RuleChangeTransitions.allowed(RuleChangeTransitions.JOB, one.state, call.getArgument(2)));
            one.state = call.getArgument(2);
            one.reason = call.getArgument(3);
            one.used = true;
            return true;
        });
        when(runs.batches(anyString())).thenAnswer(call -> List.of(new RuleChangeRunRepository.Batch(1, target,
                held.get(call.<String>getArgument(0)).batch)));
        doAnswer(call -> {
            held.get(call.<String>getArgument(0)).batch = call.getArgument(2);
            return null;
        }).when(runs).setBatch(anyString(), anyInt(), anyString());
        when(runs.intent(anyString(), anyInt(), anyString(), anyString(), anyBoolean(), anyInt(), anyString()))
                .thenAnswer(call -> {
                    requests.add(new RuleChangeRunRepository.Request(requests.size() + 1, call.getArgument(0),
                            call.getArgument(1), call.getArgument(2), call.getArgument(3), call.getArgument(4),
                            call.getArgument(5), call.getArgument(6), null, "", null));
                    return (long) requests.size();
                });
        doAnswer(call -> {
            int index = Math.toIntExact(call.<Long>getArgument(0)) - 1;
            var row = requests.get(index);
            requests.set(index, new RuleChangeRunRepository.Request(row.id(), row.jobId(), row.batch(), row.ruleUid(),
                    row.step(), row.takeBack(), row.round(), row.requestSha256(), call.getArgument(1),
                    call.getArgument(2), now));
            return null;
        }).when(runs).complete(anyLong(), anyString(), any());
        when(runs.requests(anyString())).thenAnswer(call -> requests.stream()
                .filter(row -> row.jobId().equals(call.getArgument(0))).toList());
        when(runs.dailyRuleLimit(anyString())).thenReturn(Optional.empty());
        doAnswer(call -> {
            facts.computeIfAbsent(call.getArgument(0), job -> new LinkedHashMap<>())
                    .putIfAbsent(call.getArgument(1) + " " + call.getArgument(2), call.getArgument(3));
            return null;
        }).when(runs).rehearsalFact(anyString(), anyString(), anyString(), anyString());
        when(runs.rehearsalOf(anyString())).thenAnswer(call -> {
            Held one = held.get(call.<String>getArgument(0));
            return rehearsal(one.part.managerId(), one.write.header().requestLines(),
                    one.write.header().planJson());
        });
        when(runs.jobRuleLimit(anyString())).thenReturn(Optional.empty());
    }

    /** A validation warning: the job waits, a person answers through the service and the waiting run takes the answer. */
    private void answers() {
        when(runs.answerValidation(anyString(), anyString(), anyString(), anyString())).thenAnswer(call -> {
            Held one = held.get(call.<String>getArgument(0));
            if (!"WAITING_FOR_PERSON".equals(one.state)
                    || !RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER.equals(one.reason) || one.answer != null) {
                return false;
            }
            one.answer = new RuleChangeRunRepository.TakenValidationAnswer(
                    "VALIDATION_GO_ON".equals(call.getArgument(1)), call.getArgument(3), call.getArgument(2));
            return true;
        });
        when(runs.validationAnswerPending(anyString())).thenAnswer(call -> {
            Held one = held.get(call.<String>getArgument(0));
            return one.answer != null && !one.answerTaken;
        });
        when(runs.takeValidationAnswer(anyString(), anyString())).thenAnswer(call -> {
            String jobId = call.getArgument(0);
            Held one = held.get(jobId);
            if (one.answer == null) whenAsked.accept(jobId);
            if (one.answer == null || one.answerTaken) return Optional.empty();
            one.answerTaken = true;
            return Optional.of(one.answer);
        });
        when(jobs.validationAnswer(anyString())).thenAnswer(call -> Optional
                .ofNullable(held.get(call.<String>getArgument(0))).filter(one -> one.answerTaken)
                .map(one -> new RuleChangeJobRepository.ValidationAnswer(one.answer.goOn(), one.answer.by(),
                        one.answer.reason(), now.toString())));
        when(jobs.rehearsalFacts(anyString())).thenAnswer(call -> Map.copyOf(facts.getOrDefault(
                call.<String>getArgument(0), Map.of())));
    }

    private void copies() {
        doAnswer(call -> {
            stored.put(call.getArgument(0) + "/" + call.getArgument(1), call.getArgument(2));
            return null;
        }).when(copies).store(anyString(), anyInt(), any());
        when(copies.read(anyString(), anyInt())).thenAnswer(call -> Optional
                .ofNullable(stored.get(call.getArgument(0) + "/" + call.getArgument(1))));
        when(copies.batchNumbers(anyString())).thenAnswer(call -> stored.containsKey(call.getArgument(0) + "/1")
                ? List.of(1) : List.of());
    }

    /** As the SQL reads it: the rehearsal of the same order on the manager that ended DONE without a publish. */
    private Optional<RehearsalProof.Rehearsal> rehearsal(String managerId, List<String> lines, String planJson) {
        return held.values().stream().filter(one -> one.write.rehearsal() && "DONE".equals(one.state)
                && "REHEARSAL_NOT_PUBLISHED".equals(one.reason) && one.part.managerId().equals(managerId)
                && sameLines(one.write.header().requestLines(), lines)
                && written(one.write.header().planJson()).equals(written(planJson)))
                .reduce((older, newer) -> newer)
                .map(one -> new RehearsalProof.Rehearsal(facts.getOrDefault(one.job.jobId(), Map.of()),
                        one.items.values().stream().filter(item -> "OBJECT".equals(item.kind())
                                && "SKIPPED".equals(item.state()) && item.note() != null
                                && item.note().startsWith("REUSED"))
                                .map(RuleChangeRunRepository.WriteItem::name).collect(Collectors.toSet())));
    }

    /** A Palo Alto rehearsal holds the real run's lines without its last one, the commit. */
    private static boolean sameLines(List<String> rehearsal, List<String> lines) {
        return String.join(",", rehearsal).equals(String.join(",", lines))
                || (String.join(",", rehearsal) + ",rule_change_p9").equals(String.join(",", lines));
    }

    private static JsonNode written(String planJson) {
        try {
            return new ObjectMapper().readTree(planJson).path("write");
        } catch (JsonProcessingException unreadable) {
            throw new AssertionError(unreadable);
        }
    }

    private void item(String jobId, int seq, String state, String note, String managerUid, String usedName) {
        var items = held.get(jobId).items;
        var old = items.get(seq);
        assertTrue(RuleChangeTransitions.writeItemAllowed(old.state(), state), old.state() + " -> " + state);
        items.put(seq, new RuleChangeRunRepository.WriteItem(seq, old.kind(), old.name(), state, note,
                managerUid == null ? old.managerUid() : managerUid, old.requestLine(),
                usedName == null ? old.usedName() : usedName));
    }

    private static RuleChangeJobRepository.Job current(Held one) {
        var job = one.job;
        return new RuleChangeJobRepository.Job(job.jobId(), job.name(), job.action(), one.state, job.revision(),
                job.chosenCandidateId(), job.listMadeAt(), job.tickedClasses(), job.firstBatch(),
                job.rulesPerCommit(), job.description(), job.afterBatch(), job.commitWaitMinutes(),
                job.stopAfterFailures(), job.startAt(), job.digest(), job.lineCount(), job.selectedRules(),
                job.partCount(), job.candidatesJson(), job.createdAt(), job.updatedAt(), job.checkedAt(),
                job.cancelledAt());
    }

    private RuleChangeRunRepository.Approval approval(Held one) {
        return new RuleChangeRunRepository.Approval(one.approval.approvalId(), one.job.jobId(), 1,
                one.approval.digest(), one.job.digest(), one.approval.credentialReferenceId(),
                one.approval.engineJobId(), now, now.plus(Duration.ofHours(24)), one.used, false, false);
    }
}
