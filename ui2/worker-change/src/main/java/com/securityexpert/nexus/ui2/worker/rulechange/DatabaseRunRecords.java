package com.securityexpert.nexus.ui2.worker.rulechange;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/** The run's interfaces on the database (V466, V474); every write is committed before the method returns. */
public final class DatabaseRunRecords implements ApprovedJobs, ChangeLedger, RuleCopies, RunStates, WriteRecords {

    private static final String ACTOR = "system:rule_change";
    private static final Logger LOG = Logger.getLogger(DatabaseRunRecords.class.getName());
    private static final ObjectMapper JSON = new ObjectMapper();

    private final RuleChangeRunRepository runs;
    private final RuleChangeCopyStore copies;

    /**
     * Sets of a source job held decrypted at once: a follow-up takes the rules in the source's order, so it stands on at
     * most two neighbouring sets. More would cost memory the change program does not have (512 MiB).
     */
    private static final int KEPT_SETS = 3;
    private String copiedJob;
    private final Map<String, Integer> batchOfRule = new HashMap<>();
    private final Set<Integer> readBatches = new HashSet<>();
    private final Map<Integer, Map<String, RuleCopy>> keptSets = new LinkedHashMap<>(8, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, Map<String, RuleCopy>> eldest) {
            return size() > KEPT_SETS;
        }
    };

    public DatabaseRunRecords(RuleChangeRunRepository runs, RuleChangeCopyStore copies) {
        this.runs = Objects.requireNonNull(runs, "runs");
        this.copies = Objects.requireNonNull(copies, "copies");
    }

    /**
     * Answers only while the single-use approval is open, or was used by the run that is still going, and only when the
     * digest of what would be sent now equals the approved one.
     */
    @Override
    public Optional<ApprovedJob> approved(String engineJobId) {
        var approval = runs.approvalOfEngineJob(engineJobId)
                .or(() -> runs.jobOfDecision(engineJobId).flatMap(runs::latestApproval));
        if (approval.isEmpty()) return Optional.empty();
        RuleChangeRunRepository.Approval approved = approval.get();
        var job = runs.job(approved.jobId()).orElse(null);
        if (job == null || approved.revision() != job.revision() || !approved.recordDigest().equals(job.recordDigest())) {
            return Optional.empty();
        }
        boolean started = approved.used()
                && (job.state().equals("RUNNING") || job.state().equals("WAITING_FOR_PERSON"));
        // A comparison a person asked for reads with the approval the run used.
        boolean comparing = approved.used() && comparable(job.state(), job.stateReason())
                && runs.decisionOfEngineJob(engineJobId).filter("COMPARE"::equals).isPresent();
        // The release of an ended job's lock signs in with the account of the approval the run used.
        boolean releasing = approved.used() && ended(job.state()) && releasesLock(engineJobId);
        if (!(started || comparing || releasing || approved.open() && job.state().equals("APPROVED"))) {
            return Optional.empty();
        }
        if (job.action().equals(Action.WRITE.name())) {
            return writeJob(job, approved);
        }
        // A delete job with an order is the take back of a write job.
        if (job.action().equals(Action.DELETE.name())) {
            var order = runs.writeOrder(job.jobId());
            if (order.isPresent()) {
                return takeBackJob(job, approved, order.get());
            }
        }
        List<RuleChangeRunRepository.RunRule> rules = runs.rules(job.jobId());
        if (rules.isEmpty() || rules.stream().anyMatch(rule -> rule.contentDigest() == null)
                || !RuleChangeRunRepository.approvalDigest(job, approved.credentialReferenceId(), rules)
                        .equals(approved.digest())) {
            return Optional.empty();
        }
        Map<Integer, List<RuleChangeRunRepository.RunRule>> batches = new LinkedHashMap<>();
        rules.forEach(rule -> batches.computeIfAbsent(rule.batch(), n -> new ArrayList<>()).add(rule));
        List<ApprovedBatch> approvedBatches = batches.entrySet().stream()
                .map(entry -> new ApprovedBatch(entry.getKey(), entry.getValue().get(0).target(), entry.getValue().stream()
                        .map(rule -> new ApprovedRule(rule.uid(), rule.name(),
                                // Panorama: pre or post; Check Point: the access layer.
                                "PAN".equals(rule.vendor()) ? rule.rulebase().toLowerCase(Locale.ROOT)
                                        : rule.layerOrOwner(), rule.contentDigest()))
                        .toList()))
                .toList();
        Settings settings = new Settings(Optional.of(job.description()).filter(text -> !text.isBlank()),
                job.afterBatch().equals("WAIT"), Duration.ofMinutes(job.commitWaitMinutes()), job.stopAfterFailures());
        return Optional.of(new ApprovedJob(job.jobId(), Action.valueOf(job.action()),
                "PAN".equals(rules.get(0).vendor()) ? RuleChangeVendor.PALO_ALTO : RuleChangeVendor.CHECK_POINT,
                job.managerDeviceId(), approved.credentialReferenceId(), settings,
                Optional.ofNullable(job.sourceJobId()), approvedBatches));
    }

    /**
     * A write job: the order the digest covers is read from the stored plan and the digest is computed again from it, for
     * the job's record and for the approval. Anything that does not fit gives no job.
     */
    private Optional<ApprovedJob> writeJob(RuleChangeRunRepository.RunJob job,
            RuleChangeRunRepository.Approval approved) {
        RuleChangeRunRepository.WriteOrder stored = runs.writeOrder(job.jobId()).orElse(null);
        if (stored == null) {
            return Optional.empty();
        }
        RuleChangeDigest.Write order;
        Map<String, String> settings;
        List<RuleChangeRequestLine> lines = new ArrayList<>();
        try {
            JsonNode plan = JSON.readTree(stored.planJson());
            order = JSON.treeToValue(plan.path("write"), RuleChangeDigest.Write.class);
            // The stored JSON does not keep the order of the keys.
            settings = RuleChangeDigest.writeSettings(plan.path("settings").path("rehearsal").asText(),
                    plan.path("settings").path("level").asText());
            for (String gateId : stored.requestLines()) {
                lines.add(line(gateId));
            }
        } catch (JsonProcessingException | IllegalArgumentException unreadable) {
            return Optional.empty();
        }
        if (order == null || !order.managerId().equals(stored.managerId()) || !order.target().equals(stored.target())
                || !order.anchorUid().equals(stored.anchorUid()) || !fits(order.merge(), order.rules().size(), stored)
                || !settings.get("rehearsal").equals(Boolean.toString(stored.rehearsal()))
                || !RuleChangeDigest.write(null, settings, stored.requestLines(), order).equals(job.recordDigest())
                || !RuleChangeDigest.write(approved.credentialReferenceId(), settings, stored.requestLines(), order)
                        .equals(approved.digest())) {
            return Optional.empty();
        }
        WriteOrder write = new WriteOrder(stored.rehearsal(), stored.layer(), stored.policyName(), stored.anchorName(),
                lines, order, stored.items().stream()
                        .map(item -> new WriteItem(item.seq(), item.kind(), item.name())).toList());
        Settings run = new Settings(Optional.empty(), false, Duration.ofMinutes(job.commitWaitMinutes()),
                job.stopAfterFailures());
        RuleChangeVendor vendor = "PAN".equals(stored.vendor()) ? RuleChangeVendor.PALO_ALTO
                : RuleChangeVendor.CHECK_POINT;
        return Optional.of(new ApprovedJob(job.jobId(), Action.WRITE, vendor, stored.managerId(),
                approved.credentialReferenceId(), run, Optional.empty(),
                List.of(new ApprovedBatch(1, stored.target(), List.of())), Optional.of(write)));
    }

    /**
     * A take back: what the digest covers is read from the stored plan and the digest is computed again from it, for the
     * job's record and for the approval. The items must be the rules of that order.
     */
    private Optional<ApprovedJob> takeBackJob(RuleChangeRunRepository.RunJob job,
            RuleChangeRunRepository.Approval approved, RuleChangeRunRepository.WriteOrder stored) {
        RuleChangeDigest.TakeBack order;
        List<RuleChangeRequestLine> lines = new ArrayList<>();
        try {
            order = JSON.treeToValue(JSON.readTree(stored.planJson()).path("takeBack"), RuleChangeDigest.TakeBack.class);
            for (String gateId : stored.requestLines()) {
                lines.add(line(gateId));
            }
        } catch (JsonProcessingException | IllegalArgumentException unreadable) {
            return Optional.empty();
        }
        if (order == null || job.sourceJobId() == null || !order.sourceJobId().equals(job.sourceJobId())
                || !order.managerId().equals(stored.managerId()) || !order.target().equals(stored.target())
                || !order.anchorUid().equals(stored.anchorUid())
                || !stored.items().stream().filter(item -> "RULE".equals(item.kind())).map(item -> item.managerUid())
                        .toList().equals(order.rules().stream().map(RuleChangeDigest.CreatedRule::uid).toList())
                || !fits(order.merge(), order.rules().size(), stored)
                || !RuleChangeDigest.takeBack(null, stored.requestLines(), order).equals(job.recordDigest())
                || !RuleChangeDigest.takeBack(approved.credentialReferenceId(), stored.requestLines(), order)
                        .equals(approved.digest())) {
            return Optional.empty();
        }
        TakeBackOrder takeBack = new TakeBackOrder(stored.layer(), stored.anchorName(), lines, order, stored.items()
                .stream().map(item -> new WriteItem(item.seq(), item.kind(), item.name())).toList());
        Settings run = new Settings(Optional.empty(), false, Duration.ofMinutes(job.commitWaitMinutes()),
                job.stopAfterFailures());
        return Optional.of(new ApprovedJob(job.jobId(), Action.TAKE_BACK,
                "PAN".equals(stored.vendor()) ? RuleChangeVendor.PALO_ALTO : RuleChangeVendor.CHECK_POINT,
                stored.managerId(), approved.credentialReferenceId(), run, Optional.of(job.sourceJobId()),
                List.of(new ApprovedBatch(1, stored.target(), List.of())), Optional.empty(), Optional.of(takeBack)));
    }

    /**
     * The old rules a merge disables, or enables again, are its items in the same order and it has one merged rule; no
     * other order has such items.
     */
    private static boolean fits(RuleChangeDigest.Merge merge, int rules, RuleChangeRunRepository.WriteOrder stored) {
        List<String> old = merge == null ? List.of()
                : merge.oldRules().stream().map(RuleChangeDigest.OldRule::name).toList();
        return (merge == null || "CP".equals(stored.vendor()) && rules == 1 && old.size() >= 2)
                && stored.items().stream().filter(item -> "OLD_RULE".equals(item.kind()))
                        .map(RuleChangeRunRepository.WriteItem::name).toList().equals(old);
    }

    private static RuleChangeRequestLine line(String gateId) {
        return RuleChangeRequestLine.valueOf(gateId.substring("rule_change_".length()).toUpperCase(Locale.ROOT));
    }

    @Override
    public void takenBack(String sourceJobId, int seq, String note) {
        runs.takenBack(sourceJobId, seq, note);
    }

    @Override
    public ItemState item(String jobId, int seq) {
        return runs.writeItems(jobId).stream().filter(item -> item.seq() == seq).findFirst()
                .map(item -> new ItemState(RuleStatus.valueOf(item.state()), item.note(), item.managerUid()))
                .orElseThrow(() -> new IllegalStateException("RULE_CHANGE_ITEM: unknown item"));
    }

    @Override
    public void setItem(String jobId, int seq, RuleStatus state, String note, String managerUid) {
        runs.setWriteItem(jobId, seq, state.name(), note, managerUid);
    }

    @Override
    public void reused(String jobId, int seq, String note, String managerUid, String usedName) {
        runs.reuseWriteItem(jobId, seq, note, managerUid, usedName);
    }

    @Override
    public void fact(String jobId, String test, String fact, String value) {
        runs.rehearsalFact(jobId, test, fact, value);
    }

    @Override
    public int newRulesSince(String managerId, Instant since) {
        return runs.newRulesSince(managerId, since);
    }

    @Override
    public int dailyLimit(String managerId) {
        return runs.dailyRuleLimit(managerId).orElse(RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_DAY);
    }

    @Override
    public int jobLimit(String managerId) {
        return runs.jobRuleLimit(managerId).orElse(RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_JOB);
    }

    @Override
    public Optional<RehearsalProof.Rehearsal> rehearsal(String jobId) {
        return runs.rehearsalOf(jobId);
    }

    private static boolean ended(String state) {
        return state.equals("STOPPED") || state.equals("UNCLEAR") || state.equals("CANCELLED");
    }

    @Override
    public boolean releasesLock(String engineJobId) {
        return runs.decisionOfEngineJob(engineJobId).map("RELEASE_LOCK"::equals).orElse(false);
    }

    @Override
    public boolean anotherJobAtWork(String jobId) {
        return runs.anotherJobAtWork(jobId);
    }

    /** The job states a person may ask to compare in: unclear, or settled after that. */
    static boolean comparable(String state, String stateReason) {
        return state.equals("UNCLEAR") || state.equals("STOPPED") && "SETTLED".equals(stateReason);
    }

    @Override
    public void giveBack(String engineJobId) {
        runs.giveBack(engineJobId, ACTOR);
    }

    @Override
    public Optional<Decision> takeDecision(String jobId) {
        return runs.takeDecision(jobId, ACTOR).map(Decision::valueOf);
    }

    @Override
    public Optional<ValidationAnswer> takeValidationAnswer(String jobId) {
        return runs.takeValidationAnswer(jobId, ACTOR)
                .map(taken -> new ValidationAnswer(taken.goOn(), taken.by(), taken.reason()));
    }

    @Override
    public long intent(Key key, String requestSha256) {
        return runs.intent(key.jobId(), key.batch(), key.ruleUid(), key.step().name(), key.takeBack(), key.round(),
                requestSha256);
    }

    @Override
    public void complete(long rowId, Outcome outcome, String detail) {
        runs.complete(rowId, outcome.name(), detail);
    }

    @Override
    public List<Row> rows(String jobId) {
        return runs.requests(jobId).stream()
                .map(row -> new Row(row.id(), new Key(row.jobId(), row.batch(), row.ruleUid(), Step.valueOf(row.step()),
                        row.takeBack(), row.round()), row.requestSha256(),
                        Optional.ofNullable(row.outcome()).map(Outcome::valueOf), row.detail()))
                .toList();
    }

    @Override
    public void store(String jobId, int batch, RuleCopies.Stored stored) {
        copies.store(jobId, batch, new RuleChangeCopyStore.Stored(
                stored.copies().stream().map(c -> new RuleChangeCopyStore.Copy(c.ruleUid(), c.ruleName(), c.rulebase(),
                        c.order(), c.content(), c.oldText(), c.staysAbove(), c.staysBelow())).toList(),
                stored.baselines().stream().map(b -> new RuleChangeCopyStore.Baseline(b.rulebase(),
                        sealed(b.candidate()), sealed(b.running()))).toList()));
    }

    @Override
    public Optional<RuleCopies.Stored> read(String jobId, int batch) {
        return copies.read(jobId, batch).map(stored -> new RuleCopies.Stored(
                stored.copies().stream().map(DatabaseRunRecords::copy).toList(),
                stored.baselines().stream().map(b -> new Baseline(b.rulebase(), seen(b.candidate()), seen(b.running())))
                        .toList()));
    }

    /**
     * A follow-up asks for the copy of every rule it changes, so a set of the source job is decrypted once and kept while
     * its rules are asked for, not once per rule. The sets of a job never change.
     */
    @Override
    public synchronized Optional<RuleCopy> copyOf(String sourceJobId, String ruleUid) {
        if (!sourceJobId.equals(copiedJob)) {
            copiedJob = sourceJobId;
            batchOfRule.clear();
            readBatches.clear();
            keptSets.clear();
        }
        Integer batch = batchOfRule.get(ruleUid);
        if (batch == null) {
            for (int number : copies.batchNumbers(sourceJobId)) {
                if (readBatches.contains(number)) continue;
                keep(sourceJobId, number);
                if (batchOfRule.containsKey(ruleUid)) break;
            }
            batch = batchOfRule.get(ruleUid);
            if (batch == null) return Optional.empty();
        }
        Map<String, RuleCopy> set = keptSets.get(batch);
        return Optional.ofNullable((set == null ? keep(sourceJobId, batch) : set).get(ruleUid));
    }

    private Map<String, RuleCopy> keep(String sourceJobId, int batch) {
        Map<String, RuleCopy> set = new HashMap<>();
        copies.read(sourceJobId, batch).ifPresent(stored -> stored.copies()
                .forEach(c -> set.putIfAbsent(c.ruleUid(), copy(c))));
        set.keySet().forEach(uid -> batchOfRule.putIfAbsent(uid, batch));
        readBatches.add(batch);
        keptSets.put(batch, set);
        return set;
    }

    @Override
    public List<LeftExecuting> leftExecuting() {
        return runs.leftExecuting().stream().map(left -> new LeftExecuting(left.engineJobId(), left.leaseEpoch(),
                JobStatus.valueOf(left.jobState()), "COMPARE".equals(left.kind()), left.reason(),
                "TAKE_BACK".equals(left.kind()))).toList();
    }

    @Override
    public void endLeftExecuting(LeftExecuting left, String endState, String reason) {
        runs.endLeftExecuting(left.engineJobId(), left.leaseEpoch(), endState, reason, "system:worker");
    }

    @Override
    public JobStatus job(String jobId) {
        return JobStatus.valueOf(runs.job(jobId).orElseThrow().state());
    }

    @Override
    public String reason(String jobId) {
        return runs.job(jobId).orElseThrow().stateReason();
    }

    @Override
    public boolean takeBackRun(String engineJobId) {
        return runs.decisionOfEngineJob(engineJobId).map("TAKE_BACK"::equals).orElse(false);
    }

    @Override
    public boolean moveJob(String jobId, JobStatus from, JobStatus to, String reason) {
        return runs.moveJob(jobId, from.name(), to.name(), reason, ACTOR);
    }

    @Override
    public BatchStatus batch(String jobId, int batch) {
        return runs.batches(jobId).stream().filter(b -> b.number() == batch).findFirst()
                .map(b -> BatchStatus.valueOf(b.state())).orElse(BatchStatus.PLANNED);
    }

    @Override
    public void setBatch(String jobId, int batch, BatchStatus status) {
        runs.setBatch(jobId, batch, status.name());
    }

    @Override
    public RuleStatus rule(String jobId, int batch, String ruleUid) {
        return runs.ruleState(jobId, batch, ruleUid).map(RuleStatus::valueOf).orElse(RuleStatus.PLANNED);
    }

    @Override
    public void setRule(String jobId, int batch, String ruleUid, RuleStatus status, String note) {
        runs.setRule(jobId, batch, ruleUid, status.name(), note);
    }

    @Override
    public void pendingRules(String jobId, int batch, int count) {
        runs.setBatchPendingRules(jobId, batch, count);
    }

    /** Logged without a name; the mails are sent by the service from the recorded state (route {@code rule_change}). */
    @Override
    public void notice(String jobId, Notice notice, int rules) {
        LOG.info(() -> "rule_change_notice: job=" + jobId + " notice=" + notice + " rules=" + rules);
    }

    @Override
    public boolean cancelRequested(String jobId) {
        return runs.job(jobId).map(RuleChangeRunRepository.RunJob::cancelRequested).orElse(false);
    }

    @Override
    public void provenContent(String jobId, int batch, String ruleUid, String contentDigest) {
        runs.provenDigest(jobId, batch, ruleUid, contentDigest);
    }

    private static RuleCopy copy(RuleChangeCopyStore.Copy c) {
        return new RuleCopy(c.ruleUid(), c.ruleName(), c.rulebase(), c.order(), c.content(), c.oldText(),
                c.staysAbove(), c.staysBelow());
    }

    private static List<RuleChangeCopyStore.Seen> sealed(List<RuleCopies.Seen> seen) {
        return seen.stream().map(s -> new RuleChangeCopyStore.Seen(s.uid(), s.name(), s.digest())).toList();
    }

    private static List<RuleCopies.Seen> seen(List<RuleChangeCopyStore.Seen> sealed) {
        return sealed.stream().map(s -> new RuleCopies.Seen(s.uid(), s.name(), s.digest())).toList();
    }
}
