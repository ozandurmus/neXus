package com.securityexpert.nexus.ui2.service.change;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService.Refusal;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Approve, watch, decide and finish (RULE_CHANGE_JOBS_CONTRACT sections 4 to 6). It writes Overwatch's own tables only:
 * what a person approves or decides becomes a queued job of the change program, which alone speaks to a manager.
 */
public final class RuleChangeRunService {

    static final Duration DELETE_WAIT = Duration.ofDays(7);
    private static final Set<String> DECISIONS = Set.of("CONTINUE", "COMMIT_AGAIN", "TAKE_BACK", "COMPARE");
    /** Rule states of a change that may have reached the manager and that a read can still prove. */
    private static final Set<String> UNPROVEN = Set.of("INTENT", "WRITTEN", "UNCLEAR");

    private final RuleChangeJobService jobs;
    private final RuleChangeJobRepository records;
    private final RuleChangeRunRepository runs;
    private final RuleChangeSettingsRepository settings;
    private final RuleChangeCopyStore copies;
    private final Function<Set<String>, List<Map<String, Object>>> installRows;
    private final TopologyNamePseudonymizer names;
    private final JobWindowPolicy windows;
    private final RuleChangeLock lock;

    /** @param copies null when the artefact store key is not there; the copy routes then answer 503 */
    public RuleChangeRunService(RuleChangeJobService jobs, RuleChangeJobRepository records, RuleChangeRunRepository runs,
            RuleChangeSettingsRepository settings, RuleChangeCopyStore copies,
            Function<Set<String>, List<Map<String, Object>>> installRows, TopologyNamePseudonymizer names,
            JobWindowPolicy windows, RuleChangeLock lock) {
        this.lock = Objects.requireNonNull(lock);
        this.jobs = Objects.requireNonNull(jobs);
        this.records = Objects.requireNonNull(records);
        this.runs = Objects.requireNonNull(runs);
        this.settings = Objects.requireNonNull(settings);
        this.copies = copies;
        this.installRows = Objects.requireNonNull(installRows);
        this.names = names;
        this.windows = Objects.requireNonNull(windows);
    }

    /** Why a delete needs a reason (all null: it does not). */
    record DeleteRule(String reasonCode, String installState, Instant freeFrom) {
    }

    /**
     * Contract section 5: a reason is needed within 7 days of the proven installation of the disable, or without a
     * disable job. Proven means every install row of the job's policies says INSTALLED with a time after our commit.
     */
    static DeleteRule deleteRule(boolean hasDisableJob, Optional<Instant> committedAt, List<Map<String, Object>> rows,
            Instant now) {
        if (!hasDisableJob) return new DeleteRule("NO_DISABLE_JOB", null, null);
        Instant installed = null;
        boolean proven = committedAt.isPresent() && !rows.isEmpty();
        for (Map<String, Object> row : proven ? rows : List.<Map<String, Object>>of()) {
            Instant at = row.get("installed_at") == null ? null : RuleChangeCheck.instant(String.valueOf(row.get("installed_at")));
            if (!"INSTALLED".equals(row.get("state")) || at == null || !at.isAfter(committedAt.get())) {
                proven = false;
                break;
            }
            if (installed == null || at.isAfter(installed)) installed = at;
        }
        if (!proven) return new DeleteRule("NOT_PROVEN_ON_FIREWALL", "NOT_PROVEN", null);
        Instant freeFrom = installed.plus(DELETE_WAIT);
        return new DeleteRule(now.isBefore(freeFrom) ? "WITHIN_7_DAYS" : null, "INSTALLED", freeFrom);
    }

    /**
     * The accepted commit the delete rule counts from: none when a batch that holds proven rules has no accepted commit
     * of its own (its rules were proven by a read alone), so another batch's commit never stands in for it.
     */
    static Optional<Instant> committedAt(Optional<Instant> lastAccepted, List<RuleChangeRunRepository.Request> requests,
            List<RuleChangeRunRepository.RunRule> rules) {
        Set<Integer> accepted = requests.stream()
                .filter(row -> "COMMIT".equals(row.step()) && "ACCEPTED".equals(row.outcome()))
                .map(RuleChangeRunRepository.Request::batch).collect(Collectors.toSet());
        boolean withoutCommit = rules.stream()
                .anyMatch(rule -> "PROVEN".equals(rule.state()) && !accepted.contains(rule.batch()));
        return withoutCommit ? Optional.empty() : lastAccepted;
    }

    /** @param credentialReferenceId the account the person has chosen, or null */
    public RuleChangeJobApi.ApprovalPreview preview(String jobId, String credentialReferenceId) {
        var job = job(jobId);
        var plan = runs.plan(job);
        DeleteRule delete = deleteRule(job);
        Instant from = job.startAt() != null && job.startAt().isAfter(windows.now()) ? job.startAt() : windows.now();
        var managers = plan.stream().map(RuleChangeRunRepository.RunRule::managerId).distinct().toList();
        List<String> blockers = blockers(plan, managers, credentialReferenceId);
        return new RuleChangeJobApi.ApprovalPreview(job.jobId(), job.state(), job.recordDigest(), plan.size(),
                managers.size() == 1 ? managers.get(0) : null, windows.businessHours().inside(from),
                delete.reasonCode() != null, delete.reasonCode(), delete.installState(),
                delete.freeFrom() == null ? null : delete.freeFrom().toString(),
                (int) plan.stream().filter(rule -> rule.contentDigest() == null).count(), blockers);
    }

    /** The switches and permissions of contract sections 3 and 8 that would stop a run now, read afresh. */
    private List<String> blockers(List<RuleChangeRunRepository.RunRule> plan, List<String> managers,
            String credentialReferenceId) {
        List<String> blockers = new ArrayList<>();
        if (!lock.enabled()) blockers.add(RuleChangeRefusal.RULE_CHANGE_LOCKED.name());
        if (plan.isEmpty()) return blockers;
        if (!settings.vendorEnabled(vendor(plan))) blockers.add(RuleChangeRefusal.VENDOR_SWITCH_OFF.name());
        if (plan.stream().anyMatch(rule -> !settings.targetAllowed(rule.managerId(), rule.target()))) {
            blockers.add(RuleChangeRefusal.TARGET_NOT_PERMITTED.name());
        }
        if (managers.size() != 1) return blockers;
        String manager = managers.get(0);
        if (settings.manager(manager).isEmpty()) {
            blockers.add("NOT_A_MANAGEMENT_SERVER");
            return blockers;
        }
        if (settings.managerReadsPaused(manager)) blockers.add(RuleChangeRefusal.MANAGER_READS_PAUSED.name());
        var certificates = settings.certificates().stream()
                .filter(entry -> entry.managerDeviceId().equals(manager)).toList();
        // No certificate seen at all does not block: the first run is what shows it to a person.
        if (certificates.stream().anyMatch(entry -> "PENDING".equals(entry.status()))) {
            blockers.add(certificates.stream().anyMatch(entry -> "ACTIVE".equals(entry.status()))
                    ? RuleChangeRefusal.MANAGER_CERTIFICATE_CHANGED.name()
                    : RuleChangeRefusal.MANAGER_CERTIFICATE_NOT_ACCEPTED.name());
        }
        if (credentialReferenceId != null && !credentialReferenceId.isBlank()) {
            if (!settings.accountAllowed(credentialReferenceId, manager)) {
                blockers.add(RuleChangeRefusal.CREDENTIAL_NOT_PERMITTED.name());
            }
        } else if (settings.accounts().stream()
                .noneMatch(account -> settings.accountAllowed(account.credentialReferenceId(), manager))) {
            blockers.add("NO_PERMITTED_ACCOUNT");
        }
        return blockers;
    }

    public RuleChangeJobApi.RunView approve(String jobId, RuleChangeJobApi.ApproveRequest request, String actor) {
        if (request == null || request.digest() == null || request.ruleCount() == null
                || request.credentialReferenceId() == null) {
            throw new Refusal(400, "BODY_REQUIRED", null);
        }
        var job = job(jobId);
        if (!"CHECKED".equals(job.state())) throw new Refusal(409, "NOT_CHECKED", null);
        if (!request.digest().equals(job.recordDigest())) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        var plan = runs.plan(job);
        if (plan.isEmpty()) throw new Refusal(409, "NO_RULE_SELECTED", null);
        if (request.ruleCount() != plan.size()) throw new Refusal(409, "COUNT_DOES_NOT_MATCH", null);
        if (plan.stream().map(RuleChangeRunRepository.RunRule::managerId).distinct().count() != 1) {
            throw new Refusal(409, "ONE_MANAGER_PER_JOB", null);
        }
        if (!settings.accountExists(request.credentialReferenceId())) {
            throw new Refusal(409, "CREDENTIAL_NOT_FOUND", null);
        }
        if (plan.stream().anyMatch(rule -> rule.contentDigest() == null)) {
            throw new Refusal(409, "CANNOT_BE_COMPARED", null);
        }
        String reason = reason(request.reason());
        if (reason == null && deleteRule(job).reasonCode() != null) throw new Refusal(409, "REASON_REQUIRED", "reason");
        Instant from = job.startAt() != null && job.startAt().isAfter(windows.now()) ? job.startAt() : windows.now();
        if (from.isAfter(windows.now().plus(Duration.ofHours(24)))) {
            throw new Refusal(409, "START_AFTER_APPROVAL_ENDS", null);
        }
        boolean inside = windows.businessHours().inside(from);
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        var approval = new RuleChangeRunRepository.NewApproval(UUID.randomUUID().toString(),
                RuleChangeRunRepository.approvalDigest(job, request.credentialReferenceId(), plan), plan.size(),
                request.credentialReferenceId(), reason, inside && confirmed, UUID.randomUUID().toString());
        switch (runs.approve(job, approval, plan, actor)) {
            case CHANGED_MEANWHILE -> throw new Refusal(409, "CHANGED_MEANWHILE", null);
            case MANAGER_BUSY -> throw new Refusal(409, "MANAGER_BUSY", null);
            case DONE -> { }
        }
        return run(jobId, false);
    }

    public RuleChangeJobApi.RunView run(String jobId, boolean masked) {
        var job = job(jobId);
        if (masked && names == null) throw new IllegalStateException("rule change projection unavailable");
        var approval = runs.latestApproval(jobId).orElse(null);
        var rules = runs.rules(jobId);
        var batches = runs.batches(jobId);
        Map<Integer, Long> sizes = rules.stream()
                .collect(Collectors.groupingBy(RuleChangeRunRepository.RunRule::batch, Collectors.counting()));
        Map<String, Integer> states = new LinkedHashMap<>();
        rules.forEach(rule -> states.merge(rule.state(), 1, Integer::sum));
        // Names go through the same pseudonyms as the job record view; UIDs and code words are not names.
        var batchViews = batches.stream().map(batch -> new RuleChangeJobApi.BatchView(batch.number(),
                masked ? names.maskDomainName(batch.target()) : batch.target(), batch.state(),
                sizes.getOrDefault(batch.number(), 0L).intValue())).toList();
        var ruleViews = rules.stream().map(rule -> new RuleChangeJobApi.RuleStateView(rule.batch(), rule.lineNo(),
                rule.uid(), masked ? names.maskPolicyName("rule", rule.name()) : rule.name(), rule.state(), rule.note())).toList();
        var engineRuns = runs.engineRuns(jobId);
        var runViews = engineRuns.stream().map(run -> new RuleChangeJobApi.EngineRunView(run.engineJobId(), run.kind(),
                run.at().toString(), run.active() ? "ACTIVE" : "COMPLETED".equals(run.engineState()) ? "COMPLETED"
                        : "ENDED")).toList();
        return new RuleChangeJobApi.RunView(job.jobId(), job.state(), job.stateReason(),
                engineRuns.isEmpty() ? null : engineRuns.get(engineRuns.size() - 1).engineJobId(),
                approval == null ? null : new RuleChangeJobApi.ApprovalView(approval.approvedAt().toString(),
                        approval.expiresAt().toString(), approval.used(), approval.revoked()),
                batchViews, ruleViews, states,
                (int) runs.requests(jobId).stream().filter(row -> row.outcome() == null).count(),
                decisions(job, rules, batches, engineRuns), runViews, deleteDay(job, states));
    }

    /** Null unless a finished disable job holds proven rules. */
    private RuleChangeJobApi.DeleteDayView deleteDay(RuleChangeRunRepository.RunJob job, Map<String, Integer> states) {
        if (!"DISABLE".equals(job.action()) || !("DONE".equals(job.state()) || "STOPPED".equals(job.state()))
                || !states.containsKey("PROVEN")) {
            return null;
        }
        DeleteRule rule = deleteRuleAfter(job.jobId(), job.jobId());
        return new RuleChangeJobApi.DeleteDayView(rule.installState(),
                rule.freeFrom() == null ? null : rule.freeFrom().toString());
    }

    /** An unclear job is compared first; settling is offered once a comparison has ended, however it ended. */
    static List<String> decisions(String state, List<RuleChangeRunRepository.Batch> batches,
            List<RuleChangeRunRepository.EngineRun> engineRuns) {
        if ("UNCLEAR".equals(state)) {
            var comparisons = engineRuns.stream().filter(run -> "COMPARE".equals(run.kind())).toList();
            if (comparisons.stream().anyMatch(RuleChangeRunRepository.EngineRun::active)) return List.of();
            return comparisons.isEmpty() ? List.of("COMPARE") : List.of("COMPARE", "SETTLE_UNCLEAR");
        }
        if (!"WAITING_FOR_PERSON".equals(state)) return List.of();
        boolean unfinished = batches.stream()
                .anyMatch(batch -> !"DONE".equals(batch.state()) && !"PLANNED".equals(batch.state()));
        return unfinished ? List.of("COMMIT_AGAIN", "TAKE_BACK") : List.of("CONTINUE");
    }

    static List<String> decisions(RuleChangeRunRepository.RunJob job, List<RuleChangeRunRepository.RunRule> rules,
            List<RuleChangeRunRepository.Batch> batches, List<RuleChangeRunRepository.EngineRun> engineRuns) {
        if (!"STOPPED".equals(job.state())) return decisions(job.state(), batches, engineRuns);
        // A settled disable job may be compared again while a change it may have sent is not proven.
        boolean open = "SETTLED".equals(job.stateReason()) && "DISABLE".equals(job.action()) && rules.stream()
                .anyMatch(rule -> rule.state() != null && UNPROVEN.contains(rule.state()));
        boolean comparing = engineRuns.stream().anyMatch(run -> "COMPARE".equals(run.kind()) && run.active());
        return open && !comparing ? List.of("COMPARE") : List.of();
    }

    public RuleChangeJobApi.RunView decide(String jobId, RuleChangeJobApi.DecisionRequest request, String actor) {
        if (request == null || request.decision() == null) throw new Refusal(400, "BODY_REQUIRED", null);
        var job = job(jobId);
        if (!decisions(job, runs.rules(jobId), runs.batches(jobId), runs.engineRuns(jobId))
                .contains(request.decision())) {
            throw new Refusal(409, "DECISION_NOT_POSSIBLE", null);
        }
        String reason = reason(request.reason());
        if (!DECISIONS.contains(request.decision())) {
            if (reason == null) throw new Refusal(409, "REASON_REQUIRED", "reason");
            if (!runs.settle(jobId, reason, actor)) throw new Refusal(409, "CHANGED_MEANWHILE", null);
            return run(jobId, false);
        }
        boolean inside = windows.insideBusinessHours();
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        if (!runs.decide(job, vendor(runs.rules(jobId)), request.decision(), reason, inside && confirmed, actor)) {
            throw new Refusal(409, "DECISION_PENDING", null);
        }
        return run(jobId, false);
    }

    public RuleChangeJobApi.JobView cancel(String jobId, String actor) {
        var job = job(jobId);
        if ("RUNNING".equals(job.state()) || "WAITING_FOR_PERSON".equals(job.state())) {
            if (!runs.cancelStarted(jobId, actor)) throw new Refusal(409, "DECIDE_FIRST", null);
            return jobs.read(jobId, false);
        }
        return jobs.cancel(jobId, actor);
    }

    /** "Delete these rules", "Enable again" and "Create again": a new job from exactly the PROVEN rules. */
    public RuleChangeJobApi.JobView followUp(String jobId, RuleChangeJobApi.FollowUpRequest request, String actor) {
        if (request == null || request.action() == null) throw new Refusal(400, "BODY_REQUIRED", null);
        var source = job(jobId);
        String needed = switch (request.action()) {
            case "DELETE", "ENABLE" -> "DISABLE";
            case "CREATE" -> "DELETE";
            default -> throw new Refusal(400, "ACTION_NOT_SUPPORTED", "action");
        };
        if (!needed.equals(source.action()) || !("DONE".equals(source.state()) || "STOPPED".equals(source.state()))) {
            throw new Refusal(409, "SOURCE_NOT_FINISHED", null);
        }
        Map<Integer, String> proven = new LinkedHashMap<>();
        for (var rule : runs.rules(jobId)) {
            if ("PROVEN".equals(rule.state()) && rule.provenDigest() != null) {
                proven.put(rule.lineNo(), rule.provenDigest());
            }
        }
        if (proven.isEmpty()) throw new Refusal(409, "NO_PROVEN_RULE", null);
        var stored = records.find(jobId).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        var items = stored.items().stream().filter(item -> proven.containsKey(item.lineNo())).map(item ->
                new RuleChangeJobRepository.Item(item.lineNo(), item.inputText(), item.kind(), item.result(), item.reason(),
                        null, item.partNo(), item.uid(), item.name(), item.layerUid(), item.layer(), item.rulebase(),
                        item.position(), proven.get(item.lineNo()), item.warningClasses(), true, item.detailJson()))
                .toList();
        var partNos = items.stream().map(RuleChangeJobRepository.Item::partNo).collect(Collectors.toSet());
        var parts = stored.parts().stream().filter(part -> partNos.contains(part.partNo())).toList();
        var old = stored.job();
        String name = request.name() == null || request.name().isBlank() ? old.name() : request.name().strip();
        if (name.length() > RuleChangeJobService.NAME_MAX) throw new Refusal(400, "NAME_REQUIRED", "name");
        String now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
        var draft = new RuleChangeJobRepository.Job(UUID.randomUUID().toString(), name, request.action(), "CHECKED", 1,
                old.chosenCandidateId(), old.listMadeAt(), List.of(), old.firstBatch(), old.rulesPerCommit(),
                old.description(), old.afterBatch(), old.commitWaitMinutes(), old.stopAfterFailures(), null, "",
                items.size(), 0, parts.size(), old.candidatesJson(), now, now, now, null);
        var made = RuleChangeJobService.with(draft, List.of(), parts, items);
        records.create(new RuleChangeJobRepository.Stored(made, parts, items), actor);
        runs.deriveFrom(made.jobId(), jobId, actor);
        return jobs.read(made.jobId(), false);
    }

    public RuleChangeJobApi.CopyList copies(String jobId) {
        job(jobId);
        List<RuleChangeJobApi.CopyView> list = new ArrayList<>();
        for (var set : store().batches(jobId)) {
            Instant expires = set.storedAt().atOffset(java.time.ZoneOffset.UTC).plusYears(1).toInstant();
            set.stored().copies().forEach(copy -> list.add(new RuleChangeJobApi.CopyView(set.batch(), copy.ruleUid(),
                    copy.ruleName(), copy.rulebase(), set.storedAt().toString(), expires.toString())));
        }
        return new RuleChangeJobApi.CopyList(list);
    }

    /** The read is audited before the content is answered. */
    public RuleChangeJobApi.CopyContent copy(String jobId, int batch, String ruleUid, String actor) {
        job(jobId);
        var copy = store().read(jobId, batch).stream().flatMap(stored -> stored.copies().stream())
                .filter(found -> found.ruleUid().equals(ruleUid)).findFirst()
                .orElseThrow(() -> new Refusal(404, "COPY_NOT_FOUND", null));
        store().recordRead(jobId, batch, ruleUid, actor);
        return new RuleChangeJobApi.CopyContent(batch, copy.ruleUid(), copy.ruleName(), copy.rulebase(), copy.content(),
                copy.oldText());
    }

    private RuleChangeCopyStore store() {
        if (copies == null) throw new Refusal(503, "COPIES_UNAVAILABLE", null);
        return copies;
    }

    private DeleteRule deleteRule(RuleChangeRunRepository.RunJob job) {
        if (!"DELETE".equals(job.action())) return new DeleteRule(null, null, null);
        if (job.sourceJobId() == null) return deleteRule(false, Optional.empty(), List.of(), windows.now());
        return deleteRuleAfter(job.jobId(), job.sourceJobId());
    }

    /** The delete rule of the policies of {@code jobId}, counted from the commit of the disable job. */
    private DeleteRule deleteRuleAfter(String jobId, String disableJobId) {
        Set<String> policies = records.find(jobId).orElseThrow().parts().stream()
                .map(RuleChangeJobRepository.Part::policyId).collect(Collectors.toSet());
        Optional<Instant> committed = committedAt(runs.lastAcceptedCommit(disableJobId), runs.requests(disableJobId),
                runs.rules(disableJobId));
        return deleteRule(true, committed, committed.isPresent() ? installRows.apply(policies) : List.of(), windows.now());
    }

    private RuleChangeRunRepository.RunJob job(String jobId) {
        if (jobId == null || jobId.length() != 36) throw new Refusal(404, "JOB_NOT_FOUND", null);
        return runs.job(jobId).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
    }

    private static RuleChangeVendor vendor(List<RuleChangeRunRepository.RunRule> rules) {
        return "PAN".equals(rules.get(0).vendor()) ? RuleChangeVendor.PALO_ALTO : RuleChangeVendor.CHECK_POINT;
    }

    /** Null for no reason; a reason is 5 to 500 characters. */
    private static String reason(String text) {
        if (text == null || text.isBlank()) return null;
        String value = text.strip();
        if (value.length() < 5 || value.length() > 500 || value.indexOf(0) >= 0) {
            throw new Refusal(400, "REASON_LENGTH", "reason");
        }
        return value;
    }
}
