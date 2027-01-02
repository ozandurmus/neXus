package com.securityexpert.nexus.ui2.service.change;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLeftLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.platform.rulechange.PanRuleWriting;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService.Refusal;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Approve, watch, decide and finish (RULE_CHANGE_JOBS_CONTRACT sections 4 to 6). It writes Overwatch's own tables only:
 * what a person approves or decides becomes a queued job of the change program, which alone speaks to a manager.
 */
public final class RuleChangeRunService {

    static final Duration DELETE_WAIT = Duration.ofDays(7);
    private static final Set<String> DECISIONS =
            Set.of("CONTINUE", "COMMIT_AGAIN", "COMMIT_ALL", "TAKE_BACK", "COMPARE");
    /** The codes with which a job waits because the manager refused a commit: the commit of everything is offered. */
    private static final String FULL_COMMIT = "FULL_COMMIT_";
    /** The answers to a validation warning: go on, or stop and take the job's changes back. */
    private static final List<String> VALIDATION_ANSWERS = List.of(
            RuleChangeRunRepository.VALIDATION_GO_ON, RuleChangeRunRepository.VALIDATION_TAKE_BACK);
    /** Rule states of a change that may have reached the manager and that a read can still prove. */
    private static final Set<String> UNPROVEN = Set.of("INTENT", "WRITTEN", "UNCLEAR");
    /** The decision to release the configuration lock an ended job left; it is not one of {@link #DECISIONS}' waits. */
    private static final String RELEASE_LOCK = "RELEASE_LOCK";
    /** The items of an order that are rules: new ones and the old ones a merge disables. */
    private static final Set<String> RULES = Set.of("RULE", "OLD_RULE");
    private static final Set<String> ENDED = Set.of("STOPPED", "UNCLEAR", "CANCELLED");

    private final RuleChangeJobService jobs;
    private final RuleChangeJobRepository records;
    private final RuleChangeRunRepository runs;
    private final RuleChangeSettingsRepository settings;
    private final RuleChangeCopyStore copies;
    private final Function<Set<String>, List<Map<String, Object>>> installRows;
    private final TopologyNamePseudonymizer names;
    private final JobWindowPolicy windows;
    private final RuleChangeLock lock;
    private final ObjectMapper json = new ObjectMapper();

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
        if ("WRITE".equals(job.action())) return writePreview(job, credentialReferenceId);
        if (takeBack(job)) return takeBackPreview(job, credentialReferenceId);
        var plan = runs.plan(job);
        DeleteRule delete = deleteRule(job);
        Instant from = job.startAt() != null && job.startAt().isAfter(windows.now()) ? job.startAt() : windows.now();
        var managers = plan.stream().map(RuleChangeRunRepository.RunRule::managerId).distinct().toList();
        List<String> blockers = blockers(plan, managers, credentialReferenceId);
        return new RuleChangeJobApi.ApprovalPreview(job.jobId(), job.state(), job.recordDigest(), plan.size(),
                managers.size() == 1 ? managers.get(0) : null, windows.businessHours().inside(from),
                delete.reasonCode() != null, delete.reasonCode(), delete.installState(),
                delete.freeFrom() == null ? null : delete.freeFrom().toString(),
                (int) plan.stream().filter(rule -> rule.contentDigest() == null).count(), blockers,
                plan.isEmpty() ? List.of() : RuleChangeRequestLines.gateIds(vendor(plan), job.action()), List.of());
    }

    /** The approval of a job that writes new rules: what it would send and every reason it cannot be approved or run. */
    private RuleChangeJobApi.ApprovalPreview writePreview(RuleChangeRunRepository.RunJob job, String credentialReferenceId) {
        var part = records.find(job.jobId()).orElseThrow().parts().get(0);
        var write = records.findWrite(job.jobId()).orElseThrow();
        List<String> blockers = new ArrayList<>(blockers(target(part), List.of(part.managerId()), credentialReferenceId));
        boolean paloAlto = "PAN".equals(part.vendor());
        if (!write.rehearsal()) {
            List<String> open = openFacts(part, write);
            if (!open.isEmpty()) blockers.add(RuleChangeWriteService.rehearsalCode(open));
        }
        return new RuleChangeJobApi.ApprovalPreview(job.jobId(), job.state(), job.recordDigest(), job.selectedRules(),
                part.managerId(), windows.businessHours().inside(windows.now()), false, null, null, null, 0, blockers,
                write.header().requestLines(), numberWarnings(part.managerId(), paloAlto, write));
    }

    /**
     * What a number says before approval: warnings only, they never keep the button off. The day number and a large
     * publish are said on the rehearsal too; the job number is about the real run.
     */
    private List<RuleChangeJobApi.WriteWarning> numberWarnings(String managerId, boolean paloAlto,
            RuleChangeJobRepository.Write write) {
        List<RuleChangeJobApi.WriteWarning> warnings = new ArrayList<>();
        int limit = settings.dailyRuleLimit(managerId);
        int written = records.newRulesWritten(managerId, RuleChangeWriteService.startOfDay(windows.now()));
        int planned = (int) write.items().stream()
                .filter(item -> "RULE".equals(item.kind()) && "PLANNED".equals(item.state())).count();
        if (written + planned > limit) warnings.add(RuleChangeWriteService.dayWarning(limit, written, planned));
        if (!write.rehearsal()) {
            int step = settings.jobRuleLimit(managerId);
            if (planned > step) warnings.add(RuleChangeWriteService.stepWarning(step, planned));
        }
        RuleChangeWriteService.sizeWarning(write.header().changeCount(), paloAlto).ifPresent(warnings::add);
        return warnings;
    }

    /** The one target of a job with an order, in the form the switches are asked about. */
    private static List<RuleChangeRunRepository.RunRule> target(RuleChangeJobRepository.Part part) {
        return List.of(new RuleChangeRunRepository.RunRule(1, 1, 0, "", "", "", "", part.managerId(), part.target(),
                part.vendor(), "", null, null, null));
    }

    /** A delete job with an order is the take back of a write job (V2 section 5). */
    private boolean takeBack(RuleChangeRunRepository.RunJob job) {
        return "DELETE".equals(job.action()) && records.findWrite(job.jobId()).isPresent();
    }

    /** A job with an order instead of a rule list: a write job or its take back. */
    private boolean ordered(RuleChangeRunRepository.RunJob job) {
        return "WRITE".equals(job.action()) || takeBack(job);
    }

    /**
     * The approval of a take back: a delete without a disable job before it, so a reason is always needed. What the stored
     * policy says of the old rule is warned of, never refused.
     */
    private RuleChangeJobApi.ApprovalPreview takeBackPreview(RuleChangeRunRepository.RunJob job,
            String credentialReferenceId) {
        var part = records.find(job.jobId()).orElseThrow().parts().get(0);
        var write = records.findWrite(job.jobId()).orElseThrow();
        List<String> blockers = new ArrayList<>(blockers(target(part), List.of(part.managerId()), credentialReferenceId));
        var order = RuleChangeTakeBack.ordered(write.header().planJson()).orElse(null);
        if (order == null) blockers.add("CANNOT_BE_COMPARED");
        else if (!stillCreated(job)) blockers.add("SOURCE_CHANGED");
        Instant ended = job.sourceJobId() == null ? null : records.find(job.sourceJobId())
                .map(source -> RuleChangeCheck.instant(source.job().updatedAt())).orElse(null);
        var warnings = order != null && order.merge() != null
                ? RuleChangeTakeBack.mergeWarnings(jobs.policy(part.policyId()), order.merge(), write.header().labelText(), ended)
                : RuleChangeTakeBack.warnings(jobs.policy(part.policyId()), write.header(),
                        order == null ? null : order.writtenComment(), ended);
        return new RuleChangeJobApi.ApprovalPreview(job.jobId(), job.state(), job.recordDigest(), job.selectedRules(),
                part.managerId(), windows.businessHours().inside(windows.now()), true, "NO_DISABLE_JOB", null, null, 0,
                blockers, write.header().requestLines(), warnings);
    }

    /** Whether every rule this take back would remove, or enable again, is still a proven rule of its write job. */
    private boolean stillCreated(RuleChangeRunRepository.RunJob job) {
        var proven = runs.writeItems(job.sourceJobId()).stream()
                .filter(item -> RULES.contains(item.kind()) && RuleChangeTakeBack.created(item))
                .map(RuleChangeRunRepository.WriteItem::seq).collect(Collectors.toSet());
        return runs.writeItems(job.jobId()).stream().filter(item -> RULES.contains(item.kind()))
                .allMatch(item -> proven.contains(item.seq()));
    }

    /** The switches and permissions of contract sections 3 and 8 that would stop a run now, read afresh. */
    private List<String> blockers(List<RuleChangeRunRepository.RunRule> plan, List<String> managers,
            String credentialReferenceId) {
        List<String> blockers = new ArrayList<>();
        if (!lock.enabled()) blockers.add(RuleChangeRefusal.RULE_CHANGE_LOCKED.name());
        if (plan.isEmpty()) return blockers;
        if (!settings.vendorEnabled(vendor(plan))) blockers.add(RuleChangeRefusal.VENDOR_SWITCH_OFF.name());
        // Asked once per target, not once per rule: a list of many thousands has a handful of targets.
        Map<List<String>, RuleChangeRunRepository.RunRule> targets = new LinkedHashMap<>();
        plan.forEach(rule -> targets.putIfAbsent(java.util.Arrays.asList(rule.managerId(), rule.target()), rule));
        if (targets.values().stream().anyMatch(rule -> !settings.targetAllowed(rule.managerId(), rule.target()))) {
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
        if ("WRITE".equals(job.action())) return approveWrite(job, request, actor);
        if (takeBack(job)) return approveTakeBack(job, request, actor);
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

    /**
     * Contract V2 section 5: the person types the number of rules; the digest covers the order and its request lines. A
     * job that publishes needs a finished rehearsal on the manager. No number refuses; the preview warns of them.
     */
    private RuleChangeJobApi.RunView approveWrite(RuleChangeRunRepository.RunJob job,
            RuleChangeJobApi.ApproveRequest request, String actor) {
        if (!"CHECKED".equals(job.state())) throw new Refusal(409, "NOT_CHECKED", null);
        if (!request.digest().equals(job.recordDigest())) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        var write = records.findWrite(job.jobId()).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        var part = records.find(job.jobId()).orElseThrow().parts().get(0);
        var ordered = RuleChangeWriteService.ordered(write.header().planJson())
                .orElseThrow(() -> new Refusal(409, "CANNOT_BE_COMPARED", null));
        if (!ordered.proven()) throw new Refusal(409, "CANNOT_TELL", null);
        List<String> lines = write.header().requestLines();
        if (!RuleChangeDigest.write(null, ordered.settings(), lines, ordered.write()).equals(job.recordDigest())) {
            throw new Refusal(409, "CHANGED_MEANWHILE", null);
        }
        if (request.ruleCount() != job.selectedRules()) throw new Refusal(409, "COUNT_DOES_NOT_MATCH", null);
        if (!settings.accountExists(request.credentialReferenceId())) {
            throw new Refusal(409, "CREDENTIAL_NOT_FOUND", null);
        }
        if (!write.rehearsal()) {
            requireSwitchedOn(part);
            requireRealRun(part, write);
        }
        boolean inside = windows.businessHours().inside(windows.now());
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        var approval = new RuleChangeRunRepository.NewApproval(UUID.randomUUID().toString(),
                RuleChangeDigest.write(request.credentialReferenceId(), ordered.settings(), lines, ordered.write()),
                job.selectedRules(), request.credentialReferenceId(), reason(request.reason()), inside && confirmed,
                UUID.randomUUID().toString());
        switch (runs.approveWrite(job, approval, part.managerId(), part.target(), actor)) {
            case CHANGED_MEANWHILE -> throw new Refusal(409, "CHANGED_MEANWHILE", null);
            case MANAGER_BUSY -> throw new Refusal(409, "MANAGER_BUSY", null);
            case DONE -> { }
        }
        return run(job.jobId(), false);
    }

    /**
     * Contract V2 section 5: the typed number of rules and a written reason of 5 to 500 characters; the digest covers
     * what is removed and the request lines.
     */
    private RuleChangeJobApi.RunView approveTakeBack(RuleChangeRunRepository.RunJob job,
            RuleChangeJobApi.ApproveRequest request, String actor) {
        if (!"CHECKED".equals(job.state())) throw new Refusal(409, "NOT_CHECKED", null);
        if (!request.digest().equals(job.recordDigest())) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        var write = records.findWrite(job.jobId()).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        var part = records.find(job.jobId()).orElseThrow().parts().get(0);
        var order = RuleChangeTakeBack.ordered(write.header().planJson())
                .orElseThrow(() -> new Refusal(409, "CANNOT_BE_COMPARED", null));
        List<String> lines = write.header().requestLines();
        if (!RuleChangeDigest.takeBack(null, lines, order).equals(job.recordDigest())) {
            throw new Refusal(409, "CHANGED_MEANWHILE", null);
        }
        if (request.ruleCount() != job.selectedRules()) throw new Refusal(409, "COUNT_DOES_NOT_MATCH", null);
        if (!settings.accountExists(request.credentialReferenceId())) {
            throw new Refusal(409, "CREDENTIAL_NOT_FOUND", null);
        }
        String reason = reason(request.reason());
        if (reason == null) throw new Refusal(409, "REASON_REQUIRED", "reason");
        if (!stillCreated(job)) {
            throw new Refusal(409, "SOURCE_CHANGED", null,
                    "The write job no longer holds these rules as its own. Prepare the take back again.");
        }
        boolean inside = windows.businessHours().inside(windows.now());
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        var approval = new RuleChangeRunRepository.NewApproval(UUID.randomUUID().toString(),
                RuleChangeDigest.takeBack(request.credentialReferenceId(), lines, order), job.selectedRules(),
                request.credentialReferenceId(), reason, inside && confirmed, UUID.randomUUID().toString());
        switch (runs.approveWrite(job, approval, part.managerId(), part.target(), actor)) {
            case CHANGED_MEANWHILE -> throw new Refusal(409, "CHANGED_MEANWHILE", null);
            case MANAGER_BUSY -> throw new Refusal(409, "MANAGER_BUSY", null);
            case DONE -> { }
        }
        return run(job.jobId(), false);
    }

    /** While {@link PanRuleWriting#REAL_RUN_SWITCHED_ON} is off, only the rehearsal of a Palo Alto order can be made. */
    private static void requireSwitchedOn(RuleChangeJobRepository.Part part) {
        if ("PAN".equals(part.vendor()) && !PanRuleWriting.REAL_RUN_SWITCHED_ON) {
            throw new Refusal(409, PanRuleWriting.REAL_RUN_OFF_CODE, null, PanRuleWriting.REAL_RUN_OFF_WORDS);
        }
    }

    /** A job that publishes needs the proof of a rehearsal of the same order. */
    private void requireRealRun(RuleChangeJobRepository.Part part, RuleChangeJobRepository.Write write) {
        List<String> open = openFacts(part, write);
        if (!open.isEmpty()) {
            throw new Refusal(409, RuleChangeWriteService.rehearsalCode(open), null, String.join(" ", open));
        }
    }

    private List<String> openFacts(RuleChangeJobRepository.Part part, RuleChangeJobRepository.Write write) {
        return RuleChangeWriteService.openFacts(records, "PAN".equals(part.vendor()), part.managerId(),
                write.header().layer(), write.header().requestLines(), write.header().planJson());
    }

    /** An object name can carry an address, so the masked view gets pseudonyms for objects too. */
    private RuleChangeJobApi.RuleStateView itemView(RuleChangeRunRepository.WriteItem item, boolean masked) {
        String namespace = "OBJECT".equals(item.kind()) ? "object" : "rule";
        return new RuleChangeJobApi.RuleStateView(1, item.seq(), item.managerUid(),
                masked ? names.maskPolicyName(namespace, item.name()) : item.name(), item.state(), item.note(),
                item.kind(), masked && item.usedName() != null ? names.maskPolicyName("object", item.usedName())
                        : item.usedName(), null, null);
    }

    /** The same views, each refused one with what the manager said; the notes are read only when one is refused. */
    private List<RuleChangeJobApi.RuleStateView> withWords(String jobId, boolean ordered,
            List<RuleChangeJobApi.RuleStateView> views, boolean masked) {
        if (views.stream().noneMatch(view -> "REFUSED".equals(view.state()))) return views;
        Map<String, String> words = RuleChangeJobView.managerWords(
                records.liveNotes(jobId, RuleChangeLiveLines.MANAGER_REFUSAL));
        return views.stream().map(view -> {
            String said = "REFUSED".equals(view.state()) ? words.get(ordered ? "item-" + view.line() : view.uid()) : null;
            return said == null ? view : new RuleChangeJobApi.RuleStateView(view.batch(), view.line(), view.uid(),
                    view.name(), view.state(), view.note(), view.kind(), view.usedName(), view.createdUid(),
                    masked ? RuleChangeJobView.WITHHELD : said);
        }).toList();
    }

    /**
     * Old UID to new UID of the rules a create job added: the answer of each accepted create request, the last one
     * winning, as the change program reads it.
     */
    private static Map<String, String> createdUids(List<RuleChangeRunRepository.Request> requests) {
        Map<String, String> created = new HashMap<>();
        requests.stream().filter(row -> "RULE_CREATE".equals(row.step()) && "ACCEPTED".equals(row.outcome()))
                .forEach(row -> created.put(row.ruleUid(), row.detail()));
        created.values().removeIf(uid -> uid == null || uid.isBlank());
        return created;
    }

    public RuleChangeJobApi.RunView run(String jobId, boolean masked) {
        var job = job(jobId);
        if (masked && names == null) throw new IllegalStateException("rule change projection unavailable");
        var approval = runs.latestApproval(jobId).orElse(null);
        var rules = runs.rules(jobId);
        var batches = runs.batches(jobId);
        Map<Integer, Long> sizes = rules.stream()
                .collect(Collectors.groupingBy(RuleChangeRunRepository.RunRule::batch, Collectors.counting()));
        boolean ordered = ordered(job);
        // Names go through the same pseudonyms as the job record view; UIDs and code words are not names.
        var batchViews = batches.stream().map(batch -> new RuleChangeJobApi.BatchView(batch.number(),
                masked ? names.maskDomainName(batch.target()) : batch.target(), batch.state(),
                ordered ? job.selectedRules() : sizes.getOrDefault(batch.number(), 0L).intValue()))
                .toList();
        // A UID is not a name, so the masked view gets the new one as it gets the old one.
        Map<String, String> created = "CREATE".equals(job.action()) ? createdUids(runs.requests(jobId)) : new HashMap<>();
        // A write job and its take back have no rule list: their label, objects and rules are the items of the order,
        // with their live state.
        var ruleViews = withWords(jobId, ordered, ordered
                ? runs.writeItems(jobId).stream().map(item -> itemView(item, masked)).toList()
                : rules.stream().map(rule -> new RuleChangeJobApi.RuleStateView(rule.batch(), rule.lineNo(), rule.uid(),
                        masked ? names.maskPolicyName("rule", rule.name()) : rule.name(), rule.state(), rule.note(),
                        "RULE", null, created.get(rule.uid()), null)).toList(), masked);
        Map<String, Integer> states = new LinkedHashMap<>();
        ruleViews.stream().filter(view -> RULES.contains(view.kind()))
                .forEach(view -> states.merge(view.state(), 1, Integer::sum));
        var engineRuns = runs.engineRuns(jobId);
        var runViews = engineRuns.stream().map(run -> new RuleChangeJobApi.EngineRunView(run.engineJobId(), run.kind(),
                run.at().toString(), run.active() ? "ACTIVE" : "COMPLETED".equals(run.engineState()) ? "COMPLETED"
                        : "ENDED")).toList();
        return new RuleChangeJobApi.RunView(job.jobId(), job.state(), job.stateReason(),
                engineRuns.isEmpty() ? null : engineRuns.get(engineRuns.size() - 1).engineJobId(),
                approval == null ? null : new RuleChangeJobApi.ApprovalView(approval.approvedAt().toString(),
                        approval.expiresAt().toString(), approval.used(), approval.revoked()),
                batchViews, ruleViews, states,
                runs.unanswered(jobId),
                asksAboutValidation(job) && runs.validationAnswerPending(jobId) ? List.of()
                        : offered(job, ordered, rules, batches, engineRuns), runViews, deleteDay(job, states),
                lockMayStand(job, rules, batches),
                job.updatedAt() == null ? null : job.updatedAt().toString(), pendingRules(job, batches),
                asksAboutValidation(job) && job.updatedAt() != null
                        ? job.updatedAt().plus(Duration.ofMinutes(job.commitWaitMinutes())).toString() : null);
    }

    /** A job whose validation warned and whose run waits for a person's answer. */
    private static boolean asksAboutValidation(RuleChangeRunRepository.RunJob job) {
        return "WAITING_FOR_PERSON".equals(job.state())
                && RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER.equals(job.stateReason());
    }

    /** What the refused commit left to say: how many rules of the device group a commit of everything takes along. */
    private static Integer pendingRules(RuleChangeRunRepository.RunJob job,
            List<RuleChangeRunRepository.Batch> batches) {
        if (!"WAITING_FOR_PERSON".equals(job.state()) || !askedForAll(job)) return null;
        return batches.stream()
                .filter(batch -> !"DONE".equals(batch.state()) && !"PLANNED".equals(batch.state()))
                .map(RuleChangeRunRepository.Batch::pendingRules).filter(Objects::nonNull).findFirst().orElse(null);
    }

    private static boolean askedForAll(RuleChangeRunRepository.RunJob job) {
        return job.stateReason() != null && job.stateReason().startsWith(FULL_COMMIT);
    }

    /** An ended Palo Alto job whose ledger holds an accepted lock add with no accepted removal after it. */
    private boolean lockMayStand(RuleChangeRunRepository.RunJob job, List<RuleChangeRunRepository.RunRule> rules,
            List<RuleChangeRunRepository.Batch> batches) {
        boolean ordered = rules.isEmpty() && ordered(job);
        if (!ENDED.contains(job.state()) || rules.isEmpty() && !ordered
                || vendorOf(job, ordered, rules) != RuleChangeVendor.PALO_ALTO) {
            return false;
        }
        return !RuleChangeLeftLock.batches(batches.stream().collect(Collectors.toMap(
                        RuleChangeRunRepository.Batch::number, RuleChangeRunRepository.Batch::target)),
                runs.requests(job.jobId()).stream()
                        .map(row -> new RuleChangeLeftLock.Entry(row.batch(), row.step(), row.outcome())).toList())
                .isEmpty();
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

    /**
     * What this job offers now. A job that writes new rules, and its take back, have no batch a person could continue,
     * commit again or take back: the session is gone once a run has ended, so only an unclear one has decisions (compare,
     * then settle).
     */
    private static List<String> offered(RuleChangeRunRepository.RunJob job, boolean ordered,
            List<RuleChangeRunRepository.RunRule> rules, List<RuleChangeRunRepository.Batch> batches,
            List<RuleChangeRunRepository.EngineRun> engineRuns) {
        if (asksAboutValidation(job)) return VALIDATION_ANSWERS;
        return ordered && !"UNCLEAR".equals(job.state()) ? List.of()
                : decisions(job, rules, batches, engineRuns);
    }

    static List<String> decisions(RuleChangeRunRepository.RunJob job, List<RuleChangeRunRepository.RunRule> rules,
            List<RuleChangeRunRepository.Batch> batches, List<RuleChangeRunRepository.EngineRun> engineRuns) {
        if (!"STOPPED".equals(job.state())) {
            List<String> offered = decisions(job.state(), batches, engineRuns);
            if (!"WAITING_FOR_PERSON".equals(job.state()) || !askedForAll(job) || !offered.contains("COMMIT_AGAIN")) {
                return offered;
            }
            return List.of("COMMIT_ALL", "COMMIT_AGAIN", "TAKE_BACK");
        }
        // A settled disable job may be compared again while a change it may have sent is not proven.
        boolean open = "SETTLED".equals(job.stateReason()) && "DISABLE".equals(job.action()) && rules.stream()
                .anyMatch(rule -> rule.state() != null && UNPROVEN.contains(rule.state()));
        boolean comparing = engineRuns.stream().anyMatch(run -> "COMPARE".equals(run.kind()) && run.active());
        return open && !comparing ? List.of("COMPARE") : List.of();
    }

    public RuleChangeJobApi.RunView decide(String jobId, RuleChangeJobApi.DecisionRequest request, String actor) {
        if (request == null || request.decision() == null) throw new Refusal(400, "BODY_REQUIRED", null);
        var job = job(jobId);
        if (RELEASE_LOCK.equals(request.decision())) return releaseLock(job, request, actor);
        if (VALIDATION_ANSWERS.contains(request.decision())) return answerValidation(job, request, actor);
        boolean ordered = ordered(job);
        if (!offered(job, ordered, runs.rules(jobId), runs.batches(jobId), runs.engineRuns(jobId))
                .contains(request.decision())) {
            throw new Refusal(409, "DECISION_NOT_POSSIBLE", null, ordered
                    ? ("WRITE".equals(job.action()) ? "A job that writes new rules" : "A take back")
                            + " can only be compared and settled, and only while it is unclear. Nothing was sent."
                    : null);
        }
        String reason = reason(request.reason());
        if (!DECISIONS.contains(request.decision())) {
            if (reason == null) throw new Refusal(409, "REASON_REQUIRED", "reason");
            if (!runs.settle(jobId, reason, actor)) throw new Refusal(409, "CHANGED_MEANWHILE", null);
            return run(jobId, false);
        }
        // What goes along with a commit of everything is other people's work: the person says why.
        if ("COMMIT_ALL".equals(request.decision()) && reason == null) {
            throw new Refusal(409, "REASON_REQUIRED", "reason");
        }
        boolean inside = windows.insideBusinessHours();
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        // A write job and its take back have no listed rule; their vendor is their policy's.
        RuleChangeVendor vendor = vendorOf(job, ordered, runs.rules(jobId));
        if (!runs.decide(job, vendor, request.decision(), reason, inside && confirmed, actor)) {
            throw new Refusal(409, "DECISION_PENDING", null);
        }
        return run(jobId, false);
    }

    /**
     * The answer to a validation warning, by whoever may approve the job, with a reason; inside business hours with the
     * same confirmation as every decision. The waiting run takes it; nothing is queued.
     */
    private RuleChangeJobApi.RunView answerValidation(RuleChangeRunRepository.RunJob job,
            RuleChangeJobApi.DecisionRequest request, String actor) {
        String gone = "The job does not wait for this answer: it was answered already, was asked to stop, or the time "
                + "ran out. This click sent nothing.";
        if (!asksAboutValidation(job)) throw new Refusal(409, "DECISION_NOT_POSSIBLE", null, gone);
        String reason = reason(request.reason());
        if (reason == null) throw new Refusal(409, "REASON_REQUIRED", "reason");
        if (windows.insideBusinessHours() && !Boolean.TRUE.equals(request.businessHoursConfirmed())) {
            throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        }
        if (!runs.answerValidation(job.jobId(), request.decision(), reason, actor)) {
            throw new Refusal(409, "DECISION_NOT_POSSIBLE", null, gone);
        }
        return run(job.jobId(), false);
    }

    /**
     * Contract section 6.1: one run of the change program that removes this job's own lock and nothing else. It is audited
     * like settling, takes a reason and, inside business hours, the same confirmation as a comparison.
     */
    private RuleChangeJobApi.RunView releaseLock(RuleChangeRunRepository.RunJob job,
            RuleChangeJobApi.DecisionRequest request, String actor) {
        if (!lockMayStand(job, runs.rules(job.jobId()), runs.batches(job.jobId()))) {
            throw new Refusal(409, "DECISION_NOT_POSSIBLE", null,
                    "This job has no configuration lock on record that could still stand. Nothing was sent.");
        }
        String reason = reason(request.reason());
        if (reason == null) throw new Refusal(409, "REASON_REQUIRED", "reason");
        // The removal takes the account's lock of the device group, so it must not run beside a job that may hold one.
        if (runs.anotherJobAtWork(job.jobId())) throw new Refusal(409, "MANAGER_BUSY", null);
        boolean inside = windows.insideBusinessHours();
        boolean confirmed = Boolean.TRUE.equals(request.businessHoursConfirmed());
        if (inside && !confirmed) throw new Refusal(409, "BUSINESS_HOURS_CONFIRM_REQUIRED", null);
        if (!runs.decide(job, RuleChangeVendor.PALO_ALTO, RELEASE_LOCK, reason, inside && confirmed, actor)) {
            throw new Refusal(409, "DECISION_PENDING", null);
        }
        return run(job.jobId(), false);
    }

    public RuleChangeJobApi.JobView cancel(String jobId, String actor) {
        var job = job(jobId);
        if ("RUNNING".equals(job.state()) || "WAITING_FOR_PERSON".equals(job.state())) {
            if (!runs.cancelStarted(jobId, actor)) throw new Refusal(409, "DECIDE_FIRST", null);
            return jobs.read(jobId, false);
        }
        return jobs.cancel(jobId, actor);
    }

    /**
     * "Delete these rules", "Enable again" and "Create again": a new job from exactly the PROVEN rules. For a checked
     * write job, or for REAL_RUN a finished rehearsal of Palo Alto, REHEARSAL or REAL_RUN: the same order as a job of the
     * other kind. For a finished write job, TAKE_BACK: a
     * job that removes what it created.
     */
    public RuleChangeJobApi.JobView followUp(String jobId, RuleChangeJobApi.FollowUpRequest request, String actor) {
        if (request == null || request.action() == null) throw new Refusal(400, "BODY_REQUIRED", null);
        var source = job(jobId);
        if ("WRITE".equals(source.action())
                && ("REHEARSAL".equals(request.action()) || "REAL_RUN".equals(request.action()))) {
            return otherKind(jobId, "REHEARSAL".equals(request.action()), actor);
        }
        if ("TAKE_BACK".equals(request.action())) return takeBackOf(source, request.name(), actor);
        String needed = switch (request.action()) {
            case "DELETE", "ENABLE" -> "DISABLE";
            case "CREATE" -> "DELETE";
            default -> throw new Refusal(400, "ACTION_NOT_SUPPORTED", "action");
        };
        if (!needed.equals(source.action()) || !("DONE".equals(source.state()) || "STOPPED".equals(source.state()))) {
            throw new Refusal(409, "SOURCE_NOT_FINISHED", null);
        }
        if (takeBack(source)) {
            throw new Refusal(409, "NO_PROVEN_RULE", null,
                    "Rules a take back removed are not created again from here. Write them again from the narrowing.");
        }
        Map<Integer, String> proven = new LinkedHashMap<>();
        for (var rule : runs.rules(jobId)) {
            if ("PROVEN".equals(rule.state()) && rule.provenDigest() != null) {
                proven.put(rule.lineNo(), rule.provenDigest());
            }
        }
        if (proven.isEmpty()) throw new Refusal(409, "NO_PROVEN_RULE", null);
        var stored = records.find(jobId).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        List<RuleChangeJobRepository.Item> items = stored.items().stream()
                .filter(item -> proven.containsKey(item.lineNo())).map(item ->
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
        // A delete is as final as it gets: the protected sites of now are warned about, not those of the disable job.
        // Enabling or creating again takes nothing from a protected site, so it carries no such warning.
        items = "DELETE".equals(request.action()) ? jobs.markProtected(parts, items)
                : RuleChangeJobService.withoutProtected(items);
        var made = RuleChangeJobService.with(draft, RuleChangeJobService.carriedTicks(items), parts, items);
        records.create(new RuleChangeJobRepository.Stored(made, parts, items), actor);
        runs.deriveFrom(made.jobId(), jobId, actor);
        return jobs.read(made.jobId(), false);
    }

    /** Contract V2 section 5: a new job from a finished write job; it is approved and run like any other. */
    private RuleChangeJobApi.JobView takeBackOf(RuleChangeRunRepository.RunJob source, String asked, String actor) {
        if (!"WRITE".equals(source.action()) || !("DONE".equals(source.state()) || "STOPPED".equals(source.state()))) {
            throw new Refusal(409, "SOURCE_NOT_FINISHED", null);
        }
        var stored = records.find(source.jobId()).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        var write = records.findWrite(source.jobId()).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        requireSwitchedOn(stored.parts().get(0));
        String name;
        if (asked == null || asked.isBlank()) {
            name = "Take back: " + stored.job().name();
            name = name.substring(0, Math.min(name.length(), RuleChangeJobService.NAME_MAX));
        } else {
            name = asked.strip();
            if (name.length() > RuleChangeJobService.NAME_MAX) throw new Refusal(400, "NAME_REQUIRED", "name");
        }
        var made = RuleChangeTakeBack.make(stored, write, runs.writeItems(source.jobId()), name,
                windows.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS));
        records.createTakeBack(made.job(), made.part(), made.write(), source.jobId(), made.managerUids(), actor);
        return jobs.read(made.job().jobId(), false);
    }

    /**
     * What a job was ordered as never changes (V474), so choosing rehearsal or real run makes a job of the chosen kind
     * from the same stored order and cancels the one it replaces. A real run needs a rehearsal on that manager that ended
     * DONE. On Palo Alto that finished rehearsal itself becomes a real run: it is kept as it ended and the new job holds
     * the same order with the partial commit added to its lines.
     */
    private RuleChangeJobApi.JobView otherKind(String jobId, boolean rehearsal, String actor) {
        var stored = records.find(jobId).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
        var old = stored.job();
        var write = records.findWrite(jobId).orElseThrow();
        var part = stored.parts().get(0);
        boolean panorama = "PAN".equals(part.vendor());
        boolean finished = panorama && write.rehearsal() && "DONE".equals(old.state());
        if (!finished && !"CHECKED".equals(old.state())) throw new Refusal(409, "NOT_CHECKED", null);
        if (write.rehearsal() == rehearsal) throw new Refusal(409, "ACTION_NOT_SUPPORTED", "action");
        Instant now = windows.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        if (!rehearsal) {
            requireSwitchedOn(part);
            requireRealRun(part, write);
        }
        var header = write.header();
        List<String> lines = panorama ? RuleChangeRequestLines.panOtherKind(header.requestLines(), rehearsal)
                : header.requestLines();
        // A finished rehearsal took back what it wrote: the new job starts from the order, not from how that ended.
        var items = !finished ? write.items() : write.items().stream().map(item -> item.requestLine() == null ? item
                : new RuleChangeJobRepository.WriteItem(item.seq(), item.kind(), item.name(), item.requestLine(),
                        item.requestBodyJson(), "PLANNED", null)).toList();
        var digestSettings = RuleChangeDigest.writeSettings(Boolean.toString(rehearsal), header.level());
        String planJson;
        String digest;
        try {
            var tree = (ObjectNode) json.readTree(header.planJson());
            digest = RuleChangeDigest.write(null, digestSettings, lines,
                    json.treeToValue(tree.get("write"), RuleChangeDigest.Write.class));
            tree.set("settings", json.valueToTree(digestSettings));
            planJson = json.writeValueAsString(tree);
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException("stored rule change record not readable", failed);
        }
        String at = now.toString();
        var job = new RuleChangeJobRepository.Job(UUID.randomUUID().toString(), old.name(), old.action(), "CHECKED", 1,
                null, null, List.of(), old.firstBatch(), old.rulesPerCommit(), old.description(), old.afterBatch(),
                old.commitWaitMinutes(), old.stopAfterFailures(), null, digest, old.lineCount(), old.selectedRules(),
                old.partCount(), old.candidatesJson(), at, at, at, null);
        records.createWrite(job, part, new RuleChangeJobRepository.Write(rehearsal,
                new RuleChangeJobRepository.WriteHeader(header.requestNumber(), header.level(), header.layer(),
                        header.anchorUid(), header.anchorName(), header.anchorDigest(), header.labelText(),
                        header.changeCount(), lines, planJson), items), actor);
        if (!finished) records.cancel(jobId, actor);
        return jobs.read(job.jobId(), false);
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

    private RuleChangeVendor vendorOf(RuleChangeRunRepository.RunJob job, boolean ordered,
            List<RuleChangeRunRepository.RunRule> rules) {
        if (!ordered) return vendor(rules);
        return "PAN".equals(records.find(job.jobId()).orElseThrow().parts().get(0).vendor())
                ? RuleChangeVendor.PALO_ALTO : RuleChangeVendor.CHECK_POINT;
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
