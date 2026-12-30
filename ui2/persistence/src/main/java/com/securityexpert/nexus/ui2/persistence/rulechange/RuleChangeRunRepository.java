package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ChunkedInsert;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;

/**
 * Approval, decisions, states and ledger of rule change jobs (V466; contract sections 4 to 6). The service writes what a
 * person decides; the change module writes states and the ledger. The database itself holds the permitted transitions,
 * the single use of an approval, the once-only ledger row and the one job per manager; every method returns only after
 * its own transaction is committed.
 */
public final class RuleChangeRunRepository {

    /** The job record's own fields that approval and run need. */
    public record RunJob(String jobId, String action, String state, int revision, String recordDigest, int firstBatch,
            int rulesPerCommit, String description, String afterBatch, int commitWaitMinutes, int stopAfterFailures,
            Instant startAt, int selectedRules, String managerDeviceId, String sourceJobId, boolean cancelRequested,
            String stateReason, Instant updatedAt) {
        public RunJob(String jobId, String action, String state, int revision, String recordDigest, int firstBatch,
                int rulesPerCommit, String description, String afterBatch, int commitWaitMinutes, int stopAfterFailures,
                Instant startAt, int selectedRules, String managerDeviceId, String sourceJobId, boolean cancelRequested,
                String stateReason) {
            this(jobId, action, state, revision, recordDigest, firstBatch, rulesPerCommit, description, afterBatch,
                    commitWaitMinutes, stopAfterFailures, startAt, selectedRules, managerDeviceId, sourceJobId,
                    cancelRequested, stateReason, null);
        }

        @Override
        public String toString() {
            return "RunJob[" + action + " " + state + "]";
        }
    }

    /** One rule of the run, in run order. {@code state} and {@code note} are null before approval. */
    public record RunRule(int batch, int seq, int lineNo, String uid, String name, String rulebase, String layerOrOwner,
            String managerId, String target, String vendor, String contentDigest, String state, String note,
            String provenDigest) {
        @Override
        public String toString() {
            return "RunRule[" + batch + "/" + seq + "]";
        }
    }

    public record Approval(String approvalId, String jobId, int revision, String digest, String recordDigest,
            String credentialReferenceId, String engineJobId, Instant approvedAt, Instant expiresAt, boolean used,
            boolean revoked, boolean expired) {
        public boolean open() {
            return !used && !revoked && !expired;
        }
    }

    public record NewApproval(String approvalId, String digest, int typedCount, String credentialReferenceId,
            String reason, boolean businessHoursConfirmed, String engineJobId) {
    }

    /** @param pendingRules null unless the run counted them when the manager refused the commit */
    public record Batch(int number, String target, String state, Integer pendingRules) {
        public Batch(int number, String target, String state) {
            this(number, target, state, null);
        }
    }

    /**
     * One engine job of a rule change job. {@code kind}: {@code RUN} for an approval, else the decision word.
     * {@code engineState}: the engine job's state, null when it is gone.
     */
    public record LeftEngineJob(String engineJobId, long leaseEpoch, String kind, String jobState, String reason) {
    }

    public record EngineRun(String engineJobId, String kind, Instant at, String engineState) {
        public boolean active() {
            return "REQUESTED".equals(engineState) || "CLAIMED".equals(engineState) || "EXECUTING".equals(engineState);
        }
    }

    public record Request(long id, String jobId, int batch, String ruleUid, String step, boolean takeBack, int round,
            String requestSha256, String outcome, String detail, Instant completedAt) {
    }

    public enum Approved { DONE, CHANGED_MEANWHILE, MANAGER_BUSY }

    public static final String VALIDATION_GO_ON = "VALIDATION_GO_ON";
    public static final String VALIDATION_TAKE_BACK = "VALIDATION_TAKE_BACK";

    public record TakenValidationAnswer(boolean goOn, String by, String reason) {
        @Override
        public String toString() {
            return "TakenValidationAnswer[goOn=" + goOn + "]";
        }
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public RuleChangeRunRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    // ---- reads ---------------------------------------------------------------------------------------------------

    public Optional<RunJob> job(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select job_id, action, state, revision, digest, first_batch, "
                + "rules_per_commit, description_text, after_batch, commit_wait_minutes, stop_after_failures, start_at, "
                + "selected_rules, manager_device_id, source_job_id, cancel_requested, state_reason, updated_at "
                + "from rule_change_job where job_id = {0}", jobId).stream().findFirst()
                .map(row -> new RunJob(row.get("job_id", String.class), row.get("action", String.class),
                        row.get("state", String.class), row.get("revision", Integer.class),
                        row.get("digest", String.class), row.get("first_batch", Integer.class),
                        row.get("rules_per_commit", Integer.class), row.get("description_text", String.class),
                        row.get("after_batch", String.class), row.get("commit_wait_minutes", Integer.class),
                        row.get("stop_after_failures", Integer.class), instant(row, "start_at"),
                        row.get("selected_rules", Integer.class), row.get("manager_device_id", String.class),
                        row.get("source_job_id", String.class),
                        Boolean.TRUE.equals(row.get("cancel_requested", Boolean.class)),
                        row.get("state_reason", String.class), instant(row, "updated_at"))));
    }

    private static final String ITEM_COLUMNS = "i.line_no, i.uid, i.name, lower(i.rulebase) as rulebase, "
            + "coalesce(i.layer_uid, i.layer) as layer_or_owner, i.content_digest, p.manager_id, p.target, p.vendor";

    /** The ticked rules of a job cut into batches: what an approval would fix. */
    public List<RunRule> plan(RunJob job) {
        return transactions.inTransaction(db -> {
            List<RunRule> planned = new ArrayList<>();
            int batch = 0;
            int inBatch = 0;
            int size = 0;
            String group = null;
            for (Record row : db.fetch("select " + ITEM_COLUMNS + " from rule_change_item i join rule_change_part p "
                    + "on p.job_id = i.job_id and p.part_no = i.part_no where i.job_id = {0} and i.ticked "
                    + "order by i.part_no, i.line_no", job.jobId())) {
                String next = row.get("manager_id", String.class) + "\u0000" + row.get("target", String.class);
                if (batch == 0 || !next.equals(group) || inBatch == size) {
                    batch++;
                    inBatch = 0;
                    group = next;
                    size = batch == 1 && job.firstBatch() > 0 ? job.firstBatch() : job.rulesPerCommit();
                }
                inBatch++;
                planned.add(rule(row, batch, inBatch, null, null, null));
            }
            return planned;
        });
    }

    /** The rules an approval fixed, in run order, with the list's current values and their states. */
    public List<RunRule> rules(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select " + ITEM_COLUMNS + ", r.batch_no, r.seq, r.state, r.note, "
                + "r.proven_digest from rule_change_rule r join rule_change_item i on i.job_id = r.job_id "
                + "and i.line_no = r.line_no join rule_change_part p on p.job_id = i.job_id and p.part_no = i.part_no "
                + "where r.job_id = {0} order by r.batch_no, r.seq", jobId)
                .map(row -> rule(row, row.get("batch_no", Integer.class), row.get("seq", Integer.class),
                        row.get("state", String.class), row.get("note", String.class),
                        row.get("proven_digest", String.class))));
    }

    /**
     * The approval digest (contract section 5): action, credential reference, settings, request lines and per rule
     * manager, target, UID, name, layer or owner and the content digest of the check ({@code RuleComparison}).
     */
    public static String approvalDigest(RunJob job, String credentialReferenceId, List<RunRule> rules) {
        RuleChangeVendor vendor = "PAN".equals(rules.get(0).vendor()) ? RuleChangeVendor.PALO_ALTO
                : RuleChangeVendor.CHECK_POINT;
        Map<String, String> settings = new LinkedHashMap<>();
        settings.put("firstBatch", Integer.toString(job.firstBatch()));
        settings.put("rulesPerCommit", Integer.toString(job.rulesPerCommit()));
        settings.put("description", job.description());
        settings.put("afterBatch", job.afterBatch());
        settings.put("commitWaitMinutes", Integer.toString(job.commitWaitMinutes()));
        settings.put("stopAfterFailures", Integer.toString(job.stopAfterFailures()));
        settings.put("startAt", job.startAt() == null ? "" : job.startAt().toString());
        settings.put("sourceJob", job.sourceJobId() == null ? "" : job.sourceJobId());
        return RuleChangeDigest.job(job.action(), credentialReferenceId, settings,
                RuleChangeRequestLines.gateIds(vendor, job.action()), rules.stream()
                        .map(rule -> new RuleChangeDigest.Rule(rule.managerId(), rule.target(), rule.uid(), rule.name(),
                                rule.layerOrOwner(), rule.contentDigest() == null ? "" : rule.contentDigest()))
                        .toList());
    }

    /** The newest approval of the job, used, revoked and expired ones included. */
    public Optional<Approval> latestApproval(String jobId) {
        return approval("job_id = {0}", jobId);
    }

    public Optional<Approval> approvalOfEngineJob(String engineJobId) {
        return approval("engine_job_id = {0}", engineJobId);
    }

    private Optional<Approval> approval(String where, String value) {
        return transactions.inTransaction(db -> db.fetch("select approval_id, job_id, job_revision, digest, record_digest, "
                + "credential_reference_id, engine_job_id, approved_at, expires_at, used_at is not null as used, "
                + "revoked_at is not null as revoked, expires_at <= now() as expired from rule_change_approval where "
                + where + " order by approved_at desc limit 1", value).stream().findFirst()
                .map(row -> new Approval(row.get("approval_id", String.class), row.get("job_id", String.class),
                        row.get("job_revision", Integer.class), row.get("digest", String.class),
                        row.get("record_digest", String.class), row.get("credential_reference_id", String.class),
                        row.get("engine_job_id", String.class), instant(row, "approved_at"), instant(row, "expires_at"),
                        Boolean.TRUE.equals(row.get("used", Boolean.class)),
                        Boolean.TRUE.equals(row.get("revoked", Boolean.class)),
                        Boolean.TRUE.equals(row.get("expired", Boolean.class)))));
    }

    /** Every engine job the job's approvals and decisions enqueued, oldest first. */
    public List<EngineRun> engineRuns(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select r.engine_job_id, r.kind, r.at, j.state from ("
                + "select engine_job_id, 'RUN' as kind, approved_at as at from rule_change_approval where job_id = {0} "
                // An answer to a validation warning goes to the run that waits: it has no engine job of its own.
                + "union all select engine_job_id, decision, decided_at from rule_change_decision where job_id = {0} "
                + "and decision not like 'VALIDATION%') r "
                + "left join jobs j on j.job_id = r.engine_job_id order by r.at, r.engine_job_id", jobId)
                .map(row -> new EngineRun(row.get("engine_job_id", String.class), row.get("kind", String.class),
                        instant(row, "at"), row.get("state", String.class))));
    }

    /**
     * Engine jobs of rule change jobs still {@code EXECUTING} after their lease ran out, with the rule change job's stored
     * state; {@code kind} is {@code RUN} or the decision. A cancel request is the reconciler's to close.
     */
    public List<LeftEngineJob> leftExecuting() {
        return transactions.inTransaction(db -> db.fetch("select j.job_id as engine_job_id, j.lease_epoch, r.kind, c.state, c.state_reason "
                + "from jobs j join ("
                + "select engine_job_id, job_id, 'RUN' as kind from rule_change_approval "
                + "union all select engine_job_id, job_id, decision from rule_change_decision) r "
                + "on r.engine_job_id = j.job_id join rule_change_job c on c.job_id = r.job_id "
                + "where j.state = 'EXECUTING' and j.lease_expires_at < now() and not j.cancel_requested "
                + "and j.capability_id in ('rule_change_pan', 'rule_change_cp') order by j.job_id")
                .map(row -> new LeftEngineJob(row.get("engine_job_id", String.class), row.get("lease_epoch", Long.class),
                        row.get("kind", String.class), row.get("state", String.class),
                        row.get("state_reason", String.class))));
    }

    /**
     * Ends one of {@link #leftExecuting}, checking again in the same statement that its lease ran out. It is not the job
     * engine's transition: that asks for the owner, which is gone, and its reconciliation form reads a failover table the
     * change login has no right on.
     */
    public boolean endLeftExecuting(String engineJobId, long leaseEpoch, String toState, String reason, String actor) {
        return audited.inTransaction(actor, "rule_change_engine_job_settle", db -> db.execute(
                "update jobs set state = {0}, outcome = {0}, terminal_reason = {1}, finished_at = now() "
                        + "where job_id = {2} and lease_epoch = {3} and state = 'EXECUTING' and lease_expires_at < now() "
                        + "and not cancel_requested and capability_id in ('rule_change_pan', 'rule_change_cp')",
                toState, reason, engineJobId, leaseEpoch) == 1);
    }

    public Optional<String> jobOfDecision(String engineJobId) {
        return transactions.inTransaction(db -> db.fetch(
                "select job_id from rule_change_decision where engine_job_id = {0}", engineJobId).stream().findFirst()
                .map(row -> row.get("job_id", String.class)));
    }

    public Optional<String> decisionOfEngineJob(String engineJobId) {
        return transactions.inTransaction(db -> db.fetch(
                "select decision from rule_change_decision where engine_job_id = {0}", engineJobId).stream().findFirst()
                .map(row -> row.get("decision", String.class)));
    }

    /** By access layer UID, the names of the policy packages of one domain that the job's list found the layer's rules in. */
    public Map<String, List<String>> packagesOfLayers(String jobId, String target) {
        return transactions.inTransaction(db -> {
            Map<String, List<String>> packages = new LinkedHashMap<>();
            db.fetch("select i.layer_uid, p.policy_name from rule_change_item i join rule_change_part p "
                    + "on p.job_id = i.job_id and p.part_no = i.part_no where i.job_id = {0} and p.target = {1} "
                    + "and p.vendor = 'CP' and i.layer_uid is not null order by p.part_no, i.line_no", jobId, target)
                    .forEach(row -> {
                        List<String> names = packages.computeIfAbsent(row.get("layer_uid", String.class),
                                layer -> new ArrayList<>());
                        String name = row.get("policy_name", String.class);
                        if (!names.contains(name)) {
                            names.add(name);
                        }
                    });
            return packages;
        });
    }

    public List<Batch> batches(String jobId) {
        return transactions.inTransaction(db -> db.fetch(
                "select batch_no, target_name, state, pending_rules from rule_change_batch where job_id = {0} "
                        + "order by batch_no", jobId)
                .map(row -> new Batch(row.get("batch_no", Integer.class), row.get("target_name", String.class),
                        row.get("state", String.class), row.get("pending_rules", Integer.class))));
    }

    public Optional<String> ruleState(String jobId, int batch, String ruleUid) {
        return transactions.inTransaction(db -> db.fetch("select state from rule_change_rule where job_id = {0} "
                + "and batch_no = {1} and rule_uid = {2}", jobId, batch, ruleUid).stream().findFirst()
                .map(row -> row.get("state", String.class)));
    }

    public List<Request> requests(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select row_id, job_id, batch_no, rule_uid, step, take_back, "
                + "round_no, request_sha256, outcome, detail, completed_at from rule_change_request where job_id = {0} "
                + "order by row_id", jobId).map(row -> new Request(row.get("row_id", Long.class),
                        row.get("job_id", String.class), row.get("batch_no", Integer.class),
                        row.get("rule_uid", String.class), row.get("step", String.class),
                        Boolean.TRUE.equals(row.get("take_back", Boolean.class)), row.get("round_no", Integer.class),
                        row.get("request_sha256", String.class), row.get("outcome", String.class),
                        row.get("detail", String.class), instant(row, "completed_at"))));
    }

    /** The requests of the job's ledger that have no outcome, without reading the ledger. */
    public int unanswered(String jobId) {
        return transactions.inTransaction(db -> db.fetchOne("select count(*)::int as n from rule_change_request "
                + "where job_id = {0} and outcome is null", jobId).get("n", Integer.class));
    }

    /** When the last commit of the job was accepted; empty when none was. */
    public Optional<Instant> lastAcceptedCommit(String jobId) {
        return requests(jobId).stream().filter(row -> "COMMIT".equals(row.step()) && "ACCEPTED".equals(row.outcome()))
                .map(Request::completedAt).filter(Objects::nonNull).reduce((first, second) -> second);
    }

    // ---- a job that writes new rules (V474) ----------------------------------------------------------------------

    /** One label, object or rule of a write job. */
    public record WriteItem(int seq, String kind, String name, String state, String note, String managerUid,
            String requestLine, String usedName) {
        @Override
        public String toString() {
            return "WriteItem[" + seq + " " + kind + " " + state + "]";
        }
    }

    /**
     * The order of a write job with its one policy. {@code requestLines} are gate ids; {@code planJson} holds what the
     * approval digest covers. {@code vendor} is the policy's: {@code CP} or {@code PAN}.
     */
    public record WriteOrder(boolean rehearsal, String layer, String anchorUid, String anchorName,
            List<String> requestLines, String planJson, String managerId, String target, String policyName,
            List<WriteItem> items, String vendor) {
        /** A Check Point order. */
        public WriteOrder(boolean rehearsal, String layer, String anchorUid, String anchorName,
                List<String> requestLines, String planJson, String managerId, String target, String policyName,
                List<WriteItem> items) {
            this(rehearsal, layer, anchorUid, anchorName, requestLines, planJson, managerId, target, policyName, items,
                    "CP");
        }

        @Override
        public String toString() {
            return "WriteOrder[items=" + items.size() + "]";
        }
    }

    public Optional<WriteOrder> writeOrder(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select j.rehearsal, w.layer, w.anchor_uid, w.anchor_name, "
                + "w.request_lines, w.plan::text as plan, p.manager_id, p.target, p.policy_name, p.vendor "
                + "from rule_change_write w "
                + "join rule_change_job j on j.job_id = w.job_id join rule_change_part p on p.job_id = w.job_id "
                + "where w.job_id = {0} order by p.part_no limit 1", jobId).stream().findFirst()
                .map(row -> new WriteOrder(Boolean.TRUE.equals(row.get("rehearsal", Boolean.class)),
                        row.get("layer", String.class), row.get("anchor_uid", String.class),
                        row.get("anchor_name", String.class),
                        List.of(row.get("request_lines", String.class).split(",")), row.get("plan", String.class),
                        row.get("manager_id", String.class), row.get("target", String.class),
                        row.get("policy_name", String.class), writeItems(db, jobId), row.get("vendor", String.class))));
    }

    public List<WriteItem> writeItems(String jobId) {
        return transactions.inTransaction(db -> writeItems(db, jobId));
    }

    private static List<WriteItem> writeItems(DSLContext db, String jobId) {
        return db.fetch("select seq, kind, name, state, note, manager_uid, request_line, used_name from rule_change_write_item "
                + "where job_id = {0} order by seq", jobId)
                .map(row -> new WriteItem(row.get("seq", Integer.class), row.get("kind", String.class),
                        row.get("name", String.class), row.get("state", String.class), row.get("note", String.class),
                        row.get("manager_uid", String.class), row.get("request_line", String.class),
                        row.get("used_name", String.class)));
    }

    /** {@code managerUid} null keeps the stored one. */
    public void setWriteItem(String jobId, int seq, String state, String note, String managerUid) {
        int updated = transactions.inTransaction(db -> db.execute("update rule_change_write_item set state = {0}, "
                + "note = {1}, manager_uid = coalesce({2}::text, manager_uid), updated_at = now() where job_id = {3} "
                + "and seq = {4}", state, code(note), managerUid, jobId, seq));
        if (updated != 1) {
            throw new IllegalStateException("RULE_CHANGE_ITEM: unknown item");
        }
    }

    /** A planned new object is not created: the existing one with this UID and name holds exactly its value. */
    public void reuseWriteItem(String jobId, int seq, String note, String managerUid, String usedName) {
        int updated = transactions.inTransaction(db -> db.execute("update rule_change_write_item set state = 'SKIPPED', "
                + "note = {0}, manager_uid = {1}, used_name = {2}, updated_at = now() where job_id = {3} and seq = {4}",
                code(note), managerUid, usedName, jobId, seq));
        if (updated != 1) {
            throw new IllegalStateException("RULE_CHANGE_ITEM: unknown item");
        }
    }

    /**
     * A proven item of a write job that its take back removed. The time of the item stays: a rule taken back still counts
     * against the day limit of the day it was written.
     */
    public void takenBack(String sourceJobId, int seq, String note) {
        transactions.inTransaction(db -> db.execute("update rule_change_write_item set state = 'TAKEN_BACK', "
                + "note = {0} where job_id = {1} and seq = {2} and state = 'PROVEN'", code(note), sourceJobId, seq));
    }

    /** What a rehearsal showed; the first record of a test and fact stays. */
    public void rehearsalFact(String jobId, String test, String fact, String value) {
        transactions.inTransaction(db -> db.execute("insert into rule_change_rehearsal_fact(job_id, test, fact, value) "
                + "values ({0}, {1}, {2}, {3}) on conflict do nothing", jobId, test, fact, value));
    }

    /**
     * The new rules that count against a manager's day limit since {@code since}: every rule of a real write whose state
     * says a request was begun for it, also one taken back later; a rule found there already does not count.
     */
    public int newRulesSince(String managerId, Instant since) {
        return transactions.inTransaction(db -> db.fetchOne("select count(*)::int as n from rule_change_write_item i "
                + "join rule_change_job j on j.job_id = i.job_id join rule_change_part p on p.job_id = i.job_id "
                + "where i.kind = 'RULE' and j.action = 'WRITE' and not j.rehearsal and p.manager_id = {0} "
                + "and i.state in ('INTENT', 'WRITTEN', 'UNCLEAR', 'PROVEN', 'TAKEN_BACK') "
                + "and i.note is distinct from 'ALREADY_THERE' and i.updated_at >= {1}::timestamptz", managerId,
                since.toString()).get("n", Integer.class));
    }

    /** Empty: no limit was set for the manager. */
    public Optional<Integer> dailyRuleLimit(String managerId) {
        return transactions.inTransaction(db -> db.fetch("select new_rules_per_day from rule_change_daily_limit "
                + "where manager_device_id = {0}", managerId).stream().findFirst()
                .map(row -> row.get("new_rules_per_day", Integer.class)));
    }

    /** Empty: no limit was set for the manager. */
    public Optional<Integer> jobRuleLimit(String managerId) {
        return transactions.inTransaction(db -> db.fetch("select new_rules_per_job from rule_change_daily_limit "
                + "where manager_device_id = {0}", managerId).stream().findFirst()
                .map(row -> row.get("new_rules_per_job", Integer.class)));
    }

    /** {@link #rehearsal} of the order the job itself holds. */
    public Optional<RehearsalProof.Rehearsal> rehearsalOf(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select p.manager_id, w.layer, w.request_lines, "
                + "w.plan::text as plan from rule_change_write w join rule_change_part p on p.job_id = w.job_id "
                + "where w.job_id = {0} order by p.part_no limit 1", jobId).stream().findFirst()
                .flatMap(row -> rehearsal(db, row.get("manager_id", String.class), row.get("layer", String.class),
                        row.get("request_lines", String.class), row.get("plan", String.class))));
    }

    /**
     * What the newest rehearsal of the same order on the manager showed, when it ended {@code DONE} with nothing
     * published in the last {@link RehearsalProof#DAYS} days; empty: none. The same order: the same layer, request lines,
     * level and everything the approval digest covers of the write; only the rehearsal setting differs.
     *
     * @param requestLines the gate ids as stored, comma separated
     */
    public static Optional<RehearsalProof.Rehearsal> rehearsal(DSLContext db, String managerId, String layer,
            String requestLines, String planJson) {
        return db.fetch("select j.job_id from rule_change_job j join rule_change_write w on w.job_id = j.job_id "
                + "where j.action = 'WRITE' and j.rehearsal and j.state = 'DONE' "
                + "and j.state_reason = 'REHEARSAL_NOT_PUBLISHED' and j.manager_device_id = {0} "
                + "and j.updated_at >= now() - make_interval(days => {1}) and w.layer = {2} "
                // A Palo Alto rehearsal holds the real run's lines without its last one, the commit.
                + "and (w.request_lines = {3} or w.request_lines || ',rule_change_p9' = {3}) "
                + "and w.plan -> 'write' = cast({4} as jsonb) -> 'write' "
                + "and w.plan -> 'settings' ->> 'level' = cast({4} as jsonb) -> 'settings' ->> 'level' "
                + "order by j.updated_at desc limit 1", managerId, RehearsalProof.DAYS, layer, requestLines, planJson)
                .stream().findFirst().map(found -> {
                    String job = found.get("job_id", String.class);
                    Map<String, String> facts = new LinkedHashMap<>();
                    db.fetch("select test, fact, value from rule_change_rehearsal_fact where job_id = {0}", job)
                            .forEach(row -> facts.put(row.get("test", String.class) + " " + row.get("fact", String.class),
                                    row.get("value", String.class)));
                    Set<String> reused = new LinkedHashSet<>(db.fetch("select name from rule_change_write_item "
                            + "where job_id = {0} and kind = 'OBJECT' and state = 'SKIPPED' and note like 'REUSED%'", job)
                            .map(row -> row.get("name", String.class)));
                    return new RehearsalProof.Rehearsal(facts, reused);
                });
    }

    /** Stores the approval of a write job, its one batch and the run, all or nothing ({@link #approve}). */
    public Approved approveWrite(RunJob job, NewApproval approval, String managerDeviceId, String target, String actor) {
        lapse(managerDeviceId, actor);
        try {
            return audited.inTransaction(actor, "rule_change_job_approve", db -> {
                if (db.fetch("select 1 from rule_change_job where job_id = {0} and revision = {1} and state = 'CHECKED' "
                        + "for update", job.jobId(), job.revision()).isEmpty()) {
                    return Approved.CHANGED_MEANWHILE;
                }
                db.execute("delete from rule_change_batch where job_id = {0}", job.jobId());
                insertApproval(db, job, approval, actor);
                db.execute("insert into rule_change_batch(job_id, batch_no, target_name) values ({0}, 1, {1})",
                        job.jobId(), target);
                // The program that runs the order is the one of the vendor of its one policy.
                RuleChangeVendor vendor = db.fetch("select 1 from rule_change_part where job_id = {0} "
                        + "and vendor = 'PAN'", job.jobId()).isEmpty()
                        ? RuleChangeVendor.CHECK_POINT : RuleChangeVendor.PALO_ALTO;
                enqueue(db, approval.engineJobId(), vendor, job.jobId(), actor, job.startAt(),
                        approval.businessHoursConfirmed());
                markApproved(db, job.jobId(), managerDeviceId, actor);
                return Approved.DONE;
            });
        } catch (RuntimeException e) {
            if (mentions(e, "uq_rule_change_job_one_per_manager")) return Approved.MANAGER_BUSY;
            throw e;
        }
    }

    private static void insertApproval(DSLContext db, RunJob job, NewApproval approval, String actor) {
        db.execute("insert into rule_change_approval(approval_id, job_id, job_revision, digest, record_digest, "
                + "typed_count, credential_reference_id, reason, business_hours_confirmed, approved_by, "
                + "expires_at, engine_job_id) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, "
                + "now() + interval '24 hours', {10})", approval.approvalId(), job.jobId(), job.revision(),
                approval.digest(), job.recordDigest(), approval.typedCount(), approval.credentialReferenceId(),
                approval.reason(), approval.businessHoursConfirmed(), actor, approval.engineJobId());
    }

    private static void markApproved(DSLContext db, String jobId, String manager, String actor) {
        db.execute("update rule_change_job set state = 'APPROVED', state_reason = 'APPROVED', "
                + "manager_device_id = {0}, cancel_requested = false, updated_at = now(), updated_by = {1} "
                + "where job_id = {2}", manager, actor, jobId);
    }

    // ---- what a person decides -----------------------------------------------------------------------------------

    /**
     * Stores the approval, fixes the batches, enqueues the run and moves the job CHECKED -> APPROVED, all or nothing. An
     * approved job of the same manager whose approval has ended without a run goes back to CHECKED first.
     */
    public Approved approve(RunJob job, NewApproval approval, List<RunRule> rules, String actor) {
        String manager = rules.get(0).managerId();
        RuleChangeVendor vendor = "PAN".equals(rules.get(0).vendor()) ? RuleChangeVendor.PALO_ALTO
                : RuleChangeVendor.CHECK_POINT;
        lapse(manager, actor);
        try {
            return audited.inTransaction(actor, "rule_change_job_approve", db -> {
                if (db.fetch("select 1 from rule_change_job where job_id = {0} and revision = {1} and state = 'CHECKED' "
                        + "for update", job.jobId(), job.revision()).isEmpty()) {
                    return Approved.CHANGED_MEANWHILE;
                }
                db.execute("delete from rule_change_rule where job_id = {0}", job.jobId());
                db.execute("delete from rule_change_batch where job_id = {0}", job.jobId());
                insertApproval(db, job, approval, actor);
                ChunkedInsert.insert(db, "insert into rule_change_batch(job_id, batch_no, target_name)",
                        List.of("", "", ""), rules.stream().filter(rule -> rule.seq() == 1)
                                .map(rule -> new Object[] {job.jobId(), rule.batch(), rule.target()}).toList());
                ChunkedInsert.insert(db, "insert into rule_change_rule(job_id, batch_no, seq, line_no, rule_uid)",
                        List.of("", "", "", "", ""), rules.stream().map(rule -> new Object[] {job.jobId(), rule.batch(),
                                rule.seq(), rule.lineNo(), rule.uid()}).toList());
                enqueue(db, approval.engineJobId(), vendor, job.jobId(), actor, job.startAt(),
                        approval.businessHoursConfirmed());
                markApproved(db, job.jobId(), manager, actor);
                return Approved.DONE;
            });
        } catch (RuntimeException e) {
            if (mentions(e, "uq_rule_change_job_one_per_manager")) return Approved.MANAGER_BUSY;
            throw e;
        }
    }

    /**
     * The run found no usable approval: a job that is still APPROVED by exactly that one goes back to CHECKED, which also
     * ends the approval (V466), and says why. A used, ended or replaced approval changes nothing.
     */
    public boolean giveBack(String engineJobId, String actor) {
        Approval approval = approvalOfEngineJob(engineJobId).orElse(null);
        if (approval == null || approval.used() || approval.revoked() || !latestApproval(approval.jobId())
                .map(Approval::approvalId).equals(Optional.of(approval.approvalId()))) {
            return false;
        }
        return moveJob(approval.jobId(), "APPROVED", "CHECKED",
                approval.expired() ? "APPROVAL_ENDED" : "APPROVAL_NO_LONGER_FITS", actor);
    }

    /** APPROVED jobs of a manager that can no longer start (approval expired, or their run ended) go back to CHECKED. */
    private void lapse(String managerDeviceId, String actor) {
        audited.inTransaction(actor, "rule_change_approval_lapse", db -> db.execute(
                "update rule_change_job set state = 'CHECKED', state_reason = 'APPROVAL_ENDED', updated_at = now(), "
                        + "updated_by = {0} where manager_device_id = {1} and state = 'APPROVED' and not exists ("
                        + "select 1 from rule_change_approval a join jobs j on j.job_id = a.engine_job_id "
                        + "where a.job_id = rule_change_job.job_id and a.used_at is null and a.revoked_at is null "
                        + "and a.expires_at > now() and j.state in ('REQUESTED', 'CLAIMED', 'EXECUTING'))",
                actor, managerDeviceId));
    }

    private static void enqueue(DSLContext db, String engineJobId, RuleChangeVendor vendor, String jobId, String actor,
            Instant startAt, boolean businessHoursConfirmed) {
        db.execute("insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, "
                + "submitted_by_actor_fingerprint, submitted_at, idempotency_key, action_class, state, "
                + "window_bypass_role, submitted_in_business_hours, business_hours_ack_by, business_hours_ack_at, "
                + "admission_not_before) values ({0}, {1}, {1}, {2}, 'rule_change', {3}, now(), {4}, "
                + "'configuration-write', 'REQUESTED', 'security_admin', {5}, {6}, "
                + "case when {5} then now() end, coalesce({7}::timestamptz, now()))",
                engineJobId, vendor.jobType(), jobId, actor, "rule-change:" + engineJobId, businessHoursConfirmed,
                businessHoursConfirmed ? actor : null, startAt == null ? null : startAt.toString());
    }

    /** Whether another job of the same manager is running or waiting, so a lock of its own may stand there. */
    public boolean anotherJobAtWork(String jobId) {
        return transactions.inTransaction(db -> !db.fetch("select 1 from rule_change_job o join rule_change_job j "
                + "on j.manager_device_id = o.manager_device_id where j.job_id = {0} and o.job_id <> {0} "
                + "and o.state in ('RUNNING', 'WAITING_FOR_PERSON')", jobId).isEmpty());
    }

    /**
     * A decision for a waiting job, the comparison of an unclear or a settled one, or the release of an ended job's lock. It also ends an earlier request to cancel, which
     * would otherwise stop the decided run before its first request.
     *
     * @return false when the job is not in that state or a decision is already on its way
     */
    public boolean decide(RunJob job, RuleChangeVendor vendor, String decision, String reason,
            boolean businessHoursConfirmed, String actor) {
        String engineJobId = UUID.randomUUID().toString();
        return audited.inTransaction(actor, "rule_change_job_decide", db -> {
            String where = switch (decision) {
                case "COMPARE" -> "(state = 'UNCLEAR' or state = 'STOPPED' and state_reason = 'SETTLED')";
                case "RELEASE_LOCK" -> "state in ('STOPPED', 'UNCLEAR', 'CANCELLED')";
                default -> "state = 'WAITING_FOR_PERSON'";
            };
            if (db.fetch("select 1 from rule_change_job where job_id = {0} and " + where + " for update",
                    job.jobId()).isEmpty()
                    || !db.fetch("select 1 from rule_change_decision d join jobs j on j.job_id = d.engine_job_id "
                            + "where d.job_id = {0} and d.taken_at is null and j.state in ('REQUESTED', 'CLAIMED', "
                            + "'EXECUTING')", job.jobId()).isEmpty()) {
                return false;
            }
            // A validation answer's time of use is the run's alone: it says the run acted on it.
            db.execute("update rule_change_decision set taken_at = now() where job_id = {0} and taken_at is null "
                    + "and decision not like 'VALIDATION%'", job.jobId());
            db.execute("update rule_change_job set cancel_requested = false where job_id = {0} and cancel_requested",
                    job.jobId());
            db.execute("insert into rule_change_decision(decision_id, job_id, engine_job_id, decision, reason, "
                    + "decided_by) values ({0}, {1}, {2}, {3}, {4}, {5})", UUID.randomUUID().toString(), job.jobId(),
                    engineJobId, decision, reason, actor);
            enqueue(db, engineJobId, vendor, job.jobId(), actor, null, businessHoursConfirmed);
            return true;
        });
    }

    /**
     * A person's answer to a validation warning, for the run that waits. No engine job is queued; the row is audited.
     *
     * @return false when the job does not wait for it any more, was asked to stop, or was answered already
     */
    public boolean answerValidation(String jobId, String decision, String reason, String actor) {
        return audited.inTransaction(actor, "rule_change_job_decide", db -> {
            if (db.fetch("select 1 from rule_change_job where job_id = {0} and state = 'WAITING_FOR_PERSON' "
                    + "and state_reason = {1} for update", jobId,
                    RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER).isEmpty()
                    || validationAnswerPending(db, jobId)) {
                return false;
            }
            db.execute("insert into rule_change_decision(decision_id, job_id, engine_job_id, decision, reason, "
                    + "decided_by) values ({0}, {1}, {2}, {3}, {4}, {5})", UUID.randomUUID().toString(), jobId,
                    UUID.randomUUID().toString(), decision, reason, actor);
            return true;
        });
    }

    /** Whether an answer is given that the waiting run has not used yet. */
    public boolean validationAnswerPending(String jobId) {
        return transactions.inTransaction(db -> validationAnswerPending(db, jobId));
    }

    private static boolean validationAnswerPending(DSLContext db, String jobId) {
        return !db.fetch("select 1 from rule_change_decision where job_id = {0} and taken_at is null "
                + "and decision like 'VALIDATION%'", jobId).isEmpty();
    }

    /** @return the answer to the waiting run, marked as used before it is returned */
    public Optional<TakenValidationAnswer> takeValidationAnswer(String jobId, String actor) {
        // Asked every few seconds: without an answer nothing is written, so nothing is audited.
        if (!validationAnswerPending(jobId)) return Optional.empty();
        return audited.inTransaction(actor, "rule_change_decision_take", db -> db.fetch(
                "update rule_change_decision set taken_at = now() where job_id = {0} and taken_at is null "
                        + "and decision like 'VALIDATION%' returning decision, decided_by, reason", jobId)
                .stream().findFirst()
                .map(row -> new TakenValidationAnswer(VALIDATION_GO_ON.equals(row.get("decision", String.class)),
                        row.get("decided_by", String.class), row.get("reason", String.class))));
    }

    /** Settles an unclear job (contract section 4): it becomes STOPPED and no longer blocks its manager. */
    public boolean settle(String jobId, String reason, String actor) {
        return audited.inTransaction(actor, "rule_change_job_settle", db -> db.execute(
                "update rule_change_job set state = 'STOPPED', state_reason = 'SETTLED', settled_reason = {0}, "
                        + "settled_by = {1}, updated_at = now(), updated_by = {1} where job_id = {2} "
                        + "and state = 'UNCLEAR'", reason, actor, jobId) == 1);
    }

    /**
     * Cancel of a started job: a running one is asked to stop; a waiting one is cancelled only between batches.
     *
     * @return false when nothing could be cancelled
     */
    public boolean cancelStarted(String jobId, String actor) {
        return audited.inTransaction(actor, "rule_change_job_cancel", db -> {
            if (db.execute("update rule_change_job set cancel_requested = true, updated_at = now(), updated_by = {0} "
                    + "where job_id = {1} and state = 'RUNNING'", actor, jobId) == 1) {
                return true;
            }
            return db.execute("update rule_change_job set state = 'CANCELLED', state_reason = 'CANCELLED', "
                    + "cancelled_at = now(), cancelled_by = {0}, updated_at = now(), updated_by = {0} where job_id = {1} "
                    + "and state = 'WAITING_FOR_PERSON' and not exists (select 1 from rule_change_batch b "
                    + "where b.job_id = {1} and b.state not in ('PLANNED', 'DONE'))", actor, jobId) == 1;
        });
    }

    /** Ties a derived job to its source, before its approval. */
    public void deriveFrom(String jobId, String sourceJobId, String actor) {
        audited.inTransaction(actor, "rule_change_job_derive", db -> db.execute(
                "update rule_change_job set source_job_id = {0} where job_id = {1}", sourceJobId, jobId));
    }

    // ---- what the run writes -------------------------------------------------------------------------------------

    /** @return the approved decision, marked as used before it is returned */
    public Optional<String> takeDecision(String jobId, String actor) {
        return audited.inTransaction(actor, "rule_change_decision_take", db -> db.fetch(
                "update rule_change_decision set taken_at = now() where job_id = {0} and taken_at is null "
                        + "and decision not like 'VALIDATION%' returning decision", jobId).stream().findFirst()
                .map(row -> row.get("decision", String.class)));
    }

    /** Compare and set. A start without the one open approval of this record answers false. */
    public boolean moveJob(String jobId, String from, String to, String reason, String actor) {
        try {
            return audited.inTransaction(actor, "rule_change_job_state", db -> db.execute(
                    "update rule_change_job set state = {0}, state_reason = {1}, updated_at = now(), updated_by = {2} "
                            + "where job_id = {3} and state = {4}", to, code(reason), actor, jobId, from) == 1);
        } catch (RuntimeException e) {
            if (mentions(e, "RULE_CHANGE_NOT_APPROVED")) return false;
            throw e;
        }
    }

    public void setBatch(String jobId, int batch, String state) {
        transactions.inTransaction(db -> db.execute("update rule_change_batch set state = {0}, updated_at = now() "
                + "where job_id = {1} and batch_no = {2}", state, jobId, batch));
    }

    public void setBatchPendingRules(String jobId, int batch, int count) {
        transactions.inTransaction(db -> db.execute("update rule_change_batch set pending_rules = {0}, updated_at = now() "
                + "where job_id = {1} and batch_no = {2}", count, jobId, batch));
    }

    public void setRule(String jobId, int batch, String ruleUid, String state, String note) {
        transactions.inTransaction(db -> db.execute("update rule_change_rule set state = {0}, note = {1}, "
                + "updated_at = now() where job_id = {2} and batch_no = {3} and rule_uid = {4}", state, code(note), jobId,
                batch, ruleUid));
    }

    public void provenDigest(String jobId, int batch, String ruleUid, String digest) {
        transactions.inTransaction(db -> db.execute("update rule_change_rule set proven_digest = {0} "
                + "where job_id = {1} and batch_no = {2} and rule_uid = {3}", digest, jobId, batch, ruleUid));
    }

    /**
     * The "may have changed something" row, committed before this returns. It throws and writes nothing when the same
     * request is already recorded as anything but not sent, or when the job is not an approved running one.
     */
    public long intent(String jobId, int batch, String ruleUid, String step, boolean takeBack, int round,
            String requestSha256) {
        return transactions.inTransaction(db -> db.fetchOne("insert into rule_change_request(job_id, batch_no, rule_uid, "
                + "step, take_back, round_no, request_sha256) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}) returning row_id",
                jobId, batch, ruleUid, step, takeBack, round, requestSha256).get("row_id", Long.class));
    }

    public void complete(long rowId, String outcome, String detail) {
        int updated = transactions.inTransaction(db -> db.execute("update rule_change_request set outcome = {0}, "
                + "detail = {1}, completed_at = clock_timestamp() where row_id = {2} and outcome is null", outcome,
                detail == null || detail.length() <= 200 ? detail : detail.substring(0, 200), rowId));
        if (updated != 1) {
            throw new IllegalStateException("RULE_CHANGE_LEDGER: the row is already completed or unknown");
        }
    }

    /** Removes rule copies older than one year (contract section 6); the only way a copy leaves. */
    public static long pruneCopies(TransactionBoundary transactions) {
        return transactions.inTransaction(db -> db.fetchOne("select ui2_rule_change_copy_prune() as n")
                .get("n", Long.class));
    }

    private static String code(String word) {
        return word == null || word.length() <= 80 ? word : word.substring(0, 80);
    }

    private static boolean mentions(Throwable error, String word) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (String.valueOf(cause.getMessage()).contains(word)) return true;
        }
        return false;
    }

    private static RunRule rule(Record row, int batch, int seq, String state, String note, String provenDigest) {
        return new RunRule(batch, seq, row.get("line_no", Integer.class), row.get("uid", String.class),
                row.get("name", String.class), row.get("rulebase", String.class),
                row.get("layer_or_owner", String.class), row.get("manager_id", String.class),
                row.get("target", String.class), row.get("vendor", String.class),
                row.get("content_digest", String.class), state, note, provenDigest);
    }

    private static Instant instant(Record row, String column) {
        OffsetDateTime value = row.get(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
