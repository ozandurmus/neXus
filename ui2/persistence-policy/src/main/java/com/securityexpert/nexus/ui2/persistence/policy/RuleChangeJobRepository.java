package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ChunkedInsert;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The records of a rule change job (V463, V474). Every change runs in one audited transaction that writes the job row
 * and, where the check ran again, replaces its parts and items. Times are UTC ISO-8601 text; {@code candidatesJson} and {@code detailJson}
 * are written and read as they are. No manager or device is involved.
 */
public final class RuleChangeJobRepository {

    public record Job(String jobId, String name, String action, String state, int revision, String chosenCandidateId,
            String listMadeAt, List<String> tickedClasses, int firstBatch, int rulesPerCommit, String description,
            String afterBatch, int commitWaitMinutes, int stopAfterFailures, String startAt, String digest, int lineCount,
            int selectedRules, int partCount, String candidatesJson, String createdAt, String updatedAt, String checkedAt,
            String cancelledAt) {
    }

    public record Part(int partNo, String policyId, String vendor, String managerId, String managerName, String target,
            String policyName, String collectedAt, boolean complete, String delivery) {
    }

    public record Item(int lineNo, String inputText, String kind, String result, String reason, Integer duplicateOf,
            Integer partNo, String uid, String name, String layerUid, String layer, String rulebase, Integer position,
            String contentDigest, List<String> warningClasses, boolean ticked, String detailJson) {
    }

    public record Stored(Job job, List<Part> parts, List<Item> items) {
    }

    /**
     * The order of a job that writes new rules (V474). {@code requestLines} are gate ids of this job only;
     * {@code planJson} holds the plan and what the digest covers.
     */
    public record WriteHeader(String requestNumber, String level, String layer, String anchorUid, String anchorName,
            String anchorDigest, String labelText, int changeCount, List<String> requestLines, String planJson) {
    }

    /** One label, object or rule of a write, in run order; {@code requestLine} and body are null when nothing is sent. */
    public record WriteItem(int seq, String kind, String name, String requestLine, String requestBodyJson, String state,
            String note, String usedName) {

        /** As ordered: no run has used an existing object yet. */
        public WriteItem(int seq, String kind, String name, String requestLine, String requestBodyJson, String state,
                String note) {
            this(seq, kind, name, requestLine, requestBodyJson, state, note, null);
        }
    }

    public record Write(boolean rehearsal, WriteHeader header, List<WriteItem> items) {
    }

    /** The casts of the columns of an item row: only the detail is not text, number or truth value. */
    private static final List<String> ITEM_CASTS = java.util.stream.Stream
            .concat(java.util.Collections.nCopies(17, "").stream(), java.util.stream.Stream.of("::jsonb")).toList();

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public RuleChangeJobRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions);
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    private static String utc(String column) {
        return "to_char(" + column + " at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as " + column;
    }

    private static final String JOB_COLUMNS = "job_id, name, action, state, revision, chosen_candidate_id, "
            + utc("list_made_at") + ", ticked_classes, first_batch, rules_per_commit, description_text, after_batch, "
            + "commit_wait_minutes, stop_after_failures, " + utc("start_at") + ", digest, line_count, selected_rules, part_count, "
            + "candidates::text as candidates, " + utc("created_at") + ", " + utc("updated_at") + ", " + utc("checked_at")
            + ", " + utc("cancelled_at");

    public void create(Stored stored, String actor) {
        Job job = stored.job();
        audited.inTransaction(actor, "rule_change_job_create", db -> {
            insert(db, job, false, actor);
            insert(db, job.jobId(), stored.parts(), stored.items());
            return Boolean.TRUE;
        });
    }

    /** A job that writes new rules: the job, its one policy and its order, in one audited transaction. */
    public void createWrite(Job job, Part part, Write write, String actor) {
        audited.inTransaction(actor, "rule_change_job_create", db -> {
            insert(db, job, part, write, Map.of(), actor);
            return Boolean.TRUE;
        });
    }

    /**
     * The take back of a finished write job (RULE_CHANGE_JOBS_CONTRACT_V2 section 5): a delete job with its order, tied
     * to its source, in one audited transaction. {@code managerUids} holds by item number the UID the source job
     * recorded for a rule or an object it created.
     */
    public void createTakeBack(Job job, Part part, Write write, String sourceJobId, Map<Integer, String> managerUids,
            String actor) {
        audited.inTransaction(actor, "rule_change_job_create", db -> {
            insert(db, job, part, write, managerUids, actor);
            db.execute("update rule_change_job set source_job_id = {0} where job_id = {1}", sourceJobId, job.jobId());
            return Boolean.TRUE;
        });
    }

    private static void insert(DSLContext db, Job job, Part part, Write write, Map<Integer, String> managerUids,
            String actor) {
        WriteHeader header = write.header();
        insert(db, job, write.rehearsal(), actor);
        insert(db, job.jobId(), List.of(part), List.of());
        db.execute("insert into rule_change_write(job_id, request_number, level, layer, anchor_uid, anchor_name, "
                + "anchor_digest, label_text, change_count, request_lines, plan, created_by) values ({0}, {1}, {2}, "
                + "{3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}::jsonb, {11})", job.jobId(), header.requestNumber(),
                header.level(), header.layer(), header.anchorUid(), header.anchorName(), header.anchorDigest(),
                header.labelText(), header.changeCount(), String.join(",", header.requestLines()), header.planJson(),
                actor);
        for (WriteItem item : write.items()) {
            db.execute("insert into rule_change_write_item(job_id, seq, kind, name, request_line, request_body, state, "
                    + "note, manager_uid) values ({0}, {1}, {2}, {3}, {4}, {5}::jsonb, {6}, {7}, {8})", job.jobId(),
                    item.seq(), item.kind(), item.name(), item.requestLine(), item.requestBodyJson(), item.state(),
                    item.note(), managerUids.get(item.seq()));
        }
    }

    public Optional<Write> findWrite(String jobId) {
        return transactions.inTransaction(db -> {
            var header = db.fetch("select w.request_number, w.level, w.layer, w.anchor_uid, w.anchor_name, "
                    + "w.anchor_digest, w.label_text, w.change_count, w.request_lines, w.plan::text as plan, j.rehearsal "
                    + "from rule_change_write w join rule_change_job j on j.job_id = w.job_id where w.job_id = {0}", jobId)
                    .stream().findFirst();
            if (header.isEmpty()) return Optional.<Write>empty();
            var row = header.get();
            var items = db.fetch("select seq, kind, name, request_line, request_body::text as request_body, state, note, "
                    + "used_name from rule_change_write_item where job_id = {0} order by seq", jobId)
                    .map(item -> new WriteItem(item.get("seq", Integer.class), item.get("kind", String.class),
                            item.get("name", String.class), item.get("request_line", String.class),
                            item.get("request_body", String.class), item.get("state", String.class),
                            item.get("note", String.class), item.get("used_name", String.class)));
            return Optional.of(new Write(Boolean.TRUE.equals(row.get("rehearsal", Boolean.class)),
                    new WriteHeader(row.get("request_number", String.class), row.get("level", String.class),
                            row.get("layer", String.class), row.get("anchor_uid", String.class),
                            row.get("anchor_name", String.class), row.get("anchor_digest", String.class),
                            row.get("label_text", String.class), row.get("change_count", Integer.class),
                            words(row.get("request_lines", String.class)), row.get("plan", String.class)), items));
        });
    }

    /** The jobs that are the take back of a write job: a delete job with its order. */
    public Set<String> takeBackJobIds() {
        return transactions.inTransaction(db -> Set.copyOf(db.fetch("select w.job_id from rule_change_write w "
                + "join rule_change_job j on j.job_id = w.job_id where j.action = 'DELETE'")
                .map(row -> row.get("job_id", String.class))));
    }

    /** The jobs that merge rules and the take backs of such jobs: their stored order has a merge part. */
    public Set<String> mergeJobIds() {
        return transactions.inTransaction(db -> Set.copyOf(db.fetch("select job_id from rule_change_write "
                + "where jsonb_typeof(plan -> 'write' -> 'merge') = 'object' "
                + "or jsonb_typeof(plan -> 'takeBack' -> 'merge') = 'object'")
                .map(row -> row.get("job_id", String.class))));
    }

    /** What the rehearsal of this same order showed ({@link RuleChangeRunRepository#rehearsal}); empty: there is none. */
    public Optional<RehearsalProof.Rehearsal> rehearsal(String managerId, String layer, List<String> requestLines,
            String planJson) {
        return transactions.inTransaction(db -> RuleChangeRunRepository.rehearsal(db, managerId, layer,
                String.join(",", requestLines), planJson));
    }

    /** The notes of the job's live lines, oldest first; they were redacted when they were written. */
    public List<String> liveNotes(String jobId) {
        return liveNotes(jobId, "");
    }

    /** Only the notes that start with these words. */
    public List<String> liveNotes(String jobId, String start) {
        // The lines are stored under the engine job of each run and decision, not under the stored job.
        return transactions.inTransaction(db -> db.fetch("select detail from job_live_event where job_id in ("
                + "select engine_job_id from rule_change_approval where job_id = {0} union all "
                + "select engine_job_id from rule_change_decision where job_id = {0}) "
                + "and kind = 'note' and detail is not null and starts_with(detail, {1}) order by at, seq", jobId, start)
                .map(row -> row.get("detail", String.class)));
    }

    /** A person's answer to the job's validation warning, as the run used it. */
    public record ValidationAnswer(boolean goOn, String by, String reason, String at) {
        @Override
        public String toString() {
            return "ValidationAnswer[goOn=" + goOn + "]";
        }
    }

    /** Empty: nobody was asked, or the run used no answer. */
    public java.util.Optional<ValidationAnswer> validationAnswer(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select decision, decided_by, reason, decided_at "
                + "from rule_change_decision where job_id = {0} and decision like 'VALIDATION%' "
                + "and taken_at is not null order by decided_at desc limit 1", jobId).stream().findFirst()
                .map(row -> new ValidationAnswer("VALIDATION_GO_ON".equals(row.get("decision", String.class)),
                        row.get("decided_by", String.class), row.get("reason", String.class),
                        row.get("decided_at", java.time.OffsetDateTime.class).toInstant().toString())));
    }

    /** What the job's own rehearsal recorded so far, by {@code "T7 TAKE_BACK_PROVEN"}; empty: nothing. */
    public java.util.Map<String, String> rehearsalFacts(String jobId) {
        return transactions.inTransaction(db -> {
            java.util.Map<String, String> facts = new java.util.LinkedHashMap<>();
            db.fetch("select test, fact, value from rule_change_rehearsal_fact where job_id = {0}", jobId)
                    .forEach(row -> facts.put(row.get("test", String.class) + " " + row.get("fact", String.class),
                            row.get("value", String.class)));
            return facts;
        });
    }

    /**
     * The new rules that count against a manager's day limit since {@code since}: every rule whose state says a request
     * was begun for it, also one taken back later. A rehearsal publishes nothing and does not count; the rows of a take
     * back are the same rules again and do not count either.
     */
    public int newRulesWritten(String managerId, java.time.Instant since) {
        return transactions.inTransaction(db -> db.fetchOne("select count(*)::int as n from rule_change_write_item i "
                + "join rule_change_job j on j.job_id = i.job_id join rule_change_part p on p.job_id = i.job_id "
                + "where i.kind = 'RULE' and j.action = 'WRITE' and not j.rehearsal and p.manager_id = {0} "
                + "and i.state in ('INTENT', 'WRITTEN', 'UNCLEAR', 'PROVEN', 'TAKEN_BACK') "
                + "and i.note is distinct from 'ALREADY_THERE' and i.updated_at >= {1}::timestamptz", managerId, since.toString()).get("n", Integer.class));
    }

    /**
     * Writes a new check or new ticks over the job, only while it still has {@code job.revision()} and no run has started (an unused approval ends).
     *
     * @param actionId the audit action: {@code rule_change_job_update} or {@code rule_change_job_tick}
     * @return false when the job changed meanwhile or is cancelled; nothing was written
     */
    public boolean replace(Stored stored, String actor, String actionId) {
        Job job = stored.job();
        return audited.inTransaction(actor, actionId, db -> {
            int updated = db.execute("update rule_change_job set name = {0}, action = {1}, state = {2}, "
                    + "revision = revision + 1, chosen_candidate_id = {3}, list_made_at = {4}::timestamptz, "
                    + "ticked_classes = {5}, first_batch = {6}, rules_per_commit = {7}, description_text = {8}, "
                    + "after_batch = {9}, commit_wait_minutes = {10}, stop_after_failures = {11}, start_at = {12}::timestamptz, "
                    + "digest = {13}, line_count = {14}, selected_rules = {15}, part_count = {16}, candidates = {17}::jsonb, "
                    + "updated_at = now(), updated_by = {18}, checked_at = {19}::timestamptz "
                    + "where job_id = {20} and revision = {21} and state in ('DRAFT', 'CHECKED', 'APPROVED')",
                    job.name(), job.action(), job.state(), job.chosenCandidateId(), job.listMadeAt(),
                    String.join(",", job.tickedClasses()), job.firstBatch(), job.rulesPerCommit(), job.description(),
                    job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(), job.digest(),
                    job.lineCount(), job.selectedRules(), job.partCount(), job.candidatesJson(), actor, job.checkedAt(),
                    job.jobId(), job.revision());
            if (updated == 0) return false;
            db.execute("delete from rule_change_item where job_id = {0}", job.jobId());
            db.execute("delete from rule_change_part where job_id = {0}", job.jobId());
            insert(db, job.jobId(), stored.parts(), stored.items());
            return true;
        });
    }

    /** @return false when there is no such job or it is not a draft, checked or approved one */
    public boolean cancel(String jobId, String actor) {
        return audited.inTransaction(actor, "rule_change_job_cancel", db -> db.execute(
                "update rule_change_job set state = 'CANCELLED', revision = revision + 1, cancelled_at = now(), "
                        + "cancelled_by = {0}, updated_at = now(), updated_by = {0} where job_id = {1} "
                        + "and state in ('DRAFT', 'CHECKED', 'APPROVED')",
                actor, jobId) == 1);
    }

    public void recordExport(String jobId, String digest, int ruleCount, String actor) {
        audited.inTransaction(actor, "rule_change_job_export", db -> db.execute(
                "insert into rule_change_export(export_id, job_id, digest, rule_count, exported_by) values ({0}, {1}, {2}, {3}, {4})",
                UUID.randomUUID().toString(), jobId, digest, ruleCount, actor));
    }

    /** Newest first. */
    public List<Job> list(int limit) {
        return transactions.inTransaction(db -> db.fetch("select " + JOB_COLUMNS
                + " from rule_change_job order by rule_change_job.created_at desc, job_id limit {0}", limit)
                .map(RuleChangeJobRepository::job));
    }

    public int count() {
        return transactions.inTransaction(db -> db.fetchOne("select count(*)::int as n from rule_change_job")
                .get("n", Integer.class));
    }

    public Optional<Stored> find(String jobId) {
        return transactions.inTransaction(db -> {
            var jobs = db.fetch("select " + JOB_COLUMNS + " from rule_change_job where job_id = {0}", jobId)
                    .map(RuleChangeJobRepository::job);
            if (jobs.isEmpty()) return Optional.<Stored>empty();
            var parts = db.fetch("select part_no, policy_id, vendor, manager_id, manager_name, target, policy_name, "
                    + utc("collected_at") + ", complete, delivery from rule_change_part where job_id = {0} order by part_no", jobId)
                    .map(row -> new Part(row.get("part_no", Integer.class), row.get("policy_id", String.class),
                            row.get("vendor", String.class), row.get("manager_id", String.class),
                            row.get("manager_name", String.class), row.get("target", String.class),
                            row.get("policy_name", String.class), row.get("collected_at", String.class),
                            Boolean.TRUE.equals(row.get("complete", Boolean.class)), row.get("delivery", String.class)));
            var items = db.fetch("select line_no, input_text, kind, result, reason, duplicate_of, part_no, uid, name, "
                    + "layer_uid, layer, rulebase, position, content_digest, warning_classes, ticked, detail::text as detail "
                    + "from rule_change_item where job_id = {0} order by line_no", jobId)
                    .map(row -> new Item(row.get("line_no", Integer.class), row.get("input_text", String.class),
                            row.get("kind", String.class), row.get("result", String.class), row.get("reason", String.class),
                            row.get("duplicate_of", Integer.class), row.get("part_no", Integer.class),
                            row.get("uid", String.class), row.get("name", String.class), row.get("layer_uid", String.class),
                            row.get("layer", String.class), row.get("rulebase", String.class),
                            row.get("position", Integer.class), row.get("content_digest", String.class),
                            words(row.get("warning_classes", String.class)),
                            Boolean.TRUE.equals(row.get("ticked", Boolean.class)), row.get("detail", String.class)));
            return Optional.of(new Stored(jobs.get(0), parts, items));
        });
    }

    private static List<String> words(String joined) {
        return joined == null || joined.isEmpty() ? List.of() : List.of(joined.split(","));
    }

    private static Job job(Record row) {
        return new Job(row.get("job_id", String.class), row.get("name", String.class), row.get("action", String.class),
                row.get("state", String.class), row.get("revision", Integer.class),
                row.get("chosen_candidate_id", String.class), row.get("list_made_at", String.class),
                words(row.get("ticked_classes", String.class)), row.get("first_batch", Integer.class),
                row.get("rules_per_commit", Integer.class), row.get("description_text", String.class),
                row.get("after_batch", String.class), row.get("commit_wait_minutes", Integer.class),
                row.get("stop_after_failures", Integer.class), row.get("start_at", String.class),
                row.get("digest", String.class), row.get("line_count", Integer.class),
                row.get("selected_rules", Integer.class), row.get("part_count", Integer.class),
                row.get("candidates", String.class), row.get("created_at", String.class),
                row.get("updated_at", String.class), row.get("checked_at", String.class),
                row.get("cancelled_at", String.class));
    }

    private static void insert(DSLContext db, Job job, boolean rehearsal, String actor) {
        db.execute("insert into rule_change_job(job_id, name, action, state, chosen_candidate_id, list_made_at, "
                + "ticked_classes, first_batch, rules_per_commit, description_text, after_batch, commit_wait_minutes, "
                + "stop_after_failures, start_at, digest, line_count, selected_rules, part_count, candidates, created_by, "
                + "updated_by, rehearsal) values ({0}, {1}, {2}, {3}, {4}, {5}::timestamptz, {6}, {7}, {8}, {9}, {10}, "
                + "{11}, {12}, {13}::timestamptz, {14}, {15}, {16}, {17}, {18}::jsonb, {19}, {19}, {20})",
                job.jobId(), job.name(), job.action(), job.state(), job.chosenCandidateId(), job.listMadeAt(),
                String.join(",", job.tickedClasses()), job.firstBatch(), job.rulesPerCommit(), job.description(),
                job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(), job.digest(),
                job.lineCount(), job.selectedRules(), job.partCount(), job.candidatesJson(), actor, rehearsal);
    }

    private static void insert(DSLContext db, String jobId, List<Part> parts, List<Item> items) {
        for (Part part : parts) {
            db.execute("insert into rule_change_part(job_id, part_no, policy_id, vendor, manager_id, manager_name, target, "
                    + "policy_name, collected_at, complete, delivery) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, "
                    + "{8}::timestamptz, {9}, {10})", jobId, part.partNo(), part.policyId(), part.vendor(), part.managerId(),
                    part.managerName(), part.target(), part.policyName(), part.collectedAt(), part.complete(), part.delivery());
        }
        ChunkedInsert.insert(db, "insert into rule_change_item(job_id, line_no, input_text, kind, result, reason, "
                + "duplicate_of, part_no, uid, name, layer_uid, layer, rulebase, position, content_digest, warning_classes, "
                + "ticked, detail)", ITEM_CASTS, items.stream().map(item -> new Object[] {jobId, item.lineNo(), item.inputText(),
                        item.kind(), item.result(), item.reason(), item.duplicateOf(), item.partNo(), item.uid(), item.name(),
                        item.layerUid(), item.layer(), item.rulebase(), item.position(), item.contentDigest(),
                        String.join(",", item.warningClasses()), item.ticked(), item.detailJson()}).toList());
    }
}
