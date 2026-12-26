package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The records of a rule change job (V463). Every change runs in one audited transaction that writes the job row and, where the
 * check ran again, replaces its parts and items. Times are UTC ISO-8601 text; {@code candidatesJson} and {@code detailJson}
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
            db.execute("insert into rule_change_job(job_id, name, action, state, chosen_candidate_id, list_made_at, "
                    + "ticked_classes, first_batch, rules_per_commit, description_text, after_batch, commit_wait_minutes, "
                    + "stop_after_failures, start_at, digest, line_count, selected_rules, part_count, candidates, created_by, "
                    + "updated_by) values ({0}, {1}, {2}, {3}, {4}, {5}::timestamptz, {6}, {7}, {8}, {9}, {10}, {11}, {12}, "
                    + "{13}::timestamptz, {14}, {15}, {16}, {17}, {18}::jsonb, {19}, {19})",
                    job.jobId(), job.name(), job.action(), job.state(), job.chosenCandidateId(), job.listMadeAt(),
                    String.join(",", job.tickedClasses()), job.firstBatch(), job.rulesPerCommit(), job.description(),
                    job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(), job.digest(),
                    job.lineCount(), job.selectedRules(), job.partCount(), job.candidatesJson(), actor);
            insert(db, job.jobId(), stored.parts(), stored.items());
            return Boolean.TRUE;
        });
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
        return transactions.inTransaction(db -> db.fetchOne("select count(*)::int as n from rule_change_job").get("n", Integer.class));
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

    private static void insert(DSLContext db, String jobId, List<Part> parts, List<Item> items) {
        for (Part part : parts) {
            db.execute("insert into rule_change_part(job_id, part_no, policy_id, vendor, manager_id, manager_name, target, "
                    + "policy_name, collected_at, complete, delivery) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, "
                    + "{8}::timestamptz, {9}, {10})", jobId, part.partNo(), part.policyId(), part.vendor(), part.managerId(),
                    part.managerName(), part.target(), part.policyName(), part.collectedAt(), part.complete(), part.delivery());
        }
        for (Item item : items) {
            db.execute("insert into rule_change_item(job_id, line_no, input_text, kind, result, reason, duplicate_of, part_no, "
                    + "uid, name, layer_uid, layer, rulebase, position, content_digest, warning_classes, ticked, detail) values "
                    + "({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11}, {12}, {13}, {14}, {15}, {16}, {17}::jsonb)",
                    jobId, item.lineNo(), item.inputText(), item.kind(), item.result(), item.reason(), item.duplicateOf(),
                    item.partNo(), item.uid(), item.name(), item.layerUid(), item.layer(), item.rulebase(), item.position(),
                    item.contentDigest(), String.join(",", item.warningClasses()), item.ticked(), item.detailJson());
        }
    }
}
