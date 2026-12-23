package com.securityexpert.nexus.ui2.persistence.label;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link LabelRepository} on PostgreSQL. Every write is one {@link AuditedTransactionBoundary} transaction, so the V420
 * audit triggers record the actor. Restoring compares {@code ended_at} with the retirement's own timestamp ({@code now()}
 * is the same for every statement of one transaction), so exactly what the retirement ended comes back.
 */
public final class JooqLabelRepository implements LabelRepository {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqLabelRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public List<Group> groups() {
        return transactions.inTransaction(db -> db.fetch("select group_id, name, position, seed_key, retired_at is not null as retired "
                        + "from estate_label_group order by position, lower(name), group_id")
                .map(r -> new Group(r.get("group_id", String.class), r.get("name", String.class), r.get("position", Integer.class),
                        r.get("seed_key", String.class), r.get("retired", Boolean.class))));
    }

    @Override
    public List<Label> labels() {
        return transactions.inTransaction(db -> db.fetch("select label_id, group_id, name, position, seed_key, name_parts, "
                        + "retired_at is not null as retired from estate_label order by position, lower(name), label_id")
                .map(JooqLabelRepository::label));
    }

    @Override
    public List<Assignment> assignments() {
        return transactions.inTransaction(db -> db.fetch("select assignment_id, label_id, target_kind, target_id, state, source, "
                        + "reason_kind, matched_part from estate_label_assignment where ended_at is null "
                        + "order by target_kind, target_id, label_id")
                .map(r -> new Assignment(r.get("assignment_id", String.class), r.get("label_id", String.class),
                        r.get("target_kind", String.class), r.get("target_id", String.class), r.get("state", String.class),
                        r.get("source", String.class), r.get("reason_kind", String.class), r.get("matched_part", String.class))));
    }

    @Override
    public String createGroup(String actor, String name) {
        String id = UUID.randomUUID().toString();
        audited.inTransaction(actor, WRITE_ACTION, db -> db.execute(
                "insert into estate_label_group (group_id, name, position, updated_by) "
                        + "values ({0}, {1}, (select coalesce(max(position), 0) + 1 from estate_label_group), {2})",
                id, name, actor));
        return id;
    }

    @Override
    public boolean renameGroup(String actor, String groupId, String name) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> db.execute(
                "update estate_label_group set name = {1}, updated_at = now(), updated_by = {2} "
                        + "where group_id = {0} and retired_at is null",
                groupId, name, actor)) == 1;
    }

    @Override
    public boolean retireGroup(String actor, String groupId) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> {
            if (db.execute("update estate_label_group set retired_at = now(), updated_at = now(), updated_by = {1} "
                    + "where group_id = {0} and retired_at is null", groupId, actor) != 1) {
                return false;
            }
            db.execute("update estate_label_assignment set ended_at = now(), updated_at = now(), updated_by = {1} "
                    + "where ended_at is null and label_id in "
                    + "(select label_id from estate_label where group_id = {0} and retired_at is null)", groupId, actor);
            db.execute("update estate_label set retired_at = now(), updated_at = now(), updated_by = {1} "
                    + "where group_id = {0} and retired_at is null", groupId, actor);
            return true;
        });
    }

    @Override
    public boolean restoreGroup(String actor, String groupId) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> {
            Record row = db.fetchOne("select retired_at from estate_label_group where group_id = {0} and retired_at is not null "
                    + "for update", groupId);
            if (row == null) {
                return false;
            }
            OffsetDateTime retiredAt = row.get("retired_at", OffsetDateTime.class);
            db.execute("update estate_label_group set retired_at = null, updated_at = now(), updated_by = {1} where group_id = {0}",
                    groupId, actor);
            db.execute("update estate_label_assignment set ended_at = null, updated_at = now(), updated_by = {2} "
                    + "where ended_at = {1} and label_id in (select label_id from estate_label where group_id = {0} and retired_at = {1})",
                    groupId, retiredAt, actor);
            db.execute("update estate_label set retired_at = null, updated_at = now(), updated_by = {2} "
                    + "where group_id = {0} and retired_at = {1}", groupId, retiredAt, actor);
            return true;
        });
    }

    @Override
    public void reorderGroups(String actor, List<String> groupIds) {
        audited.inTransaction(actor, WRITE_ACTION, db -> {
            for (int i = 0; i < groupIds.size(); i++) {
                db.execute("update estate_label_group set position = {1}, updated_at = now(), updated_by = {2} "
                        + "where group_id = {0} and position <> {1} and retired_at is null", groupIds.get(i), i + 1, actor);
            }
            return null;
        });
    }

    @Override
    public Optional<String> createLabel(String actor, String groupId, String name, List<String> nameParts) {
        String id = UUID.randomUUID().toString();
        int inserted = audited.inTransaction(actor, WRITE_ACTION, db -> db.execute(
                "insert into estate_label (label_id, group_id, name, position, name_parts, updated_by) "
                        + "select {0}, g.group_id, {2}, (select coalesce(max(position), 0) + 1 from estate_label where group_id = {1}), "
                        + "{3}, {4} from estate_label_group g where g.group_id = {1} and g.retired_at is null",
                id, groupId, name, String.join(" ", nameParts), actor));
        return inserted == 1 ? Optional.of(id) : Optional.empty();
    }

    @Override
    public boolean updateLabel(String actor, String labelId, String name, List<String> nameParts) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> db.execute(
                "update estate_label set name = {1}, name_parts = {2}, updated_at = now(), updated_by = {3} "
                        + "where label_id = {0} and retired_at is null",
                labelId, name, String.join(" ", nameParts), actor)) == 1;
    }

    @Override
    public boolean retireLabel(String actor, String labelId) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> {
            if (db.execute("update estate_label set retired_at = now(), updated_at = now(), updated_by = {1} "
                    + "where label_id = {0} and retired_at is null", labelId, actor) != 1) {
                return false;
            }
            db.execute("update estate_label_assignment set ended_at = now(), updated_at = now(), updated_by = {1} "
                    + "where label_id = {0} and ended_at is null", labelId, actor);
            return true;
        });
    }

    @Override
    public boolean restoreLabel(String actor, String labelId) {
        return audited.inTransaction(actor, WRITE_ACTION, db -> {
            Record row = db.fetchOne("select l.retired_at from estate_label l join estate_label_group g on g.group_id = l.group_id "
                    + "where l.label_id = {0} and l.retired_at is not null and g.retired_at is null for update of l", labelId);
            if (row == null) {
                return false;
            }
            db.execute("update estate_label_assignment set ended_at = null, updated_at = now(), updated_by = {2} "
                    + "where label_id = {0} and ended_at = {1}", labelId, row.get("retired_at", OffsetDateTime.class), actor);
            db.execute("update estate_label set retired_at = null, updated_at = now(), updated_by = {1} where label_id = {0}",
                    labelId, actor);
            return true;
        });
    }

    @Override
    public void reorderLabels(String actor, String groupId, List<String> labelIds) {
        audited.inTransaction(actor, WRITE_ACTION, db -> {
            for (int i = 0; i < labelIds.size(); i++) {
                db.execute("update estate_label set position = {2}, updated_at = now(), updated_by = {3} "
                        + "where label_id = {0} and group_id = {1} and position <> {2} and retired_at is null",
                        labelIds.get(i), groupId, i + 1, actor);
            }
            return null;
        });
    }

    @Override
    public void decide(String actor, List<Decision> decisions) {
        audited.inTransaction(actor, ASSIGN_ACTION, db -> {
            for (Decision d : decisions) {
                upsert(db, actor, d);
            }
            return null;
        });
    }

    private static void upsert(DSLContext db, String actor, Decision d) {
        db.execute("insert into estate_label_assignment as a (assignment_id, label_id, target_kind, target_id, state, source, updated_by) "
                        + "values ({0}, {1}, {2}, {3}, {4}, 'OPERATOR', {5}) "
                        + "on conflict (label_id, target_kind, target_id) do update set "
                        + "source = case when a.state = 'REJECTED' and excluded.state = 'APPROVED' then 'OPERATOR' else a.source end, "
                        + "reason_kind = case when a.state = 'REJECTED' and excluded.state = 'APPROVED' then null else a.reason_kind end, "
                        + "matched_part = case when a.state = 'REJECTED' and excluded.state = 'APPROVED' then null else a.matched_part end, "
                        + "state = excluded.state, updated_at = now(), updated_by = excluded.updated_by, ended_at = null "
                        + "where a.state <> excluded.state or a.ended_at is not null",
                UUID.randomUUID().toString(), d.labelId(), d.targetKind(), d.targetId(), d.state(), actor);
    }

    @Override
    public void reconcile(String actor, List<Suggestion> added, List<String> staleAssignmentIds) {
        if (added.isEmpty() && staleAssignmentIds.isEmpty()) {
            return;
        }
        audited.inTransaction(actor, SUGGEST_ACTION, db -> {
            for (Suggestion s : added) {
                db.execute("insert into estate_label_assignment (assignment_id, label_id, target_kind, target_id, state, source, "
                                + "reason_kind, matched_part, updated_by) "
                                + "values ({0}, {1}, {2}, {3}, 'SUGGESTED', 'NAME_SUGGESTION', {4}, {5}, {6}) "
                                + "on conflict (label_id, target_kind, target_id) do nothing",
                        UUID.randomUUID().toString(), s.labelId(), s.targetKind(), s.targetId(), s.reasonKind(), s.matchedPart(), actor);
            }
            for (String id : new ArrayList<>(staleAssignmentIds)) {
                db.execute("delete from estate_label_assignment where assignment_id = {0} and state = 'SUGGESTED' and ended_at is null", id);
            }
            return null;
        });
    }

    private static Label label(Record r) {
        String parts = r.get("name_parts", String.class);
        return new Label(r.get("label_id", String.class), r.get("group_id", String.class), r.get("name", String.class),
                r.get("position", Integer.class), r.get("seed_key", String.class),
                parts == null || parts.isBlank() ? List.of() : List.of(parts.trim().split(" +")), r.get("retired", Boolean.class));
    }
}
