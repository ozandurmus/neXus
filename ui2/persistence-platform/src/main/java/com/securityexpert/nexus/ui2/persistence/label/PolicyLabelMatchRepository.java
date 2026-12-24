package com.securityexpert.nexus.ui2.persistence.label;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Read only: which of the given policies (or firewalls, for a report whose rows are devices) pass a label filter
 * (PO 2026-12-23), over the V420 label tables. A target matches by its own APPROVED assignments of labels and groups that are
 * not retired; a SUGGESTED or REJECTED row never counts. One rule for both target kinds.
 */
public final class PolicyLabelMatchRepository {

    /**
     * One statement. Within a group any chosen label (or, when asked, carrying no label of that group) matches; every group
     * with a choice must match. A chosen label or group that is not in use any more matches nothing, so that a label retired
     * between the caller's check and this read can never widen the answer.
     */
    private static final String MATCH = "with population as (select distinct unnest({0}::text[]) as target_id), "
            + "active as (select l.label_id, l.group_id from estate_label l join estate_label_group g on g.group_id = l.group_id "
            + "where l.retired_at is null and g.retired_at is null), "
            + "chosen as (select label_id, group_id from active where label_id = any({1}::text[])), "
            + "without as (select group_id from estate_label_group where retired_at is null and group_id = any({2}::text[])), "
            + "wanted as (select group_id from chosen union select group_id from without), "
            + "approved as (select a.target_id, l.label_id, l.group_id from estate_label_assignment a join active l on l.label_id = a.label_id "
            + "where a.target_kind = {3} and a.state = 'APPROVED' and a.ended_at is null) "
            + "select p.target_id from population p where exists (select 1 from wanted) "
            + "and (select count(*) from chosen) = cardinality({1}::text[]) and (select count(*) from without) = cardinality({2}::text[]) "
            + "and not exists (select 1 from wanted w where "
            + "not exists (select 1 from approved a join chosen c on c.label_id = a.label_id where a.target_id = p.target_id and c.group_id = w.group_id) "
            + "and not (w.group_id in (select group_id from without) "
            + "and not exists (select 1 from approved a where a.target_id = p.target_id and a.group_id = w.group_id))) "
            + "order by p.target_id";

    private final TransactionBoundary transactions;

    public PolicyLabelMatchRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    /**
     * The members of {@code policyIds} that pass. {@code labelIds} are the chosen labels, {@code unlabelledGroupIds} the
     * groups for which "not labelled" is chosen; both must hold each id once. Nothing chosen matches nothing.
     */
    public Set<String> matching(Collection<String> policyIds, Collection<String> labelIds, Collection<String> unlabelledGroupIds) {
        return match(LabelRepository.POLICY, policyIds, labelIds, unlabelledGroupIds);
    }

    /** {@link #matching} over the firewalls' own approved labels. */
    public Set<String> matchingDevices(Collection<String> deviceIds, Collection<String> labelIds,
            Collection<String> unlabelledGroupIds) {
        return match(LabelRepository.DEVICE, deviceIds, labelIds, unlabelledGroupIds);
    }

    private Set<String> match(String targetKind, Collection<String> targetIds, Collection<String> labelIds,
            Collection<String> unlabelledGroupIds) {
        if (targetIds.isEmpty()) {
            return Set.of();
        }
        String[] population = targetIds.toArray(String[]::new);
        String[] labels = labelIds.toArray(String[]::new);
        String[] groups = unlabelledGroupIds.toArray(String[]::new);
        return transactions.inTransaction(db -> new LinkedHashSet<>(
                db.fetch(MATCH, population, labels, groups, targetKind).map(r -> r.get("target_id", String.class))));
    }
}
