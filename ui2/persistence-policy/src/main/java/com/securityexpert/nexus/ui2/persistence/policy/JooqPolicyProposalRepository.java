package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link PolicyProposalRepository} over {@code policy_change_proposal}, {@code policy_change_proposal_item} and
 * {@code policy_change_proposal_event} (V344). The header carries the audit trigger; every write runs in one audited transaction
 * whose {@code app.correlation_run_id} is the proposal's correlation id, so the audit rows of a transition carry it. The guard
 * triggers of V344 refuse a delete, an edit of a non-DRAFT proposal and an illegal transition even if this class were wrong.
 */
public final class JooqPolicyProposalRepository implements PolicyProposalRepository {
    public static final String WRITE_ACTION = "policy_proposal_write";
    public static final String APPROVE_ACTION = "policy_proposal_approve";
    public static final String OBSERVE_ACTION = "policy_proposal_observe";
    public static final String REPORT_ACTION = "policy_proposal_report";

    private static final String HEADER_COLUMNS = "proposal_id::text as proposal_id, correlation_id::text as correlation_id, policy_id, "
            + "source_id, container_id, vendor, title, change_ticket_ref, summary_note, snapshot_collected_at, snapshot_complete, "
            + "encode(snapshot_sha256, 'hex') as snapshot_sha256, vendor_revision_ref, across_sections, package_equivalence, state, "
            + "observation_state, encode(proposal_digest, 'hex') as proposal_digest, created_by, created_at, submitted_by, "
            + "submitted_at, approved_by, approved_at, rejected_by, rejected_at, rejection_reason, withdrawn_by, withdrawn_at, "
            + "supersedes_proposal_id::text as supersedes_proposal_id";
    private static final String ITEM_COLUMNS = "item_id::text as item_id, proposal_id::text as proposal_id, step_order, rule_key, "
            + "rule_id, inline_parent_path, identity_fallback, stored_rule_number, stored_rule_name, section_id, hash_version, "
            + "encode(rule_hash, 'hex') as rule_hash, encode(objects_hash, 'hex') as objects_hash, objects_hash_unknown, "
            + "finding_queue, insight_type, evidence_grade, "
            + "coalesce((select string_agg(t.e, ',' order by t.o) from jsonb_array_elements_text(evidence_codes_json) "
            + "with ordinality as t(e, o)), '') as evidence_codes, option_kind, target_rule_key, "
            + "encode(target_rule_hash, 'hex') as target_rule_hash, differing_cell, change_effect, "
            + "coalesce((select string_agg(t.e, ',' order by t.o) from jsonb_array_elements_text(policy_warnings_json) "
            + "with ordinality as t(e, o)), '') as policy_warnings, decision_reason, item_observation, observed_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqPolicyProposalRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Proposal createDraft(String actor, HeaderRow draft, List<ItemRow> items) {
        return audited.inTransaction(actor, WRITE_ACTION, draft.correlationId(), dsl -> {
            insertHeader(dsl, draft);
            insertItems(dsl, draft.proposalId(), items);
            appendEvent(dsl, draft.proposalId(), "CREATED", null, DRAFT, actor, null, draft.snapshotCollectedAt(), items.size(),
                    draft.correlationId(), draft.createdAt());
            return load(dsl, draft.proposalId()).orElseThrow();
        });
    }

    @Override
    public Proposal createApproved(String actor, HeaderRow draft, List<ItemRow> items, Function<Proposal, String> digestOf,
            Instant at) {
        return audited.inTransaction(actor, APPROVE_ACTION, draft.correlationId(), dsl -> {
            insertHeader(dsl, draft);
            insertItems(dsl, draft.proposalId(), items);
            appendEvent(dsl, draft.proposalId(), "CREATED", null, DRAFT, actor, null, draft.snapshotCollectedAt(), items.size(),
                    draft.correlationId(), draft.createdAt());
            Proposal stored = load(dsl, draft.proposalId()).orElseThrow();
            return applyTransition(dsl, actor, stored, APPROVED, digestOf.apply(stored), null, at);
        });
    }

    @Override
    public Optional<Proposal> find(String proposalId) {
        return transactions.inTransaction(dsl -> load(dsl, proposalId));
    }

    @Override
    public List<Listed> list(String policyId, int limit) {
        int bounded = Math.max(1, Math.min(limit, MAX_LIST));
        return transactions.inTransaction(dsl -> dsl.fetch("select " + HEADER_COLUMNS + ", (select count(*) from policy_change_proposal_item i "
                + "where i.proposal_id = p.proposal_id) as item_count from policy_change_proposal p "
                + "where policy_id = {0} order by created_at desc, proposal_id limit " + bounded, policyId)
                .map(r -> new Listed(header(r), r.get("item_count", Integer.class))));
    }

    @Override
    public List<EventRow> events(String proposalId) {
        return transactions.inTransaction(dsl -> dsl.fetch("select event_id, event_type, from_state, to_state, actor, occurred_at, "
                + "encode(proposal_digest, 'hex') as proposal_digest, snapshot_collected_at, item_count, correlation_id::text as correlation_id "
                + "from policy_change_proposal_event where proposal_id = cast({0} as uuid) order by event_id", proposalId)
                .map(r -> new EventRow(r.get("event_id", Long.class), r.get("event_type", String.class), r.get("from_state", String.class),
                        r.get("to_state", String.class), r.get("actor", String.class), instant(r, "occurred_at"),
                        r.get("proposal_digest", String.class), instant(r, "snapshot_collected_at"),
                        r.get("item_count", Integer.class), r.get("correlation_id", String.class))));
    }

    @Override
    public Optional<Proposal> replaceDraft(String actor, String proposalId, HeaderRow edit, List<ItemRow> items) {
        Optional<HeaderRow> current = find(proposalId).map(Proposal::header);
        if (current.isEmpty()) return Optional.empty();
        return audited.inTransaction(actor, WRITE_ACTION, current.get().correlationId(), dsl -> {
            Optional<String> state = lockedState(dsl, proposalId);
            if (state.isEmpty() || !DRAFT.equals(state.get())) return Optional.<Proposal>empty();
            dsl.execute("update policy_change_proposal set title = {1}, change_ticket_ref = {2}, summary_note = {3}, "
                    + "snapshot_collected_at = {4}, snapshot_complete = {5}, snapshot_sha256 = decode({6}, 'hex'), "
                    + "vendor_revision_ref = {7}, across_sections = {8}, package_equivalence = {9} where proposal_id = cast({0} as uuid)",
                    proposalId, edit.title(), edit.changeTicketRef(), edit.summaryNote(), utc(edit.snapshotCollectedAt()),
                    edit.snapshotComplete(), edit.snapshotSha256Hex(), edit.vendorRevisionRef(), edit.acrossSections(),
                    edit.packageEquivalence());
            dsl.execute("delete from policy_change_proposal_item where proposal_id = cast({0} as uuid)", proposalId);
            insertItems(dsl, proposalId, items);
            appendEvent(dsl, proposalId, "UPDATED", DRAFT, DRAFT, actor, null, edit.snapshotCollectedAt(), items.size(),
                    current.get().correlationId(), Instant.now());
            return load(dsl, proposalId);
        });
    }

    @Override
    public Transition transition(String actor, String proposalId, Set<String> fromStates, String toState,
            Function<Proposal, String> digestOf, String expectedDigestHex, String reason, Instant at) {
        return transition(actor, proposalId, fromStates, toState, digestOf, expectedDigestHex, reason, at, null);
    }

    @Override
    public Transition transition(String actor, String proposalId, Set<String> fromStates, String toState,
            Function<Proposal, String> digestOf, String expectedDigestHex, String reason, Instant at,
            Instant eventSnapshotCollectedAt) {
        Optional<HeaderRow> current = find(proposalId).map(Proposal::header);
        if (current.isEmpty()) return new Transition(TransitionOutcome.NOT_FOUND, null);
        String action = APPROVED.equals(toState) || REJECTED.equals(toState) ? APPROVE_ACTION : WRITE_ACTION;
        return audited.inTransaction(actor, action, current.get().correlationId(), dsl -> {
            Optional<String> state = lockedState(dsl, proposalId);
            if (state.isEmpty()) return new Transition(TransitionOutcome.NOT_FOUND, null);
            if (!fromStates.contains(state.get())) return new Transition(TransitionOutcome.STATE_NOT_ALLOWED, null);
            Proposal stored = load(dsl, proposalId).orElseThrow();
            String digest = digestOf == null ? null : digestOf.apply(stored);
            if (expectedDigestHex != null && !expectedDigestHex.equalsIgnoreCase(digest)) {
                return new Transition(TransitionOutcome.DIGEST_MISMATCH, null);
            }
            String pinned = stored.header().proposalDigestHex();
            if (SUBMITTED.equals(stored.header().state()) && APPROVED.equals(toState) && pinned != null && !pinned.equalsIgnoreCase(digest)) {
                return new Transition(TransitionOutcome.DIGEST_MISMATCH, null);
            }
            return new Transition(TransitionOutcome.DONE, applyTransition(dsl, actor, stored, toState, digest, reason, at,
                    eventSnapshotCollectedAt));
        });
    }

    @Override
    public List<String> policiesWithApprovedProposals() {
        return transactions.inTransaction(dsl -> dsl.fetch(
                "select distinct policy_id from policy_change_proposal where state = 'APPROVED' order by policy_id")
                .map(r -> r.get("policy_id", String.class)));
    }

    @Override
    public List<Proposal> listApproved(String policyId) {
        return transactions.inTransaction(dsl -> {
            List<HeaderRow> headers = dsl.fetch("select " + HEADER_COLUMNS
                    + " from policy_change_proposal where policy_id = {0} and state = 'APPROVED' "
                    + "order by created_at desc, proposal_id limit " + MAX_LIST, policyId)
                    .map(JooqPolicyProposalRepository::header);
            List<Proposal> out = new ArrayList<>(headers.size());
            for (HeaderRow h : headers) {
                List<ItemRow> items = dsl.fetch("select " + ITEM_COLUMNS
                        + " from policy_change_proposal_item where proposal_id = cast({0} as uuid) order by step_order",
                        h.proposalId()).map(JooqPolicyProposalRepository::item);
                out.add(new Proposal(h, items));
            }
            return out;
        });
    }

    @Override
    public Optional<Proposal> recordObservation(String actor, String proposalId, String observationState, List<ObservedItem> items,
            Instant snapshotCollectedAt, Instant occurredAt) {
        Optional<Proposal> precheck = find(proposalId);
        if (precheck.isEmpty() || !APPROVED.equals(precheck.get().header().state())) return Optional.empty();
        if (!observationChanged(precheck.get(), observationState, items)) return precheck;
        return audited.inTransaction(actor, OBSERVE_ACTION, precheck.get().header().correlationId(), dsl -> {
            Optional<String> state = lockedState(dsl, proposalId);
            if (state.isEmpty() || !APPROVED.equals(state.get())) return Optional.<Proposal>empty();
            Proposal stored = load(dsl, proposalId).orElseThrow();
            if (!observationChanged(stored, observationState, items)) return Optional.of(stored);
            dsl.execute("update policy_change_proposal set observation_state = {1} where proposal_id = cast({0} as uuid)",
                    proposalId, observationState);
            Map<String, ItemRow> existingById = new HashMap<>();
            for (ItemRow row : stored.items()) existingById.put(row.itemId(), row);
            for (ObservedItem next : items) {
                ItemRow old = existingById.get(next.itemId());
                if (old == null || itemSame(old, next)) continue;
                dsl.execute("update policy_change_proposal_item set item_observation = {2}, observed_at = {3} "
                        + "where proposal_id = cast({0} as uuid) and item_id = cast({1} as uuid)",
                        proposalId, next.itemId(), next.itemObservation(), utc(next.observedAt()));
            }
            appendEvent(dsl, proposalId, "OBSERVATION_RECORDED", APPROVED, APPROVED, actor,
                    stored.header().proposalDigestHex(), snapshotCollectedAt, stored.items().size(),
                    stored.header().correlationId(), occurredAt);
            return load(dsl, proposalId);
        });
    }

    @Override
    public boolean recordReportGenerated(String actor, String proposalId, Function<Proposal, String> digestOf,
            Instant snapshotCollectedAt, Instant occurredAt) {
        Optional<HeaderRow> current = find(proposalId).map(Proposal::header);
        if (current.isEmpty()) return false;
        return audited.inTransaction(actor, REPORT_ACTION, current.get().correlationId(), dsl -> {
            Optional<String> state = lockedState(dsl, proposalId);
            if (state.isEmpty()) return false;
            Proposal stored = load(dsl, proposalId).orElseThrow();
            String pinned = stored.header().proposalDigestHex();
            String digest = pinned != null ? pinned : digestOf == null ? null : digestOf.apply(stored);
            appendEvent(dsl, proposalId, "REPORT_GENERATED", state.get(), state.get(), actor, digest, snapshotCollectedAt,
                    stored.items().size(), stored.header().correlationId(), occurredAt);
            return true;
        });
    }

    private static boolean observationChanged(Proposal stored, String observationState, List<ObservedItem> items) {
        if (!Objects.equals(stored.header().observationState(), observationState)) return true;
        Map<String, ItemRow> existingById = new HashMap<>();
        for (ItemRow row : stored.items()) existingById.put(row.itemId(), row);
        for (ObservedItem next : items) {
            ItemRow old = existingById.get(next.itemId());
            if (old != null && !itemSame(old, next)) return true;
        }
        return false;
    }

    private static boolean itemSame(ItemRow old, ObservedItem next) {
        return Objects.equals(old.itemObservation(), next.itemObservation())
                && Objects.equals(micros(old.observedAt()), micros(next.observedAt()));
    }

    private static Instant micros(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MICROS);
    }

    private static Proposal applyTransition(DSLContext dsl, String actor, Proposal stored, String toState, String digest, String reason,
            Instant at) {
        return applyTransition(dsl, actor, stored, toState, digest, reason, at, null);
    }

    private static Proposal applyTransition(DSLContext dsl, String actor, Proposal stored, String toState, String digest, String reason,
            Instant at, Instant eventSnapshotCollectedAt) {
        String id = stored.header().proposalId();
        String from = stored.header().state();
        switch (toState) {
            case SUBMITTED -> dsl.execute("update policy_change_proposal set state = 'SUBMITTED', submitted_by = {1}, submitted_at = {2}, "
                    + "proposal_digest = decode({3}, 'hex') where proposal_id = cast({0} as uuid)", id, actor, utc(at), digest);
            case APPROVED -> dsl.execute("update policy_change_proposal set state = 'APPROVED', approved_by = {1}, approved_at = {2}, "
                    + "proposal_digest = decode({3}, 'hex'), observation_state = 'WAITING_COLLECTION' where proposal_id = cast({0} as uuid)",
                    id, actor, utc(at), digest);
            case REJECTED -> dsl.execute("update policy_change_proposal set state = 'REJECTED', rejected_by = {1}, rejected_at = {2}, "
                    + "rejection_reason = {3} where proposal_id = cast({0} as uuid)", id, actor, utc(at), reason);
            case WITHDRAWN -> dsl.execute("update policy_change_proposal set state = 'WITHDRAWN', withdrawn_by = {1}, withdrawn_at = {2} "
                    + "where proposal_id = cast({0} as uuid)", id, actor, utc(at));
            default -> throw new IllegalArgumentException("unsupported target state " + toState);
        }
        boolean digestEvent = SUBMITTED.equals(toState) || APPROVED.equals(toState);
        Instant eventSnap = eventSnapshotCollectedAt != null ? eventSnapshotCollectedAt : stored.header().snapshotCollectedAt();
        appendEvent(dsl, id, toState, from, toState, actor, digestEvent ? digest : null, eventSnap,
                stored.items().size(), stored.header().correlationId(), at);
        return load(dsl, id).orElseThrow();
    }

    private static Optional<String> lockedState(DSLContext dsl, String proposalId) {
        return dsl.fetchOptional("select state from policy_change_proposal where proposal_id = cast({0} as uuid) for update", proposalId)
                .map(r -> r.get("state", String.class));
    }

    private static void insertHeader(DSLContext dsl, HeaderRow h) {
        dsl.execute("insert into policy_change_proposal(proposal_id, correlation_id, policy_id, source_id, container_id, vendor, title, "
                + "change_ticket_ref, summary_note, snapshot_collected_at, snapshot_complete, snapshot_sha256, vendor_revision_ref, "
                + "across_sections, package_equivalence, state, observation_state, created_by, created_at, supersedes_proposal_id) "
                + "values (cast({0} as uuid), cast({1} as uuid), {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, decode({11}, 'hex'), {12}, "
                + "{13}, {14}, 'DRAFT', 'NOT_APPLICABLE', {15}, {16}, cast({17} as uuid))",
                h.proposalId(), h.correlationId(), h.policyId(), h.sourceId(), h.containerId(), h.vendor(), h.title(),
                h.changeTicketRef(), h.summaryNote(), utc(h.snapshotCollectedAt()), h.snapshotComplete(), h.snapshotSha256Hex(),
                h.vendorRevisionRef(), h.acrossSections(), h.packageEquivalence(), h.createdBy(), utc(h.createdAt()),
                h.supersedesProposalId());
    }

    private static void insertItems(DSLContext dsl, String proposalId, List<ItemRow> items) {
        for (ItemRow i : items) {
            dsl.execute("insert into policy_change_proposal_item(item_id, proposal_id, step_order, rule_key, rule_id, inline_parent_path, "
                    + "identity_fallback, stored_rule_number, stored_rule_name, section_id, hash_version, rule_hash, objects_hash, "
                    + "objects_hash_unknown, finding_queue, insight_type, evidence_grade, evidence_codes_json, option_kind, "
                    + "target_rule_key, target_rule_hash, differing_cell, change_effect, policy_warnings_json, decision_reason) "
                    + "values (cast({0} as uuid), cast({1} as uuid), {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, decode({11}, 'hex'), "
                    + "decode({12}, 'hex'), {13}, {14}, {15}, {16}, cast({17} as jsonb), {18}, {19}, decode({20}, 'hex'), {21}, {22}, "
                    + "cast({23} as jsonb), {24})",
                    i.itemId(), proposalId, i.stepOrder(), i.ruleKey(), i.ruleId(), i.inlineParentPath(), i.identityFallback(),
                    i.storedRuleNumber(), i.storedRuleName(), i.sectionId(), i.hashVersion(), i.ruleHashHex(), i.objectsHashHex(),
                    i.objectsHashUnknown(), i.findingQueue(), i.insightType(), i.evidenceGrade(), jsonTokens(i.evidenceCodes()),
                    i.optionKind(), i.targetRuleKey(), i.targetRuleHashHex(), i.differingCell(), i.changeEffect(),
                    jsonTokens(i.policyWarnings()), i.decisionReason());
        }
    }

    private static void appendEvent(DSLContext dsl, String proposalId, String type, String from, String to, String actor, String digest,
            Instant snapshotCollectedAt, int itemCount, String correlationId, Instant at) {
        dsl.execute("insert into policy_change_proposal_event(proposal_id, event_type, from_state, to_state, actor, occurred_at, "
                + "proposal_digest, snapshot_collected_at, item_count, correlation_id) values (cast({0} as uuid), {1}, {2}, {3}, {4}, {5}, "
                + "decode({6}, 'hex'), {7}, {8}, cast({9} as uuid))", proposalId, type, from, to, actor, utc(at), digest,
                utc(snapshotCollectedAt), itemCount, correlationId);
    }

    private static Optional<Proposal> load(DSLContext dsl, String proposalId) {
        Optional<HeaderRow> header = dsl.fetchOptional("select " + HEADER_COLUMNS
                + " from policy_change_proposal where proposal_id = cast({0} as uuid)", proposalId).map(JooqPolicyProposalRepository::header);
        if (header.isEmpty()) return Optional.empty();
        List<ItemRow> items = dsl.fetch("select " + ITEM_COLUMNS + " from policy_change_proposal_item where proposal_id = cast({0} as uuid) "
                + "order by step_order", proposalId).map(JooqPolicyProposalRepository::item);
        return Optional.of(new Proposal(header.get(), items));
    }

    /** The tokens are validated here against {@link #TOKEN}, so the JSON text needs no escaping and no value can end a string. */
    private static String jsonTokens(List<String> tokens) {
        List<String> quoted = new ArrayList<>();
        for (String token : tokens) {
            if (token == null || !TOKEN.matcher(token).matches()) throw new IllegalArgumentException("POLICY_PROPOSAL_TOKEN_INVALID");
            quoted.add("\"" + token + "\"");
        }
        return "[" + String.join(",", quoted) + "]";
    }

    private static List<String> tokens(Record r, String field) {
        String text = r.get(field, String.class);
        return text == null || text.isEmpty() ? List.of() : List.of(text.split(","));
    }

    private static HeaderRow header(Record r) {
        return new HeaderRow(r.get("proposal_id", String.class), r.get("correlation_id", String.class), r.get("policy_id", String.class),
                r.get("source_id", String.class), r.get("container_id", String.class), r.get("vendor", String.class),
                r.get("title", String.class), r.get("change_ticket_ref", String.class), r.get("summary_note", String.class),
                instant(r, "snapshot_collected_at"), r.get("snapshot_complete", Boolean.class), r.get("snapshot_sha256", String.class),
                r.get("vendor_revision_ref", String.class), r.get("across_sections", Boolean.class),
                r.get("package_equivalence", String.class), r.get("state", String.class), r.get("observation_state", String.class),
                r.get("proposal_digest", String.class), r.get("created_by", String.class), instant(r, "created_at"),
                r.get("submitted_by", String.class), instant(r, "submitted_at"), r.get("approved_by", String.class),
                instant(r, "approved_at"), r.get("rejected_by", String.class), instant(r, "rejected_at"),
                r.get("rejection_reason", String.class), r.get("withdrawn_by", String.class), instant(r, "withdrawn_at"),
                r.get("supersedes_proposal_id", String.class));
    }

    private static ItemRow item(Record r) {
        return new ItemRow(r.get("item_id", String.class), r.get("proposal_id", String.class), r.get("step_order", Integer.class),
                r.get("rule_key", String.class), r.get("rule_id", String.class), r.get("inline_parent_path", String.class),
                r.get("identity_fallback", Boolean.class), r.get("stored_rule_number", Integer.class),
                r.get("stored_rule_name", String.class), r.get("section_id", String.class), r.get("hash_version", Integer.class),
                r.get("rule_hash", String.class), r.get("objects_hash", String.class), r.get("objects_hash_unknown", Boolean.class),
                r.get("finding_queue", String.class), r.get("insight_type", String.class), r.get("evidence_grade", String.class),
                tokens(r, "evidence_codes"), r.get("option_kind", String.class), r.get("target_rule_key", String.class),
                r.get("target_rule_hash", String.class), r.get("differing_cell", String.class), r.get("change_effect", String.class),
                tokens(r, "policy_warnings"), r.get("decision_reason", String.class), r.get("item_observation", String.class),
                instant(r, "observed_at"));
    }

    private static Instant instant(Record r, String field) {
        OffsetDateTime v = r.get(field, OffsetDateTime.class);
        return v == null ? null : v.toInstant();
    }

    private static OffsetDateTime utc(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }
}
