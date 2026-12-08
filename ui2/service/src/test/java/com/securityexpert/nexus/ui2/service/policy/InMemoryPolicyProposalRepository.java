package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;

/** An in-memory {@link PolicyProposalRepository} for the service unit tests; the V344 triggers are proved on PostgreSQL. */
final class InMemoryPolicyProposalRepository implements PolicyProposalRepository {
    final Map<String, HeaderRow> headers = new LinkedHashMap<>();
    final Map<String, List<ItemRow>> items = new LinkedHashMap<>();
    final List<String> eventTypes = new ArrayList<>();
    final Map<String, List<EventRow>> events = new LinkedHashMap<>();
    private long eventId;

    @Override
    public Proposal createDraft(String actor, HeaderRow draft, List<ItemRow> rows) {
        headers.put(draft.proposalId(), draft);
        items.put(draft.proposalId(), List.copyOf(rows));
        event(draft.proposalId(), "CREATED", null, DRAFT, actor, null, draft, rows.size(), draft.createdAt());
        return find(draft.proposalId()).orElseThrow();
    }

    @Override
    public Proposal createApproved(String actor, HeaderRow draft, List<ItemRow> rows, Function<Proposal, String> digestOf, Instant at) {
        createDraft(actor, draft, rows);
        return move(actor, find(draft.proposalId()).orElseThrow(), APPROVED, digestOf.apply(find(draft.proposalId()).orElseThrow()), null, at);
    }

    @Override
    public Optional<Proposal> find(String proposalId) {
        HeaderRow header = headers.get(proposalId);
        return header == null ? Optional.empty() : Optional.of(new Proposal(header, items.get(proposalId)));
    }

    @Override
    public List<Listed> list(String policyId, int limit) {
        List<Listed> out = new ArrayList<>();
        for (HeaderRow h : headers.values()) if (h.policyId().equals(policyId)) out.add(new Listed(h, items.get(h.proposalId()).size()));
        return out;
    }

    @Override
    public List<EventRow> events(String proposalId) {
        return events.getOrDefault(proposalId, List.of());
    }

    @Override
    public Optional<Proposal> replaceDraft(String actor, String proposalId, HeaderRow edit, List<ItemRow> rows) {
        HeaderRow current = headers.get(proposalId);
        if (current == null || !DRAFT.equals(current.state())) return Optional.empty();
        headers.put(proposalId, new HeaderRow(proposalId, current.correlationId(), current.policyId(), current.sourceId(), current.containerId(),
                current.vendor(), edit.title(), edit.changeTicketRef(), edit.summaryNote(), edit.snapshotCollectedAt(), edit.snapshotComplete(),
                edit.snapshotSha256Hex(), null, edit.acrossSections(), edit.packageEquivalence(), DRAFT, "NOT_APPLICABLE", null,
                current.createdBy(), current.createdAt(), null, null, null, null, null, null, null, null, null, current.supersedesProposalId()));
        items.put(proposalId, List.copyOf(rows));
        event(proposalId, "UPDATED", DRAFT, DRAFT, actor, null, edit, rows.size(), Instant.now());
        return find(proposalId);
    }

    @Override
    public Transition transition(String actor, String proposalId, Set<String> fromStates, String toState,
            Function<Proposal, String> digestOf, String expectedDigestHex, String reason, Instant at) {
        Optional<Proposal> found = find(proposalId);
        if (found.isEmpty()) return new Transition(TransitionOutcome.NOT_FOUND, null);
        if (!fromStates.contains(found.get().header().state())) return new Transition(TransitionOutcome.STATE_NOT_ALLOWED, null);
        String digest = digestOf == null ? null : digestOf.apply(found.get());
        if (expectedDigestHex != null && !expectedDigestHex.equalsIgnoreCase(digest)) return new Transition(TransitionOutcome.DIGEST_MISMATCH, null);
        return new Transition(TransitionOutcome.DONE, move(actor, found.get(), toState, digest, reason, at));
    }

    private Proposal move(String actor, Proposal p, String to, String digest, String reason, Instant at) {
        HeaderRow h = p.header();
        boolean approved = APPROVED.equals(to);
        boolean submitted = SUBMITTED.equals(to);
        headers.put(h.proposalId(), new HeaderRow(h.proposalId(), h.correlationId(), h.policyId(), h.sourceId(), h.containerId(), h.vendor(), h.title(),
                h.changeTicketRef(), h.summaryNote(), h.snapshotCollectedAt(), h.snapshotComplete(), h.snapshotSha256Hex(), null, h.acrossSections(),
                h.packageEquivalence(), to, approved ? WAITING_COLLECTION : "NOT_APPLICABLE", approved || submitted ? digest : null, h.createdBy(),
                h.createdAt(), submitted ? actor : null, submitted ? at : null, approved ? actor : null, approved ? at : null,
                REJECTED.equals(to) ? actor : null, REJECTED.equals(to) ? at : null, reason, WITHDRAWN.equals(to) ? actor : null,
                WITHDRAWN.equals(to) ? at : null, h.supersedesProposalId()));
        event(h.proposalId(), to, h.state(), to, actor, approved || submitted ? digest : null, h, p.items().size(), at);
        return find(h.proposalId()).orElseThrow();
    }

    private void event(String id, String type, String from, String to, String actor, String digest, HeaderRow h, int count, Instant at) {
        eventTypes.add(type);
        events.computeIfAbsent(id, k -> new ArrayList<>()).add(new EventRow(++eventId, type, from, to, actor, at, digest,
                h.snapshotCollectedAt(), count, h.correlationId()));
    }
}
