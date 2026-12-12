package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The storage port of the durable Policy Insights change proposals (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4,
 * lane R-4; V344): the proposal header, its version-pinned items and the append-only event ledger. A proposal records what an
 * operator proposes and what an administrator approved; nothing here is executed against a device. Hashes travel as lowercase hex
 * strings, ids as UUID text, times as instants; every write is one audited transaction that also appends its ledger event.
 */
public interface PolicyProposalRepository {
    String DRAFT = "DRAFT";
    String SUBMITTED = "SUBMITTED";
    String APPROVED = "APPROVED";
    String REJECTED = "REJECTED";
    String WITHDRAWN = "WITHDRAWN";

    String NOT_APPLICABLE = "NOT_APPLICABLE";
    String WAITING_COLLECTION = "WAITING_COLLECTION";
    String OBSERVED_PARTIAL = "OBSERVED_PARTIAL";
    String OBSERVED_COMPLETE = "OBSERVED_COMPLETE";
    String STALE_SNAPSHOT = "STALE_SNAPSHOT";

    String ITEM_PENDING = "PENDING";
    String DISABLE_OBSERVED = "DISABLE_OBSERVED";
    String REMOVAL_OBSERVED = "REMOVAL_OBSERVED";
    String REORDER_OBSERVED = "REORDER_OBSERVED";
    String MERGE_OBSERVED = "MERGE_OBSERVED";
    String DRIFTED = "DRIFTED";
    String KEPT_VALID = "KEPT_VALID";
    String KEPT_INVALIDATED = "KEPT_INVALIDATED";

    int MAX_LIST = 100;
    /** A closed evidence or warning token: letters, digits and a few separators; never an address or a name. */
    Pattern TOKEN = Pattern.compile("[A-Za-z0-9_:.-]{1,64}");

    /** One proposal header. {@code proposalDigestHex} is null until SUBMITTED or APPROVED. */
    record HeaderRow(String proposalId, String correlationId, String policyId, String sourceId, String containerId, String vendor,
            String title, String changeTicketRef, String summaryNote, Instant snapshotCollectedAt, boolean snapshotComplete,
            String snapshotSha256Hex, String vendorRevisionRef, boolean acrossSections, String packageEquivalence, String state,
            String observationState, String proposalDigestHex, String createdBy, Instant createdAt, String submittedBy,
            Instant submittedAt, String approvedBy, Instant approvedAt, String rejectedBy, Instant rejectedAt,
            String rejectionReason, String withdrawnBy, Instant withdrawnAt, String supersedesProposalId) {
    }

    /** One rule decision of a proposal with the rule version it was pinned to. */
    record ItemRow(String itemId, String proposalId, int stepOrder, String ruleKey, String ruleId, String inlineParentPath,
            boolean identityFallback, int storedRuleNumber, String storedRuleName, String sectionId, int hashVersion,
            String ruleHashHex, String objectsHashHex, boolean objectsHashUnknown, String findingQueue, String insightType,
            String evidenceGrade, List<String> evidenceCodes, String optionKind, String targetRuleKey, String targetRuleHashHex,
            String differingCell, String changeEffect, List<String> policyWarnings, String decisionReason, String itemObservation,
            Instant observedAt) {
        public ItemRow {
            evidenceCodes = List.copyOf(evidenceCodes);
            policyWarnings = List.copyOf(policyWarnings);
        }
    }

    /** One ledger event; no free text. */
    record EventRow(long eventId, String eventType, String fromState, String toState, String actor, Instant occurredAt,
            String proposalDigestHex, Instant snapshotCollectedAt, int itemCount, String correlationId) {
    }

    /** A header with its items in step order. */
    record Proposal(HeaderRow header, List<ItemRow> items) {
        public Proposal {
            items = List.copyOf(items);
        }
    }

    /** What a state transition did. */
    enum TransitionOutcome { DONE, NOT_FOUND, STATE_NOT_ALLOWED, DIGEST_MISMATCH }

    /** The result of a transition: the outcome and, when DONE, the updated proposal. */
    record Transition(TransitionOutcome outcome, Proposal proposal) {
    }

    /** Stores a new DRAFT proposal with its items and appends the CREATED event, in one audited transaction. */
    Proposal createDraft(String actor, HeaderRow draft, List<ItemRow> items);

    /**
     * Stores a new proposal and approves it in the same audited transaction (one-click Propose &amp; Approve): the CREATED and the
     * APPROVED event are both appended. {@code digestOf} computes the digest of the stored content.
     */
    Proposal createApproved(String actor, HeaderRow draft, List<ItemRow> items, Function<Proposal, String> digestOf, Instant at);

    Optional<Proposal> find(String proposalId);

    /** One listed proposal: its header and how many items it holds. */
    record Listed(HeaderRow header, int itemCount) {
    }

    /** Newest first, at most {@code limit} (bounded by {@link #MAX_LIST}); headers and item counts only. */
    List<Listed> list(String policyId, int limit);

    /** The ledger events of one proposal in order. */
    List<EventRow> events(String proposalId);

    /**
     * Replaces the editable content of a DRAFT proposal (its header pins and all items) and appends the UPDATED event.
     * Empty when the proposal does not exist or is no longer a DRAFT.
     */
    Optional<Proposal> replaceDraft(String actor, String proposalId, HeaderRow edit, List<ItemRow> items);

    /**
     * Moves a proposal from one of {@code fromStates} to {@code toState} under a row lock and appends the matching event. For
     * SUBMITTED and APPROVED the digest of the locked content is computed by {@code digestOf} and stored; when
     * {@code expectedDigestHex} is not null it must equal that digest ({@link TransitionOutcome#DIGEST_MISMATCH} otherwise), and an
     * approval of a SUBMITTED proposal must equal the digest pinned at submission. {@code reason} is the rejection reason (REJECTED).
     */
    Transition transition(String actor, String proposalId, Set<String> fromStates, String toState,
            Function<Proposal, String> digestOf, String expectedDigestHex, String reason, Instant at);

    /**
     * Same as {@link #transition(String, String, Set, String, Function, String, String, Instant)}, recording
     * {@code eventSnapshotCollectedAt} (when non-null) on the appended ledger event so an approval against a newer unchanged
     * snapshot records the exact snapshot timestamp verified at approval.
     */
    default Transition transition(String actor, String proposalId, Set<String> fromStates, String toState,
            Function<Proposal, String> digestOf, String expectedDigestHex, String reason, Instant at,
            Instant eventSnapshotCollectedAt) {
        return transition(actor, proposalId, fromStates, toState, digestOf, expectedDigestHex, reason, at);
    }

    /**
     * Appends one {@code REPORT_GENERATED} ledger event to a stored proposal in one audited transaction (POL-01 run on a stored
     * proposal; design section 2.4.2). Nothing else is written: no state change, no change to the header or the items. The event
     * carries the actor, {@code occurredAt}, the proposal's digest (the pinned one, or {@code digestOf} of the content as it
     * stands for a proposal that has none yet) and the snapshot {@code collected_at} the report used. False when the proposal
     * does not exist.
     */
    boolean recordReportGenerated(String actor, String proposalId, Function<Proposal, String> digestOf,
            Instant snapshotCollectedAt, Instant occurredAt);

    /** Passive post-collection observation projection for one item of an APPROVED proposal (lane R-7; V344). */
    record ObservedItem(String itemId, String itemObservation, Instant observedAt) {
    }

    /** Distinct policy ids that hold at least one APPROVED proposal, in deterministic order. */
    List<String> policiesWithApprovedProposals();

    /** All APPROVED proposals of one policy with their items, newest first. */
    List<Proposal> listApproved(String policyId);

    /**
     * Records a passive post-collection observation on an APPROVED proposal in one audited transaction: updates
     * {@code observation_state} on the header and {@code item_observation}/{@code observed_at} on changed items, and appends one
     * {@code OBSERVATION_RECORDED} ledger event stamped with {@code snapshotCollectedAt}. Writes nothing when the stored proposal
     * already holds the same observation state and item observations. Empty when the proposal is absent or not APPROVED.
     */
    Optional<Proposal> recordObservation(String actor, String proposalId, String observationState, List<ObservedItem> items,
            Instant snapshotCollectedAt, Instant occurredAt);
}
