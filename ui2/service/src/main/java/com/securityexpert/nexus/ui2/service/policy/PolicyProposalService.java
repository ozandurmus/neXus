package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.EventRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Listed;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Transition;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The durable Policy Insights change proposals (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4, lane R-4): the
 * lifecycle DRAFT -> SUBMITTED -> APPROVED / REJECTED / WITHDRAWN, the one-click Propose &amp; Approve, the proposal digest and the
 * refusal ({@code 409 RULE_CHANGED_WHILE_REVIEWING}) of an approval whose rules changed in a later collection. Zero device contact:
 * every rule version ({@link RuleVersion}) is computed from the stored snapshot, and nothing here is executed against a device.
 * <p>The server pins every item itself from the latest stored snapshot of the policy; the client names only the rule, the finding
 * and the option, and may send the hashes it saw ({@code expectedRuleHash}, {@code expectedObjectsHash}) so a draft built on a
 * stale view is refused at creation too. Operator input is warned about, never refused on policy grounds (PO 2026-11-18): the
 * policy warnings an item carries are closed codes stored with it. The actor is always the authenticated fingerprint of the
 * request, never a body field. Refusals carry a closed code and a fixed sentence, never the input.</p>
 */
@Service
public class PolicyProposalService {
    public static final int MAX_ITEMS = 1000;
    public static final String OBSERVE_ACTOR = "system:policy-proposal-observer";
    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(PolicyProposalService.class);
    private static final Set<String> QUEUES = Set.of("expired", "disabled", "shadowed", "unused", "broad", "reorder");
    private static final Set<String> INSIGHT_TYPES = Set.of("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I13", "I14");
    private static final Set<String> OPTIONS = Set.of("DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "MERGE_RULES", "KEEP_WITH_REASON",
            "REMOVE_MEMBER", "NARROW_RULE");
    /** Written only by a cleanup run, which pins what a later collection must show (and holds the usage-ledger gate, D8). */
    private static final Set<String> RUN_ONLY = Set.of("REMOVE_MEMBER", "NARROW_RULE", "I14");
    private static final Set<String> EFFECTS = Set.of("NO_BEHAVIOUR_CHANGE", "VERDICT_SAFE_INSPECTION_CHANGES", "BEHAVIOUR_MAY_CHANGE",
            "RETENTION_NOTE");
    private static final Set<String> EQUIVALENCE = Set.of("EQUIVALENT", "CHANGES", "NOT_PROVEN", "MIXED_NON_EQUIVALENT");
    private static final Set<String> CELLS = Set.of("source", "destination", "service", "application");
    private static final Set<String> GRADES = Set.copyOf(PolicyInsights.GRADES);
    private static final Pattern TICKET = Pattern.compile("[A-Za-z0-9._:/#-]{1,64}");
    private static final Pattern HEX64 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern IPV4_LIKE = Pattern.compile("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}");

    /** The stored policy by id: the latest snapshot of the policy, or empty. */
    @FunctionalInterface
    public interface SnapshotSource {
        Optional<PolicySnapshot> find(String policyId);
    }

    /** A refusal: an HTTP status, a closed code and a fixed sentence; {@code drifted} is set for a rule-changed refusal. */
    public record Refusal(int status, String code, String message, List<Map<String, Object>> drifted) {
        public Refusal(int status, String code, String message) {
            this(status, code, message, List.of());
        }
    }

    /** Either a body or a refusal. */
    public record Answer(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() {
            return refusal == null;
        }
    }

    private final PolicyProposalRepository proposals;
    private final SnapshotSource snapshots;
    private final Clock clock;
    private volatile PolicyRecertificationBridge recertification = PolicyRecertificationBridge.UNWIRED;
    private final Map<String, Instant> evaluatedSnapshots = java.util.Collections.synchronizedMap(
            new LinkedHashMap<>(128, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Instant> eldest) {
                    return size() > 4096;
                }
            });
    private final Map<String, Set<String>> baselineRuleKeysBySnapshotSha = java.util.Collections.synchronizedMap(
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Set<String>> eldest) {
                    return size() > 64;
                }
            });

    @Autowired
    public PolicyProposalService(PolicyProposalRepository proposals, PolicyQueryService policies) {
        this(proposals, policies::find, Clock.systemUTC());
    }

    public PolicyProposalService(PolicyProposalRepository proposals, SnapshotSource snapshots, Clock clock) {
        this.proposals = proposals;
        this.snapshots = snapshots;
        this.clock = clock;
    }

    @Autowired(required = false)
    public void setRecertificationBridge(PolicyRecertificationBridge bridge) {
        this.recertification = bridge == null ? PolicyRecertificationBridge.UNWIRED : bridge;
    }

    /** Seam for wiring Rule Recertification when available (or in tests); null resets to {@link PolicyRecertificationBridge#UNWIRED}. */
    public PolicyProposalService useRecertificationBridge(PolicyRecertificationBridge bridge) {
        setRecertificationBridge(bridge);
        return this;
    }

    // ---------------------------------------------------------------- reads

    /** The proposals of one policy, newest first; headers and item counts. */
    public Answer list(String policyId) {
        if (!validId(policyId)) return fail(400, "PROPOSAL_POLICY_INVALID", "The policy id is not valid.");
        List<Object> rows = new ArrayList<>();
        for (Listed listed : proposals.list(policyId, PolicyProposalRepository.MAX_LIST)) {
            Map<String, Object> row = headerView(listed.header(), null);
            row.put("itemCount", listed.itemCount());
            rows.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("proposals", rows);
        body.put("proposalsNote", rows.size() >= PolicyProposalRepository.MAX_LIST
                ? "Newest " + PolicyProposalRepository.MAX_LIST + " proposals of this policy; older ones are not listed."
                : "All stored proposals of this policy.");
        body.put("recertification", recertification.seamView());
        return ok(body);
    }

    /** One proposal with its items and its ledger events. */
    public Answer get(String proposalId) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        return ok(detail(found.get(), true));
    }

    /**
     * POL-01 (Part R lane R-6): one stored proposal as the report reads it, unmasked: the {@link #get} body plus, on every
     * reorder or merge item, {@code targetRule} (id, number and name of the target as the latest stored snapshot of the policy
     * has it; absent when the snapshot, the rule or an unambiguous key is not there: the report then prints UNKNOWN). Empty when
     * no proposal has this id. Read only; nothing is stored.
     */
    public Optional<Map<String, Object>> reportDetail(String proposalId) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return Optional.empty();
        Map<String, Object> view = detail(found.get(), true);
        Optional<PolicySnapshot> latest = snapshots.find(found.get().header().policyId());
        Snapshot index = latest.isPresent() ? Snapshot.of(latest.get()) : null;
        List<?> items = (List<?>) view.get("items");
        for (int i = 0; i < found.get().items().size(); i++) {
            String targetKey = found.get().items().get(i).targetRuleKey();
            if (targetKey == null || index == null || index.refusal != null) continue;
            Located target = index.byKey.get(targetKey);
            if (target == null || target.ambiguous()) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", target.rule().id());
            row.put("number", target.rule().number());
            row.put("name", target.rule().name());
            @SuppressWarnings("unchecked")
            Map<String, Object> item = (Map<String, Object>) items.get(i);
            item.put("targetRule", row);
        }
        return Optional.of(view);
    }

    /** True when a proposal with this id is stored (existence only). */
    public boolean proposalExists(String proposalId) {
        return load(proposalId).isPresent();
    }

    // --------------------------------------------------------------- writes

    /** A new DRAFT proposal of the policy, version-pinned to the latest stored snapshot. */
    public Answer create(String actor, String policyId, Map<String, Object> body) {
        Built built = build(policyId, body, null);
        if (built.refusal != null) return new Answer(null, built.refusal);
        HeaderRow draft = built.header(UUID.randomUUID().toString(), UUID.randomUUID().toString(), actor, clock.instant(), null);
        return ok(detail(proposals.createDraft(actor, draft, built.items(draft.proposalId())), true));
    }

    /** One-click Propose &amp; Approve: the proposal is stored and approved in one audited transaction; no drift is possible inside it. */
    public Answer proposeAndApprove(String actor, String policyId, Map<String, Object> body) {
        return proposeAndApprove(actor, policyId, body, false);
    }

    /** The same for a stage of a cleanup run, the only writer of the run-only words. */
    Answer proposeAndApproveForRun(String actor, String policyId, Map<String, Object> body) {
        return proposeAndApprove(actor, policyId, body, true);
    }

    private Answer proposeAndApprove(String actor, String policyId, Map<String, Object> body, boolean fromRun) {
        Built built = build(policyId, body, null, fromRun);
        if (built.refusal != null) return new Answer(null, built.refusal);
        if (!built.snapshot.ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        Instant now = clock.instant();
        HeaderRow draft = built.header(UUID.randomUUID().toString(), UUID.randomUUID().toString(), actor, now, null);
        return ok(detail(proposals.createApproved(actor, draft, built.items(draft.proposalId()), PolicyProposalDigest::of, now), true));
    }

    /** Replaces the content of a DRAFT proposal; its author or an approver only. */
    public Answer update(String actor, boolean approver, String proposalId, Map<String, Object> body) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        Refusal denied = manageRefusal(found.get(), actor, approver);
        if (denied != null) return new Answer(null, denied);
        if (!PolicyProposalRepository.DRAFT.equals(found.get().header().state())) return stateRefusal();
        Built built = build(found.get().header().policyId(), body, found.get().header().supersedesProposalId());
        if (built.refusal != null) return new Answer(null, built.refusal);
        HeaderRow edit = built.header(proposalId, found.get().header().correlationId(), found.get().header().createdBy(),
                found.get().header().createdAt(), found.get().header().supersedesProposalId());
        Optional<Proposal> saved = proposals.replaceDraft(actor, proposalId, edit, built.items(proposalId));
        return saved.isEmpty() ? stateRefusal() : ok(detail(saved.get(), true));
    }

    /** DRAFT -> SUBMITTED; the digest of the content is pinned. */
    public Answer submit(String actor, boolean approver, String proposalId) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        Refusal denied = manageRefusal(found.get(), actor, approver);
        if (denied != null) return new Answer(null, denied);
        return transitionAnswer(proposals.transition(actor, proposalId, Set.of(PolicyProposalRepository.DRAFT),
                PolicyProposalRepository.SUBMITTED, PolicyProposalDigest::of, null, null, clock.instant()));
    }

    /**
     * DRAFT or SUBMITTED -> APPROVED. The body names the digest the approver saw; a content change since is
     * {@code 409 PROPOSAL_CHANGED_DURING_APPROVAL}, a rule or object change in a later collection is
     * {@code 409 RULE_CHANGED_WHILE_REVIEWING} naming the drifted items.
     */
    public Answer approve(String actor, String proposalId, Map<String, Object> body) {
        Object expected = body == null ? null : body.get("expectedProposalDigest");
        if (!(expected instanceof String digest) || !HEX64.matcher(digest).matches()) {
            return fail(400, "EXPECTED_DIGEST_REQUIRED", "The approval needs the proposal digest the approver saw (64 lowercase hex characters).");
        }
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        Proposal proposal = found.get();
        if (!Set.of(PolicyProposalRepository.DRAFT, PolicyProposalRepository.SUBMITTED).contains(proposal.header().state())) {
            return stateRefusal();
        }
        if (!PolicyProposalDigest.of(proposal).equals(digest)) {
            return fail(409, "PROPOSAL_CHANGED_DURING_APPROVAL", "The proposal changed after the digest you approved was shown; reload it.");
        }
        Optional<PolicySnapshot> latest = snapshots.find(proposal.header().policyId());
        if (latest.isEmpty()) return fail(409, "SNAPSHOT_NOT_AVAILABLE", "The stored policy snapshot is not available; the approval cannot be verified.");
        if (!latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        List<Map<String, Object>> drifted = drift(latest.get(), proposal);
        if (!drifted.isEmpty()) {
            return new Answer(null, new Refusal(409, "RULE_CHANGED_WHILE_REVIEWING",
                    "A rule or its objects changed in a later collection; refresh the draft against the latest snapshot.", drifted));
        }
        cacheBaselineRuleKeysIfMerge(proposal.items().stream().anyMatch(i -> "MERGE_RULES".equals(i.optionKind())),
                proposal.header().snapshotSha256Hex(), Snapshot.of(latest.get()));
        Instant approvedSnapshotAt = parseInstantOrFallback(
                latest.get().metadata() == null ? null : latest.get().metadata().collectedAt(),
                proposal.header().snapshotCollectedAt());
        return transitionAnswer(proposals.transition(actor, proposalId,
                Set.of(PolicyProposalRepository.DRAFT, PolicyProposalRepository.SUBMITTED), PolicyProposalRepository.APPROVED,
                PolicyProposalDigest::of, digest, null, clock.instant(), approvedSnapshotAt));
    }

    /** SUBMITTED -> REJECTED with a mandatory reason of 10 to 2000 characters. */
    public Answer reject(String actor, String proposalId, Map<String, Object> body) {
        Object reason = body == null ? null : body.get("reason");
        if (!(reason instanceof String text) || text.strip().length() < 10 || text.length() > 2000 || hasControl(text, true)) {
            return fail(400, "REJECTION_REASON_REQUIRED", "A rejection needs a reason of 10 to 2000 characters.");
        }
        if (load(proposalId).isEmpty()) return notFound();
        return transitionAnswer(proposals.transition(actor, proposalId, Set.of(PolicyProposalRepository.SUBMITTED),
                PolicyProposalRepository.REJECTED, null, null, text.strip(), clock.instant()));
    }

    /** DRAFT or SUBMITTED -> WITHDRAWN; its author or an approver only. */
    public Answer withdraw(String actor, boolean approver, String proposalId) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        Refusal denied = manageRefusal(found.get(), actor, approver);
        if (denied != null) return new Answer(null, denied);
        return transitionAnswer(proposals.transition(actor, proposalId,
                Set.of(PolicyProposalRepository.DRAFT, PolicyProposalRepository.SUBMITTED), PolicyProposalRepository.WITHDRAWN,
                null, null, null, clock.instant()));
    }

    /**
     * Clone to a new DRAFT: the same decisions re-pinned to the latest stored snapshot, {@code supersedes_proposal_id} set. A rule
     * that is no longer in the snapshot is dropped and counted ({@code droppedItems}), never kept with a stale pin.
     */
    public Answer clone(String actor, String proposalId) {
        Optional<Proposal> found = load(proposalId);
        if (found.isEmpty()) return notFound();
        Proposal source = found.get();
        Optional<PolicySnapshot> latest = snapshots.find(source.header().policyId());
        if (latest.isEmpty()) return fail(409, "SNAPSHOT_NOT_AVAILABLE", "The stored policy snapshot is not available.");
        Snapshot index = Snapshot.of(latest.get());
        if (index.refusal != null) return new Answer(null, index.refusal);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Object> dropped = new ArrayList<>();
        for (ItemRow old : source.items()) {
            Located rule = index.byKey.get(old.ruleKey());
            Located target = old.targetRuleKey() == null ? null : index.byKey.get(old.targetRuleKey());
            if (rule == null || rule.ambiguous() || old.targetRuleKey() != null && (target == null || target.ambiguous())) {
                dropped.add(old.stepOrder());
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("ruleId", rule.rule().id());
            item.put("findingQueue", old.findingQueue());
            item.put("insightType", old.insightType());
            item.put("evidenceGrade", old.evidenceGrade());
            item.put("evidenceCodes", PolicyProposalObservation.stripInternalMergePinTokens(old.evidenceCodes()));
            item.put("optionKind", old.optionKind());
            if (target != null) item.put("targetRuleId", target.rule().id());
            if (old.differingCell() != null) item.put("differingCell", old.differingCell());
            item.put("changeEffect", old.changeEffect());
            item.put("policyWarnings", old.policyWarnings());
            if (old.decisionReason() != null) item.put("decisionReason", old.decisionReason());
            items.add(item);
        }
        if (items.isEmpty()) return fail(409, "NOTHING_TO_CLONE", "None of the rules of this proposal is in the latest stored snapshot.");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("title", source.header().title());
        if (source.header().changeTicketRef() != null) body.put("changeTicketRef", source.header().changeTicketRef());
        if (source.header().summaryNote() != null) body.put("summaryNote", source.header().summaryNote());
        body.put("acrossSections", source.header().acrossSections());
        body.put("packageEquivalence", source.header().packageEquivalence());
        body.put("items", items);
        Built built = build(source.header().policyId(), body, source.header().proposalId());
        if (built.refusal != null) return new Answer(null, built.refusal);
        HeaderRow draft = built.header(UUID.randomUUID().toString(), UUID.randomUUID().toString(), actor, clock.instant(),
                source.header().proposalId());
        Map<String, Object> view = detail(proposals.createDraft(actor, draft, built.items(draft.proposalId())), true);
        view.put("droppedItems", dropped.size());
        view.put("droppedStepOrders", dropped);
        return ok(view);
    }

    // --------------------------------------------------- passive observation

    /**
     * Passive post-collection observation across every policy that currently holds an {@code APPROVED} proposal
     * (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.6.2, lane R-7). Reads stored snapshots only; contacts
     * zero devices. Returns the number of proposals whose recorded observation changed.
     */
    public int observeCompletedCollections() {
        int updated = 0;
        for (String policyId : proposals.policiesWithApprovedProposals()) {
            try {
                updated += observePolicy(policyId);
            } catch (RuntimeException failed) {
                LOG.warn("Passive proposal observation skipped for one policy ({})", failed.getClass().getSimpleName());
            }
        }
        return updated;
    }

    /**
     * Evaluates all {@code APPROVED} proposals of {@code policyId} against its latest stored snapshot when that snapshot
     * is rule-complete and strictly newer than the last snapshot evaluated for each proposal. An incomplete snapshot never
     * concludes removal or invalidation.
     */
    public int observePolicy(String policyId) {
        if (!validId(policyId)) return 0;
        List<Proposal> approved = proposals.listApproved(policyId);
        if (approved.isEmpty()) return 0;
        Optional<PolicySnapshot> latest = snapshots.find(policyId);
        if (latest.isEmpty() || !latest.get().ruleComplete()) return 0;
        return observeSnapshot(latest.get(), approved);
    }

    /**
     * Evaluates all {@code APPROVED} proposals of {@code snapshot}'s policy against {@code snapshot}. Returns {@code 0}
     * without writing anything when {@code snapshot} is incomplete ({@code !snapshot.ruleComplete()}).
     */
    public int observeSnapshot(PolicySnapshot snapshot) {
        if (snapshot == null || !snapshot.ruleComplete() || snapshot.metadata() == null || !validId(snapshot.metadata().id())) {
            return 0;
        }
        List<Proposal> approved = proposals.listApproved(snapshot.metadata().id());
        if (approved.isEmpty()) return 0;
        return observeSnapshot(snapshot, approved);
    }

    private int observeSnapshot(PolicySnapshot snapshot, List<Proposal> approved) {
        Instant snapAt = parseInstantOrFallback(snapshot.metadata().collectedAt(), null);
        if (snapAt == null) return 0;
        int changedCount = 0;
        Instant now = clock.instant();
        for (Proposal proposal : approved) {
            Instant baseline = lastEvaluatedSnapshot(proposal);
            if (baseline != null && !snapAt.isAfter(baseline)) {
                continue;
            }
            Set<String> baselineKeys = baselineRuleKeysBySnapshotSha.get(proposal.header().snapshotSha256Hex());
            Optional<PolicyProposalObservation.Evaluation> evaluated = PolicyProposalObservation.evaluate(
                    snapshot, proposal, baseline, baselineKeys);
            if (evaluated.isEmpty()) {
                continue;
            }
            PolicyProposalObservation.Evaluation eval = evaluated.get();
            Optional<Proposal> after = proposals.recordObservation(
                    OBSERVE_ACTOR,
                    proposal.header().proposalId(),
                    eval.observationState(),
                    eval.items(),
                    eval.snapshotCollectedAt(),
                    now);
            evaluatedSnapshots.put(proposal.header().proposalId(), snapAt);
            if (after.isPresent() && !sameObservation(proposal, after.get())) {
                changedCount++;
            }
        }
        return changedCount;
    }

    private Instant lastEvaluatedSnapshot(Proposal proposal) {
        Instant baseline = proposal.header().snapshotCollectedAt();
        Instant cached = evaluatedSnapshots.get(proposal.header().proposalId());
        if (cached != null && (baseline == null || cached.isAfter(baseline))) {
            baseline = cached;
        }
        for (EventRow e : proposals.events(proposal.header().proposalId())) {
            if (("APPROVED".equals(e.eventType()) || "OBSERVATION_RECORDED".equals(e.eventType()))
                    && e.snapshotCollectedAt() != null
                    && (baseline == null || e.snapshotCollectedAt().isAfter(baseline))) {
                baseline = e.snapshotCollectedAt();
            }
        }
        return baseline;
    }

    private static boolean sameObservation(Proposal before, Proposal after) {
        if (!java.util.Objects.equals(before.header().observationState(), after.header().observationState())) {
            return false;
        }
        if (before.items().size() != after.items().size()) {
            return false;
        }
        for (int i = 0; i < before.items().size(); i++) {
            if (!java.util.Objects.equals(before.items().get(i).itemObservation(), after.items().get(i).itemObservation())) {
                return false;
            }
        }
        return true;
    }

    private static Instant parseInstantOrFallback(String text, Instant fallback) {
        if (text == null || text.isBlank()) return fallback;
        try {
            return Instant.parse(text);
        } catch (RuntimeException unreadable) {
            return fallback;
        }
    }

    // ----------------------------------------------------------- internals

    private Optional<Proposal> load(String proposalId) {
        if (proposalId == null || !UUID_TEXT.matcher(proposalId).matches()) return Optional.empty();
        return proposals.find(proposalId);
    }

    /** Withdraw, submit and edit belong to the author, or to an approver (a security administrator acts alone, PO 2026-12-07 M4). */
    private static Refusal manageRefusal(Proposal proposal, String actor, boolean approver) {
        if (approver || proposal.header().createdBy().equals(actor)) return null;
        return new Refusal(403, "PROPOSAL_NOT_YOURS", "Only the author of a proposal or an approver may change or withdraw it.");
    }

    private Answer transitionAnswer(Transition transition) {
        return switch (transition.outcome()) {
            case DONE -> ok(detail(transition.proposal(), true));
            case NOT_FOUND -> notFound();
            case STATE_NOT_ALLOWED -> stateRefusal();
            case DIGEST_MISMATCH -> fail(409, "PROPOSAL_CHANGED_DURING_APPROVAL", "The proposal changed after the digest you approved was shown; reload it.");
        };
    }

    private static Answer stateRefusal() {
        return fail(409, "PROPOSAL_STATE_NOT_ALLOWED", "This proposal is not in a state that allows that step.");
    }

    private static Answer notFound() {
        return fail(404, "PROPOSAL_NOT_FOUND", "No such proposal.");
    }

    private static Answer ok(Map<String, Object> body) {
        return new Answer(body, null);
    }

    private static Answer fail(int status, String code, String message) {
        return new Answer(null, new Refusal(status, code, message));
    }

    private static boolean validId(String id) {
        return id != null && !id.isEmpty() && id.length() <= 200 && !hasControl(id, false);
    }

    private static boolean hasControl(String text, boolean allowNewline) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isISOControl(c) && !(allowNewline && (c == '\n' || c == '\r' || c == '\t'))) return true;
        }
        return false;
    }

    // ------------------------------------------------------------- drift

    /** The items whose rule, objects or target rule differ from the pin, with a closed reason; empty when every pin still holds. */
    private static List<Map<String, Object>> drift(PolicySnapshot latest, Proposal proposal) {
        Snapshot index = Snapshot.of(latest);
        List<Map<String, Object>> out = new ArrayList<>();
        PolicySnapshot.Metadata m = latest.metadata();
        boolean identityChanged = m == null || !proposal.header().sourceId().equals(m.sourceId())
                || !proposal.header().containerId().equals(m.containerId()) || !proposal.header().vendor().equals(m.vendor());
        for (ItemRow item : proposal.items()) {
            String reason = null;
            if (identityChanged) {
                reason = "SNAPSHOT_IDENTITY_CHANGED";
            } else if (index.refusal != null) {
                reason = "RULE_AMBIGUOUS";
            } else {
                reason = versionDrift(index, item.ruleKey(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown(), false);
                if (reason == null && item.targetRuleKey() != null) {
                    String targetReason = versionDrift(index, item.targetRuleKey(), item.targetRuleHashHex(), null, true, true);
                    if (targetReason != null) reason = "TARGET_" + targetReason;
                }
            }
            if (reason != null) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("stepOrder", item.stepOrder());
                row.put("itemId", item.itemId());
                row.put("driftReason", reason);
                out.add(row);
            }
        }
        return out;
    }

    private static String versionDrift(Snapshot index, String ruleKey, String pinnedRuleHash, String pinnedObjectsHash,
            boolean objectsNotPinned, boolean target) {
        Located located = index.byKey.get(ruleKey);
        if (located == null) return "RULE_NOT_FOUND";
        if (located.ambiguous()) return "RULE_AMBIGUOUS";
        RuleVersion version = located.version();
        if (!version.ruleHash().equals(pinnedRuleHash)) return "RULE_CHANGED";
        if (target) return null;
        if (version.objectsHashUnknown() || objectsNotPinned) return "OBJECTS_HASH_UNKNOWN";
        return version.objectsHash().equals(pinnedObjectsHash) ? null : "OBJECTS_CHANGED";
    }

    /** One rule of the latest snapshot with its version; {@code ambiguous} when its history key occurs more than once. */
    private static final class Located {
        private final PolicySnapshot snapshot;
        private final Section section;
        private final Rule rule;
        private final boolean ambiguous;
        private RuleVersion version;

        Located(PolicySnapshot snapshot, Section section, Rule rule, boolean ambiguous) {
            this.snapshot = snapshot;
            this.section = section;
            this.rule = rule;
            this.ambiguous = ambiguous;
        }

        Section section() {
            return section;
        }

        Rule rule() {
            return rule;
        }

        boolean ambiguous() {
            return ambiguous;
        }

        /** Computed on first use only: a snapshot holds thousands of rules and a proposal touches a few. */
        RuleVersion version() {
            if (version == null) version = RuleVersion.compute(snapshot, section, rule);
            return version;
        }
    }

    /** The rules of a snapshot by history rule key (the V120 key) and by snapshot rule id. */
    private static final class Snapshot {
        final PolicySnapshot snapshot;
        final Map<String, Located> byKey = new HashMap<>();
        final Map<String, Located> byId = new HashMap<>();
        Refusal refusal;

        private Snapshot(PolicySnapshot snapshot) {
            this.snapshot = snapshot;
        }

        static Snapshot of(PolicySnapshot snapshot) {
            Snapshot index = new Snapshot(snapshot);
            if (snapshot.metadata() == null || !RuleVersion.VENDORS.contains(snapshot.metadata().vendor())) {
                index.refusal = new Refusal(400, "PROPOSAL_VENDOR_UNSUPPORTED", "Proposals are recorded for Check Point and Palo Alto packages only.");
                return index;
            }
            Set<String> seenKeys = new LinkedHashSet<>();
            Set<String> ambiguousKeys = new LinkedHashSet<>();
            Map<String, Integer> idCounts = new HashMap<>();
            for (Section section : snapshot.sections()) {
                for (Rule rule : section.rules()) {
                    idCounts.merge(rule.id(), 1, Integer::sum);
                    String key = PolicyDisabledRuleFacts.historyRuleKey(section, rule);
                    if (!seenKeys.add(key)) ambiguousKeys.add(key);
                }
            }
            for (Section section : snapshot.sections()) {
                for (Rule rule : section.rules()) {
                    String key = PolicyDisabledRuleFacts.historyRuleKey(section, rule);
                    boolean ambiguous = ambiguousKeys.contains(key) || idCounts.get(rule.id()) > 1;
                    Located located = new Located(snapshot, section, rule, ambiguous);
                    index.byKey.put(key, located);
                    index.byId.putIfAbsent(rule.id(), located);
                    if (ambiguous) index.byId.put(rule.id(), located);
                }
            }
            return index;
        }
    }

    // ------------------------------------------------------------- build

    /** A validated, pinned proposal body ready to store. */
    private static final class Built {
        Refusal refusal;
        PolicySnapshot snapshot;
        String title;
        String ticket;
        String note;
        boolean across;
        String equivalence;
        Instant collectedAt;
        String snapshotSha;
        final List<ItemRow> items = new ArrayList<>();

        HeaderRow header(String proposalId, String correlationId, String actor, Instant createdAt, String supersedes) {
            PolicySnapshot.Metadata m = snapshot.metadata();
            return new HeaderRow(proposalId, correlationId, m.id(), m.sourceId(), m.containerId(), m.vendor(), title, ticket, note,
                    collectedAt, snapshot.ruleComplete(), snapshotSha, null, across, equivalence, PolicyProposalRepository.DRAFT,
                    "NOT_APPLICABLE", null, actor, createdAt, null, null, null, null, null, null, null, null, null, supersedes);
        }

        List<ItemRow> items(String proposalId) {
            List<ItemRow> out = new ArrayList<>();
            for (ItemRow i : items) {
                out.add(new ItemRow(i.itemId(), proposalId, i.stepOrder(), i.ruleKey(), i.ruleId(), i.inlineParentPath(),
                        i.identityFallback(), i.storedRuleNumber(), i.storedRuleName(), i.sectionId(), i.hashVersion(), i.ruleHashHex(),
                        i.objectsHashHex(), i.objectsHashUnknown(), i.findingQueue(), i.insightType(), i.evidenceGrade(),
                        i.evidenceCodes(), i.optionKind(), i.targetRuleKey(), i.targetRuleHashHex(), i.differingCell(),
                        i.changeEffect(), i.policyWarnings(), i.decisionReason(), i.itemObservation(), i.observedAt()));
            }
            return out;
        }
    }

    private Built build(String policyId, Map<String, Object> body, String supersedes) {
        return build(policyId, body, supersedes, false);
    }

    private Built build(String policyId, Map<String, Object> body, String supersedes, boolean fromRun) {
        Built built = new Built();
        if (!validId(policyId)) {
            built.refusal = new Refusal(400, "PROPOSAL_POLICY_INVALID", "The policy id is not valid.");
            return built;
        }
        if (body == null) {
            built.refusal = invalid("The body must be a JSON object.");
            return built;
        }
        Object title = body.get("title");
        if (!(title instanceof String t) || t.strip().isEmpty() || t.length() > 120 || hasControl(t, false)) {
            built.refusal = new Refusal(400, "PROPOSAL_TITLE_INVALID", "The title must be 1 to 120 printable characters.");
            return built;
        }
        built.title = t.strip();
        Object ticket = body.get("changeTicketRef");
        if (ticket != null && !(ticket instanceof String s && TICKET.matcher(s).matches())) {
            built.refusal = new Refusal(400, "PROPOSAL_TICKET_INVALID", "The change ticket reference must be 1 to 64 letters, digits or . _ : / # -.");
            return built;
        }
        built.ticket = (String) ticket;
        Object note = body.get("summaryNote");
        if (note != null && !(note instanceof String n && n.length() <= 2000 && !hasControl(n, true))) {
            built.refusal = new Refusal(400, "PROPOSAL_NOTE_INVALID", "The summary note must be at most 2000 printable characters.");
            return built;
        }
        built.note = note == null || ((String) note).isBlank() ? null : (String) note;
        Object across = body.get("acrossSections");
        if (across != null && !(across instanceof Boolean)) {
            built.refusal = invalid("acrossSections must be true or false.");
            return built;
        }
        built.across = Boolean.TRUE.equals(across);
        Object equivalence = body.getOrDefault("packageEquivalence", "NOT_PROVEN");
        if (!(equivalence instanceof String e) || !EQUIVALENCE.contains(e)) {
            built.refusal = invalid("packageEquivalence is not one of the closed words.");
            return built;
        }
        built.equivalence = e;
        if (!(body.get("items") instanceof List<?> raw) || raw.isEmpty() || raw.size() > MAX_ITEMS) {
            built.refusal = new Refusal(400, "PROPOSAL_ITEMS_INVALID", "A proposal needs 1 to " + MAX_ITEMS + " items.");
            return built;
        }
        Optional<PolicySnapshot> latest = snapshots.find(policyId);
        if (latest.isEmpty()) {
            built.refusal = new Refusal(404, "PROPOSAL_POLICY_NOT_FOUND", "No stored snapshot of this policy.");
            return built;
        }
        Snapshot index = Snapshot.of(latest.get());
        if (index.refusal != null) {
            built.refusal = index.refusal;
            return built;
        }
        built.snapshot = latest.get();
        PolicySnapshot.Metadata meta = latest.get().metadata();
        try {
            built.collectedAt = Instant.parse(meta.collectedAt());
        } catch (RuntimeException unknown) {
            built.refusal = new Refusal(409, "SNAPSHOT_TIME_UNKNOWN", "The stored snapshot has no readable collection time; its age is unknown.");
            return built;
        }
        built.snapshotSha = PolicyProposalDigest.snapshotEvidence(meta.id(), meta.collectedAt(), latest.get().ruleCount());
        Set<String> seenRules = new LinkedHashSet<>();
        List<Map<String, Object>> stale = new ArrayList<>();
        int step = 0;
        for (Object entry : raw) {
            step++;
            if (!(entry instanceof Map<?, ?> item)) {
                built.refusal = new Refusal(400, "PROPOSAL_ITEM_INVALID", "Item " + step + " must be a JSON object.");
                return built;
            }
            Item parsed = item(index, item, step, stale);
            if (parsed.refusal() != null) {
                built.refusal = parsed.refusal();
                return built;
            }
            ItemRow row = parsed.row();
            if (!fromRun && (RUN_ONLY.contains(row.optionKind()) || RUN_ONLY.contains(row.insightType()))) {
                built.refusal = new Refusal(400, "PROPOSAL_ITEM_INVALID",
                        "Item " + step + ": removing a member or narrowing a rule is planned through a cleanup run.");
                return built;
            }
            if (!seenRules.add(row.ruleKey())) {
                built.refusal = new Refusal(400, "PROPOSAL_DUPLICATE_RULE", "A rule may appear once in a proposal (item " + step + ").");
                return built;
            }
            built.items.add(row);
        }
        if (!stale.isEmpty()) {
            built.refusal = new Refusal(409, "RULE_CHANGED_WHILE_REVIEWING",
                    "A rule or its objects changed since you built this draft; refresh the draft against the latest snapshot.", stale);
        } else {
            cacheBaselineRuleKeysIfMerge(built.items.stream().anyMatch(i -> "MERGE_RULES".equals(i.optionKind())),
                    built.snapshotSha, index);
        }
        return built;
    }

    private void cacheBaselineRuleKeysIfMerge(boolean hasMerge, String snapshotSha, Snapshot index) {
        if (hasMerge && snapshotSha != null && index != null && index.refusal == null && !index.byKey.isEmpty()) {
            baselineRuleKeysBySnapshotSha.put(snapshotSha, Set.copyOf(index.byKey.keySet()));
        }
    }

    /** One parsed item or the refusal that stopped it. */
    private record Item(ItemRow row, Refusal refusal) {
    }

    private static Refusal invalid(String message) {
        return new Refusal(400, "PROPOSAL_INVALID", message);
    }

    private static Item itemRefusal(int step, String code, String message) {
        return new Item(null, new Refusal(400, code, "Item " + step + ": " + message));
    }

    private static Item item(Snapshot index, Map<?, ?> item, int step, List<Map<String, Object>> stale) {
        Located rule = locate(index, item.get("ruleId"));
        if (rule == null) {
            return new Item(null, new Refusal(409, "RULE_NOT_IN_SNAPSHOT",
                    "Item " + step + ": the rule is not in the latest stored snapshot (or is ambiguous there)."));
        }
        String queue = word(item.get("findingQueue"), QUEUES);
        if (queue == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "findingQueue is not one of the closed words.");
        String type = word(item.get("insightType"), INSIGHT_TYPES);
        if (type == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "insightType is not one of the closed words.");
        String grade = word(item.get("evidenceGrade"), GRADES);
        if (grade == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "evidenceGrade is not one of the closed words.");
        String option = word(item.get("optionKind"), OPTIONS);
        if (option == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "optionKind is not one of the closed words.");
        String effect = word(item.get("changeEffect"), EFFECTS);
        if (effect == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "changeEffect is not one of the closed words.");
        List<String> evidence = tokens(item.get("evidenceCodes"));
        List<String> warnings = tokens(item.get("policyWarnings"));
        if (evidence == null || warnings == null) {
            return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "evidenceCodes and policyWarnings are lists of at most 20 closed tokens.");
        }
        Located target = null;
        boolean needsTarget = option.equals("REORDER_RULE") || option.equals("MERGE_RULES");
        if (needsTarget) {
            target = locate(index, item.get("targetRuleId"));
            if (target == null) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", option + " needs a targetRuleId that is in the latest stored snapshot.");
            if (target.rule() == rule.rule()) return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "the target rule must differ from the rule.");
        } else if (item.get("targetRuleId") != null) {
            return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "targetRuleId belongs to REORDER_RULE and MERGE_RULES only.");
        }
        Object cell = item.get("differingCell");
        if (cell != null && (!option.equals("MERGE_RULES") || !(cell instanceof String c) || !CELLS.contains(c))) {
            return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "differingCell belongs to MERGE_RULES and is one of source, destination, service, application.");
        }
        Object reason = item.get("decisionReason");
        // The text of a narrowing is its plan (cleanup runs only, see RUN_ONLY); every other decision text is a person's reason.
        int longest = option.equals("NARROW_RULE") ? PolicyCleanupUploadedLog.MAX_PLAN_TEXT : 2000;
        if (reason != null && !(reason instanceof String r && r.length() <= longest && !hasControl(r, true))) {
            return itemRefusal(step, "PROPOSAL_ITEM_INVALID", "decisionReason must be at most " + longest + " printable characters.");
        }
        String reasonText = reason == null || ((String) reason).isBlank() ? null : ((String) reason).strip();
        if (option.equals("KEEP_WITH_REASON") && (reasonText == null || reasonText.length() < 10)) {
            return new Item(null, new Refusal(400, "KEEP_REASON_REQUIRED",
                    "Item " + step + ": keeping a rule needs a reason of 10 to 2000 characters."));
        }
        RuleVersion version = rule.version();
        // The hashes the client saw: a stale view is refused here with the same code as a stale approval.
        String expectedRule = hex(item.get("expectedRuleHash"));
        String expectedObjects = hex(item.get("expectedObjectsHash"));
        boolean mismatch = expectedRule != null && !expectedRule.equals(version.ruleHash())
                || expectedObjects != null && !expectedObjects.equals(version.objectsHash());
        if (mismatch) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("stepOrder", step);
            row.put("driftReason", expectedRule != null && !expectedRule.equals(version.ruleHash()) ? "RULE_CHANGED" : "OBJECTS_CHANGED");
            stale.add(row);
        }
        // A consolidation group is verified as a whole by its cleanup run, never pair by pair.
        if ("MERGE_RULES".equals(option) && target != null && !evidence.contains(PolicyProposalObservation.CONSOLIDATION_GROUP)) {
            evidence = PolicyProposalObservation.combineEvidenceWithMergePins(
                    evidence,
                    PolicyProposalObservation.mergePinTokens(
                            index.snapshot, rule.section(), rule.rule(), target.section(), target.rule(), (String) cell));
        }
        return new Item(new ItemRow(UUID.randomUUID().toString(), null, step, PolicyDisabledRuleFacts.historyRuleKey(rule.section(), rule.rule()),
                rule.rule().id(), rule.section().parentRuleId() == null ? "" : rule.section().parentRuleId(),
                rule.rule().uuid() == null || rule.rule().uuid().isEmpty(), rule.rule().number(),
                rule.rule().name() == null ? "" : rule.rule().name(), rule.section().id() == null ? "" : rule.section().id(),
                version.hashVersion(), version.ruleHash(), version.objectsHashUnknown() ? null : version.objectsHash(),
                version.objectsHashUnknown(), queue, type, grade, evidence, option,
                target == null ? null : PolicyDisabledRuleFacts.historyRuleKey(target.section(), target.rule()),
                target == null ? null : target.version().ruleHash(), (String) cell, effect, warnings, reasonText, "PENDING", null), null);
    }

    private static Located locate(Snapshot index, Object ruleId) {
        if (!(ruleId instanceof String id) || id.isEmpty() || id.length() > 200) return null;
        Located located = index.byId.get(id);
        return located == null || located.ambiguous() ? null : located;
    }

    private static String word(Object value, Set<String> allowed) {
        return value instanceof String s && allowed.contains(s) ? s : null;
    }

    private static String hex(Object value) {
        return value instanceof String s && HEX64.matcher(s).matches() ? s : null;
    }

    /** At most 20 closed tokens, none shaped like an address; {@code null} when the value is not such a list. */
    private static List<String> tokens(Object value) {
        if (value == null) return List.of();
        if (!(value instanceof List<?> list) || list.size() > 20) return null;
        List<String> out = new ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof String s) || !PolicyProposalRepository.TOKEN.matcher(s).matches() || IPV4_LIKE.matcher(s).find()) return null;
            out.add(s);
        }
        return out;
    }

    // -------------------------------------------------------------- views

    private Map<String, Object> detail(Proposal proposal, boolean withEvents) {
        Map<String, Object> view = headerView(proposal.header(), proposal);
        PolicyRecertificationBridge bridge = this.recertification;
        Map<String, PolicyRecertificationBridge.RuleBadge> badges = Map.of();
        if (bridge != PolicyRecertificationBridge.UNWIRED) {
            badges = snapshots.find(proposal.header().policyId()).map(bridge::badgesForSnapshot).orElse(Map.of());
        }
        List<Object> items = new ArrayList<>();
        Snapshot shapeIndex = null;
        if (proposal.items().stream().anyMatch(i -> "MERGE_RULES".equals(i.optionKind()))) {
            shapeIndex = snapshots.find(proposal.header().policyId()).map(Snapshot::of).orElse(null);
        }
        boolean approved = PolicyProposalRepository.APPROVED.equals(proposal.header().state());
        Set<String> baselineKeys = approved
                ? baselineRuleKeysBySnapshotSha.get(proposal.header().snapshotSha256Hex())
                : null;
        for (ItemRow i : proposal.items()) {
            Map<String, Object> row = itemView(i);
            if ("MERGE_RULES".equals(i.optionKind()) && i.evidenceCodes().contains(PolicyProposalObservation.CONSOLIDATION_GROUP)) {
                row.put("consolidationGroup", true);
            } else if ("MERGE_RULES".equals(i.optionKind())) {
                row.put("mergeShape", mergeShape(shapeIndex, proposal, i));
                if (approved) {
                    attachMergeObservation(row, shapeIndex, proposal, i, baselineKeys);
                }
            }
            bridge.badgeForRule(badges, i.ruleId(), i.ruleKey()).ifPresent(b -> row.put("recertificationBadge", b.toView()));
            items.add(row);
        }
        view.put("items", items);
        view.put("itemCount", proposal.items().size());
        view.put("recertification", bridge.seamView());
        if (withEvents) {
            List<Object> events = new ArrayList<>();
            for (EventRow e : proposals.events(proposal.header().proposalId())) events.add(eventView(e));
            view.put("events", events);
        }
        return view;
    }

    /** The header view; {@code proposalDigest} is the pinned digest, or for a DRAFT the digest of the content as it stands now. */
    private static Map<String, Object> headerView(HeaderRow h, Proposal withItems) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("proposalId", h.proposalId());
        v.put("correlationId", h.correlationId());
        v.put("productModule", "policy");
        v.put("policyId", h.policyId());
        v.put("sourceId", h.sourceId());
        v.put("containerId", h.containerId());
        v.put("vendor", h.vendor());
        v.put("proposalTitle", h.title());
        v.put("changeTicketRef", h.changeTicketRef());
        v.put("summaryNote", h.summaryNote());
        v.put("snapshotCollectedAt", h.snapshotCollectedAt() == null ? null : h.snapshotCollectedAt().toString());
        v.put("snapshotComplete", h.snapshotComplete());
        v.put("snapshotSha256", h.snapshotSha256Hex());
        v.put("acrossSections", h.acrossSections());
        v.put("packageEquivalence", h.packageEquivalence());
        v.put("proposalState", h.state());
        v.put("observationState", h.observationState());
        String digest = h.proposalDigestHex() != null ? h.proposalDigestHex() : withItems == null ? null : PolicyProposalDigest.of(withItems);
        v.put("proposalDigest", digest);
        v.put("digestPinned", h.proposalDigestHex() != null);
        v.put("createdBy", h.createdBy());
        v.put("createdAt", iso(h.createdAt()));
        v.put("submittedBy", h.submittedBy());
        v.put("submittedAt", iso(h.submittedAt()));
        v.put("approvedBy", h.approvedBy());
        v.put("approvedAt", iso(h.approvedAt()));
        v.put("rejectedBy", h.rejectedBy());
        v.put("rejectedAt", iso(h.rejectedAt()));
        v.put("rejectionReason", h.rejectionReason());
        v.put("withdrawnBy", h.withdrawnBy());
        v.put("withdrawnAt", iso(h.withdrawnAt()));
        v.put("supersedesProposalId", h.supersedesProposalId());
        return v;
    }

    /** S12: the shape of one stored merge item, computed on read from the latest stored snapshot (nothing is stored). */
    private static Map<String, Object> mergeShape(Snapshot index, Proposal proposal, ItemRow item) {
        if (index == null || index.refusal != null || item.ruleKey() == null || item.targetRuleKey() == null) {
            return PolicyMergeShape.refused(PolicyMergeShape.RULE_NOT_IN_SNAPSHOT);
        }
        Located merged = index.byKey.get(item.ruleKey()), surviving = index.byKey.get(item.targetRuleKey());
        if (merged == null || surviving == null || merged.ambiguous() || surviving.ambiguous()
                || merged.section() != surviving.section()) {
            return PolicyMergeShape.refused(PolicyMergeShape.RULE_NOT_IN_SNAPSHOT);
        }
        Rule mergedRule = merged.rule();
        Rule survivingRule = surviving.rule();
        if (PolicyProposalRepository.APPROVED.equals(proposal.header().state())) {
            mergedRule = enabledForApprovedShape(index.snapshot, merged.section(), mergedRule, item.ruleHashHex());
            survivingRule = enabledForApprovedShape(index.snapshot, surviving.section(), survivingRule, item.targetRuleHashHex());
        }
        Map<String, Object> shape = PolicyMergeShape.of(index.snapshot.metadata().vendor(), survivingRule, mergedRule,
                merged.section().rules(), item.differingCell());
        if (!PolicyMergeShape.PROPOSED.equals(shape.get("shapeStatus"))) return shape;
        // A stored pair that is a narrow rule above its wide rule stays readable, but no steps are given for it (PO 2026-12-30).
        List<String> order = merged.section().rules().stream().map(Rule::id).toList();
        boolean survivingFirst = order.indexOf(survivingRule.id()) < order.indexOf(mergedRule.id());
        return PolicyMerge.narrowStored(index.snapshot, merged.section(), survivingFirst ? survivingRule : mergedRule,
                survivingFirst ? mergedRule : survivingRule, PolicyMerge.CELLS.indexOf(item.differingCell()))
                ? PolicyMergeShape.refused(PolicyMergeShape.NARROW_ABOVE_WIDE) : shape;
    }

    private static Rule enabledForApprovedShape(PolicySnapshot snapshot, Section section, Rule rule, String pinnedRuleHash) {
        if (!Boolean.FALSE.equals(rule.enabled()) || pinnedRuleHash == null) return rule;
        Rule asEnabled = new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), Boolean.TRUE,
                rule.source(), rule.destination(), rule.service(), rule.application(),
                rule.action(), rule.log(), rule.comment(), rule.extras(), rule.hitCounts());
        return RuleVersion.compute(snapshot, section, asEnabled).ruleHash().equals(pinnedRuleHash) ? asEnabled : rule;
    }

    private static void attachMergeObservation(Map<String, Object> row, Snapshot shapeIndex, Proposal proposal,
            ItemRow item, Set<String> baselineKeys) {
        String obsState = proposal.header().observationState();
        boolean observationRecorded = obsState != null
                && !PolicyProposalRepository.NOT_APPLICABLE.equals(obsState)
                && !PolicyProposalRepository.WAITING_COLLECTION.equals(obsState);
        if (shapeIndex != null && shapeIndex.refusal == null && shapeIndex.snapshot.ruleComplete()) {
            PolicyProposalObservation.observeMergeItem(shapeIndex.snapshot, proposal, item, baselineKeys)
                    .ifPresent(obs -> row.put("mergeObservation", obs.toView()));
        } else if (observationRecorded) {
            row.put("mergeObservation", PolicyProposalObservation.unknownMergeObservation(item).toView());
        }
    }

    private static Map<String, Object> itemView(ItemRow i) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("itemId", i.itemId());
        v.put("stepOrder", i.stepOrder());
        v.put("ruleKey", i.ruleKey());
        v.put("ruleId", i.ruleId());
        v.put("inlineParentPath", i.inlineParentPath());
        v.put("identityFallback", i.identityFallback());
        v.put("number", i.storedRuleNumber());
        // An object item of a cleanup run (queue "objects") names an object, and its hash pin is the object's version.
        v.put(PolicyCleanupObjectFlows.QUEUE.equals(i.findingQueue()) ? "objectName" : "ruleName", i.storedRuleName());
        v.put("sectionId", i.sectionId());
        v.put("hashVersion", i.hashVersion());
        v.put("ruleHash", i.ruleHashHex());
        v.put("objectsHash", i.objectsHashHex());
        v.put("objectsHashUnknown", i.objectsHashUnknown());
        v.put("findingQueue", i.findingQueue());
        v.put("insightType", i.insightType());
        v.put("evidenceGrade", i.evidenceGrade());
        v.put("evidenceCodes", i.evidenceCodes());
        v.put("optionKind", i.optionKind());
        v.put("targetRuleKey", i.targetRuleKey());
        v.put("targetRuleHash", i.targetRuleHashHex());
        v.put("differingCell", i.differingCell());
        v.put("changeEffect", i.changeEffect());
        v.put("policyWarnings", i.policyWarnings());
        v.put("decisionReason", i.decisionReason());
        v.put("itemObservation", i.itemObservation());
        v.put("observedAt", iso(i.observedAt()));
        return v;
    }

    private static Map<String, Object> eventView(EventRow e) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("eventId", e.eventId());
        v.put("eventType", e.eventType());
        v.put("fromState", e.fromState());
        v.put("toState", e.toState());
        v.put("actor", e.actor());
        v.put("occurredAt", iso(e.occurredAt()));
        v.put("proposalDigest", e.proposalDigestHex());
        v.put("snapshotCollectedAt", iso(e.snapshotCollectedAt()));
        v.put("itemCount", e.itemCount());
        v.put("correlationId", e.correlationId());
        return v;
    }

    private static String iso(Instant at) {
        return at == null ? null : at.toString();
    }
}
