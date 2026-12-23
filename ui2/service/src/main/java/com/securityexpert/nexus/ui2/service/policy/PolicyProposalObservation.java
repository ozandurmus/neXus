package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ObservedItem;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.EvaluationScope;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Resolver;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;

/**
 * Pure passive post-collection observation for approved Policy Insights change proposals
 * ({@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.6.2 and §4.1 row R-7, FROZEN).
 *
 * <ul>
 *   <li><b>Zero device contact, explicit evidence instant:</b> reads one stored {@link PolicySnapshot} and one stored
 *       {@link Proposal}; contacts no device and reads no wall clock.</li>
 *   <li><b>Complete-snapshot gate:</b> an incomplete snapshot ({@code !snapshot.ruleComplete()}) <b>never</b> concludes
 *       removal, disable, reorder, merge, drift, or keep invalidation ({@link #evaluate} returns {@link Optional#empty()}).</li>
 *   <li><b>Ongoing {@code KEEP_WITH_REASON} check:</b> while {@code (ruleHash, objectsHash)} match the pinned version on
 *       later completed collections, a kept rule stays {@code KEPT_VALID}; any rule or reachable-object hash change flips
 *       it permanently to {@code KEPT_INVALIDATED} and moves the proposal header to {@code STALE_SNAPSHOT} so the rule
 *       resurfaces in the active Insights queue.</li>
 * </ul>
 */
public final class PolicyProposalObservation {

    public static final int MAX_EVIDENCE_CODES = 20;
    public static final String CREATED_OBSERVED = "CREATED_OBSERVED";
    public static final String NOT_OBSERVED_YET = "NOT_OBSERVED_YET";
    public static final String AMBIGUOUS = "AMBIGUOUS";
    public static final String POSITION_DIFFERS = "POSITION_DIFFERS";
    public static final String CELL_DIFFERS = "CELL_DIFFERS";
    public static final String SETTING_DIFFERS = "SETTING_DIFFERS";
    public static final Set<String> MERGE_NEW_RULE_OBSERVATIONS = Set.of(
            CREATED_OBSERVED, NOT_OBSERVED_YET, AMBIGUOUS, PolicyProposalRepository.DRIFTED, "UNKNOWN");
    public static final Set<String> MERGE_MEMBER_OBSERVATIONS = Set.of(
            PolicyProposalRepository.ITEM_PENDING, PolicyProposalRepository.DISABLE_OBSERVED,
            PolicyProposalRepository.REMOVAL_OBSERVED, PolicyProposalRepository.DRIFTED, "UNKNOWN");
    public static final Set<String> MERGE_DRIFT_REASONS = Set.of(
            POSITION_DIFFERS, CELL_DIFFERS, SETTING_DIFFERS);

    static final String MERGE_SURV_PREFIX = "MERGE_SURV:";
    static final String MERGE_SHA_PREFIX = "MERGE_SHA:";
    static final String MERGE_REST_PREFIX = "MERGE_REST:";
    static final String MERGE_DIM_PREFIX = "MERGE_DIM:";
    static final String MERGE_TOBJ_PREFIX = "MERGE_TOBJ:";
    static final String MERGE_SEC_PREFIX = "MERGE_SEC:";
    static final String MERGE_CELLS_PREFIX = "MERGE_CELLS:";
    static final String MERGE_SET_PREFIX = "MERGE_SET:";
    static final String MERGE_POS_PREFIX = "MERGE_POS:";
    static final String MERGE_KEYS_PREFIX = "MERGE_K:";
    private static final String MERGE_SURV_SELF = "MERGE_SURV:SELF";
    private static final String MERGE_SURV_TARGET = "MERGE_SURV:TARGET";
    private static final int PIN_HEX_LEN = 48;
    private static final int POS_HEX_LEN = 24;
    private static final int KEY_HEX_LEN = 12;
    private static final int KEYS_PER_TOKEN = 4;
    private static final int MAX_KEY_TOKENS = 5;

    private PolicyProposalObservation() {
    }

    /**
     * The evidence code of an item that belongs to a k-rule consolidation group of a cleanup run (design 6.7). Its new rule is
     * observed by the run ({@link #matchGroupRule}); the two-rule pair reading never applies to it, so it is left as recorded.
     */
    static final String CONSOLIDATION_GROUP = "CONSOLIDATION_GROUP";

    /** What the planned merged rule must look like: section, cells with their objects, and action with settings; hashes only. */
    record GroupPins(String sectionHash, String cellsHash, String settingsHash) {
    }

    /** {@code observation}: CREATED_OBSERVED, NOT_OBSERVED_YET, AMBIGUOUS or DRIFTED (with a closed {@code driftReason}). */
    record GroupMatch(String observation, Section section, Rule rule, String driftReason) {
    }

    /**
     * The pins of the merged rule of {@code members} (top-most first) that differ in {@code dim} ({@code source},
     * {@code destination}, {@code service} or {@code source-user}); empty when they cannot be established, so a rule could
     * never be verified later.
     */
    static Optional<GroupPins> groupPins(PolicySnapshot snapshot, Section section, List<Rule> members, String dim) {
        Rule top = members.get(0);
        LinkedHashSet<String> union = new LinkedHashSet<>();
        for (Rule r : members) {
            union.addAll(switch (dim) {
                case "source" -> r.source().refs();
                case "destination" -> r.destination().refs();
                case "service" -> r.service().refs();
                default -> r.extras().getOrDefault(dim, List.of());
            });
        }
        Map<String, List<String>> extras = new LinkedHashMap<>(top.extras());
        LinkedHashSet<String> tags = new LinkedHashSet<>();
        for (Rule r : members) tags.addAll(r.extras().getOrDefault("tag", List.of()));
        if (!tags.isEmpty()) extras.put("tag", List.copyOf(tags));
        Cell changed = new Cell(List.copyOf(union), false);
        if ("source-user".equals(dim)) extras.put(dim, List.copyOf(union));
        Rule expected = new Rule(top.id(), top.uuid(), top.number(), top.name(), Boolean.TRUE,
                "source".equals(dim) ? changed : top.source(), "destination".equals(dim) ? changed : top.destination(),
                "service".equals(dim) ? changed : top.service(), top.application(), top.action(), top.log(), top.comment(),
                extras, top.hitCounts());
        String sectionHash = s12SectionHash48(snapshot.metadata().vendor(), section, top);
        String cells = s12CellsAndObjectsHash48(snapshot, expected);
        String settings = s12ActionAndSettingsHash48(snapshot.metadata().vendor(), expected);
        return sectionHash == null || cells == null || settings == null ? Optional.empty()
                : Optional.of(new GroupPins(sectionHash, cells, settings));
    }

    /** The digest a run stores instead of a history rule key (a key may hold operator text). */
    static String ruleKeyDigest(String key) {
        return keyDigest(key, POS_HEX_LEN);
    }

    /**
     * Finds the newly created merged rule by content, fail closed (design 6.8, k members): a rule absent from the stage's
     * pinned snapshot, in the planned section, directly above the top-most member (disabled rules between are ignored), with
     * the planned cells by reference and the planned action and settings.
     */
    static GroupMatch matchGroupRule(PolicySnapshot snapshot, String topKeyDigest, Set<String> baselineKeyDigests, GroupPins pins) {
        String vendor = snapshot.metadata().vendor();
        List<GroupMatch> all = new ArrayList<>();
        int atTop = 0;
        String nearMiss = null;
        for (Section section : snapshot.sections()) {
            List<Rule> rules = section.rules();
            for (int i = 0; i < rules.size(); i++) {
                Rule rule = rules.get(i);
                if (baselineKeyDigests.contains(ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)))) continue;
                boolean above = false;
                for (int j = i + 1; j < rules.size(); j++) {
                    Rule next = rules.get(j);
                    if (ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, next)).equals(topKeyDigest)) {
                        above = true;
                        break;
                    }
                    if (!Boolean.FALSE.equals(next.enabled())) break;
                }
                boolean inSection = pins.sectionHash().equals(s12SectionHash48(vendor, section, rule));
                boolean cells = pins.cellsHash().equals(s12CellsAndObjectsHash48(snapshot, rule));
                boolean settings = pins.settingsHash().equals(s12ActionAndSettingsHash48(vendor, rule));
                if (cells && settings) {
                    all.add(new GroupMatch(CREATED_OBSERVED, section, rule, null));
                    if (above && inSection) atTop++;
                } else if (above && cells) {
                    nearMiss = SETTING_DIFFERS;
                } else if (above && settings) {
                    nearMiss = CELL_DIFFERS;
                }
            }
        }
        if (all.size() > 1) return new GroupMatch(AMBIGUOUS, null, null, null);
        if (all.size() == 1) {
            return atTop == 1 ? all.get(0)
                    : new GroupMatch(PolicyProposalRepository.DRIFTED, null, null, POSITION_DIFFERS);
        }
        return nearMiss == null ? new GroupMatch(NOT_OBSERVED_YET, null, null, null)
                : new GroupMatch(PolicyProposalRepository.DRIFTED, null, null, nearMiss);
    }

    /** Passive observation of one member rule of a 2-rule S12 merge proposal. */
    public record MemberObservation(String ruleKey, String ruleId, int ruleNumber, String memberObservation) {
        public MemberObservation {
            Objects.requireNonNull(ruleKey, "ruleKey");
            Objects.requireNonNull(memberObservation, "memberObservation");
        }

        public Map<String, Object> toView() {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("ruleKey", ruleKey);
            v.put("ruleId", ruleId);
            v.put("number", ruleNumber);
            v.put("memberObservation", memberObservation);
            return Collections.unmodifiableMap(v);
        }
    }

    /**
     * Passive observation of a 2-rule S12 merge proposal item ({@code POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md}
     * §6.8 and §16 Step 2, FROZEN): pairs the content-matched newly created merged rule ({@link #CREATED_OBSERVED},
     * {@link #NOT_OBSERVED_YET}, {@link #AMBIGUOUS}, {@code DRIFTED} with closed {@link #driftReason}, or {@code UNKNOWN})
     * with per-member observations ({@code DISABLE_OBSERVED}, {@code REMOVAL_OBSERVED}, {@code PENDING}, {@code DRIFTED},
     * or {@code UNKNOWN}) ordered top-most member first.
     */
    public record MergeObservation(
            String newRuleObservation,
            String createdRuleKey,
            String createdRuleId,
            Integer createdRuleNumber,
            String driftReason,
            List<MemberObservation> memberObservations) {
        public MergeObservation {
            Objects.requireNonNull(newRuleObservation, "newRuleObservation");
            memberObservations = List.copyOf(memberObservations);
        }

        public Map<String, Object> toView() {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("newRuleObservation", newRuleObservation);
            v.put("createdRuleKey", createdRuleKey);
            v.put("createdRuleId", createdRuleId);
            v.put("createdRuleNumber", createdRuleNumber);
            v.put("driftReason", driftReason);
            v.put("memberObservations", memberObservations.stream().map(MemberObservation::toView).toList());
            return Collections.unmodifiableMap(v);
        }
    }

    /** Result of comparing one complete post-approval snapshot against one approved proposal. */
    public record Evaluation(String observationState, List<ObservedItem> items, Instant snapshotCollectedAt) {
        public Evaluation {
            Objects.requireNonNull(observationState, "observationState");
            items = List.copyOf(items);
            Objects.requireNonNull(snapshotCollectedAt, "snapshotCollectedAt");
        }
    }

    /** True for internal merge-verification tokens stored in {@code evidenceCodes} at proposal creation time. */
    public static boolean isInternalMergePinToken(String token) {
        return token != null && (token.startsWith(MERGE_SURV_PREFIX)
                || token.startsWith(MERGE_SHA_PREFIX)
                || token.startsWith(MERGE_REST_PREFIX)
                || token.startsWith(MERGE_DIM_PREFIX)
                || token.startsWith(MERGE_TOBJ_PREFIX)
                || token.startsWith(MERGE_SEC_PREFIX)
                || token.startsWith(MERGE_CELLS_PREFIX)
                || token.startsWith(MERGE_SET_PREFIX)
                || token.startsWith(MERGE_POS_PREFIX)
                || token.startsWith(MERGE_KEYS_PREFIX));
    }

    /** Strips internal merge-verification tokens so reports and clones expose only operator/engine finding tokens. */
    public static List<String> stripInternalMergePinTokens(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) return List.of();
        List<String> out = new ArrayList<>(tokens.size());
        for (String token : tokens) {
            if (!isInternalMergePinToken(token)) out.add(token);
        }
        return List.copyOf(out);
    }

    /** Combines client evidence codes with server-computed merge pins while respecting V344's 20-token ceiling. */
    static List<String> combineEvidenceWithMergePins(List<String> clientEvidence, List<String> mergePins) {
        List<String> base = stripInternalMergePinTokens(clientEvidence);
        if (mergePins == null || mergePins.isEmpty()) return base;
        int limit = Math.max(0, MAX_EVIDENCE_CODES - mergePins.size());
        List<String> out = new ArrayList<>(Math.min(base.size(), limit) + mergePins.size());
        for (int i = 0; i < base.size() && i < limit; i++) {
            out.add(base.get(i));
        }
        out.addAll(mergePins);
        return List.copyOf(out);
    }

    /**
     * Computes closed, IPv4-free verification pins for a {@code MERGE_RULES} item against the pre-change snapshot so
     * post-collection observation can prove both orientation (which rule survives) and union equivalence in the differing
     * cell even after {@code policy_snapshot} is replaced by a later collection.
     */
    static List<String> mergePinTokens(PolicySnapshot snapshot, Section ruleSection, Rule rule, Section targetSection,
            Rule target, String differingCell) {
        if (snapshot == null || snapshot.metadata() == null || !RuleVersion.VENDORS.contains(snapshot.metadata().vendor())) {
            return List.of();
        }
        String vendor = snapshot.metadata().vendor();
        boolean survivingIsSelf = appearsBefore(snapshot, rule, target);
        Section survivingSection = survivingIsSelf ? ruleSection : targetSection;
        Rule surviving = survivingIsSelf ? rule : target;
        Section mergedSection = survivingIsSelf ? targetSection : ruleSection;
        Rule merged = survivingIsSelf ? target : rule;

        List<String> pins = new ArrayList<>(16);
        pins.add(survivingIsSelf ? MERGE_SURV_SELF : MERGE_SURV_TARGET);

        RuleVersion targetVer = RuleVersion.compute(snapshot, targetSection, target);
        pins.add(MERGE_TOBJ_PREFIX + (targetVer.objectsHashUnknown()
                ? RuleVersion.UNKNOWN
                : targetVer.objectsHash().substring(0, PIN_HEX_LEN)));

        int dim = differingDim(surviving, merged, differingCell);
        if (dim < 0) return List.copyOf(pins);

        String restHash = restHash48(snapshot, survivingSection, surviving, dim);
        if (restHash != null) {
            pins.add(MERGE_REST_PREFIX + restHash);
        }

        if (!cellOf(surviving, dim).negated() && !cellOf(merged, dim).negated()) {
            Rule expectedMerged = PolicyMerge.mergedRule(vendor, surviving, merged, dim);
            RuleVersion expectedVersion = RuleVersion.compute(snapshot, survivingSection, expectedMerged);
            if (!expectedVersion.objectsHashUnknown()) {
                String combined = sha256Hex(expectedVersion.ruleHash() + "\n" + expectedVersion.objectsHash());
                pins.add(MERGE_SHA_PREFIX + combined.substring(0, PIN_HEX_LEN));
            }
            if (sameSection(vendor, survivingSection, mergedSection)) {
                String secHash = s12SectionHash48(vendor, survivingSection, surviving);
                if (secHash != null) {
                    pins.add(MERGE_SEC_PREFIX + secHash);
                }
                String cellsHash = s12CellsAndObjectsHash48(snapshot, expectedMerged);
                if (cellsHash != null) {
                    pins.add(MERGE_CELLS_PREFIX + cellsHash);
                }
                String setHash = s12ActionAndSettingsHash48(vendor, expectedMerged);
                if (setHash != null) {
                    pins.add(MERGE_SET_PREFIX + setHash);
                }
                String posToken = s12PositionToken(survivingSection, surviving, merged);
                if (posToken != null) {
                    pins.add(MERGE_POS_PREFIX + posToken);
                }
                pins.addAll(s12BaselineKeyTokens(snapshot, survivingSection, surviving, merged));
            }
        }

        String unionDimHash = expectedUnionDimHash48(snapshot, survivingSection, surviving, mergedSection, merged, dim);
        if (unionDimHash != null) {
            pins.add(MERGE_DIM_PREFIX + unionDimHash);
        }
        return List.copyOf(pins);
    }

    /**
     * Evaluates an {@code APPROVED} proposal against {@code snapshot}. Returns {@link Optional#empty()} when the proposal
     * is not {@code APPROVED}, the snapshot is incomplete ({@code !snapshot.ruleComplete()}), the collection timestamp is
     * unreadable, or the snapshot is not strictly newer than {@code baselineSnapshotAt}.
     */
    public static Optional<Evaluation> evaluate(PolicySnapshot snapshot, Proposal proposal, Instant baselineSnapshotAt) {
        return evaluate(snapshot, proposal, baselineSnapshotAt, null);
    }

    /**
     * Same as {@link #evaluate(PolicySnapshot, Proposal, Instant)}, supplying the optional baseline rule-key set of the
     * proposal's pinned snapshot when available in memory so even distant pre-existing rules are excluded without ambiguity.
     */
    public static Optional<Evaluation> evaluate(PolicySnapshot snapshot, Proposal proposal, Instant baselineSnapshotAt,
            Set<String> knownBaselineKeys) {
        if (snapshot == null || proposal == null) return Optional.empty();
        HeaderRow header = proposal.header();
        if (!PolicyProposalRepository.APPROVED.equals(header.state())) return Optional.empty();
        if (!snapshot.ruleComplete()) return Optional.empty();
        Metadata meta = snapshot.metadata();
        if (meta == null || !RuleVersion.VENDORS.contains(meta.vendor())) return Optional.empty();
        Instant snapAt;
        try {
            snapAt = Instant.parse(meta.collectedAt());
        } catch (RuntimeException unreadableTime) {
            return Optional.empty();
        }
        Instant baseline = baselineSnapshotAt != null ? baselineSnapshotAt : header.snapshotCollectedAt();
        if (baseline != null && !snapAt.isAfter(baseline)) {
            return Optional.empty();
        }

        boolean identityChanged = !header.sourceId().equals(meta.sourceId())
                || !header.containerId().equals(meta.containerId())
                || !header.vendor().equals(meta.vendor());
        SnapshotIndex index = identityChanged ? null : SnapshotIndex.of(snapshot);

        List<ItemRow> items = proposal.items();
        String[] nextObs = new String[items.size()];
        boolean[] partialProgress = new boolean[items.size()];
        Set<String> observedModifiedKeys = new HashSet<>();

        // Pass 1: evaluate DELETE_RULE, DISABLE_RULE, MERGE_RULES, and KEEP_WITH_REASON items.
        for (int i = 0; i < items.size(); i++) {
            ItemRow item = items.get(i);
            if ("REORDER_RULE".equals(item.optionKind())) {
                if (PolicyProposalRepository.REORDER_OBSERVED.equals(item.itemObservation())) {
                    nextObs[i] = PolicyProposalRepository.REORDER_OBSERVED;
                    observedModifiedKeys.add(item.ruleKey());
                }
                continue;
            }
            if (identityChanged) {
                nextObs[i] = evaluateIdentityChanged(item);
            } else if ("NARROW_RULE".equals(item.optionKind())
                    || "MERGE_RULES".equals(item.optionKind()) && item.evidenceCodes().contains(CONSOLIDATION_GROUP)) {
                // Verified as a whole by the cleanup run, which knows the planned rule.
                nextObs[i] = item.itemObservation();
            } else if ("MERGE_RULES".equals(item.optionKind())) {
                if (isStickyTerminal(item)) {
                    nextObs[i] = item.itemObservation();
                } else {
                    MergeEval eval = evaluateMergeDetailed(index, proposal, item, knownBaselineKeys);
                    nextObs[i] = eval.itemObservation();
                    partialProgress[i] = eval.partialProgress();
                }
            } else {
                nextObs[i] = evaluateNonReorder(index, proposal, item, knownBaselineKeys);
            }
            recordModifiedKeys(item, nextObs[i], observedModifiedKeys);
        }

        // Pass 2: evaluate remaining REORDER_RULE items to fixed point so stacked or disabled targets in the same proposal
        // do not falsely look like target drift.
        boolean progress = true;
        while (progress) {
            progress = false;
            for (int i = 0; i < items.size(); i++) {
                ItemRow item = items.get(i);
                if (!"REORDER_RULE".equals(item.optionKind()) || nextObs[i] != null) continue;
                String candidate = identityChanged
                        ? PolicyProposalRepository.DRIFTED
                        : evaluateReorder(index, header, item, observedModifiedKeys);
                if (PolicyProposalRepository.REORDER_OBSERVED.equals(candidate)) {
                    nextObs[i] = candidate;
                    if (observedModifiedKeys.add(item.ruleKey())) {
                        progress = true;
                    }
                }
            }
        }
        for (int i = 0; i < items.size(); i++) {
            ItemRow item = items.get(i);
            if (!"REORDER_RULE".equals(item.optionKind()) || nextObs[i] != null) continue;
            nextObs[i] = identityChanged
                    ? PolicyProposalRepository.DRIFTED
                    : evaluateReorder(index, header, item, observedModifiedKeys);
        }

        List<ObservedItem> observedItems = new ArrayList<>(items.size());
        for (int i = 0; i < items.size(); i++) {
            ItemRow item = items.get(i);
            String obs = nextObs[i];
            Instant stamp = observedTimestamp(item, obs, partialProgress[i], snapAt);
            observedItems.add(new ObservedItem(item.itemId(), obs, stamp));
        }
        String headerState = aggregateHeaderState(items, nextObs, partialProgress);
        return Optional.of(new Evaluation(headerState, observedItems, snapAt));
    }

    /**
     * Computes the S12 merge observation ({@link #CREATED_OBSERVED} + member {@code DISABLE_OBSERVED}/{@code REMOVAL_OBSERVED})
     * for one {@code MERGE_RULES} item of an {@code APPROVED} proposal against a complete post-approval {@code snapshot}.
     * Returns {@link Optional#empty()} when the item is not {@code MERGE_RULES}, when {@code snapshot} is not a newer
     * complete snapshot of the same policy identity, or when the item matched the legacy single-survivor in-place union.
     */
    public static Optional<MergeObservation> observeMergeItem(PolicySnapshot snapshot, Proposal proposal, ItemRow item,
            Set<String> knownBaselineKeys) {
        if (snapshot == null || proposal == null || item == null || !"MERGE_RULES".equals(item.optionKind())
                || item.evidenceCodes().contains(CONSOLIDATION_GROUP)) {
            return Optional.empty();
        }
        HeaderRow header = proposal.header();
        if (!PolicyProposalRepository.APPROVED.equals(header.state())) return Optional.empty();
        if (!snapshot.ruleComplete()) return Optional.empty();
        Metadata meta = snapshot.metadata();
        if (meta == null || !RuleVersion.VENDORS.contains(meta.vendor())) return Optional.empty();
        Instant snapAt;
        try {
            snapAt = Instant.parse(meta.collectedAt());
        } catch (RuntimeException unreadable) {
            return Optional.empty();
        }
        if (header.snapshotCollectedAt() != null && !snapAt.isAfter(header.snapshotCollectedAt())) {
            return Optional.empty();
        }
        if (!header.sourceId().equals(meta.sourceId())
                || !header.containerId().equals(meta.containerId())
                || !header.vendor().equals(meta.vendor())) {
            return Optional.of(new MergeObservation(
                    PolicyProposalRepository.DRIFTED, null, null, null, null,
                    orderedMembers(item, PolicyProposalRepository.DRIFTED, PolicyProposalRepository.DRIFTED, null, null)));
        }
        SnapshotIndex index = SnapshotIndex.of(snapshot);
        MergeEval eval = evaluateMergeDetailed(index, proposal, item, knownBaselineKeys);
        return Optional.ofNullable(eval.s12());
    }

    /** Fail-closed {@code UNKNOWN} merge observation when an observation was recorded earlier and the latest snapshot is unavailable or incomplete. */
    public static MergeObservation unknownMergeObservation(ItemRow item) {
        return new MergeObservation("UNKNOWN", null, null, null, null,
                orderedMembers(item, "UNKNOWN", "UNKNOWN", null, null));
    }

    private static String evaluateIdentityChanged(ItemRow item) {
        if (isStickyTerminal(item)) return item.itemObservation();
        if ("KEEP_WITH_REASON".equals(item.optionKind())) return PolicyProposalRepository.KEPT_INVALIDATED;
        return PolicyProposalRepository.DRIFTED;
    }

    private static boolean isStickyTerminal(ItemRow item) {
        String obs = item.itemObservation();
        return switch (item.optionKind()) {
            case "DELETE_RULE" -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs);
            case "DISABLE_RULE" -> PolicyProposalRepository.DISABLE_OBSERVED.equals(obs);
            case "REORDER_RULE" -> PolicyProposalRepository.REORDER_OBSERVED.equals(obs);
            case "MERGE_RULES", "NARROW_RULE" -> PolicyProposalRepository.MERGE_OBSERVED.equals(obs);
            case "REMOVE_MEMBER" -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs);
            case "KEEP_WITH_REASON" -> PolicyProposalRepository.KEPT_INVALIDATED.equals(obs);
            default -> false;
        };
    }

    private static void recordModifiedKeys(ItemRow item, String obs, Set<String> modifiedKeys) {
        if (PolicyProposalRepository.DISABLE_OBSERVED.equals(obs)
                || PolicyProposalRepository.REORDER_OBSERVED.equals(obs)
                || PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs)) {
            modifiedKeys.add(item.ruleKey());
            if ("MERGE_RULES".equals(item.optionKind()) && item.targetRuleKey() != null) {
                modifiedKeys.add(item.targetRuleKey());
            }
        } else if (PolicyProposalRepository.MERGE_OBSERVED.equals(obs)) {
            modifiedKeys.add(item.ruleKey());
            if (item.targetRuleKey() != null) modifiedKeys.add(item.targetRuleKey());
        }
    }

    private static String evaluateNonReorder(SnapshotIndex index, Proposal proposal, ItemRow item, Set<String> knownBaselineKeys) {
        if (isStickyTerminal(item)) return item.itemObservation();
        return switch (item.optionKind()) {
            case "DELETE_RULE" -> evaluateDelete(index, item);
            case "DISABLE_RULE" -> evaluateDisable(index, item);
            case "REMOVE_MEMBER" -> evaluateRemoveMember(index, item);
            case "MERGE_RULES" -> evaluateMergeDetailed(index, proposal, item, knownBaselineKeys).itemObservation();
            case "KEEP_WITH_REASON" -> evaluateKeep(index, item);
            default -> PolicyProposalRepository.DRIFTED;
        };
    }

    private static String evaluateDelete(SnapshotIndex index, ItemRow item) {
        LocatedRule located = index.byKey.get(item.ruleKey());
        if (located == null) {
            return PolicyProposalRepository.REMOVAL_OBSERVED;
        }
        if (located.ambiguous) {
            return PolicyProposalRepository.DRIFTED;
        }
        if (versionMatches(located.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
            return PolicyProposalRepository.ITEM_PENDING;
        }
        // Design §2.6.2 & Recertification Q10: an enabled rule that was disabled instead of deleted is marked
        // DISABLE_OBSERVED while keeping deletion pending (header OBSERVED_PARTIAL), provided nothing else on the rule drifted.
        boolean wasDisabledFinding = "I8".equals(item.insightType()) || "disabled".equals(item.findingQueue());
        if (!wasDisabledFinding && Boolean.FALSE.equals(located.rule.enabled())) {
            RuleVersion asEnabled = RuleVersion.compute(index.snapshot, located.section, withEnabled(located.rule, Boolean.TRUE));
            if (versionMatches(asEnabled, item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
            RuleVersion asNullEnabled = RuleVersion.compute(index.snapshot, located.section, withEnabled(located.rule, null));
            if (versionMatches(asNullEnabled, item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
        }
        return PolicyProposalRepository.DRIFTED;
    }

    private static String evaluateDisable(SnapshotIndex index, ItemRow item) {
        LocatedRule located = index.byKey.get(item.ruleKey());
        if (located == null || located.ambiguous) {
            return PolicyProposalRepository.DRIFTED;
        }
        if (Boolean.FALSE.equals(located.rule.enabled())) {
            return PolicyProposalRepository.DISABLE_OBSERVED;
        }
        if (versionMatches(located.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
            return PolicyProposalRepository.ITEM_PENDING;
        }
        return PolicyProposalRepository.DRIFTED;
    }

    private static final List<String> MEMBER_CELLS = List.of("S", "D", "V");

    /**
     * The pins of a member removal: per touched cell the digest of the cell as approved ({@code MO_}) and as it must be
     * afterwards ({@code MK_}), and the digest of everything else of the rule ({@code MH_}). Digests only, never an id.
     */
    static List<String> memberPinTokens(PolicySnapshot snapshot, Section section, Rule rule, Map<String, List<String>> removed) {
        List<String> pins = new ArrayList<>();
        Set<String> touched = new LinkedHashSet<>();
        for (String cell : MEMBER_CELLS) {
            List<String> gone = removed.get(cell);
            if (gone == null || gone.isEmpty()) continue;
            touched.add(cell);
            List<String> refs = memberCell(rule, cell).refs();
            pins.add("MO_" + cell + "_" + refsDigest(refs));
            pins.add("MK_" + cell + "_" + refsDigest(refs.stream().filter(ref -> !gone.contains(ref)).toList()));
        }
        pins.add("MH_" + restDigest(snapshot, section, rule, touched));
        return pins;
    }

    private static Cell memberCell(Rule rule, String cell) {
        return "S".equals(cell) ? rule.source() : "D".equals(cell) ? rule.destination() : rule.service();
    }

    private static String refsDigest(List<String> refs) {
        StringBuilder text = new StringBuilder();
        for (String ref : new TreeSet<>(refs)) text.append(ref.length()).append('#').append(ref);
        return sha256Hex(text.toString()).substring(0, PIN_HEX_LEN);
    }

    /** The rule version with the touched cells cleared: what a member removal must leave unchanged. */
    private static String restDigest(PolicySnapshot snapshot, Section section, Rule rule, Set<String> touched) {
        Cell empty = new Cell(List.of(), false);
        Rule rest = new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), rule.enabled(),
                touched.contains("S") ? empty : rule.source(), touched.contains("D") ? empty : rule.destination(),
                touched.contains("V") ? empty : rule.service(), rule.application(), rule.action(), rule.log(), rule.comment(),
                rule.extras(), rule.hitCounts());
        return RuleVersion.compute(snapshot, section, rest).ruleHash().substring(0, PIN_HEX_LEN);
    }

    /**
     * Observed only when every touched cell is exactly the approved cell without the removed members and nothing else of
     * the rule moved. An emptied cell, an added member or another change is drift: what an empty cell means is unknown.
     */
    private static String evaluateRemoveMember(SnapshotIndex index, ItemRow item) {
        LocatedRule located = index.byKey.get(item.ruleKey());
        if (located == null || located.ambiguous) return PolicyProposalRepository.DRIFTED;
        Map<String, String> pins = new HashMap<>();
        for (String code : item.evidenceCodes()) {
            if (code.startsWith("MO_") || code.startsWith("MK_")) pins.put(code.substring(0, 4), code.substring(5));
            else if (code.startsWith("MH_")) pins.put("MH", code.substring(3));
        }
        if (!pins.containsKey("MH")) return item.itemObservation();
        Set<String> touched = new LinkedHashSet<>();
        boolean allRemoved = true;
        for (String cell : MEMBER_CELLS) {
            String kept = pins.get("MK_" + cell);
            if (kept == null) continue;
            touched.add(cell);
            Cell current = memberCell(located.rule, cell);
            String digest = refsDigest(current.refs());
            if (current.negated() || current.refs().isEmpty()) return PolicyProposalRepository.DRIFTED;
            if (digest.equals(kept)) continue;
            if (!digest.equals(pins.get("MO_" + cell))) return PolicyProposalRepository.DRIFTED;
            allRemoved = false;
        }
        if (touched.isEmpty() || !restDigest(index.snapshot, located.section, located.rule, touched).equals(pins.get("MH"))) {
            return PolicyProposalRepository.DRIFTED;
        }
        return allRemoved ? PolicyProposalRepository.REMOVAL_OBSERVED : PolicyProposalRepository.ITEM_PENDING;
    }

    private static String evaluateKeep(SnapshotIndex index, ItemRow item) {
        LocatedRule located = index.byKey.get(item.ruleKey());
        if (located == null || located.ambiguous) {
            return PolicyProposalRepository.KEPT_INVALIDATED;
        }
        if (versionMatches(located.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
            return PolicyProposalRepository.KEPT_VALID;
        }
        return PolicyProposalRepository.KEPT_INVALIDATED;
    }

    private static String evaluateReorder(SnapshotIndex index, HeaderRow header, ItemRow item, Set<String> observedModifiedKeys) {
        if (isStickyTerminal(item)) return item.itemObservation();
        LocatedRule subject = index.byKey.get(item.ruleKey());
        LocatedRule target = item.targetRuleKey() == null ? null : index.byKey.get(item.targetRuleKey());
        if (subject == null || subject.ambiguous || target == null || target.ambiguous) {
            return PolicyProposalRepository.DRIFTED;
        }

        ScopePosition subjectPos = index.positions.get(item.ruleKey());
        ScopePosition targetPos = index.positions.get(item.targetRuleKey());
        boolean sameLayer = subjectPos != null && targetPos != null && subjectPos.scopeId == targetPos.scopeId;
        boolean subjectAboveTarget = sameLayer && subjectPos.index < targetPos.index;

        boolean subjectExactPin = versionMatches(subject.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown());
        boolean targetExactPin = target.version().ruleHash().equals(item.targetRuleHashHex());
        boolean targetPinHolds = targetExactPin || observedModifiedKeys.contains(item.targetRuleKey());

        if (!subjectAboveTarget && subjectExactPin && targetPinHolds) {
            return PolicyProposalRepository.ITEM_PENDING;
        }
        if (!subjectAboveTarget) {
            return PolicyProposalRepository.DRIFTED;
        }

        String vendor = index.snapshot.metadata().vendor();
        boolean sameSec = sameSection(vendor, subject.section, target.section);
        if (!sameSec && !(header.acrossSections() && "CP".equals(vendor))) {
            return PolicyProposalRepository.DRIFTED;
        }

        boolean subjectPinHolds = subjectExactPin
                || (header.acrossSections() && "CP".equals(vendor) && subjectMatchesAcrossSectionMove(index, subject, item));
        return subjectPinHolds && targetPinHolds
                ? PolicyProposalRepository.REORDER_OBSERVED
                : PolicyProposalRepository.DRIFTED;
    }

    private static boolean subjectMatchesAcrossSectionMove(SnapshotIndex index, LocatedRule subject, ItemRow item) {
        RuleVersion current = subject.version();
        if (!objectsMatch(current, item.objectsHashHex(), item.objectsHashUnknown())) {
            return false;
        }
        ScopePosition subjectPos = index.positions.get(item.ruleKey());
        if (subjectPos == null) return false;
        for (Section candidate : index.sectionsByScope.getOrDefault(subjectPos.scopeId, List.of())) {
            if (RuleVersion.compute(index.snapshot, candidate, subject.rule).ruleHash().equals(item.ruleHashHex())) {
                return true;
            }
        }
        for (Section candidate : index.snapshot.sections()) {
            if (Objects.equals(candidate.source(), subject.section.source())
                    && Objects.equals(candidate.parentRuleId(), subject.section.parentRuleId())
                    && RuleVersion.compute(index.snapshot, candidate, subject.rule).ruleHash().equals(item.ruleHashHex())) {
                return true;
            }
        }
        return false;
    }

    private record MergeEval(String itemObservation, boolean partialProgress, MergeObservation s12) {
    }

    private record NewRuleCandidate(Section section, int indexInSection, Rule rule, String key, boolean ambiguous,
            boolean inTargetSection, boolean directlyAboveTop, boolean cellsMatch, boolean settingsMatch) {
        boolean contentMatches() {
            return cellsMatch && settingsMatch;
        }
    }

    private static MergeEval evaluateMergeDetailed(SnapshotIndex index, Proposal proposal, ItemRow item,
            Set<String> knownBaselineKeys) {
        LocatedRule self = index.byKey.get(item.ruleKey());
        LocatedRule target = item.targetRuleKey() == null ? null : index.byKey.get(item.targetRuleKey());
        if (item.targetRuleKey() == null) {
            return new MergeEval(PolicyProposalRepository.DRIFTED, false,
                    new MergeObservation(PolicyProposalRepository.DRIFTED, null, null, null, null, List.of()));
        }
        if ((self != null && self.ambiguous) || (target != null && target.ambiguous)) {
            String selfObs = self == null ? PolicyProposalRepository.REMOVAL_OBSERVED
                    : self.ambiguous ? PolicyProposalRepository.DRIFTED : evaluateSelfMember(index, self, item);
            String targetObs = target == null ? PolicyProposalRepository.REMOVAL_OBSERVED
                    : target.ambiguous ? PolicyProposalRepository.DRIFTED : evaluateTargetMember(index, target, item);
            return new MergeEval(PolicyProposalRepository.DRIFTED, false,
                    new MergeObservation(PolicyProposalRepository.DRIFTED, null, null, null, null,
                            orderedMembers(item, selfObs, targetObs, self, target)));
        }

        String survOrientation = findTokenValue(item.evidenceCodes(), MERGE_SURV_PREFIX);
        boolean selfIsTop = resolveSelfIsTop(index, item, survOrientation);
        LocatedRule topLoc = selfIsTop ? self : target;
        LocatedRule secondLoc = selfIsTop ? target : self;

        String selfObs = evaluateSelfMember(index, self, item);
        String targetObs = evaluateTargetMember(index, target, item);
        String topObs = selfIsTop ? selfObs : targetObs;
        String secondObs = selfIsTop ? targetObs : selfObs;
        List<MemberObservation> members = orderedMembers(item, selfObs, targetObs, self, target);

        String vendor = index.snapshot.metadata().vendor();
        int dim = item.differingCell() == null ? -1 : PolicyMerge.CELLS.indexOf(item.differingCell());
        String mergeSecPin = findTokenValue(item.evidenceCodes(), MERGE_SEC_PREFIX);
        String mergeCellsPin = findTokenValue(item.evidenceCodes(), MERGE_CELLS_PREFIX);
        String mergeSetPin = findTokenValue(item.evidenceCodes(), MERGE_SET_PREFIX);
        String mergePosPin = findTokenValue(item.evidenceCodes(), MERGE_POS_PREFIX);

        // Preserve legacy 6.3 single-survivor union observation when one rule keeps its identity with widened cell and the other disappears.
        if ((self == null) != (target == null)) {
            String legacy = evaluateLegacySurvivorMerge(index, item, self, target);
            if (PolicyProposalRepository.MERGE_OBSERVED.equals(legacy)) {
                boolean hasS12NewRule = mergeCellsPin != null && mergeSetPin != null
                        && hasAnyNewRuleMatchingContent(index, proposal, item, knownBaselineKeys, mergeCellsPin, mergeSetPin);
                if (!hasS12NewRule) {
                    return new MergeEval(PolicyProposalRepository.MERGE_OBSERVED, false, null);
                }
            }
        }

        // Member order or section drift when both members remain in the snapshot.
        if (topLoc != null && secondLoc != null) {
            ScopePosition topPos = index.positions.get(selfIsTop ? item.ruleKey() : item.targetRuleKey());
            ScopePosition secondPos = index.positions.get(selfIsTop ? item.targetRuleKey() : item.ruleKey());
            boolean validMemberPlacement = sameSection(vendor, topLoc.section, secondLoc.section)
                    && topPos != null && secondPos != null
                    && topPos.scopeId == secondPos.scopeId
                    && topPos.index < secondPos.index
                    && sectionMatchesPin(vendor, topLoc.section, topLoc.rule, mergeSecPin);
            if (!validMemberPlacement) {
                return new MergeEval(PolicyProposalRepository.DRIFTED, false,
                        new MergeObservation(PolicyProposalRepository.DRIFTED, null, null, null, POSITION_DIFFERS, members));
            }
        }

        // Fallback derivation for synthetic ItemRow instances built in tests without mergePinTokens when both members are still present.
        Rule derivedExpected = null;
        if (dim >= 0 && topLoc != null && secondLoc != null
                && !PolicyProposalRepository.DRIFTED.equals(topObs)
                && !PolicyProposalRepository.DRIFTED.equals(secondObs)
                && !cellOf(topLoc.rule, dim).negated()
                && !cellOf(secondLoc.rule, dim).negated()) {
            derivedExpected = PolicyMerge.mergedRule(
                    vendor,
                    withEnabled(topLoc.rule, Boolean.TRUE),
                    withEnabled(secondLoc.rule, Boolean.TRUE),
                    dim);
            if (mergeCellsPin == null) {
                mergeCellsPin = s12CellsAndObjectsHash48(index.snapshot, derivedExpected);
            }
            if (mergeSetPin == null) {
                mergeSetPin = s12ActionAndSettingsHash48(vendor, derivedExpected);
            }
            if (mergeSecPin == null) {
                mergeSecPin = s12SectionHash48(vendor, topLoc.section, topLoc.rule);
            }
        }

        // Fail closed when planned S12 cells or settings cannot be established.
        if (dim < 0 || mergeCellsPin == null || mergeSetPin == null) {
            if (PolicyProposalRepository.ITEM_PENDING.equals(topObs) && PolicyProposalRepository.ITEM_PENDING.equals(secondObs)) {
                return new MergeEval(PolicyProposalRepository.ITEM_PENDING, false,
                        new MergeObservation(NOT_OBSERVED_YET, null, null, null, null, members));
            }
            return new MergeEval(PolicyProposalRepository.DRIFTED, false,
                    new MergeObservation(PolicyProposalRepository.DRIFTED, null, null, null, null, members));
        }

        Section targetSection = resolveTargetSection(index, vendor, topLoc, secondLoc, mergeSecPin);
        List<NewRuleCandidate> candidates = collectNewRuleCandidates(
                index, proposal, item, knownBaselineKeys, vendor, targetSection, topLoc, secondLoc,
                mergeSecPin, mergeCellsPin, mergeSetPin, mergePosPin);

        List<NewRuleCandidate> exactAtTop = new ArrayList<>();
        List<NewRuleCandidate> allContentMatches = new ArrayList<>();
        List<NewRuleCandidate> atTopNonMatches = new ArrayList<>();
        for (NewRuleCandidate c : candidates) {
            if (c.contentMatches()) {
                allContentMatches.add(c);
                if (c.directlyAboveTop()) {
                    exactAtTop.add(c);
                }
            } else if (c.directlyAboveTop()) {
                atTopNonMatches.add(c);
            }
        }

        String newRuleObs;
        String createdKey = null;
        String createdId = null;
        Integer createdNum = null;
        String driftReason = null;

        if (exactAtTop.size() == 1 && allContentMatches.size() == 1 && !exactAtTop.get(0).ambiguous()) {
            NewRuleCandidate matched = exactAtTop.get(0);
            newRuleObs = CREATED_OBSERVED;
            createdKey = matched.key();
            createdId = matched.rule().id();
            createdNum = matched.rule().number();
        } else if (allContentMatches.size() > 1 || (exactAtTop.size() == 1 && exactAtTop.get(0).ambiguous())) {
            newRuleObs = AMBIGUOUS;
        } else if (!allContentMatches.isEmpty()) {
            // Content matches planned rule, placed at a different position or section.
            newRuleObs = PolicyProposalRepository.DRIFTED;
            driftReason = POSITION_DIFFERS;
        } else {
            boolean membersStarted = !PolicyProposalRepository.ITEM_PENDING.equals(topObs)
                    || !PolicyProposalRepository.ITEM_PENDING.equals(secondObs);
            String aboveReason = classifyAtTopMismatch(atTopNonMatches, derivedExpected, membersStarted);
            if (aboveReason != null) {
                newRuleObs = PolicyProposalRepository.DRIFTED;
                driftReason = aboveReason;
            } else {
                String sectionSettingDrift = membersStarted ? classifySectionSettingMismatch(candidates) : null;
                if (sectionSettingDrift != null) {
                    newRuleObs = PolicyProposalRepository.DRIFTED;
                    driftReason = sectionSettingDrift;
                } else {
                    newRuleObs = NOT_OBSERVED_YET;
                }
            }
        }

        MergeObservation s12 = new MergeObservation(newRuleObs, createdKey, createdId, createdNum, driftReason, members);
        boolean anyMemberDrifted = PolicyProposalRepository.DRIFTED.equals(topObs)
                || PolicyProposalRepository.DRIFTED.equals(secondObs);
        if (anyMemberDrifted || PolicyProposalRepository.DRIFTED.equals(newRuleObs) || AMBIGUOUS.equals(newRuleObs)) {
            return new MergeEval(PolicyProposalRepository.DRIFTED, false, s12);
        }

        boolean topDone = PolicyProposalRepository.DISABLE_OBSERVED.equals(topObs)
                || PolicyProposalRepository.REMOVAL_OBSERVED.equals(topObs);
        boolean secondDone = PolicyProposalRepository.DISABLE_OBSERVED.equals(secondObs)
                || PolicyProposalRepository.REMOVAL_OBSERVED.equals(secondObs);

        if (CREATED_OBSERVED.equals(newRuleObs)) {
            if (topDone && secondDone) {
                return new MergeEval(PolicyProposalRepository.MERGE_OBSERVED, false, s12);
            }
            boolean anyMemberDisabled = PolicyProposalRepository.DISABLE_OBSERVED.equals(topObs)
                    || PolicyProposalRepository.DISABLE_OBSERVED.equals(secondObs);
            return new MergeEval(
                    anyMemberDisabled ? PolicyProposalRepository.DISABLE_OBSERVED : PolicyProposalRepository.ITEM_PENDING,
                    true,
                    s12);
        }

        // newRuleObs == NOT_OBSERVED_YET and no member drifted:
        boolean anyMemberRemoved = PolicyProposalRepository.REMOVAL_OBSERVED.equals(topObs)
                || PolicyProposalRepository.REMOVAL_OBSERVED.equals(secondObs);
        if (anyMemberRemoved) {
            // Deleting a member without either creating the merged rule or widening the surviving rule is DRIFTED.
            return new MergeEval(PolicyProposalRepository.DRIFTED, false, s12);
        }
        boolean anyMemberDisabled = PolicyProposalRepository.DISABLE_OBSERVED.equals(topObs)
                || PolicyProposalRepository.DISABLE_OBSERVED.equals(secondObs);
        if (anyMemberDisabled) {
            return new MergeEval(PolicyProposalRepository.DISABLE_OBSERVED, true, s12);
        }
        return new MergeEval(PolicyProposalRepository.ITEM_PENDING, false, s12);
    }

    private static String evaluateSelfMember(SnapshotIndex index, LocatedRule self, ItemRow item) {
        if (self == null) return PolicyProposalRepository.REMOVAL_OBSERVED;
        if (self.ambiguous) return PolicyProposalRepository.DRIFTED;
        if (Boolean.FALSE.equals(self.rule.enabled())) {
            if (versionMatches(self.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
                return PolicyProposalRepository.ITEM_PENDING;
            }
            RuleVersion asEnabled = RuleVersion.compute(index.snapshot, self.section, withEnabled(self.rule, Boolean.TRUE));
            if (versionMatches(asEnabled, item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
            RuleVersion asNullEnabled = RuleVersion.compute(index.snapshot, self.section, withEnabled(self.rule, null));
            if (versionMatches(asNullEnabled, item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
            return PolicyProposalRepository.DRIFTED;
        }
        if (versionMatches(self.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown())) {
            return PolicyProposalRepository.ITEM_PENDING;
        }
        return PolicyProposalRepository.DRIFTED;
    }

    private static String evaluateTargetMember(SnapshotIndex index, LocatedRule target, ItemRow item) {
        if (target == null) return PolicyProposalRepository.REMOVAL_OBSERVED;
        if (target.ambiguous) return PolicyProposalRepository.DRIFTED;
        String targetObjPin = findTokenValue(item.evidenceCodes(), MERGE_TOBJ_PREFIX);
        if (Boolean.FALSE.equals(target.rule.enabled())) {
            if (targetVersionMatches(target.version(), item.targetRuleHashHex(), targetObjPin)) {
                return PolicyProposalRepository.ITEM_PENDING;
            }
            RuleVersion asEnabled = RuleVersion.compute(index.snapshot, target.section, withEnabled(target.rule, Boolean.TRUE));
            if (targetVersionMatches(asEnabled, item.targetRuleHashHex(), targetObjPin)) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
            RuleVersion asNullEnabled = RuleVersion.compute(index.snapshot, target.section, withEnabled(target.rule, null));
            if (targetVersionMatches(asNullEnabled, item.targetRuleHashHex(), targetObjPin)) {
                return PolicyProposalRepository.DISABLE_OBSERVED;
            }
            return PolicyProposalRepository.DRIFTED;
        }
        if (targetVersionMatches(target.version(), item.targetRuleHashHex(), targetObjPin)) {
            return PolicyProposalRepository.ITEM_PENDING;
        }
        return PolicyProposalRepository.DRIFTED;
    }

    private static boolean targetVersionMatches(RuleVersion version, String pinnedRuleHash, String targetObjPin) {
        if (!version.ruleHash().equals(pinnedRuleHash)) return false;
        if (targetObjPin == null) return true;
        if (RuleVersion.UNKNOWN.equals(targetObjPin)) return version.objectsHashUnknown();
        return !version.objectsHashUnknown() && version.objectsHash().startsWith(targetObjPin);
    }

    private static boolean resolveSelfIsTop(SnapshotIndex index, ItemRow item, String survOrientation) {
        if ("TARGET".equals(survOrientation)) return false;
        if ("SELF".equals(survOrientation)) return true;
        if (index != null && item.targetRuleKey() != null) {
            ScopePosition selfPos = index.positions.get(item.ruleKey());
            ScopePosition targetPos = index.positions.get(item.targetRuleKey());
            if (selfPos != null && targetPos != null && selfPos.scopeId == targetPos.scopeId) {
                return selfPos.index < targetPos.index;
            }
        }
        return true;
    }

    private static List<MemberObservation> orderedMembers(ItemRow item, String selfObs, String targetObs,
            LocatedRule selfLoc, LocatedRule targetLoc) {
        if (item.targetRuleKey() == null) return List.of();
        String survOrientation = findTokenValue(item.evidenceCodes(), MERGE_SURV_PREFIX);
        boolean selfIsTop = !"TARGET".equals(survOrientation);
        MemberObservation selfMember = new MemberObservation(
                item.ruleKey(),
                selfLoc != null ? selfLoc.rule.id() : item.ruleId(),
                selfLoc != null ? selfLoc.rule.number() : item.storedRuleNumber(),
                selfObs);
        MemberObservation targetMember = new MemberObservation(
                item.targetRuleKey(),
                targetLoc != null ? targetLoc.rule.id() : null,
                targetLoc != null ? targetLoc.rule.number() : 0,
                targetObs);
        return selfIsTop ? List.of(selfMember, targetMember) : List.of(targetMember, selfMember);
    }

    private static String evaluateLegacySurvivorMerge(SnapshotIndex index, ItemRow item, LocatedRule self, LocatedRule target) {
        String survOrientation = findTokenValue(item.evidenceCodes(), MERGE_SURV_PREFIX);
        String mergeSha = findTokenValue(item.evidenceCodes(), MERGE_SHA_PREFIX);
        String mergeRest = findTokenValue(item.evidenceCodes(), MERGE_REST_PREFIX);
        String mergeDim = findTokenValue(item.evidenceCodes(), MERGE_DIM_PREFIX);

        LocatedRule surviving;
        String survivingOriginalHash;
        if ("SELF".equals(survOrientation)) {
            if (self == null || target != null) return PolicyProposalRepository.DRIFTED;
            surviving = self;
            survivingOriginalHash = item.ruleHashHex();
        } else if ("TARGET".equals(survOrientation)) {
            if (target == null || self != null) return PolicyProposalRepository.DRIFTED;
            surviving = target;
            survivingOriginalHash = item.targetRuleHashHex();
        } else {
            surviving = self != null ? self : target;
            survivingOriginalHash = self != null ? item.ruleHashHex() : item.targetRuleHashHex();
        }

        if (Boolean.FALSE.equals(surviving.rule.enabled())) {
            return PolicyProposalRepository.DRIFTED;
        }

        int dim = item.differingCell() == null ? -1 : PolicyMerge.CELLS.indexOf(item.differingCell());
        boolean hasServerPins = mergeRest != null || mergeDim != null || mergeSha != null;
        if (!hasServerPins) {
            // Fallback for synthetic ItemRow rows built directly without PolicyProposalService.create:
            // deleting one rule while leaving the surviving rule's cell unchanged is DRIFTED, never MERGE_OBSERVED.
            return !surviving.version().ruleHash().equals(survivingOriginalHash)
                    ? PolicyProposalRepository.MERGE_OBSERVED
                    : PolicyProposalRepository.DRIFTED;
        }

        if (mergeRest != null && dim >= 0) {
            String currentRest = restHash48(index.snapshot, surviving.section, surviving.rule, dim);
            if (!mergeRest.equals(currentRest)) {
                return PolicyProposalRepository.DRIFTED;
            }
        }
        if (mergeDim != null && dim >= 0) {
            String currentDim = singleRuleDimHash48(index.snapshot, surviving.section, surviving.rule, dim);
            if (mergeDim.equals(currentDim)) {
                return PolicyProposalRepository.MERGE_OBSERVED;
            }
            return PolicyProposalRepository.DRIFTED;
        }
        if (mergeSha != null) {
            RuleVersion v = surviving.version();
            if (!v.objectsHashUnknown()) {
                String combined = sha256Hex(v.ruleHash() + "\n" + v.objectsHash());
                if (combined.startsWith(mergeSha)) {
                    return PolicyProposalRepository.MERGE_OBSERVED;
                }
            }
        }
        return PolicyProposalRepository.DRIFTED;
    }

    private static boolean hasAnyNewRuleMatchingContent(SnapshotIndex index, Proposal proposal, ItemRow item,
            Set<String> knownBaselineKeys, String mergeCellsPin, String mergeSetPin) {
        String vendor = index.snapshot.metadata().vendor();
        Set<String> pinnedKeyDigests = extractPinnedKeyDigests(item.evidenceCodes());
        String posPin = findTokenValue(item.evidenceCodes(), MERGE_POS_PREFIX);
        for (Section sec : index.snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(index.snapshot.metadata(), sec)) continue;
            for (Rule r : sec.rules()) {
                String key = PolicyDisabledRuleFacts.historyRuleKey(sec, r);
                if (!isAbsentFromPinnedSnapshot(key, proposal, item, knownBaselineKeys, pinnedKeyDigests, posPin)) continue;
                if (mergeCellsPin.equals(s12CellsAndObjectsHash48(index.snapshot, r))
                        && mergeSetPin.equals(s12ActionAndSettingsHash48(vendor, r))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static Section resolveTargetSection(SnapshotIndex index, String vendor, LocatedRule topLoc,
            LocatedRule secondLoc, String mergeSecPin) {
        Metadata meta = index.snapshot.metadata();
        if (topLoc != null) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, topLoc.section)) return null;
            if (!index.positions.containsKey(PolicyDisabledRuleFacts.historyRuleKey(topLoc.section, topLoc.rule))) return null;
            return sectionMatchesPin(vendor, topLoc.section, topLoc.rule, mergeSecPin) ? topLoc.section : null;
        }
        if (secondLoc != null) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, secondLoc.section)) return null;
            if (!index.positions.containsKey(PolicyDisabledRuleFacts.historyRuleKey(secondLoc.section, secondLoc.rule))) return null;
            return sectionMatchesPin(vendor, secondLoc.section, secondLoc.rule, mergeSecPin) ? secondLoc.section : null;
        }
        if (mergeSecPin == null) return null;
        Section matched = null;
        for (Section sec : index.snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, sec)) continue;
            Rule probe = sec.rules().isEmpty() ? null : sec.rules().get(0);
            if (probe != null && mergeSecPin.equals(s12SectionHash48(vendor, sec, probe))) {
                if (matched != null && matched != sec) return null;
                matched = sec;
            }
        }
        return matched;
    }

    private static List<NewRuleCandidate> collectNewRuleCandidates(SnapshotIndex index, Proposal proposal, ItemRow item,
            Set<String> knownBaselineKeys, String vendor, Section targetSection, LocatedRule topLoc, LocatedRule secondLoc,
            String mergeSecPin, String mergeCellsPin, String mergeSetPin, String mergePosPin) {
        Set<String> pinnedKeyDigests = extractPinnedKeyDigests(item.evidenceCodes());
        List<NewRuleCandidate> out = new ArrayList<>();
        Metadata meta = index.snapshot.metadata();
        for (Section sec : index.snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, sec)) continue;
            List<Rule> rules = sec.rules();
            for (int idx = 0; idx < rules.size(); idx++) {
                Rule r = rules.get(idx);
                String key = PolicyDisabledRuleFacts.historyRuleKey(sec, r);
                if (!isAbsentFromPinnedSnapshot(key, proposal, item, knownBaselineKeys, pinnedKeyDigests, mergePosPin)) {
                    continue;
                }
                LocatedRule located = index.byKey.get(key);
                boolean ambiguous = located != null && located.ambiguous;
                boolean inTargetSec = targetSection != null
                        && sameSection(vendor, sec, targetSection)
                        && sectionMatchesPin(vendor, sec, r, mergeSecPin);
                boolean aboveTop = inTargetSec
                        && isDirectlyAboveTop(sec, idx, topLoc, secondLoc, mergePosPin);
                boolean cellsMatch = mergeCellsPin.equals(s12CellsAndObjectsHash48(index.snapshot, r));
                boolean settingsMatch = mergeSetPin.equals(s12ActionAndSettingsHash48(vendor, r));
                out.add(new NewRuleCandidate(sec, idx, r, key, ambiguous, inTargetSec, aboveTop, cellsMatch, settingsMatch));
            }
        }
        return out;
    }

    private static boolean isDirectlyAboveTop(Section sec, int candidateIdx, LocatedRule topLoc, LocatedRule secondLoc,
            String mergePosPin) {
        List<Rule> rules = sec.rules();
        if (topLoc != null) {
            if (topLoc.section != sec) return false;
            int topIdx = indexOfRule(rules, topLoc.rule);
            if (topIdx < 0 || candidateIdx >= topIdx) return false;
            for (int i = candidateIdx + 1; i < topIdx; i++) {
                if (!Boolean.FALSE.equals(rules.get(i).enabled())) return false;
            }
            return true;
        }
        String[] prevNext = parsePosPin(mergePosPin);
        if (secondLoc != null) {
            if (secondLoc.section != sec) return false;
            int secondIdx = indexOfRule(rules, secondLoc.rule);
            if (secondIdx < 0 || candidateIdx >= secondIdx) return false;
            for (int i = candidateIdx + 1; i < secondIdx; i++) {
                if (!Boolean.FALSE.equals(rules.get(i).enabled())) return false;
            }
            return prevNext == null || matchesPrevEnabled(sec, candidateIdx, prevNext[0]);
        }
        return prevNext != null
                && matchesPrevEnabled(sec, candidateIdx, prevNext[0])
                && matchesNextEnabled(sec, candidateIdx, prevNext[1]);
    }

    private static boolean matchesPrevEnabled(Section sec, int idx, String expectedPrev) {
        List<Rule> rules = sec.rules();
        for (int i = idx - 1; i >= 0; i--) {
            Rule r = rules.get(i);
            if (Boolean.FALSE.equals(r.enabled())) continue;
            if ("TOP".equals(expectedPrev)) return false;
            return expectedPrev.equals(keyDigest(PolicyDisabledRuleFacts.historyRuleKey(sec, r), POS_HEX_LEN));
        }
        return "TOP".equals(expectedPrev);
    }

    private static boolean matchesNextEnabled(Section sec, int idx, String expectedNext) {
        List<Rule> rules = sec.rules();
        for (int i = idx + 1; i < rules.size(); i++) {
            Rule r = rules.get(i);
            if (Boolean.FALSE.equals(r.enabled())) continue;
            if ("END".equals(expectedNext)) return false;
            return expectedNext.equals(keyDigest(PolicyDisabledRuleFacts.historyRuleKey(sec, r), POS_HEX_LEN));
        }
        return "END".equals(expectedNext);
    }

    private static String[] parsePosPin(String mergePosPin) {
        if (mergePosPin == null) return null;
        int sep = mergePosPin.indexOf('_');
        if (sep <= 0 || sep + 1 >= mergePosPin.length()) return null;
        return new String[] {mergePosPin.substring(0, sep), mergePosPin.substring(sep + 1)};
    }

    private static int indexOfRule(List<Rule> rules, Rule target) {
        for (int i = 0; i < rules.size(); i++) {
            if (rules.get(i) == target || Objects.equals(rules.get(i).id(), target.id())) return i;
        }
        return -1;
    }

    private static String classifyAtTopMismatch(List<NewRuleCandidate> atTopNonMatches, Rule derivedExpected,
            boolean membersStarted) {
        if (atTopNonMatches.isEmpty()) return null;
        for (NewRuleCandidate c : atTopNonMatches) {
            if (c.cellsMatch() && !c.settingsMatch()) {
                return SETTING_DIFFERS;
            }
        }
        for (NewRuleCandidate c : atTopNonMatches) {
            if (!c.cellsMatch() && (membersStarted || c.settingsMatch() || sharesThreeCells(c.rule(), derivedExpected))) {
                return CELL_DIFFERS;
            }
        }
        return null;
    }

    private static String classifySectionSettingMismatch(List<NewRuleCandidate> candidates) {
        for (NewRuleCandidate c : candidates) {
            if (c.inTargetSection() && c.cellsMatch() && !c.settingsMatch()) {
                return SETTING_DIFFERS;
            }
        }
        return null;
    }

    private static boolean sharesThreeCells(Rule candidate, Rule expected) {
        if (candidate == null || expected == null) return false;
        int equalCount = 0;
        for (int d = 0; d < 4; d++) {
            Cell a = cellOf(candidate, d);
            Cell b = cellOf(expected, d);
            if (a.negated() == b.negated() && new TreeSet<>(a.refs()).equals(new TreeSet<>(b.refs()))) {
                equalCount++;
            }
        }
        return equalCount >= 3;
    }

    private static boolean isAbsentFromPinnedSnapshot(String candidateKey, Proposal proposal, ItemRow item,
            Set<String> knownBaselineKeys, Set<String> pinnedKeyDigests, String mergePosPin) {
        if (candidateKey.equals(item.ruleKey()) || candidateKey.equals(item.targetRuleKey())) {
            return false;
        }
        for (ItemRow other : proposal.items()) {
            if (candidateKey.equals(other.ruleKey()) || candidateKey.equals(other.targetRuleKey())) {
                return false;
            }
        }
        if (knownBaselineKeys != null && !knownBaselineKeys.isEmpty() && knownBaselineKeys.contains(candidateKey)) {
            return false;
        }
        if (!pinnedKeyDigests.isEmpty() && pinnedKeyDigests.contains(keyDigest(candidateKey, KEY_HEX_LEN))) {
            return false;
        }
        String[] prevNext = parsePosPin(mergePosPin);
        if (prevNext != null) {
            String posDigest = keyDigest(candidateKey, POS_HEX_LEN);
            if (posDigest.equals(prevNext[0]) || posDigest.equals(prevNext[1])) {
                return false;
            }
        }
        return true;
    }

    private static Set<String> extractPinnedKeyDigests(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) return Set.of();
        Set<String> digests = new HashSet<>();
        for (String token : tokens) {
            if (token != null && token.startsWith(MERGE_KEYS_PREFIX)) {
                String body = token.substring(MERGE_KEYS_PREFIX.length());
                for (String part : body.split("_")) {
                    if (!part.isEmpty()) digests.add(part);
                }
            }
        }
        return digests;
    }

    private static boolean sectionMatchesPin(String vendor, Section section, Rule rule, String mergeSecPin) {
        if (mergeSecPin == null) return true;
        return mergeSecPin.equals(s12SectionHash48(vendor, section, rule));
    }

    private static String s12SectionHash48(String vendor, Section section, Rule rule) {
        if (section == null) return null;
        StringBuilder sb = new StringBuilder(128);
        sb.append(vendor).append('\n');
        if ("CP".equals(vendor)) {
            sb.append(nullSafe(section.source())).append('\n')
                    .append(nullSafe(section.name())).append('\n')
                    .append(nullSafe(section.parentRuleId())).append('\n');
            List<String> layerNames = rule == null ? List.of() : rule.extras().getOrDefault("layer-name", List.of());
            sb.append(String.join(",", layerNames));
        } else {
            sb.append(nullSafe(section.id())).append('\n')
                    .append(nullSafe(section.source())).append('\n')
                    .append(nullSafe(section.name()));
        }
        return sha256Hex(sb.toString()).substring(0, PIN_HEX_LEN);
    }

    private static String s12CellsAndObjectsHash48(PolicySnapshot snapshot, Rule rule) {
        if (snapshot == null || rule == null) return null;
        for (int d = 0; d < 4; d++) {
            if (cellOf(rule, d).negated()) return null;
        }
        String objectsJson = RuleVersion.objectsCanonicalJson(snapshot, rule);
        if (objectsJson == null) return null;
        StringBuilder sb = new StringBuilder(256 + objectsJson.length());
        for (int d = 0; d < 4; d++) {
            Cell c = cellOf(rule, d);
            sb.append(d).append(':').append(c.negated()).append(':');
            for (String ref : new TreeSet<>(c.refs())) {
                sb.append(ref.length()).append('#').append(ref).append(',');
            }
            sb.append('\n');
        }
        sb.append(objectsJson);
        return sha256Hex(sb.toString()).substring(0, PIN_HEX_LEN);
    }

    private static String s12ActionAndSettingsHash48(String vendor, Rule rule) {
        if (rule == null || !Boolean.TRUE.equals(rule.enabled())) return null;
        String action = rule.action();
        if (action == null || action.isBlank() || "UNKNOWN".equals(action) || PolicyPartialShadow.isApplyLayer(rule)) {
            return null;
        }
        PolicyEffectSignature.Signature sig = PolicyEffectSignature.of(vendor, rule);
        if (!sig.log().known()) return null;
        if ("PAN".equals(vendor) && !sig.profiles().known()) return null;

        StringBuilder sb = new StringBuilder(256);
        sb.append("vendor=").append(vendor).append('\n');
        sb.append("enabled=true\n");
        sb.append("action=").append(action).append('\n');
        sb.append("inline=").append(String.join(",", sig.inlineLayer())).append('\n');
        sb.append("log=").append(String.join("|", sig.log().values())).append('\n');
        sb.append("profiles=").append(sig.profiles().known() ? String.join("|", sig.profiles().values()) : "UNCOLLECTED").append('\n');

        Map<String, List<String>> settings = new TreeMap<>();
        rule.extras().forEach((key, values) -> {
            if (!PolicyMergeShape.METADATA_EXTRAS.contains(key) && !"layer-name".equals(key)) {
                List<String> copy = new ArrayList<>(values);
                Collections.sort(copy);
                settings.put(key, copy);
            }
        });
        settings.forEach((key, values) -> {
            sb.append("extra:").append(key).append('=');
            for (String val : values) {
                sb.append(val.length()).append('#').append(val).append(',');
            }
            sb.append('\n');
        });
        return sha256Hex(sb.toString()).substring(0, PIN_HEX_LEN);
    }

    private static String s12PositionToken(Section section, Rule top, Rule second) {
        List<Rule> rules = section.rules();
        int topIdx = indexOfRule(rules, top);
        int secondIdx = indexOfRule(rules, second);
        if (topIdx < 0 || secondIdx < 0) return null;
        String prev = "TOP";
        for (int i = topIdx - 1; i >= 0; i--) {
            Rule r = rules.get(i);
            if (!Boolean.FALSE.equals(r.enabled())) {
                prev = keyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, r), POS_HEX_LEN);
                break;
            }
        }
        String next = "END";
        for (int i = secondIdx + 1; i < rules.size(); i++) {
            Rule r = rules.get(i);
            if (!Boolean.FALSE.equals(r.enabled())) {
                next = keyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, r), POS_HEX_LEN);
                break;
            }
        }
        return prev + "_" + next;
    }

    private static List<String> s12BaselineKeyTokens(PolicySnapshot snapshot, Section topSection, Rule top, Rule second) {
        String topKey = PolicyDisabledRuleFacts.historyRuleKey(topSection, top);
        String secondKey = PolicyDisabledRuleFacts.historyRuleKey(topSection, second);
        LinkedHashSet<String> digests = new LinkedHashSet<>();
        int maxKeys = KEYS_PER_TOKEN * MAX_KEY_TOKENS;

        List<Rule> secRules = topSection.rules();
        int topIdx = Math.max(0, indexOfRule(secRules, top));
        for (int radius = 1; radius < secRules.size() && digests.size() < maxKeys; radius++) {
            int before = topIdx - radius;
            if (before >= 0) {
                String k = PolicyDisabledRuleFacts.historyRuleKey(topSection, secRules.get(before));
                if (!k.equals(topKey) && !k.equals(secondKey)) digests.add(keyDigest(k, KEY_HEX_LEN));
            }
            if (digests.size() >= maxKeys) break;
            int after = topIdx + radius;
            if (after < secRules.size()) {
                String k = PolicyDisabledRuleFacts.historyRuleKey(topSection, secRules.get(after));
                if (!k.equals(topKey) && !k.equals(secondKey)) digests.add(keyDigest(k, KEY_HEX_LEN));
            }
        }
        for (Section otherSec : snapshot.sections()) {
            if (digests.size() >= maxKeys) break;
            if (otherSec == topSection || PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), otherSec)) continue;
            for (Rule r : otherSec.rules()) {
                if (digests.size() >= maxKeys) break;
                String k = PolicyDisabledRuleFacts.historyRuleKey(otherSec, r);
                if (!k.equals(topKey) && !k.equals(secondKey)) digests.add(keyDigest(k, KEY_HEX_LEN));
            }
        }
        if (digests.isEmpty()) return List.of();
        List<String> list = new ArrayList<>(digests);
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < list.size() && tokens.size() < MAX_KEY_TOKENS; i += KEYS_PER_TOKEN) {
            List<String> slice = list.subList(i, Math.min(i + KEYS_PER_TOKEN, list.size()));
            tokens.add(MERGE_KEYS_PREFIX + String.join("_", slice));
        }
        return tokens;
    }

    private static String keyDigest(String key, int hexLen) {
        return sha256Hex(key).substring(0, hexLen);
    }

    private static String nullSafe(String s) {
        return s == null ? "" : s;
    }

    private static Instant observedTimestamp(ItemRow item, String nextObs, boolean partialProgress, Instant snapAt) {
        if (PolicyProposalRepository.ITEM_PENDING.equals(nextObs) && !partialProgress) {
            return null;
        }
        if (nextObs.equals(item.itemObservation()) && item.observedAt() != null) {
            return item.observedAt();
        }
        return snapAt;
    }

    private static String aggregateHeaderState(List<ItemRow> items, String[] nextObs, boolean[] partialProgress) {
        for (String obs : nextObs) {
            if (PolicyProposalRepository.DRIFTED.equals(obs) || PolicyProposalRepository.KEPT_INVALIDATED.equals(obs)) {
                return PolicyProposalRepository.STALE_SNAPSHOT;
            }
        }
        int changeItems = 0;
        int fulfilledChanges = 0;
        int partialChanges = 0;
        int keptItems = 0;
        int keptValid = 0;
        for (int i = 0; i < items.size(); i++) {
            String option = items.get(i).optionKind();
            String obs = nextObs[i];
            if ("KEEP_WITH_REASON".equals(option)) {
                keptItems++;
                if (PolicyProposalRepository.KEPT_VALID.equals(obs)) keptValid++;
            } else {
                changeItems++;
                if (isChangeFulfilled(option, obs)) {
                    fulfilledChanges++;
                } else if (("DELETE_RULE".equals(option) && PolicyProposalRepository.DISABLE_OBSERVED.equals(obs))
                        || ("MERGE_RULES".equals(option) && (partialProgress[i]
                                || PolicyProposalRepository.DISABLE_OBSERVED.equals(obs)))) {
                    partialChanges++;
                }
            }
        }
        if (changeItems == 0) {
            return keptItems > 0 && keptValid == keptItems
                    ? PolicyProposalRepository.OBSERVED_COMPLETE
                    : PolicyProposalRepository.WAITING_COLLECTION;
        }
        if (fulfilledChanges == changeItems) {
            return PolicyProposalRepository.OBSERVED_COMPLETE;
        }
        if (fulfilledChanges > 0 || partialChanges > 0) {
            return PolicyProposalRepository.OBSERVED_PARTIAL;
        }
        return PolicyProposalRepository.WAITING_COLLECTION;
    }

    private static boolean isChangeFulfilled(String option, String obs) {
        return switch (option) {
            case "DELETE_RULE" -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs);
            case "DISABLE_RULE" -> PolicyProposalRepository.DISABLE_OBSERVED.equals(obs);
            case "REORDER_RULE" -> PolicyProposalRepository.REORDER_OBSERVED.equals(obs);
            case "MERGE_RULES", "NARROW_RULE" -> PolicyProposalRepository.MERGE_OBSERVED.equals(obs);
            case "REMOVE_MEMBER" -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs);
            default -> false;
        };
    }

    private static boolean versionMatches(RuleVersion version, String pinnedRuleHash, String pinnedObjectsHash,
            boolean pinnedObjectsUnknown) {
        return version.ruleHash().equals(pinnedRuleHash)
                && objectsMatch(version, pinnedObjectsHash, pinnedObjectsUnknown);
    }

    private static boolean objectsMatch(RuleVersion version, String pinnedObjectsHash, boolean pinnedObjectsUnknown) {
        if (pinnedObjectsUnknown) {
            return version.objectsHashUnknown();
        }
        return !version.objectsHashUnknown() && version.objectsHash().equals(pinnedObjectsHash);
    }

    private static boolean sameSection(String vendor, Section a, Section b) {
        if (a == b) return true;
        if ("CP".equals(vendor)) {
            return Objects.equals(a.source(), b.source())
                    && Objects.equals(a.name(), b.name())
                    && Objects.equals(a.parentRuleId(), b.parentRuleId());
        }
        return Objects.equals(a.id(), b.id());
    }

    private static Rule withEnabled(Rule r, Boolean enabled) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), enabled, r.source(), r.destination(), r.service(),
                r.application(), r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static Rule withEmptyCell(Rule r, int dim) {
        Cell empty = new Cell(List.of(), false);
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(),
                dim == 0 ? empty : r.source(),
                dim == 1 ? empty : r.destination(),
                dim == 2 ? empty : r.service(),
                dim == 3 ? empty : r.application(),
                r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static Cell cellOf(Rule r, int dim) {
        Cell c = switch (dim) {
            case 0 -> r.source();
            case 1 -> r.destination();
            case 2 -> r.service();
            case 3 -> r.application();
            default -> null;
        };
        return c == null ? new Cell(List.of(), false) : c;
    }

    private static boolean appearsBefore(PolicySnapshot snapshot, Rule first, Rule second) {
        for (Section section : snapshot.sections()) {
            for (Rule r : section.rules()) {
                if (r == first || Objects.equals(r.id(), first.id())) return true;
                if (r == second || Objects.equals(r.id(), second.id())) return false;
            }
        }
        return true;
    }

    private static int differingDim(Rule a, Rule b, String differingCell) {
        if (differingCell != null) {
            return PolicyMerge.CELLS.indexOf(differingCell);
        }
        int found = -1;
        for (int d = 0; d < 4; d++) {
            if (!Objects.equals(cellOf(a, d), cellOf(b, d))) {
                if (found >= 0) return -1;
                found = d;
            }
        }
        return found;
    }

    private static String restHash48(PolicySnapshot snapshot, Section section, Rule rule, int differingDim) {
        Rule stripped = withEmptyCell(rule, differingDim);
        String ruleJson = RuleVersion.ruleCanonicalJson(snapshot.metadata().vendor(), section, stripped);
        String objectsJson = RuleVersion.objectsCanonicalJson(snapshot, stripped);
        if (objectsJson == null) return null;
        return sha256Hex(ruleJson + "\n" + objectsJson).substring(0, PIN_HEX_LEN);
    }

    private static String expectedUnionDimHash48(PolicySnapshot snapshot, Section sSection, Rule surviving,
            Section mSection, Rule merged, int dim) {
        if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), sSection)
                || PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), mSection)) {
            return null;
        }
        try {
            Budget budget = new Budget(PolicyMerge.TOTAL_WORK);
            Resolver resolver = Resolver.shadowing(snapshot, budget);
            Dim ds = resolveCellDim(snapshot, surviving, dim, resolver);
            Dim dm = resolveCellDim(snapshot, merged, dim, resolver);
            if (ds == null || dm == null) return null;
            Dim union = PolicyMerge.unionDim(ds, dm, budget);
            Dim canonical = PolicyMerge.unionDim(union, union, budget);
            return dimHash48(canonical);
        } catch (RuntimeException unprovable) {
            return null;
        }
    }

    private static String singleRuleDimHash48(PolicySnapshot snapshot, Section section, Rule rule, int dim) {
        if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) {
            return null;
        }
        try {
            Budget budget = new Budget(PolicyMerge.TOTAL_WORK);
            Resolver resolver = Resolver.shadowing(snapshot, budget);
            Dim d = resolveCellDim(snapshot, rule, dim, resolver);
            if (d == null) return null;
            Dim canonical = PolicyMerge.unionDim(d, d, budget);
            return dimHash48(canonical);
        } catch (RuntimeException unprovable) {
            return null;
        }
    }

    private static Dim resolveCellDim(PolicySnapshot snapshot, Rule rule, int dim, Resolver resolver) {
        String vendor = snapshot.metadata().vendor();
        PolicyNormalization.Selector selector = switch (dim) {
            case 0 -> resolver.cell(cellOf(rule, 0), "address");
            case 1 -> resolver.cell(cellOf(rule, 1), "address");
            case 2 -> resolver.cell(cellOf(rule, 2), "service");
            case 3 -> {
                Cell app = cellOf(rule, 3);
                if (PolicyNormalization.EMPTY_APPLICATION_ANY.contains(vendor) && app.refs().isEmpty() && !app.negated()) {
                    yield new PolicyNormalization.Selector(true, Map.of());
                }
                PolicyNormalization.Selector svc = resolver.cell(cellOf(rule, 2), "service");
                yield svc.applicationDefault() ? resolver.applications(app) : resolver.cell(app, "application");
            }
            default -> null;
        };
        return selector == null ? null : Dim.of(selector);
    }

    private static String dimHash48(Dim dim) {
        StringBuilder sb = new StringBuilder(128);
        sb.append(dim.complement() ? 'C' : 'P').append(':');
        for (Map.Entry<String, List<Range>> entry : dim.ranges().entrySet()) {
            sb.append(entry.getKey()).append('=');
            for (Range r : entry.getValue()) {
                sb.append('[').append(r.start()).append(',').append(r.end()).append(']');
            }
            sb.append(';');
        }
        return sha256Hex(sb.toString()).substring(0, PIN_HEX_LEN);
    }

    private static String findTokenValue(List<String> tokens, String prefix) {
        if (tokens == null) return null;
        for (String token : tokens) {
            if (token != null && token.startsWith(prefix)) {
                return token.substring(prefix.length());
            }
        }
        return null;
    }

    private static String sha256Hex(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private record ScopePosition(int scopeId, int index) {
    }

    private static final class LocatedRule {
        final PolicySnapshot snapshot;
        final Section section;
        final Rule rule;
        final boolean ambiguous;
        private RuleVersion version;

        LocatedRule(PolicySnapshot snapshot, Section section, Rule rule, boolean ambiguous) {
            this.snapshot = snapshot;
            this.section = section;
            this.rule = rule;
            this.ambiguous = ambiguous;
        }

        RuleVersion version() {
            if (version == null) version = RuleVersion.compute(snapshot, section, rule);
            return version;
        }
    }

    private static final class SnapshotIndex {
        final PolicySnapshot snapshot;
        final Map<String, LocatedRule> byKey = new HashMap<>();
        final Map<String, ScopePosition> positions = new HashMap<>();
        final Map<Integer, List<Section>> sectionsByScope = new HashMap<>();

        private SnapshotIndex(PolicySnapshot snapshot) {
            this.snapshot = snapshot;
        }

        static SnapshotIndex of(PolicySnapshot snapshot) {
            SnapshotIndex index = new SnapshotIndex(snapshot);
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
                    boolean ambiguous = ambiguousKeys.contains(key) || idCounts.getOrDefault(rule.id(), 0) > 1;
                    index.byKey.put(key, new LocatedRule(snapshot, section, rule, ambiguous));
                }
            }

            int[] nextScopeId = {1};
            record ScopeTracker(int id, List<String> rules) {
            }
            EvaluationScope<ScopeTracker> evalScope = new EvaluationScope<>(
                    snapshot.metadata(),
                    () -> new ScopeTracker(nextScopeId[0]++, new ArrayList<>()));
            for (Section section : snapshot.sections()) {
                if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
                ScopeTracker tracker = evalScope.advance(section);
                if (evalScope.unproven) continue;
                index.sectionsByScope.computeIfAbsent(tracker.id(), k -> new ArrayList<>()).add(section);
                for (Rule rule : section.rules()) {
                    String key = PolicyDisabledRuleFacts.historyRuleKey(section, rule);
                    LocatedRule located = index.byKey.get(key);
                    if (located != null && !located.ambiguous) {
                        index.positions.put(key, new ScopePosition(tracker.id(), tracker.rules().size()));
                    }
                    tracker.rules().add(key);
                }
            }
            return index;
        }
    }
}
