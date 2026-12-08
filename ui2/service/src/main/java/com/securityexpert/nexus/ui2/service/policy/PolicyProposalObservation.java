package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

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
    static final String MERGE_SURV_PREFIX = "MERGE_SURV:";
    static final String MERGE_SHA_PREFIX = "MERGE_SHA:";
    static final String MERGE_REST_PREFIX = "MERGE_REST:";
    static final String MERGE_DIM_PREFIX = "MERGE_DIM:";
    private static final String MERGE_SURV_SELF = "MERGE_SURV:SELF";
    private static final String MERGE_SURV_TARGET = "MERGE_SURV:TARGET";
    private static final int PIN_HEX_LEN = 48;

    private PolicyProposalObservation() {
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
                || token.startsWith(MERGE_DIM_PREFIX));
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

        List<String> pins = new ArrayList<>(4);
        pins.add(survivingIsSelf ? MERGE_SURV_SELF : MERGE_SURV_TARGET);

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
            String evaluated = identityChanged
                    ? evaluateIdentityChanged(item)
                    : evaluateNonReorder(index, item);
            nextObs[i] = evaluated;
            recordModifiedKeys(item, evaluated, observedModifiedKeys);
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
            Instant stamp = observedTimestamp(item, obs, snapAt);
            observedItems.add(new ObservedItem(item.itemId(), obs, stamp));
        }
        String headerState = aggregateHeaderState(items, nextObs);
        return Optional.of(new Evaluation(headerState, observedItems, snapAt));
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
            case "MERGE_RULES" -> PolicyProposalRepository.MERGE_OBSERVED.equals(obs);
            case "KEEP_WITH_REASON" -> PolicyProposalRepository.KEPT_INVALIDATED.equals(obs);
            default -> false;
        };
    }

    private static void recordModifiedKeys(ItemRow item, String obs, Set<String> modifiedKeys) {
        if (PolicyProposalRepository.DISABLE_OBSERVED.equals(obs)
                || PolicyProposalRepository.REORDER_OBSERVED.equals(obs)
                || PolicyProposalRepository.REMOVAL_OBSERVED.equals(obs)) {
            modifiedKeys.add(item.ruleKey());
        } else if (PolicyProposalRepository.MERGE_OBSERVED.equals(obs)) {
            modifiedKeys.add(item.ruleKey());
            if (item.targetRuleKey() != null) modifiedKeys.add(item.targetRuleKey());
        }
    }

    private static String evaluateNonReorder(SnapshotIndex index, ItemRow item) {
        if (isStickyTerminal(item)) return item.itemObservation();
        return switch (item.optionKind()) {
            case "DELETE_RULE" -> evaluateDelete(index, item);
            case "DISABLE_RULE" -> evaluateDisable(index, item);
            case "MERGE_RULES" -> evaluateMerge(index, item);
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

    private static String evaluateMerge(SnapshotIndex index, ItemRow item) {
        LocatedRule self = index.byKey.get(item.ruleKey());
        LocatedRule target = item.targetRuleKey() == null ? null : index.byKey.get(item.targetRuleKey());
        if (self != null && self.ambiguous || target != null && target.ambiguous) {
            return PolicyProposalRepository.DRIFTED;
        }
        if (self != null && target != null) {
            boolean selfSame = versionMatches(self.version(), item.ruleHashHex(), item.objectsHashHex(), item.objectsHashUnknown());
            boolean targetSame = target.version().ruleHash().equals(item.targetRuleHashHex());
            return selfSame && targetSame ? PolicyProposalRepository.ITEM_PENDING : PolicyProposalRepository.DRIFTED;
        }
        if (self == null && target == null) {
            return PolicyProposalRepository.DRIFTED;
        }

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

    private static Instant observedTimestamp(ItemRow item, String nextObs, Instant snapAt) {
        if (PolicyProposalRepository.ITEM_PENDING.equals(nextObs)) {
            return null;
        }
        if (nextObs.equals(item.itemObservation()) && item.observedAt() != null) {
            return item.observedAt();
        }
        return snapAt;
    }

    private static String aggregateHeaderState(List<ItemRow> items, String[] nextObs) {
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
                } else if ("DELETE_RULE".equals(option) && PolicyProposalRepository.DISABLE_OBSERVED.equals(obs)) {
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
            case "MERGE_RULES" -> PolicyProposalRepository.MERGE_OBSERVED.equals(obs);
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
