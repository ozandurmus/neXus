package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.util.*;

/**
 * Policy Insights phase P1 (POLICY_INSIGHTS_DESIGN_2026_11_24.md, FROZEN; PO decision record of the same date):
 * the Check Point insight catalogue I1, I2, I8, I9, I10, I11 and I12, read from the existing engines only. This class
 * runs no analysis of its own: it reads the {@link PolicyHygiene} verdicts and findings of a snapshot and the object
 * where-used / duplicate rows of its {@link PolicyDomainIndex}, assigns the section 3.1 evidence grade by a fixed table
 * of conditions (never a weighted score), and counts the package the way section 3.2 defines. Phase P2 step a adds I3
 * (covered by several earlier rules together) from the {@link PolicyUnionCover} result, step b adds I4 (partly shadowed
 * by earlier rules of the same action) from the {@link PolicyPartialShadow} result, step c-1 adds I7 (a proven promote of
 * an I4 rule above the broad rule it overlaps) from the {@link PolicyReorder} result, and step c-2a adds I5 (adjacent
 * rules differing in one cell only) from the {@link PolicyMerge} result; the package counts stay the shadow
 * engine's.
 *
 * <p>Everything an insight carries is a rule or object reference, a number, or a word from a closed vocabulary
 * ({@link #TYPES}, {@link #GRADES}, {@link #NEEDS}, {@link PolicyHygiene#EVIDENCE}, {@link PolicyHygiene#REASONS}), so the
 * AIView projection ({@link PolicyPrivacy}) can pass it without ever seeing a name or address. Read-only: no device is
 * contacted and nothing is stored.
 *
 * <p>Every PROVEN insight carries {@link #INSTALL_STATE_NOT_VERIFIED}: it is proven for stored management intent, not
 * for what is installed on a gateway.
 *
 * <p>Phase P2 "Check Point, then Palo Alto" (design section 9) opens the same catalogue for Palo Alto device-group
 * packages ({@link #VENDORS}). The engines answer Palo Alto unchanged (section 7: phase order, zone supersets, application
 * and targeted rules as anchors, profile group and log setting in the effect signature; I5 and I7 never leave a section,
 * so nothing moves between pre and post or between device groups). What differs is fixed here, fail closed:
 * <ul>
 * <li>A snapshot with collection failures gives no PROVEN I1/I2: the shadow is NOT_EVALUABLE ({@link #SHADOW_INCOMPLETE}).
 * The engines already evaluate no I3/I4/I5/I7 subject there.</li>
 * <li>The I5/I7 "no behaviour change" evidence names the profile group, which Palo Alto collects and the engines compare
 * ({@link #I5_MERGE_PAN}, {@link #I7_SAFE_PAN}).</li>
 * <li>I10 is the hygiene {@code unused} finding, whose Palo Alto counter is the sum over every target of the device group
 * (section 3.3 "every target answered"); a rule whose counter misses a target has no I10 and is counted, by named reason,
 * in {@link Report#notEvaluable()}.</li>
 * <li>I11 and I12 read the stored per-scope object inventory ({@link PanObjectInsights}, PAN_POLICY_OBJECT_INVENTORY_CONTRACT
 * section 4): I11 is at most INDICATED, I12 is PROVEN inside one scope. Where the package's chain inventory is not RESOLVED
 * and readable, both stay NOT_EVALUABLE for the package, with a named reason, never an empty result.</li>
 * </ul>
 */
public final class PolicyInsights {
    private PolicyInsights() {}

    static final String PROVEN = "PROVEN", SUPPORTED = "SUPPORTED", INDICATED = "INDICATED", NOT_ESTABLISHED = "NOT_ESTABLISHED", NOT_EVALUABLE = "NOT_EVALUABLE";
    /** The vendors whose packages the Insights read path answers (P1 Check Point, P2 Palo Alto); any other is {@code supported=false}. */
    public static final Set<String> VENDORS = Set.of("CP", "PAN");
    /** The closed grade vocabulary of design section 3.1, strongest first. */
    public static final List<String> GRADES = List.of(PROVEN, SUPPORTED, INDICATED, NOT_ESTABLISHED, NOT_EVALUABLE);
    /** The insight types of phases P1, P2a, P2b, P2c-1 and P2c-2a (design section 4), in display order. */
    public static final List<String> TYPES = List.of("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13", "I14");
    /**
     * Closed I9 schedule sub-kinds (Part R lane R-1, POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.2 row 1, §4.1).
     * {@link #EXPIRING_14D} is the frozen wire name of "the stored schedule ends within the configured expiring horizon" (1 to 90
     * days, default 14): the number of days is the row's {@code counter.expiringHorizonDays}, never the name. {@link #EXPIRED}
     * is only a schedule that has ended.
     */
    public static final String EXPIRED = "EXPIRED", EXPIRING_14D = "EXPIRING_14D", SCHEDULE_UNKNOWN = "SCHEDULE_UNKNOWN";
    /** The I9 sub-kinds in display order; {@code EXPIRING_14D} follows the configured horizon (see {@link #EXPIRING_14D}). */
    public static final List<String> I9_SUB_KINDS = List.of(EXPIRED, EXPIRING_14D, SCHEDULE_UNKNOWN);
    /**
     * Cleanup step 1 (design 9.1, PO 2026-12-18 Q23): the two read-only timed-rule sub-filters that are not findings. They are listed
     * in {@code Report.timedInventory}, never stored, never counted in the I9 totals: {@link #BOUNDED} (every schedule leaf has a
     * finite end, more than the horizon away) and {@link #OPEN_ENDED} (a leaf has no end).
     */
    public static final String BOUNDED = "BOUNDED", OPEN_ENDED = "OPEN_ENDED_RECURRING";
    public static final List<String> TIMED_INVENTORY_SUB_KINDS = List.of(BOUNDED, OPEN_ENDED);
    /** The closed kinds of a schedule's closing bound ({@code counter.scheduleBound}), design 9.2. */
    public static final String BOUND_ONE_TIME = "BOUNDED_ONE_TIME", BOUND_HOURS = "BOUNDED_RECURRING_HOURS", BOUND_OPEN = "OPEN_ENDED", BOUND_UNKNOWN = "UNKNOWN";
    public static final Set<String> SCHEDULE_BOUNDS = Set.of(BOUND_ONE_TIME, BOUND_HOURS, BOUND_OPEN, BOUND_UNKNOWN);
    /** The one scope a shared-schedule reference count has today: the rules of the package itself ({@code counter.usedByScope}). */
    public static final String USED_BY_PACKAGE = "PACKAGE";
    /** Q19: the unused-rule window never goes below this many days. */
    public static final int UNUSED_MINIMUM_DAYS = 90;
    /**
     * PO 2026-12-23 (decision record 2026-12-23, amending Q19): why an unused rule is offered, closed words
     * ({@code counter.unusedBasis}). The management server's own last-hit date decides; a rule with no hit needs a vendor date that
     * proves its age, else Overwatch's own observation. Absent only when no history store is wired (unit tests).
     */
    public static final String BASIS_LAST_HIT = "VENDOR_LAST_HIT", BASIS_RULE_CREATED = "VENDOR_RULE_CREATED",
        BASIS_RULE_MODIFIED = "VENDOR_RULE_MODIFIED", BASIS_OBSERVED = "OVERWATCH_OBSERVED";
    public static final Set<String> UNUSED_BASES = Set.of(BASIS_LAST_HIT, BASIS_RULE_CREATED, BASIS_RULE_MODIFIED, BASIS_OBSERVED);
    /** The fixed I10 sentences: why the rule is offered, and for a rule with no hit what that does not prove. */
    static final String UNUSED_BY_LAST_HIT = "Offered: the last hit the management server reports is older than the unused window.",
        UNUSED_BY_CREATION = "Offered: the rule creation date the firewalls report is older than the unused window.",
        UNUSED_BY_MODIFICATION = "Offered: the management server reports no change of the rule within the unused window, so the rule is older than it.",
        UNUSED_BY_OBSERVATION = "Offered: no management server date shows the age of the rule, and Overwatch has watched it for the whole unused window.",
        NO_HIT_NOT_PROVEN = "No hit recorded by the management server. Not proven: that the counter was never reset.",
        NO_HIT_NOT_PROVEN_CP = "No hit recorded by the management server. Not proven: that the counter was never reset, or that the server keeps hit data for the whole window (its retention period is not known).";
    /**
     * PO 2026-12-25: what an I10 row says about its {@link RuleReferenceDates reference date}. A rule added or changed within
     * {@link RuleReferenceDates#YOUNG_DAYS} days is listed and marked, and is not a removal candidate yet.
     */
    static final String NOT_CANDIDATE_RECENT = "Not a removal candidate yet: the rule was added or changed within the last 90 days.",
        CREATED_OR_EARLIER = "Creation date: many rules share it, so the rule may be older than this date.",
        NOT_CANDIDATE_HISTORY_UNREADABLE = "Not a removal candidate yet: the rulebase carries one modification stamp and the change history cannot be read.";
    /** Why a rule with an unused counter is not offered: fixed words, the day counts travel in the observation summary. */
    static final String UNUSED_UNDER_OBSERVATION = "No management server date shows that the rule is older than the unused window, and Overwatch has watched it for fewer days; the rule is held for now.",
        UNUSED_OBSERVATION_UNPROVEN = "No management server date shows that the rule is older than the unused window, and the days Overwatch has watched it cannot be read; the rule is held.",
        TIMED_BOUNDED_EVIDENCE = "The schedule ends more than the expiring horizon from now.", TIMED_OPEN_EVIDENCE = "The schedule has no end date.";
    /** Closed I8 disabled-since states (Part R lane R-1, §2.2 row 2, §4.1): never an invented duration when FIRST_COLLECTION or UNKNOWN. */
    public static final String DISABLED_OBSERVED = "OBSERVED", DISABLED_FIRST_COLLECTION = "FIRST_COLLECTION", DISABLED_UNKNOWN = "UNKNOWN";
    public static final Set<String> I8_DISABLED_STATES = Set.of(DISABLED_OBSERVED, DISABLED_FIRST_COLLECTION, DISABLED_UNKNOWN);
    /** The fixed I3 evidence, one per {@link PolicyUnionCover} cover action and one for an exhausted budget. */
    static final String I3_SAME = "Earlier enabled rules together cover this match; each has the same action.",
        I3_DIFFERENT = "Earlier enabled rules together cover this match; at least one has a different action.",
        I3_INLINE = "Earlier enabled rules together cover this match; at least one is an Apply Layer rule whose inline layer is not analysed.",
        I3_BUDGET = "Union cover analysis ran out of its work budget; whether earlier rules together cover this match is not proven.";
    /**
     * The fixed I4 evidence: the overlap is proven for stored management intent; it says nothing about moving the rule
     * (that is I7), and the other-action overlaps never reach this string (they are counted, not shown).
     */
    static final String I4_PARTIAL = "Part of this match is proven to overlap earlier enabled rules of the same layer; every overlapping earlier rule has the same action.",
        I4_BUDGET = "Partial overlap analysis ran out of its work budget; whether earlier rules overlap part of this match is not proven.";
    /**
     * The fixed I5 evidence (design 4 row I5, 6.3): merging two adjacent rules that differ in one cell only changes no
     * verdict or log setting; the Check Point profile caveat is worded identically to {@link #I7_SAFE}.
     */
    static final String I5_MERGE = "Merging these two adjacent rules by taking the union in their one differing cell is proven to change no verdict or log setting: no behaviour change for the verdict and the log setting of stored management intent (profile settings are not collected for Check Point).",
        I5_BUDGET = "Merge analysis ran out of its work budget; whether these two adjacent rules can be merged is not proven.";
    /** The I5 evidence of a narrow rule directly above the wide rule that contains it (PO 2026-12-30): the containment only. */
    static final String I5_NARROW = "The first rule lies entirely inside the second rule below it in every match cell, with the same effect and install-on: it is a narrowing of the wider rule, not a merge candidate, because a merge would bring the wider permission back. This proves the containment in stored management intent only.";
    /**
     * The fixed I7 evidence (design 6.1, 6.4; decision record Q2): only the SAFE move says "no behaviour change"; a move
     * whose verdicts agree but whose profile or log setting differs (or was not collected) is "verdict-safe, inspection
     * changes"; an exhausted budget proves nothing.
     */
    static final String I7_SAFE = "Moving this rule above the broad rule it overlaps is proven to change no verdict or log setting: no behaviour change for the verdict and the log setting of stored management intent (profile settings are not collected for Check Point).",
        I7_INSPECTION = "Moving this rule above the broad rule it overlaps is proven to change no verdict; a crossed rule differs in profile or log setting, or it was not collected: verdict-safe, inspection changes.",
        I7_BUDGET = "Reorder analysis ran out of its work budget; whether this rule can move above the broad rule it overlaps is not proven.";
    /**
     * The Palo Alto wording of {@link #I5_MERGE} and {@link #I7_SAFE}: the engines compare the collected profile group, the
     * log type and the log-forwarding profile ({@link PolicyEffectSignature}), and an uncollected part is never "the same".
     */
    static final String I5_MERGE_PAN = "Merging these two adjacent rules by taking the union in their one differing cell is proven to change no verdict, profile group or log setting: no behaviour change for the verdict, the profile group and the log setting of stored management intent.",
        I7_SAFE_PAN = "Moving this rule above the broad rule it overlaps is proven to change no verdict, profile group or log setting: no behaviour change for the verdict, the profile group and the log setting of stored management intent.";
    /** A Palo Alto full shadow found in a snapshot with collection failures (design 3.1: PROVEN needs a rule-complete snapshot). */
    static final String SHADOW_INCOMPLETE = "The snapshot collection is incomplete; a full shadow found in the collected rules is not proven for the package.";
    /** Why I11 and I12 are not evaluable for a Palo Alto package (object inventory, plan step 2c, is not collected). */
    static final String I11_NOT_COLLECTED = "The Palo Alto object inventory is not collected; the snapshot holds only the objects its rules reference, so an unused object cannot be established.",
        I12_NOT_COMPARABLE = "The Palo Alto object inventory is not collected; stored object values hold only what rule evaluation reads, so equal stored values do not prove duplicate objects.";
    /**
     * Why a Palo Alto package gets no ledger I11 (unused object from the usage ledger): the stored object inventory holds no count of
     * the rules of other device groups that use an object, so "no rule outside this package uses it" cannot be proven.
     */
    static final String I11_LEDGER_PAN = "An unused object from the usage ledger is not evaluated for a Palo Alto package: references from other device groups are not counted, so an object seen in no rule of this package may be used elsewhere.";
    /** The I10 named reason for a Palo Alto counter that some target of the device group did not answer; the hygiene evidence word. */
    static final String HITS_TARGET_MISSING = "Hit counts are missing for a target.";
    /** Every evidence string an insight carries besides {@link PolicyHygiene#EVIDENCE}; PolicyPrivacy passes these unchanged. */
    public static final Set<String> EVIDENCE = Set.of(I3_SAME, I3_DIFFERENT, I3_INLINE, I3_BUDGET, I4_PARTIAL, I4_BUDGET, I5_MERGE, I5_BUDGET, I5_NARROW, I7_SAFE, I7_INSPECTION, I7_BUDGET,
        I5_MERGE_PAN, I7_SAFE_PAN, SHADOW_INCOMPLETE, UNUSED_UNDER_OBSERVATION, UNUSED_OBSERVATION_UNPROVEN,
        NOT_CANDIDATE_RECENT, CREATED_OR_EARLIER, NOT_CANDIDATE_HISTORY_UNREADABLE,
        UNUSED_BY_LAST_HIT, UNUSED_BY_CREATION, UNUSED_BY_MODIFICATION, UNUSED_BY_OBSERVATION, NO_HIT_NOT_PROVEN, NO_HIT_NOT_PROVEN_CP, TIMED_BOUNDED_EVIDENCE, TIMED_OPEN_EVIDENCE, I11_NOT_COLLECTED, I11_LEDGER_PAN, I12_NOT_COMPARABLE,
        PolicyInsightsUnusedMember.EVIDENCE, PolicyInsightsUnusedMember.PROPOSAL, PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE,
        PolicyInsightsUnusedMemberFacts.LEDGER_EMPTY, PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, PanObjectInsights.INDICATED_EVIDENCE,
        PolicyInsightsObservedNarrower.PROPOSAL, PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, PolicyInsightsObservedNarrower.TOO_DIVERSE_REASON,
        PolicyInsightsObservedNarrower.TOO_DIVERSE_TO_REPLACE_REASON, PolicyInsightsObservedNarrower.CELL_NOT_RESOLVED_REASON,
        PolicyInsightsObservedNarrower.LEDGER_UNREADABLE, PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE, PolicyInsightsObservedNarrower.RULE_KEY_MISSING,
        PolicyInsightsObservedNarrower.COMBINATIONS_WARNING,
        PanObjectInsights.SCOPE_FAILED, PanObjectInsights.SCOPE_OLDER_RUN, PanObjectInsights.NO_SNAPSHOT, PanObjectInsights.SNAPSHOT_INCOMPLETE,
        PanObjectInsights.AMBIGUOUS, PanObjectInsights.PRECEDENCE, PanObjectInsights.DYNAMIC_OBJECT, PanObjectInsights.DYNAMIC_GROUP);
    /** What the object counts of a Palo Alto package count (the tab prints it); fixed text, the scope names travel as their own fields. */
    public static final String PAN_OBJECTS_NOTE = PanObjectInsights.NOTE;
    /**
     * An I4 insight lists at most this many overlapping earlier rules (the rest is the {@code moreOverlapping} counter), and
     * an I7 insight at most this many crossed rules (the rest is {@code moreCrossed}).
     */
    static final int MAX_OVERLAPPING = 10;
    static final String INSTALL_STATE_NOT_VERIFIED = "INSTALL_STATE_NOT_VERIFIED";
    /**
     * What raises a grade (the "raise to" column): nothing, traffic logs (phase P4), counter samples over time (phase P3),
     * a new collection, the management's own unused-object report, or nothing in the design.
     */
    static final String NONE = "NONE", TRAFFIC_LOGS = "TRAFFIC_LOGS", COUNTER_SAMPLES = "COUNTER_SAMPLES", NEW_COLLECTION = "NEW_COLLECTION",
        VENDOR_REPORT = "VENDOR_REPORT", NOT_RESOLVABLE_NEEDS = "NOT_RESOLVABLE";
    /**
     * I6 (design 4 row I6): the stored permissiveness verdict is exactly {@code High}. An Unknown verdict (an unassessable
     * selector, a missing map or a level word outside the four known ones) is never "not broad": it is counted once per
     * rule under this closed hygiene sentence.
     */
    static final String I6_UNKNOWN = "Permissiveness cannot be established from resolved selectors.";
    private static final Set<String> PERMISSIVENESS_LEVELS = Set.of("Low", "Medium", "High", "Unknown");
    static final Set<String> NEEDS = Set.of(NONE, TRAFFIC_LOGS, COUNTER_SAMPLES, NEW_COLLECTION, VENDOR_REPORT, NOT_RESOLVABLE_NEEDS);

    /** The three blocking classes of design section 3.2. */
    static final String LOGS = "LOGS", COLLECTION = "COLLECTION", NOT_RESOLVABLE = "NOT_RESOLVABLE";
    static final Set<String> REASON_CLASSES = Set.of(LOGS, COLLECTION, NOT_RESOLVABLE);
    private static final Set<String> LOG_RESOLVABLE = Set.of("time or content constraint", "user or category constraint",
        PolicyHygiene.ACCESS_ROLE_CONSTRAINT, PolicyHygiene.APPLICATION_OVERLAP_UNKNOWN, PolicyHygiene.DEFAULT_PORTS_UNKNOWN);
    private static final Set<String> COLLECTION_RESOLVABLE = Set.of("snapshot collection incomplete", "time evidence not collected",
        "zone evidence not collected", "install-on evidence not collected");
    /**
     * The class of one blocking reason, fixed here once. A reason not listed is NOT_RESOLVABLE: the ceiling "up to N with
     * logs" is never raised by a reason nobody classified.
     */
    static String reasonClass(String reason) {
        return LOG_RESOLVABLE.contains(reason) ? LOGS : COLLECTION_RESOLVABLE.contains(reason) ? COLLECTION : NOT_RESOLVABLE;
    }

    record RuleRef(String ruleId, int number, String name, String insightRole) {}
    /** {@code raiseGrade}/{@code needs}: the grade reachable and what it needs ({@link #NONE} when nothing raises it). */
    record Insight(String id, String type, String grade, String scope, List<RuleRef> rules, List<String> objectIds,
            String raiseGrade, String needs, List<String> caveats, List<String> evidence, Map<String, Object> counter) {}
    /** One row of the not-readable list: the rule's own engine reason, its class and the number of unreadable rules carrying it. */
    record Blocked(String shadowReason, String reasonClass, int rules) {}
    /** One row of readable rules waiting behind an earlier rule ({@link PolicyHygiene.Assessment#blockingRuleNumber}). */
    record Waiting(String blockingRuleId, Integer blockingRuleNumber, String shadowReason, String reasonClass, int rules) {}
    private record WaitingKey(String blockingRuleId, Integer blockingRuleNumber, String shadowReason, String reasonClass) {}
    /**
     * The package numbers of design section 3.2 over enabled security rules: {@code decided} from the policy alone
     * (including {@link PolicyUnionCover#COVERED} PROVEN I3 subjects), {@code upToWithLogs} the ceiling with logs
     * (decided plus the rules whose blocking reason is log-resolvable; a ceiling, known before any log exists),
     * {@code notReadable} (rules whose own selectors/constraints could not be read, grouped in {@code notDecidable})
     * apart from {@code waiting} (readable rules waiting behind an earlier rule, grouped in {@code waitingRules} with
     * {@code blockingRuleNumber}). {@code decided} and the three classes sum to {@code rules}. {@code disabledRules}
     * and {@code outsideSecurityRules} (NAT rulebase) are the rules left out, so the Hygiene tab's all-rule coverage is
     * {@code rules + disabledRules + outsideSecurityRules}.
     */
    record Counts(int rules, int decided, int upToWithLogs, int logResolvable, int collectionResolvable, int notResolvable,
            int notReadable, int waiting, List<Blocked> notDecidable, List<Waiting> waitingRules,
            int hitsCollected, int hitsMissing, int disabledRules, int outsideSecurityRules) {}
    /**
     * The I3 pass in numbers (design Q8: how often the budget is hit is measured before the engine is revisited): subject
     * rules evaluated, covered, not proven for the budget, and not evaluable by reason ({@link PolicyUnionCover#NOT_EVALUABLE_REASONS}).
     */
    record UnionCover(int evaluated, int covered, int notProven, List<Map<String, Object>> notEvaluable) {}
    /**
     * The I4 pass in numbers (design Q8): subject rules evaluated, {@code partial} (the I4 insights: every overlapping earlier
     * rule has the rule's action), {@code differentAction} (an overlapping earlier rule has another action: counted, no
     * insight), not proven for the budget, and not evaluable by reason.
     */
    record PartialShadow(int evaluated, int partial, int differentAction, int notProven, List<Map<String, Object>> notEvaluable) {}
    /**
     * The I5 pass in numbers (design Q8): adjacent enabled pairs evaluated in proven sections, merge candidates, pairs
     * already shadowed by the first rule (I1), pairs differing in two or more cells, pairs differing in full effect
     * signature or install-on, pairs touching an anchor, not proven for the budget, narrow rules directly above the wide rule
     * that contains them (these eight sum to {@code evaluated}),
     * and not evaluable rules by reason.
     */
    record Merge(int evaluated, int candidates, int alreadyShadowed, int differsInSeveralCells, int differentEffect,
            int differentInstallOn, int anchorBlocked, int notProven, int narrowAboveWide, List<Map<String, Object>> notEvaluable) {}
    /**
     * The I7 pass in numbers (design Q8): moves evaluated (one per I4 rule), safe, safe with inspection changes, unsafe for
     * a crossed rule of another verdict effect, blocked by an anchor, crossing a section (not offered in this step), not
     * proven for the budget, and not evaluable by reason.
     */
    record SafeReorder(int evaluated, int safe, int safeInspectionChanges, int unsafeDifferentEffect, int anchorBlocked, int crossesSection,
            int notProven, List<Map<String, Object>> notEvaluable) {}
    /**
     * An insight type that cannot be evaluated for some or all of the package, with its named reason (design 3.1
     * NOT_EVALUABLE): {@code rules} is the number of enabled security rules it applies to, or null when it applies to the
     * package as a whole (I11, I12). Closed words and a count only.
     */
    record NotEvaluable(String insightType, String evidence, Integer rules, String raiseGrade, String needs, Integer objects) {
        NotEvaluable(String insightType, String evidence, Integer rules, String raiseGrade, String needs) { this(insightType, evidence, rules, raiseGrade, needs, null); }
    }
    /** History-derived disabled-since evidence (V120/V150) and V208 actor attribution for one disabled security rule (I8). */
    record DisabledFact(String disabledSinceState, String observedDisabledSince, Long observedDisabledDays,
            String firstCollectionAt, String disabledSinceMarker, String attributionState, String actorName, String actorReason) {}
    /** {@code notEvaluable} is empty for Check Point (P1 behaviour unchanged) and lists the Palo Alto gaps above. */
    /**
     * The Unused gate in numbers (Q19 as amended 2026-12-23): {@code requiredDays} is the unused window the gate used (at least 90);
     * every other count says what it counts: enabled security rules with an unused counter that are offered (in total, and by what
     * proves it: the vendor's last-hit date, a vendor rule date, Overwatch's observation), held back as under observation, and held
     * back because the observation cannot be proven. The held rules have no hit recorded and no vendor date proving their age.
     * {@code packageObservedDays} and {@code packageObservationStart} are null when UNKNOWN.
     */
    record UnusedObservation(int requiredDays, Integer packageObservedDays, String packageObservationStart, int offered, int underObservation,
            int unproven, boolean readable, int offeredByLastHit, int offeredByVendorDate, int offeredByObservation) {}
    record Report(Counts counts, List<Insight> insights, Map<String, Integer> byType, Map<String, Integer> byGrade, boolean complete, String collectedAt,
            UnionCover unionCover, PartialShadow partialShadow, Merge merge, SafeReorder safeReorder, List<NotEvaluable> notEvaluable,
            PanObjectInsights.Result panObjects, Map<String, Integer> byScheduleSubKind, List<Insight> timedInventory, UnusedObservation unusedObservation) {
        Report(Counts counts, List<Insight> insights, Map<String, Integer> byType, Map<String, Integer> byGrade, boolean complete, String collectedAt,
                UnionCover unionCover, PartialShadow partialShadow, Merge merge, SafeReorder safeReorder, List<NotEvaluable> notEvaluable,
                PanObjectInsights.Result panObjects, Map<String, Integer> byScheduleSubKind) {
            this(counts, insights, byType, byGrade, complete, collectedAt, unionCover, partialShadow, merge, safeReorder, notEvaluable, panObjects,
                    byScheduleSubKind, List.of(), null);
        }
        Report(Counts counts, List<Insight> insights, Map<String, Integer> byType, Map<String, Integer> byGrade, boolean complete, String collectedAt,
                UnionCover unionCover, PartialShadow partialShadow, Merge merge, SafeReorder safeReorder, List<NotEvaluable> notEvaluable,
                PanObjectInsights.Result panObjects) {
            this(counts, insights, byType, byGrade, complete, collectedAt, unionCover, partialShadow, merge, safeReorder, notEvaluable, panObjects,
                    countScheduleSubKinds(insights));
        }
        Report(Counts counts, List<Insight> insights, Map<String, Integer> byType, Map<String, Integer> byGrade, boolean complete, String collectedAt,
                UnionCover unionCover, PartialShadow partialShadow, Merge merge, SafeReorder safeReorder, List<NotEvaluable> notEvaluable) {
            this(counts, insights, byType, byGrade, complete, collectedAt, unionCover, partialShadow, merge, safeReorder, notEvaluable, null);
        }
    }

    /**
     * @param index        the package's domain index (objects, where-used, duplicates), or null when not available:
     *                     I11 and I12 are then absent, never guessed
     * @param windowDays   a counter window in days that something other than the stored counters established, by rule id.
     *                     Phase P1 passes none: the stored hit counts carry no window start (design F9), so a zero is
     *                     INDICATED. The parameter exists so the SUPPORTED rule of section 3.1 is one tested condition,
     *                     which phase P3 (counter samples) feeds.
     * @param thresholdDays the unused threshold the hygiene result was computed with
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, PolicyUnionCover.analyze(snapshot, hygiene));
    }
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, PolicyPartialShadow.analyze(snapshot, hygiene, union));
    }
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, PolicyMerge.analyze(snapshot), PolicyReorder.analyze(snapshot, partial));
    }
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyReorder.Result reorder) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, PolicyMerge.analyze(snapshot), reorder);
    }
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, PolicyReorder.analyze(snapshot, partial));
    }
    /**
     * @param union   the {@link PolicyUnionCover} result of the same snapshot and hygiene result (the service caches it)
     * @param partial the {@link PolicyPartialShadow} result of the same inputs (the service caches it too)
     * @param merge   the {@link PolicyMerge} result of the same snapshot (cached as well)
     * @param reorder the {@link PolicyReorder} result of that I4 result (cached as well)
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, PolicyInsightsUnusedMemberFacts.Result.NONE, null);
    }
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, members, null);
    }
    /**
     * @param members the I13 findings of the usage ledger for this snapshot's rules ({@link PolicyInsightsUnusedMemberFacts}); an
     *                unreadable ledger is a {@link NotEvaluable} row for I13, never an empty list that reads as "nothing found"
     * @param panObjects the Palo Alto I11/I12 answer read from the stored object inventory of the package's chain, or null when
     *                   that inventory is not RESOLVED and readable (or the vendor is not Palo Alto): a Palo Alto package then
     *                   keeps its two package-level NOT_EVALUABLE rows
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members, PanObjectInsights.Result panObjects) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, members, panObjects, Map.of());
    }
    /**
     * @param disabledFacts V120 disabled-since evidence and V208 actor attribution by rule id ({@link PolicyDisabledRuleFacts});
     *                      an absent entry fails closed to {@code UNKNOWN} (falling back on Check Point only to the rule's own
     *                      vendor-stamped {@code last-modifier} for {@code attributionState})
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members, PanObjectInsights.Result panObjects, Map<String, DisabledFact> disabledFacts) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, members, panObjects, disabledFacts,
            PolicyInsightsObservedNarrowerFacts.Result.NONE);
    }
    /**
     * @param narrower the I14 findings of the usage ledger's observed value sets ({@link PolicyInsightsObservedNarrowerFacts}); an
     *                 unreadable ledger, an unopenable set and every rule left out (under observation, too diverse, an unresolved
     *                 cell) are {@link NotEvaluable} rows for I14, never an empty list that reads as "nothing found"
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members, PanObjectInsights.Result panObjects, Map<String, DisabledFact> disabledFacts,
            PolicyInsightsObservedNarrowerFacts.Result narrower) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, members, panObjects, disabledFacts, narrower,
            PolicyObservationFacts.Result.NOT_WIRED);
    }
    /**
     * @param observation how long the package and each unused-counter rule have been observed ({@link PolicyObservationFacts}); when wired,
     *                    a rule with no last hit and no vendor date proving its age is offered as I10 only after
     *                    {@code max(90, thresholdDays)} observed days; the rest are counted in {@link Report#unusedObservation()} and
     *                    listed as {@link NotEvaluable} rows, never dropped silently
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members, PanObjectInsights.Result panObjects, Map<String, DisabledFact> disabledFacts,
            PolicyInsightsObservedNarrowerFacts.Result narrower, PolicyObservationFacts.Result observation) {
        return analyze(snapshot, hygiene, index, windowDays, thresholdDays, union, partial, merge, reorder, members, panObjects, disabledFacts, narrower,
            observation, () -> RuleReferenceDates.History.NONE);
    }
    /**
     * @param history the policy change history of the package ({@link PolicyRuleChangeFacts}); asked only when a rule with an
     *                unused counter needs it for its reference date
     */
    static Report analyze(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyDomainIndex index, Map<String, Integer> windowDays, int thresholdDays,
            PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyMerge.Result merge, PolicyReorder.Result reorder,
            PolicyInsightsUnusedMemberFacts.Result members, PanObjectInsights.Result panObjects, Map<String, DisabledFact> disabledFacts,
            PolicyInsightsObservedNarrowerFacts.Result narrower, PolicyObservationFacts.Result observation,
            java.util.function.Supplier<RuleReferenceDates.History> history) {
        var meta = snapshot.metadata();
        Map<String, RuleReferenceDates.Dates> referenceDates = hygiene.rules().values().stream()
                .anyMatch(a -> a.findings().stream().anyMatch(f -> f.findingClass().equals("unused")))
            ? RuleReferenceDates.of(snapshot, history) : Map.of();
        Map<String, Integer> scheduleUse = scheduleReferenceCounts(snapshot);
        List<Insight> timedInventory = new ArrayList<>();
        int[] unusedGate = new int[5]; // under observation, unproven, offered by last hit, by vendor date, by observation
        Map<String, PolicyObject> scheduleObjects = hygiene.objects() != null ? hygiene.objects() : snapshot.objects();
        Map<String, DisabledFact> knownDisabled = disabledFacts == null ? Map.of() : disabledFacts;
        List<Insight> insights = new ArrayList<>();
        int rules = 0, decided = 0, notReadable = 0, waiting = 0, logs = 0, collection = 0, notResolvable = 0,
            hitsCollected = 0, hitsMissing = 0, disabled = 0, outside = 0;
        Map<String, int[]> blocked = new LinkedHashMap<>();
        Map<WaitingKey, int[]> waitingByBlocker = new LinkedHashMap<>();
        boolean pan = "PAN".equals(meta.vendor());
        Map<String, int[]> hitsMissingByReason = new LinkedHashMap<>();
        int[] unknownBreadth = new int[1];
        String zeroHits = PolicyZeroHits.sentence(PolicyZeroHits.oldestFirstHit(snapshot));
        for (var section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section)) { outside += section.rules().size(); continue; }
            for (var rule : section.rules()) {
                var a = hygiene.rules().get(rule.id());
                if (a == null || Boolean.FALSE.equals(rule.enabled())) {
                    if (a != null) disabledRule(meta, section, rule, knownDisabled.get(rule.id()), insights);
                    disabled++;
                    continue;
                }
                rules++;
                var missing = a.findings().stream().filter(f -> f.findingClass().equals("unknown") && PolicyQueryService.HITS_MISSING_EVIDENCE.contains(f.evidence())).findFirst();
                if (missing.isPresent()) {
                    hitsMissing++;
                    if (pan) hitsMissingByReason.computeIfAbsent(!PolicyHygiene.NOT_ON_FIREWALL_YET.equals(missing.get().evidence())
                            && answeredInPart(snapshot, rule.hitCounts()) ? HITS_TARGET_MISSING : missing.get().evidence(), k -> new int[1])[0]++;
                }
                else hitsCollected++;
                var cover = union.rules().get(rule.id());
                boolean i3Proven = cover != null && PolicyUnionCover.COVERED.equals(cover.status());
                if (!"UNKNOWN".equals(a.shadowStatus()) || i3Proven) decided++;
                else if (PolicyHygiene.EARLIER_UNSUPPORTED.equals(a.shadowReason())) {
                    waiting++;
                    String reason = effectiveReason(a, hygiene);
                    String cls = reasonClass(reason);
                    waitingByBlocker.computeIfAbsent(new WaitingKey(a.blockingRuleId(), a.blockingRuleNumber(), reason, cls), k -> new int[1])[0]++;
                    switch (cls) { case LOGS -> logs++; case COLLECTION -> collection++; default -> notResolvable++; }
                } else {
                    notReadable++;
                    String reason = ownReason(a);
                    String cls = reasonClass(reason);
                    blocked.computeIfAbsent(reason + "\u0000" + cls, k -> new int[1])[0]++;
                    switch (cls) { case LOGS -> logs++; case COLLECTION -> collection++; default -> notResolvable++; }
                }
                shadow(meta, rule, a, hygiene, section, pan && !snapshot.failures().isEmpty(), insights);
                unionCover(meta, rule, cover, insights);
                partialShadow(meta, rule, partial.rules().get(rule.id()), insights);
                merge(meta, merge.pairs().get(rule.id()), insights);
                reorder(meta, rule, reorder.moves().get(rule.id()), insights);
                String level = permissivenessLevel(a.permissiveness());
                if ("High".equals(level)) overlyBroad(meta, rule, a, insights);
                else if ("Unknown".equals(level)) unknownBreadth[0]++;
                int before = insights.size();
                for (var f : a.findings()) {
                    scheduleInsight(snapshot, section, rule, a, f, scheduleObjects, hygiene.expiringHorizonDays(), scheduleUse, insights);
                }
                if (insights.size() == before) timedInventory(snapshot, section, rule, a, scheduleObjects, scheduleUse, timedInventory);
                unused(snapshot, rule, a, windowDays, thresholdDays, observation, referenceDates.get(rule.id()), unusedGate, zeroHits, insights);
            }
        }
        if (index != null) objects(meta, index, insights);
        unusedMembers(snapshot, members, insights);
        if (index != null && !pan) ledgerObjects(snapshot, index, members, insights);
        observedNarrower(snapshot, narrower, insights);
        if (panObjects != null && "PAN".equals(meta.vendor())) panObjects(panObjects, insights);
        List<Blocked> notDecidable = blocked.entrySet().stream().map(e -> {
            String[] key = e.getKey().split("\u0000", -1);
            return new Blocked(key[0], key[1], e.getValue()[0]);
        }).sorted(Comparator.comparingInt(Blocked::rules).reversed().thenComparing(Blocked::shadowReason)).toList();
        List<Waiting> waitingRules = waitingByBlocker.entrySet().stream()
            .map(e -> new Waiting(e.getKey().blockingRuleId(), e.getKey().blockingRuleNumber(), e.getKey().shadowReason(), e.getKey().reasonClass(), e.getValue()[0]))
            .sorted(Comparator.comparingInt(Waiting::rules).reversed()
                .thenComparing(Waiting::blockingRuleNumber, Comparator.nullsLast(Integer::compareTo))
                .thenComparing(w -> w.blockingRuleId() == null ? "" : w.blockingRuleId()))
            .toList();
        var counts = new Counts(rules, decided, decided + logs, logs, collection, notResolvable,
            notReadable, waiting, notDecidable, waitingRules, hitsCollected, hitsMissing, disabled, outside);
        insights.sort(Comparator.comparingInt((Insight i) -> TYPES.indexOf(i.type())).thenComparingInt(i -> GRADES.indexOf(i.grade()))
            .thenComparingInt(i -> i.rules().isEmpty() ? Integer.MAX_VALUE : i.rules().get(0).number()).thenComparing(Insight::id));
        Map<String, Integer> byType = new LinkedHashMap<>(), byGrade = new LinkedHashMap<>();
        TYPES.forEach(t -> byType.put(t, 0)); GRADES.forEach(g -> byGrade.put(g, 0));
        for (var i : insights) { byType.merge(i.type(), 1, Integer::sum); byGrade.merge(i.grade(), 1, Integer::sum); }
        var unionCover = new UnionCover(union.evaluated(), union.covered(), union.notProven(), union.notEvaluable().entrySet().stream()
            .map(e -> Map.<String, Object>of("unionReason", e.getKey(), "rules", e.getValue())).toList());
        var partialShadow = new PartialShadow(partial.evaluated(), partial.partial(), partial.differentAction(), partial.notProven(), partial.notEvaluable().entrySet().stream()
            .map(e -> Map.<String, Object>of("partialReason", e.getKey(), "rules", e.getValue())).toList());
        var mergeReport = new Merge(merge.evaluated(), merge.candidates(), merge.alreadyShadowed(), merge.differsInSeveralCells(),
            merge.differentEffect(), merge.differentInstallOn(), merge.anchorBlocked(), merge.notProven(), merge.narrowAboveWide(), merge.notEvaluable().entrySet().stream()
            .map(e -> Map.<String, Object>of("mergeReason", e.getKey(), "rules", e.getValue())).toList());
        var safeReorder = new SafeReorder(reorder.evaluated(), reorder.safe(), reorder.safeInspectionChanges(), reorder.unsafeDifferentEffect(),
            reorder.anchorBlocked(), reorder.crossesSection(), reorder.notProven(), reorder.notEvaluable().entrySet().stream()
            .map(e -> Map.<String, Object>of("reorderReason", e.getKey(), "rules", e.getValue())).toList());
        List<NotEvaluable> notEvaluable = new ArrayList<>();
        if (unknownBreadth[0] > 0) notEvaluable.add(new NotEvaluable("I6", I6_UNKNOWN, unknownBreadth[0], PROVEN, needsOf(reasonClass(I6_UNKNOWN))));
        if (observation.wired()) {
            if (unusedGate[0] > 0) notEvaluable.add(new NotEvaluable("I10", UNUSED_UNDER_OBSERVATION, unusedGate[0], SUPPORTED, NEW_COLLECTION));
            if (unusedGate[1] > 0) notEvaluable.add(new NotEvaluable("I10", UNUSED_OBSERVATION_UNPROVEN, unusedGate[1], SUPPORTED, NOT_RESOLVABLE_NEEDS));
        }
        if (members.notEvaluable() != null) notEvaluable.add(new NotEvaluable("I13", members.notEvaluable(), members.notEvaluableRules(), SUPPORTED, NEW_COLLECTION));
        if (members.unreadable()) notEvaluable.add(new NotEvaluable("I13", PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE, null, SUPPORTED, NOT_RESOLVABLE_NEEDS));
        if (narrower.unreadable()) notEvaluable.add(new NotEvaluable("I14", PolicyInsightsObservedNarrower.LEDGER_UNREADABLE, null, SUPPORTED, NOT_RESOLVABLE_NEEDS));
        narrower.notEvaluable().forEach((reason, rulesLeftOut) -> notEvaluable.add(new NotEvaluable("I14", reason, rulesLeftOut, SUPPORTED,
            PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON.equals(reason) ? TRAFFIC_LOGS : NOT_RESOLVABLE_NEEDS)));
        if (pan) {
            if (!members.items().isEmpty()) notEvaluable.add(new NotEvaluable("I11", I11_LEDGER_PAN, null, SUPPORTED, NOT_RESOLVABLE_NEEDS));
            hitsMissingByReason.forEach((reason, n) -> notEvaluable.add(new NotEvaluable("I10", reason, n[0], SUPPORTED, NEW_COLLECTION)));
            if (panObjects == null) {
                notEvaluable.add(new NotEvaluable("I11", I11_NOT_COLLECTED, null, INDICATED, NEW_COLLECTION));
                notEvaluable.add(new NotEvaluable("I12", I12_NOT_COMPARABLE, null, PROVEN, NEW_COLLECTION));
            } else panObjects.notEvaluable().forEach((reason, objects) -> notEvaluable.add(new NotEvaluable("I11", reason, null, INDICATED,
                PanObjectInsights.COLLECTION_REASONS.contains(reason) ? NEW_COLLECTION : NOT_RESOLVABLE_NEEDS, objects)));
        }
        return new Report(counts, List.copyOf(insights), byType, byGrade, snapshot.failures().isEmpty(), meta.collectedAt(), unionCover, partialShadow, mergeReport, safeReorder,
            List.copyOf(notEvaluable), "PAN".equals(meta.vendor()) ? panObjects : null, countScheduleSubKinds(insights), List.copyOf(timedInventory),
            observation.wired() ? unusedObservation(meta, observation, thresholdDays, unusedGate) : null);
    }

    /** The Unused gate summary: the window the gate used, the package's observed days at collection time, and the rule counts. */
    private static UnusedObservation unusedObservation(Metadata meta, PolicyObservationFacts.Result observation, int thresholdDays, int[] gate) {
        Integer packageDays = observedDays(observation.packageStart(), meta.collectedAt());
        return new UnusedObservation(Math.max(UNUSED_MINIMUM_DAYS, thresholdDays), packageDays, observation.packageStart(),
            gate[2] + gate[3] + gate[4], gate[0], gate[1], observation.readable(), gate[2], gate[3], gate[4]);
    }

    /** Whole days from {@code start} to {@code at} (both ISO instants), or null when either is missing, unreadable or the start is later. */
    static Integer observedDays(String start, String at) {
        if (start == null || at == null) return null;
        try {
            long days = java.time.Duration.between(java.time.Instant.parse(start), java.time.Instant.parse(at)).toDays();
            return days < 0 ? null : (int) Math.min(days, Integer.MAX_VALUE);
        } catch (RuntimeException unreadable) { return null; }
    }

    /** How many rules of the package reference each schedule object id (a time, a time group or a schedule) directly: package scope only. */
    private static Map<String, Integer> scheduleReferenceCounts(PolicySnapshot snapshot) {
        Map<String, Integer> use = new HashMap<>();
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                Set<String> refs = new HashSet<>(rule.extras().getOrDefault("time", List.of()));
                refs.addAll(rule.extras().getOrDefault("schedule", List.of()));
                for (String ref : refs) use.merge(ref, 1, Integer::sum);
            }
        }
        return use;
    }

    /** "Used by K rules": the largest number of package rules sharing one of the rule's own schedule references; null when it has none. */
    private static Integer usedByRules(Rule rule, Map<String, Integer> use) {
        int most = 0;
        for (String key : List.of("time", "schedule")) {
            for (String ref : rule.extras().getOrDefault(key, List.of())) most = Math.max(most, use.getOrDefault(ref, 0));
        }
        return most == 0 ? null : most;
    }

    /** The closing-bound kind of a rule's resolved schedule leaves (design 9.2), judged on {@code end} and the daily windows only. */
    private static String scheduleBound(List<com.securityexpert.nexus.ui2.policy.PolicySchedule> leaves) {
        if (leaves.isEmpty()) return BOUND_UNKNOWN;
        boolean anyOpen = false, anyHours = false;
        for (var s : leaves) {
            if (s.end() == null) anyOpen = true;
            if (!s.windows().isEmpty()) anyHours = true;
        }
        return anyOpen ? BOUND_OPEN : anyHours ? BOUND_HOURS : BOUND_ONE_TIME;
    }

    /**
     * Cleanup step 1 (design 9.1 sub-filters 3 and 4): an enabled rule with a readable schedule that is neither ended, expiring nor
     * unknown is listed read-only as {@link #BOUNDED} or {@link #OPEN_ENDED}. Never an I9 finding, never stored, never counted in the
     * I9 totals; a schedule that does not resolve is left to the {@link #SCHEDULE_UNKNOWN} row the hygiene finding already produces.
     */
    private static void timedInventory(PolicySnapshot snapshot, Section section, Rule rule, PolicyHygiene.Assessment a,
            Map<String, PolicyObject> objects, Map<String, Integer> scheduleUse, List<Insight> out) {
        List<com.securityexpert.nexus.ui2.policy.PolicySchedule> leaves = new ArrayList<>();
        if (!resolveSchedules(rule, objects, leaves)) return;
        String bound = scheduleBound(leaves);
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("scheduleSubKind", BOUND_OPEN.equals(bound) ? OPEN_ENDED : BOUNDED);
        counter.put("scheduleBound", bound);
        counter.put("sectionId", section.id());
        counter.put("sectionName", section.name());
        java.time.Instant latest = null;
        boolean everyFinite = true;
        for (var s : leaves) {
            java.time.Instant end = s.endInstant();
            if (end == null) { everyFinite = false; break; }
            if (latest == null || end.isAfter(latest)) latest = end;
        }
        counter.put("scheduleEnd", everyFinite && latest != null ? latest.toString() : null);
        boolean known = leaves.stream().allMatch(com.securityexpert.nexus.ui2.policy.PolicySchedule::timezoneKnown);
        counter.put("timezoneKnown", known);
        counter.put("expiryMarginHours", known ? 0 : (int) com.securityexpert.nexus.ui2.policy.PolicySchedule.UNKNOWN_TIMEZONE_EXPIRY_MARGIN.toHours());
        counter.put("expiringHorizonDays", null);
        counter.put("usedByRules", usedByRules(rule, scheduleUse));
        counter.put("usedByScope", USED_BY_PACKAGE);
        hitFacts(counter, rule, a);
        counter.put("installOn", installOn(snapshot, rule));
        out.add(insight(snapshot.metadata(), "I9", PROVEN, rule, List.of(), NONE, PROVEN,
            List.of(BOUND_OPEN.equals(bound) ? TIMED_OPEN_EVIDENCE : TIMED_BOUNDED_EVIDENCE),
            Collections.unmodifiableMap(counter)));
    }

    private static Map<String, Integer> countScheduleSubKinds(List<Insight> insights) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        I9_SUB_KINDS.forEach(k -> counts.put(k, 0));
        for (Insight i : insights) {
            if ("I9".equals(i.type()) && i.counter() != null && i.counter().get("scheduleSubKind") instanceof String subKind && counts.containsKey(subKind)) {
                counts.merge(subKind, 1, Integer::sum);
            }
        }
        return Collections.unmodifiableMap(counts);
    }

    /**
     * I8 (Part R lane R-1): disabled rule enriched with V120 observed-disabled-since timestamp or first-collection marker
     * and V208 last-modifier attribution state. Never invents a duration when {@code FIRST_COLLECTION} or {@code UNKNOWN}.
     */
    private static void disabledRule(Metadata meta, Section section, Rule rule, DisabledFact supplied, List<Insight> out) {
        DisabledFact fact = supplied != null ? supplied : PolicyDisabledRuleFacts.deriveFact(meta.vendor(), meta.collectedAt(), rule, null);
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("sectionId", section.id());
        counter.put("sectionName", section.name());
        counter.put("disabledSinceState", fact.disabledSinceState());
        counter.put("observedDisabledSince", fact.observedDisabledSince());
        counter.put("observedDisabledDays", fact.observedDisabledDays());
        counter.put("firstCollectionAt", fact.firstCollectionAt());
        counter.put("disabledSinceMarker", fact.disabledSinceMarker());
        counter.put("attributionState", fact.attributionState());
        counter.put("actorName", fact.actorName());
        counter.put("actorReason", fact.actorReason());
        counter.put("commentPreview", commentPreview(rule.comment()));
        out.add(insight(meta, "I8", PROVEN, rule, List.of(), NONE, PROVEN, List.of("Rule is disabled."), Collections.unmodifiableMap(counter)));
    }

    /** The words of an I9 sub-kind on the detail, the insights CSV and nowhere else the wire name: a closed vocabulary. */
    public static final String SCHEDULE_ENDED_WORD = "Ended", SCHEDULE_EXPIRING_WORD = "Expiring",
            SCHEDULE_UNKNOWN_WORD = "UNKNOWN: not collected or end not provable";

    /**
     * The operator word of an I9 insight's {@code scheduleSubKind} ({@code counter}), or "" for an insight that is not an I9 row
     * (an unreadable sub-kind reads as unknown, never as ended). "Expiring within N days" only when the stored counter carries a
     * valid horizon (1 to 90): the current setting is never read to describe a stored row.
     */
    public static String scheduleStateWord(String insightType, Map<?, ?> counter) {
        if (!"I9".equals(insightType)) return "";
        Object subKind = counter == null ? null : counter.get("scheduleSubKind");
        if (EXPIRED.equals(subKind)) return SCHEDULE_ENDED_WORD;
        if (EXPIRING_14D.equals(subKind)) {
            Object days = counter.get("expiringHorizonDays");
            return days instanceof Number n && n.intValue() >= 1 && n.intValue() <= 90 && n.doubleValue() == n.intValue()
                    ? SCHEDULE_EXPIRING_WORD + " within " + n.intValue() + (n.intValue() == 1 ? " day" : " days") : SCHEDULE_EXPIRING_WORD;
        }
        return SCHEDULE_UNKNOWN_WORD;
    }

    /**
     * The end of an I9 insight's schedule as a date in words ("1 Dec 2026", UTC date of the stored end instant) with the zone
     * word when the stored zone is unknown, or "" when the row is not an I9, has no provable end, or the end is unreadable.
     * The margin is the stored {@code expiryMarginHours}, never a constant.
     */
    public static String scheduleEndWord(String insightType, Map<?, ?> counter) {
        if (!"I9".equals(insightType) || counter == null || !(counter.get("scheduleEnd") instanceof String end)) return "";
        java.time.LocalDate day;
        try { day = java.time.Instant.parse(end).atZone(java.time.ZoneOffset.UTC).toLocalDate(); } catch (RuntimeException unreadable) { return ""; }
        String text = day.getDayOfMonth() + " " + day.getMonth().getDisplayName(java.time.format.TextStyle.SHORT, java.util.Locale.ENGLISH) + " " + day.getYear();
        if (Boolean.FALSE.equals(counter.get("timezoneKnown"))) {
            text += counter.get("expiryMarginHours") instanceof Number h && h.intValue() > 0
                    ? " (time zone unknown, ended only once " + h.intValue() + " h have passed)" : " (time zone unknown)";
        }
        return text;
    }

    /**
     * I9 (Part R lane R-1): splits schedule findings into {@link #EXPIRED}, {@link #EXPIRING_14D}, and
     * {@link #SCHEDULE_UNKNOWN}, attaching the pure stored end timestamp and timezone-margin metadata when every
     * schedule leaf resolves with a finite end.
     */
    private static void scheduleInsight(PolicySnapshot snapshot, Section section, Rule rule, PolicyHygiene.Assessment a, PolicyHygiene.Finding f,
            Map<String, PolicyObject> objects, int expiringHorizonDays, Map<String, Integer> scheduleUse, List<Insight> out) {
        Metadata meta = snapshot.metadata();
        String subKind;
        String grade;
        String needs;
        if ("expired".equals(f.findingClass())) {
            subKind = PolicyHygiene.isExpiringEvidence(f.evidence()) ? EXPIRING_14D : EXPIRED;
            grade = PROVEN;
            needs = NONE;
        } else if ("unknown".equals(f.findingClass()) && "Schedule evidence is incomplete.".equals(f.evidence())) {
            subKind = SCHEDULE_UNKNOWN;
            grade = NOT_EVALUABLE;
            needs = NEW_COLLECTION;
        } else {
            return;
        }
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("scheduleSubKind", subKind);
        counter.put("sectionId", section.id());
        counter.put("sectionName", section.name());
        String scheduleEnd = null;
        Boolean timezoneKnown = null;
        Integer expiryMarginHours = null;
        String scheduleBound = BOUND_UNKNOWN;
        if (!SCHEDULE_UNKNOWN.equals(subKind)) {
            List<com.securityexpert.nexus.ui2.policy.PolicySchedule> leaves = new ArrayList<>();
            if (resolveSchedules(rule, objects, leaves)) {
                scheduleBound = scheduleBound(leaves);
                java.time.Instant latest = null;
                boolean everyFinite = !leaves.isEmpty();
                for (var s : leaves) {
                    java.time.Instant end = s.endInstant();
                    if (end == null) { everyFinite = false; break; }
                    if (latest == null || end.isAfter(latest)) latest = end;
                }
                if (everyFinite && latest != null) {
                    scheduleEnd = latest.toString();
                }
                if (!leaves.isEmpty()) {
                    boolean known = leaves.stream().allMatch(com.securityexpert.nexus.ui2.policy.PolicySchedule::timezoneKnown);
                    timezoneKnown = known;
                    expiryMarginHours = known ? 0 : (int) com.securityexpert.nexus.ui2.policy.PolicySchedule.UNKNOWN_TIMEZONE_EXPIRY_MARGIN.toHours();
                }
            }
        }
        counter.put("scheduleEnd", scheduleEnd);
        counter.put("timezoneKnown", timezoneKnown);
        counter.put("expiryMarginHours", expiryMarginHours);
        // The horizon the analysis used, only for a rule that ends inside it; null for an ended or an unknown schedule.
        counter.put("expiringHorizonDays", EXPIRING_14D.equals(subKind) ? expiringHorizonDays : null);
        counter.put("scheduleBound", scheduleBound);
        counter.put("usedByRules", usedByRules(rule, scheduleUse));
        counter.put("usedByScope", USED_BY_PACKAGE);
        hitFacts(counter, rule, a);
        counter.put("installOn", installOn(snapshot, rule));
        out.add(insight(meta, "I9", grade, rule, List.of(), needs, PROVEN, List.of(f.evidence()), Collections.unmodifiableMap(counter)));
    }

    private static boolean resolveSchedules(Rule rule, Map<String, PolicyObject> objects,
            List<com.securityexpert.nexus.ui2.policy.PolicySchedule> out) {
        List<String> refs = new ArrayList<>(rule.extras().getOrDefault("time", List.of()));
        refs.addAll(rule.extras().getOrDefault("schedule", List.of()));
        if (refs.isEmpty()) return false;
        int[] budget = {PolicyRuleMetrics.RULE_BUDGET};
        for (String id : refs) {
            var o = objects.get(id);
            if (o != null && "RESOLVED".equals(o.status()) && "any".equals(o.type())) return false;
            if (!collectSchedules(id, objects, out, new HashSet<>(), budget)) return false;
        }
        return !out.isEmpty();
    }

    private static boolean collectSchedules(String id, Map<String, PolicyObject> objects,
            List<com.securityexpert.nexus.ui2.policy.PolicySchedule> out, Set<String> path, int[] budget) {
        var o = objects.get(id);
        if (--budget[0] < 0 || o == null || !"RESOLVED".equals(o.status()) || !path.add(id) || path.size() > 32) return false;
        boolean ok = true;
        if (o.schedule() != null) out.add(o.schedule());
        else if (!"time-group".equals(o.type()) || o.members().isEmpty()) ok = false;
        for (String child : o.members()) {
            if (budget[0] <= 0) { path.remove(id); return false; }
            ok &= collectSchedules(child, objects, out, path, budget);
        }
        path.remove(id);
        return ok;
    }

    /** The need that belongs to a blocking class (design 3.2): logs, a new collection, or nothing in this design. */
    private static String needsOf(String reasonClass) {
        return switch (reasonClass) { case LOGS -> TRAFFIC_LOGS; case COLLECTION -> NEW_COLLECTION; default -> NOT_RESOLVABLE_NEEDS; };
    }

    /** The stored level word, or {@code Unknown} when the map is missing or the word is not one of the four known ones. */
    static String permissivenessLevel(Map<String, Object> permissiveness) {
        Object level = permissiveness == null ? null : permissiveness.get("level");
        return level instanceof String word && PERMISSIVENESS_LEVELS.contains(word) ? word : "Unknown";
    }

    /**
     * I6: the rule's stored permissiveness level is High (score at least 4, PO decisions 2026-10-20 and 2026-12-26). PROVEN that the rule is
     * broad, a statement about the stored management policy; nothing here shows that it can be narrowed or removed, which
     * traffic logs would support (design 4 row I6). The evidence is the stored verdict's own closed reasons. The insight
     * never enters a reorder proposal and the package numbers of section 3.2 do not count it.
     */
    private static void overlyBroad(Metadata meta, Rule rule, PolicyHygiene.Assessment a, List<Insight> out) {
        Map<String, Object> permissiveness = a.permissiveness();
        List<String> reasons = permissiveness.get("reasons") instanceof List<?> list ? list.stream().filter(String.class::isInstance).map(String.class::cast).toList() : List.of();
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("permissivenessLevel", "High");
        counter.put("permissivenessScore", permissiveness.get("score") instanceof Number n ? n.intValue() : null);
        hitFacts(counter, rule, a);
        out.add(insight(meta, "I6", PROVEN, rule, List.of(), TRAFFIC_LOGS, SUPPORTED, reasons, Collections.unmodifiableMap(counter)));
    }

    private static String ownReason(PolicyHygiene.Assessment a) {
        return a.shadowReason() == null || a.shadowReason().isBlank() ? PolicyQueryService.NO_REASON : a.shadowReason();
    }

    /** The reason that keeps a rule undecided; behind an earlier unreadable rule it is that rule's own reason. */
    private static String effectiveReason(PolicyHygiene.Assessment a, PolicyHygiene.Result hygiene) {
        String reason = ownReason(a);
        if (PolicyHygiene.EARLIER_UNSUPPORTED.equals(reason) && a.blockingRuleId() != null) {
            var blocker = hygiene.rules().get(a.blockingRuleId());
            if (blocker != null && blocker.shadowReason() != null && !blocker.shadowReason().isBlank()
                    && !PolicyHygiene.EARLIER_UNSUPPORTED.equals(blocker.shadowReason())) return blocker.shadowReason();
        }
        return reason;
    }

    /** The earlier rule of this rule's PROVEN I1 finding (one earlier rule of the same action covers it), or null. */
    static String provenRedundantCover(PolicySnapshot snapshot, PolicyHygiene.Assessment a) {
        if (a == null || !"REDUNDANT".equals(a.shadowStatus())) return null;
        // As in the report below: a Palo Alto snapshot with collection failures proves no I1.
        return "PAN".equals(snapshot.metadata().vendor()) && !snapshot.failures().isEmpty() ? null : a.coveringRuleId();
    }

    /**
     * I1 (same action) and I2 (different action): the engine's own REDUNDANT / CONFLICT verdict, one earlier rule covering
     * all four selectors. {@code incomplete} (a Palo Alto snapshot with collection failures) makes it NOT_EVALUABLE with
     * {@link #SHADOW_INCOMPLETE}: a new complete collection raises it to PROVEN.
     */
    private static void shadow(Metadata meta, Rule rule, PolicyHygiene.Assessment a, PolicyHygiene.Result hygiene, Section section, boolean incomplete, List<Insight> out) {
        if (a.coveringRuleId() == null || !Set.of("REDUNDANT", "CONFLICT").contains(a.shadowStatus())) return;
        String type = a.shadowStatus().equals("CONFLICT") ? "I2" : "I1";
        var evidence = a.findings().stream().filter(f -> Set.of("shadowed", "conflict").contains(f.findingClass())).map(PolicyHygiene.Finding::evidence).toList();
        var covering = section.rules().stream().filter(r -> r.id().equals(a.coveringRuleId())).findFirst();
        // The covering rule can sit in an earlier section of the same layer; its number is then unknown here and the id still links it.
        var refs = new ArrayList<RuleRef>();
        refs.add(new RuleRef(rule.id(), rule.number(), rule.name(), "subject"));
        refs.add(covering.map(c -> new RuleRef(c.id(), c.number(), c.name(), "covering")).orElseGet(() -> new RuleRef(a.coveringRuleId(), 0, "UNKNOWN", "covering")));
        if (incomplete) {
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), type, rule.id()), type, NOT_EVALUABLE, "package", List.copyOf(refs), List.of(),
                PROVEN, NEW_COLLECTION, List.of(), List.of(SHADOW_INCOMPLETE), Map.of()));
            return;
        }
        // Q20: a shadowed rule whose counter still shows hits is flagged "shadowed but hit"; UNKNOWN (null) when no counter was returned.
        Map<String, Object> counter = new LinkedHashMap<>();
        var h = rule.hitCounts();
        counter.put("shadowedButHit", h == null || h.hits() == null || h.hits() < 0 ? null : (Object) (h.hits() > 0));
        counter.put("hits", h == null ? null : h.hits());
        counter.put("lastHit", h == null ? null : h.lastHit());
        counter.put("hitSource", a.hitSource());
        counter.put("hitsCollectedAt", a.hitsCollectedAt());
        out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), type, rule.id()), type, PROVEN, "package", List.copyOf(refs), List.of(),
            PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED), evidence, Collections.unmodifiableMap(counter)));
    }

    /**
     * I3: the subject never matches because earlier rules of its layer together cover it (design section 4; G1 in
     * {@link PolicyRegion}). PROVEN with the covering set listed, whatever their actions: the action relation is evidence
     * and the {@code coverAction} counter, the same split I1/I2 make, so a DIFFERENT set reads as a question of intent.
     * An exhausted budget is NOT_EVALUABLE (design: "PROVEN or NOT_EVALUABLE (budget)"); nothing in this design raises it.
     */
    private static void unionCover(Metadata meta, Rule rule, PolicyUnionCover.Cover cover, List<Insight> out) {
        if (cover == null) return;
        String id = PolicySnapshot.ref("insight", meta.id(), "I3", rule.id());
        var subject = new RuleRef(rule.id(), rule.number(), rule.name(), "subject");
        if (!cover.status().equals(PolicyUnionCover.COVERED)) {
            out.add(new Insight(id, "I3", NOT_EVALUABLE, "package", List.of(subject), List.of(), PROVEN, NOT_RESOLVABLE_NEEDS, List.of(),
                List.of(I3_BUDGET), Map.of("unionReason", PolicyUnionCover.BUDGET)));
            return;
        }
        var refs = new ArrayList<RuleRef>();
        refs.add(subject);
        for (Rule c : cover.covering()) refs.add(new RuleRef(c.id(), c.number(), c.name(), "covering"));
        String evidence = switch (cover.coverAction()) {
            case PolicyUnionCover.DIFFERENT -> I3_DIFFERENT;
            case PolicyUnionCover.INLINE_LAYER -> I3_INLINE;
            default -> I3_SAME;
        };
        out.add(new Insight(id, "I3", PROVEN, "package", List.copyOf(refs), List.of(), PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED),
            List.of(evidence), Map.of("coveringRules", cover.covering().size(), "coverAction", cover.coverAction())));
    }

    /**
     * I4: part of the subject's match is also matched by earlier rules of its layer, every one with the subject's action
     * (design section 4; G1 in {@link PolicyRegion}). PROVEN: the overlap is a proven intersection of two readable matches
     * for stored management intent. It explains a low counter; it does not say the rule can be moved (I7). A subject with
     * an overlapping rule of another action has no insight ({@link PolicyPartialShadow.Result#differentAction()} counts it).
     * The overlapping rules are listed up to {@link #MAX_OVERLAPPING}, the rest is the {@code moreOverlapping} counter. An
     * exhausted budget is NOT_EVALUABLE, as for I3.
     */
    private static void partialShadow(Metadata meta, Rule rule, PolicyPartialShadow.Partial partial, List<Insight> out) {
        if (partial == null) return;
        String id = PolicySnapshot.ref("insight", meta.id(), "I4", rule.id());
        var subject = new RuleRef(rule.id(), rule.number(), rule.name(), "subject");
        if (!partial.status().equals(PolicyPartialShadow.PARTIAL)) {
            out.add(new Insight(id, "I4", NOT_EVALUABLE, "package", List.of(subject), List.of(), PROVEN, NOT_RESOLVABLE_NEEDS, List.of(),
                List.of(I4_BUDGET), Map.of("partialReason", PolicyPartialShadow.BUDGET)));
            return;
        }
        if (!partial.sameAction()) return;
        var refs = new ArrayList<RuleRef>();
        refs.add(subject);
        for (Rule c : partial.overlapping().subList(0, Math.min(MAX_OVERLAPPING, partial.overlapping().size())))
            refs.add(new RuleRef(c.id(), c.number(), c.name(), "overlapping"));
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("overlappingRules", partial.overlapping().size());
        counter.put("moreOverlapping", Math.max(0, partial.overlapping().size() - MAX_OVERLAPPING));
        overlapDimensions(partial, counter);
        out.add(new Insight(id, "I4", PROVEN, "package", List.copyOf(refs), List.of(), PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED),
            List.of(I4_PARTIAL), Collections.unmodifiableMap(counter)));
    }

    /**
     * The I4 overlap region as a closed per-dimension summary: per listed overlapping rule its id and the dimensions
     * (source, destination, service, application) in which it covers the subject wholly, in part, or could not be judged.
     * Words only, no value and no count of values. Absent when the engine produced none.
     */
    private static void overlapDimensions(PolicyPartialShadow.Partial partial, Map<String, Object> counter) {
        if (partial.dimensions().isEmpty()) return;
        List<Map<String, Object>> rows = new ArrayList<>();
        for (var d : partial.dimensions()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", d.ruleId()); row.put("overlapWhole", d.whole()); row.put("overlapPart", d.part()); row.put("overlapUnknown", d.unknown());
            rows.add(Collections.unmodifiableMap(row));
        }
        counter.put("overlapDimensions", List.copyOf(rows));
    }

    /** The insight id of one I5 pair. */
    static String mergeId(Metadata meta, PolicyMerge.Pair pair) {
        return PolicySnapshot.ref("insight", meta.id(), "I5", pair.surviving().id(), pair.merged().id());
    }

    /**
     * I5: merge two adjacent enabled rules {@code (a, b)} of the same layer and section that match the same packets in
     * every dimension except one (design 4 row I5, 6.3), proven per pair by {@link PolicyMerge}. Rules: the surviving rule
     * {@code a} ({@code subject}: keeps its identity) followed by {@code b} ({@code merged}). Counter carries only closed
     * words ({@code mergeResult}, {@code differingCell}): no ranges, no addresses, no concatenated names or comments. An
     * exhausted budget is NOT_EVALUABLE; a narrow rule above its wide rule is shown with {@code mergeResult} NARROW_ABOVE_WIDE
     * and its own evidence, and is no merge (PO 2026-12-30); other refused pairs are counted, not shown.
     */
    private static void merge(Metadata meta, PolicyMerge.Pair pair, List<Insight> out) {
        if (pair == null) return;
        Rule a = pair.surviving(), b = pair.merged();
        String id = mergeId(meta, pair);
        var refs = List.of(new RuleRef(a.id(), a.number(), a.name(), "subject"), new RuleRef(b.id(), b.number(), b.name(), "merged"));
        if (pair.result().equals(PolicyMerge.NOT_PROVEN)) {
            out.add(new Insight(id, "I5", NOT_EVALUABLE, "package", refs, List.of(), PROVEN, NOT_RESOLVABLE_NEEDS, List.of(),
                List.of(I5_BUDGET), Map.of("mergeReason", PolicyMerge.BUDGET)));
            return;
        }
        boolean narrowed = PolicyMerge.NARROW_ABOVE_WIDE.equals(pair.result());
        if (!narrowed && !PolicyMerge.OFFERED.contains(pair.result())) return;
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("mergeResult", pair.result());
        counter.put("differingCell", pair.differingCell());
        out.add(new Insight(id, "I5", PROVEN, "package", refs, List.of(), PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED),
            List.of(narrowed ? I5_NARROW : "PAN".equals(meta.vendor()) ? I5_MERGE_PAN : I5_MERGE), Collections.unmodifiableMap(counter)));
    }

    /**
     * I7: promote the subject (an I4 rule) to just above the broad rule B it overlaps (design 6.1 step 2), proven per move
     * by {@link PolicyReorder}. Rules: the subject, B ({@code promoteAbove}), then the crossed rules ({@code crossed}, up to
     * {@link #MAX_OVERLAPPING}; {@code crossedRules} is the total, {@code moreCrossed} the rest). The proof is data:
     * {@code crossedProof} gives, for B and each listed crossed rule, why it is harmless (a closed word) and whether its
     * profile or log setting differs; {@code equivalence} is the symbolic check of design 6.4 with the changed region
     * counted, never listed. SAFE and SAFE_INSPECTION_CHANGES are PROVEN (the second for the verdict only, Q2); an exhausted
     * budget is NOT_EVALUABLE. Moves blocked by an anchor, a different verdict effect or a section are counted, not shown.
     */
    private static void reorder(Metadata meta, Rule rule, PolicyReorder.Move move, List<Insight> out) {
        if (move == null) return;
        String id = PolicySnapshot.ref("insight", meta.id(), "I7", rule.id());
        var subject = new RuleRef(rule.id(), rule.number(), rule.name(), "subject");
        Rule broad = move.above().rule();
        var above = new RuleRef(broad.id(), broad.number(), broad.name(), "promoteAbove");
        if (move.result().equals(PolicyReorder.NOT_PROVEN)) {
            out.add(new Insight(id, "I7", NOT_EVALUABLE, "package", List.of(subject, above), List.of(), PROVEN, NOT_RESOLVABLE_NEEDS, List.of(),
                List.of(I7_BUDGET), Map.of("reorderReason", PolicyReorder.BUDGET, "equivalence", PolicyReorder.NOT_PROVEN)));
            return;
        }
        if (!PolicyReorder.OFFERED.contains(move.result())) return;
        var refs = new ArrayList<RuleRef>(List.of(subject, above));
        List<Map<String, Object>> proof = new ArrayList<>();
        proof.add(proof(move.above()));
        for (var c : move.crossed().subList(0, Math.min(MAX_OVERLAPPING, move.crossed().size()))) {
            refs.add(new RuleRef(c.rule().id(), c.rule().number(), c.rule().name(), "crossed"));
            proof.add(proof(c));
        }
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("reorderResult", move.result()); counter.put("equivalence", move.equivalence());
        counter.put("crossedRules", move.crossed().size()); counter.put("moreCrossed", Math.max(0, move.crossed().size() - MAX_OVERLAPPING));
        counter.put("decidingRules", move.deciding().size()); counter.put("changedRules", move.changedRules()); counter.put("changedBoxes", move.changedBoxes());
        counter.put("crossedProof", List.copyOf(proof));
        out.add(new Insight(id, "I7", PROVEN, "package", List.copyOf(refs), List.of(), PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED),
            List.of(move.result().equals(PolicyReorder.SAFE) ? ("PAN".equals(meta.vendor()) ? I7_SAFE_PAN : I7_SAFE) : I7_INSPECTION), Collections.unmodifiableMap(counter)));
    }
    private static Map<String, Object> proof(PolicyReorder.Crossed c) {
        return Map.of("ruleId", c.rule().id(), "crossedReason", c.reason(), "inspectionChanges", c.inspectionChanges());
    }

    /** The longest comment text an I8 counter carries (Part R, queue column "Comment preview"). */
    static final int COMMENT_PREVIEW_CHARS = 120;
    /** The word of an install-on target that the stored snapshot does not resolve to a name (a closed word, never an empty list). */
    static final String INSTALL_ON_UNKNOWN = "UNKNOWN";
    /** The vendor's own default install-on value as the snapshot stores it (a fixed object, not operator text). */
    static final String INSTALL_ON_POLICY_TARGETS = "Policy Targets";

    /**
     * The hit facts of an I6 or I9 counter exactly as the manager reported them (design section 9 item 2): {@code hits},
     * {@code lastHit}, the source word and the collection time. A rule whose counter was not returned carries {@code hits} null
     * (the screen reads "no counter returned"); nothing is guessed or zero-filled.
     */
    private static void hitFacts(Map<String, Object> counter, Rule rule, PolicyHygiene.Assessment a) {
        var h = rule.hitCounts();
        counter.put("hits", h == null ? null : h.hits());
        counter.put("lastHit", h == null ? null : h.lastHit());
        counter.put("hitSource", a.hitSource());
        counter.put("hitsCollectedAt", a.hitsCollectedAt());
    }

    /** The rule comment cut at {@link #COMMENT_PREVIEW_CHARS} characters on a code point boundary; null when it is empty. */
    static String commentPreview(String comment) {
        if (comment == null || comment.isBlank()) return null;
        String text = comment.strip();
        if (text.codePointCount(0, text.length()) <= COMMENT_PREVIEW_CHARS) return text;
        return text.substring(0, text.offsetByCodePoints(0, COMMENT_PREVIEW_CHARS));
    }

    /**
     * The install-on targets of a rule as the stored snapshot resolves them (Check Point: a policy object of the snapshot or an
     * enrolled target of the policy, by its stored id): one entry per stored reference, a map with {@code name} and {@code type}
     * (policy object) or {@code name} and {@code deviceId} (enrolled target), the shapes the rule viewer masks, or the fixed word "Policy Targets" (the vendor's default value). A reference the
     * snapshot does not resolve, a rule with no stored install-on and a vendor whose selectors the snapshot does not name
     * (Palo Alto stores serials) read as the one closed word {@link #INSTALL_ON_UNKNOWN}, never an empty list that would read as "all".
     */
    static List<Object> installOn(PolicySnapshot snapshot, Rule rule) {
        List<String> refs = "CP".equals(snapshot.metadata().vendor()) ? rule.extras().getOrDefault("install-on", List.of()) : List.of();
        if (refs.isEmpty()) return List.of(INSTALL_ON_UNKNOWN);
        List<Object> out = new ArrayList<>();
        for (String ref : refs) {
            PolicyObject object = snapshot.objects().get(ref);
            if (object != null && HopPolicyEvaluator.policyTargets(object)) { out.add(INSTALL_ON_POLICY_TARGETS); continue; }
            if (object != null && "RESOLVED".equals(object.status()) && object.name() != null && !object.name().isBlank()) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("name", object.name()); entry.put("type", object.type());
                out.add(Collections.unmodifiableMap(entry));
                continue;
            }
            var target = snapshot.metadata().targets().stream().filter(t -> ref.equals(t.deviceId()) && t.name() != null && !t.name().isBlank()).findFirst();
            if (target.isPresent()) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("name", target.get().name()); entry.put("deviceId", target.get().deviceId());
                out.add(Collections.unmodifiableMap(entry));
            } else out.add(INSTALL_ON_UNKNOWN);
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * I10 (PO 2026-12-09, design section 9 item 2): the hygiene {@code unused} finding, read from the counter exactly as the
     * management server returned it: the manager's last-hit date older than the threshold at collection time, or zero hits and
     * no last-hit date. No counter window is measured or guessed, so the insight is SUPPORTED (dated runtime evidence of the
     * manager); a rule whose counter was not returned (or lacks a target, Palo Alto) has no I10 and is counted as hits missing
     * ({@link Report#notEvaluable()}).
     *
     * <p>What offers it (PO 2026-12-23, decision record 2026-12-23): a last-hit date needs nothing more, whatever Overwatch has
     * observed. A rule with no last hit is offered when a vendor date proves it is at least the window old at counter collection
     * time (Palo Alto: the newest rule creation time over the firewalls; Check Point: the rule's last change), else only after
     * Overwatch observed it for the window (Q19). PO 2026-12-25: a real change within the window voids the vendor date, and the
     * row carries the rule's reference date with its mark.
     */
    private static void unused(PolicySnapshot snapshot, Rule rule, PolicyHygiene.Assessment a, Map<String, Integer> windowDays, int thresholdDays,
            PolicyObservationFacts.Result observation, RuleReferenceDates.Dates dates, int[] gate, String zeroHits, List<Insight> out) {
        var meta = snapshot.metadata();
        var finding = a.findings().stream().filter(f -> f.findingClass().equals("unused")).findFirst();
        if (finding.isEmpty()) return;
        var h = rule.hitCounts();
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("hits", h == null ? null : h.hits()); counter.put("firstHit", h == null ? null : h.firstHit());
        counter.put("lastHit", h == null ? null : h.lastHit()); counter.put("hitSource", a.hitSource());
        counter.put("hitsCollectedAt", a.hitsCollectedAt()); counter.put("level", h == null ? null : h.level());
        counter.put("thresholdDays", thresholdDays);
        boolean noHit = h == null || h.lastHit() == null;
        java.time.Instant counted = h == null ? null : instant(h.collectedAt());
        Offer offer = offer(meta, rule, thresholdDays, observation, dates);
        if (offer.gate() >= 0) gate[offer.gate()]++;
        if (!offer.offered()) return;
        String basis = offer.basis(), why = offer.why();
        if (offer.age() != null) counter.put(BASIS_RULE_CREATED.equals(basis) ? "createdAt" : "modifiedAt", offer.age().at());
        if (offer.observedDays() != null) {
            counter.put("observedDays", offer.observedDays());
            counter.put("requiredObservedDays", Math.max(UNUSED_MINIMUM_DAYS, thresholdDays));
        }
        // The zero-hit finding says since when the policy's counters count; the hygiene finding keeps its closed sentence.
        String found = finding.get().evidence();
        List<String> evidence = new ArrayList<>(List.of(PolicyHygiene.ZERO_HITS_NO_LAST_HIT.equals(found) ? zeroHits : found));
        if (basis != null) { counter.put("unusedBasis", basis); evidence.add(why); }
        if (noHit) evidence.add("CP".equals(meta.vendor()) ? NO_HIT_NOT_PROVEN_CP : NO_HIT_NOT_PROVEN);
        if (dates != null) referenceFacts(dates, referenceAnchor(meta, rule), counter, evidence);
        out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I10", rule.id()), "I10", SUPPORTED, "package",
            List.of(new RuleRef(rule.id(), rule.number(), rule.name(), "subject")), List.of(),
            SUPPORTED, NONE, List.of(), List.copyOf(evidence), counter));
    }

    /** The places of {@code unusedGate}; {@link #NOT_GATED} is offered without a history store and counted nowhere. */
    private static final int NOT_GATED = -1, HELD_UNDER_OBSERVATION = 0, HELD_UNPROVEN = 1, OFFERED_BY_LAST_HIT = 2,
        OFFERED_BY_VENDOR_DATE = 3, OFFERED_BY_OBSERVATION = 4;

    /** What I10 answers about one rule with an unused counter: why it is offered, or the gate that holds it. */
    private record Offer(int gate, String basis, String why, VendorAge age, Integer observedDays) {
        boolean offered() { return gate != HELD_UNDER_OBSERVATION && gate != HELD_UNPROVEN; }
    }

    private static Offer offer(Metadata meta, Rule rule, int thresholdDays, PolicyObservationFacts.Result observation,
            RuleReferenceDates.Dates dates) {
        var h = rule.hitCounts();
        if (h != null && h.lastHit() != null) return new Offer(OFFERED_BY_LAST_HIT, BASIS_LAST_HIT, UNUSED_BY_LAST_HIT, null, null);
        int window = Math.max(UNUSED_MINIMUM_DAYS, thresholdDays);
        VendorAge age = vendorAge(meta.vendor(), rule, window);
        java.time.Instant counted = h == null ? null : instant(h.collectedAt());
        if (age != null && dates != null && dates.changed() != null && counted != null
                && dates.changed().isAfter(counted.minus(java.time.Duration.ofDays(window)))) age = null;
        if (age != null) return new Offer(OFFERED_BY_VENDOR_DATE, age.basis(),
            BASIS_RULE_CREATED.equals(age.basis()) ? UNUSED_BY_CREATION : UNUSED_BY_MODIFICATION, age, null);
        if (!observation.wired()) return new Offer(NOT_GATED, null, null, null, null);
        // Q19: no vendor date proves the age; the age Overwatch can prove is the age of the evidence (the collection time).
        Integer observed = observation.readable() ? observedDays(PolicyObservationFacts.startOf(observation, rule.id()), meta.collectedAt()) : null;
        if (observed == null) return new Offer(HELD_UNPROVEN, null, null, null, null);
        if (observed < window) return new Offer(HELD_UNDER_OBSERVATION, null, null, null, null);
        return new Offer(OFFERED_BY_OBSERVATION, BASIS_OBSERVED, UNUSED_BY_OBSERVATION, null, observed);
    }

    /**
     * The one test of "removal candidate for non-use" (PO 2026-12-27), which the rule decisions read too: I10 offers the rule and
     * does not mark it "not a removal candidate yet". The caller has seen the hygiene {@code unused} finding of the same
     * {@code thresholdDays}; {@code observation} and {@code dates} are those the I10 list of the same collection is built from.
     */
    static boolean unusedRemovalCandidate(Metadata meta, Rule rule, int thresholdDays, PolicyObservationFacts.Result observation,
            RuleReferenceDates.Dates dates) {
        return offer(meta, rule, thresholdDays, observation, dates).offered() && notCandidateYet(dates, referenceAnchor(meta, rule)).isEmpty();
    }

    /** The instant a rule's reference date is aged against: its counter's collection, else the snapshot's. */
    private static java.time.Instant referenceAnchor(Metadata meta, Rule rule) {
        var h = rule.hitCounts();
        java.time.Instant counted = h == null ? null : instant(h.collectedAt());
        return counted != null ? counted : instant(meta.collectedAt());
    }

    /** Why an offered rule is not a removal candidate yet; empty when it is one. */
    private static List<String> notCandidateYet(RuleReferenceDates.Dates dates, java.time.Instant anchor) {
        List<String> why = new ArrayList<>();
        if (dates.mark(anchor) != null) why.add(NOT_CANDIDATE_RECENT);
        if (dates.historyUnreadable()) why.add(NOT_CANDIDATE_HISTORY_UNREADABLE);
        return why;
    }

    /** The reference date of an I10 rule and, when it is young or unreadable, why the rule is not a removal candidate yet. */
    private static void referenceFacts(RuleReferenceDates.Dates dates, java.time.Instant anchor, Map<String, Object> counter, List<String> evidence) {
        if (dates.at() != null) {
            counter.put("referenceAt", dates.at().toString());
            counter.put("referenceKind", dates.kind());
            if (dates.orEarlier()) { counter.put("referenceOrEarlier", true); evidence.add(CREATED_OR_EARLIER); }
        }
        String mark = dates.mark(anchor);
        if (mark != null) counter.put("recentMark", mark);
        if (dates.historyUnreadable()) counter.put("changeHistory", "UNREADABLE");
        evidence.addAll(notCandidateYet(dates, anchor));
    }

    /** A vendor date that proves a rule existed for the whole unused window: which date it is and its instant. */
    private record VendorAge(String basis, String at) {}

    /**
     * The vendor date proving that a rule is at least {@code days} old at counter collection time, or null. Palo Alto: the newest
     * {@code rule-creation-timestamp} over the firewalls, and only when every firewall reported one (the newest of a partial set
     * proves nothing). Check Point: the rule's {@code last-modify-time} (a rule changed that long ago existed then). Fail closed:
     * a missing, unreadable or zone-less date proves nothing. The boundary is the one of the last-hit verdict: exactly
     * {@code days} old counts.
     */
    private static VendorAge vendorAge(String vendor, Rule rule, int days) {
        var h = rule.hitCounts();
        if (h == null) return null;
        String basis;
        java.time.Instant newest = null;
        if ("PAN".equals(vendor)) {
            basis = BASIS_RULE_CREATED;
            for (var firewall : h.firewalls()) {
                var created = instant(firewall.createdAt());
                if (created == null) return null;
                if (newest == null || created.isAfter(newest)) newest = created;
            }
        } else if ("CP".equals(vendor)) {
            basis = BASIS_RULE_MODIFIED;
            var modified = rule.extras().getOrDefault("last-modified", List.of());
            if (modified.size() == 1) newest = instant(modified.get(0));
        } else return null;
        var collected = instant(h.collectedAt());
        if (newest == null || collected == null || newest.isAfter(collected.minus(java.time.Duration.ofDays(days)))) return null;
        return new VendorAge(basis, newest.toString());
    }

    private static java.time.Instant instant(String value) {
        if (value == null) return null;
        try { return java.time.Instant.parse(value); } catch (RuntimeException unreadable) { return null; }
    }

    /** The I11 grade of one domain-index row: PROVEN, INDICATED, or null when the object is not an unused candidate. */
    static String unusedObjectGrade(Map<String, Object> row) {
        if (Boolean.TRUE.equals(row.get("unused"))) return PROVEN;
        boolean noReference = number(row.get("ruleCount")) + number(row.get("groupCount")) == 0;
        return row.get("unused") == null && noReference && "RESOLVED".equals(row.get("status"))
                && !Set.of("any", "unresolved", "tag", "dynamic-object").contains(String.valueOf(row.get("type")))
                && !Boolean.TRUE.equals(row.get("managementInUse")) ? INDICATED : null;
    }

    /**
     * I11 and I12 over the package's domain. An unused object is PROVEN only when the management's own unused-object report
     * says so and no stored reference contradicts it ({@link PolicyDomainIndex}: {@code unused} is TRUE only then); an object
     * with no stored reference and no report is an INDICATED lower bound. Duplicates are PROVEN: equal values and type.
     */
    private static void objects(Metadata meta, PolicyDomainIndex index, List<Insight> out) {
        for (var row : index.objects) {
            String uid = String.valueOf(row.get("uid"));
            String grade = unusedObjectGrade(row);
            if (grade == null) continue;
            boolean reported = PROVEN.equals(grade);
            @SuppressWarnings("unchecked") var reasons = (List<String>) row.get("usageReasons");
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I11", uid), "I11", reported ? PROVEN : INDICATED, "domain", List.of(), List.of(uid),
                PROVEN, reported ? NONE : VENDOR_REPORT, reported ? List.of(INSTALL_STATE_NOT_VERIFIED) : List.of(), List.of(),
                Map.of("usageReasons", reported ? List.of() : reasons == null ? List.of() : reasons, "ruleCount", number(row.get("ruleCount")), "groupCount", number(row.get("groupCount")))));
        }
        for (var group : index.duplicates) {
            @SuppressWarnings("unchecked") var members = (List<Map<String, Object>>) group.get("objects");
            var uids = members.stream().map(m -> String.valueOf(m.get("uid"))).sorted().toList();
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I12", String.valueOf(group.get("id"))), "I12", PROVEN, "domain", List.of(), uids,
                PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED), List.of(), Map.of("objects", uids.size())));
        }
    }

    /**
     * I13 (amendment section 12; ROU-L8, ROU-L9, D1): a member of a used rule that the usage ledger did not see for at least 90
     * covered days. SUPPORTED, never PROVEN: it is a statement about the covered period only. The evidence is the contract
     * wording and the proposal, both fixed strings; the counter carries numbers and the counted window. One insight per
     * (rule, cell dimension, object): an object in two cells of one rule is two members.
     */
    private static void unusedMembers(PolicySnapshot snapshot, PolicyInsightsUnusedMemberFacts.Result members, List<Insight> out) {
        if (members.items().isEmpty()) return;
        Map<String, Rule> byId = new HashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) byId.put(rule.id(), rule);
        var meta = snapshot.metadata();
        for (var item : members.items()) {
            var rule = byId.get(item.ruleId());
            if (rule == null) continue;
            var f = item.finding();
            Map<String, Object> counter = new LinkedHashMap<>();
            counter.put("dimension", item.dimension().name().toLowerCase(Locale.ROOT));
            counter.put("coveredDays", f.coveredDays()); counter.put("notSeenCoveredDays", f.notSeenCoveredDays());
            if (f.windowFrom() != null) counter.put("rangeStart", f.windowFrom().atStartOfDay(java.time.ZoneOffset.UTC).toInstant().toString());
            if (f.windowTo() != null) counter.put("rangeEnd", f.windowTo().atStartOfDay(java.time.ZoneOffset.UTC).toInstant().toString());
            // The calendar facts of the counted window (6.8, 12; design 3.3): left out, never "no month end", where the window is unknown.
            RouCalendarFacts.of(f.windowFrom(), f.windowTo()).ifPresent(facts -> counter.put("calendarFacts", facts.toMap()));
            counter.put("coverageGaps", f.coverageGaps());
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I13", rule.id(), item.dimension().name(), f.objectId()), "I13", SUPPORTED, "package",
                List.of(new RuleRef(rule.id(), rule.number(), rule.name(), "subject")), List.of(f.objectId()), SUPPORTED, NONE, List.of(),
                List.of(f.evidence(), f.proposal()), Collections.unmodifiableMap(counter)));
        }
    }
    /**
     * I11 from the usage ledger (amendment section 12, row "I10 / I11 (existing)"; ROU-L8, ROU-L9, D1 = 90 covered days; Policy Insights
     * design section 4, I11 "With logs"): an object that the ledger did not see in any rule of the package that uses it, for at least 90
     * covered days in each of them. SUPPORTED, never PROVEN: it is a statement about the covered period only, and the evidence carries the
     * contract wording. Fail closed, any doubt gives no row. An object qualifies only when
     * <ul>
     * <li>no group holds it ({@code groupCount} 0) and the number of rules the domain index counts for it equals the number of rules of
     * this package that refer to it, so no rule of another package, and no rule the ledger did not judge, uses it;</li>
     * <li>every one of those rules is an enabled rule that refers to it directly in a source, destination or service cell only (never in
     * an application, time, install-on or other cell), and each such (rule, cell) holds an I13 finding for it: the ledger saw it in none;</li>
     * <li>every rule of the package is collected ({@link PolicySnapshot#ruleComplete()}), the object is resolved, and the management does not report it in use outside the
     * collected rules; any, unresolved, tag and dynamic objects are left out as the unreferenced-object I11 leaves them out.</li>
     * </ul>
     * Palo Alto is not evaluated (see {@link #I11_LEDGER_PAN}). The finding is graded from the I13 rows it rests on; those rows stay.
     */
    private static void ledgerObjects(PolicySnapshot snapshot, PolicyDomainIndex index, PolicyInsightsUnusedMemberFacts.Result members, List<Insight> out) {
        if (members.items().isEmpty() || !snapshot.ruleComplete()) return;
        var meta = snapshot.metadata();
        Map<String, Rule> byId = new HashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) byId.put(rule.id(), rule);
        Map<String, PolicyInsightsUnusedMemberFacts.Item> itemsByCell = new HashMap<>();
        for (var item : members.items()) itemsByCell.put(item.ruleId() + "\u0000" + item.dimension().name() + "\u0000" + item.finding().objectId(), item);
        for (var row : index.objects) {
            String uid = String.valueOf(row.get("uid")), type = String.valueOf(row.get("type"));
            if (Set.of("any", "unresolved", "tag", "dynamic-object").contains(type) || !"RESOLVED".equals(row.get("status"))
                || Boolean.TRUE.equals(row.get("managementInUse")) || number(row.get("groupCount")) != 0) continue;
            var refs = index.rules.get(uid);
            if (refs == null || refs.isEmpty() || refs.size() != number(row.get("ruleCount"))) continue;
            Set<String> ruleIds = new LinkedHashSet<>();
            boolean elsewhere = false;
            for (var ref : refs) {
                if (!meta.id().equals(ref.get("policyId"))) { elsewhere = true; break; }
                ruleIds.add(String.valueOf(ref.get("ruleId")));
            }
            if (elsewhere || ruleIds.size() != refs.size()) continue;
            List<Rule> rules = new ArrayList<>();
            List<PolicyInsightsUnusedMemberFacts.Item> found = new ArrayList<>();
            boolean qualifies = true;
            for (String ruleId : ruleIds) {
                var rule = byId.get(ruleId);
                if (rule == null || Boolean.FALSE.equals(rule.enabled()) || referencedOutsideTheJudgedCells(index, rule, uid)) { qualifies = false; break; }
                int direct = 0;
                for (var cell : List.of(Map.entry(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension.SOURCE, rule.source().refs()),
                        Map.entry(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension.DESTINATION, rule.destination().refs()),
                        Map.entry(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension.SERVICE, rule.service().refs()))) {
                    for (String ref : cell.getValue()) {
                        if (!uid.equals(index.aliases.getOrDefault(ref, ref))) continue;
                        var item = itemsByCell.get(rule.id() + "\u0000" + cell.getKey().name() + "\u0000" + ref);
                        if (item == null) { qualifies = false; break; }
                        found.add(item); direct++;
                    }
                    if (!qualifies) break;
                }
                if (!qualifies || direct == 0) { qualifies = false; break; }
                rules.add(rule);
            }
            if (!qualifies || rules.isEmpty()) continue;
            int minNotSeen = Integer.MAX_VALUE;
            java.time.LocalDate from = null, to = null;
            for (var item : found) {
                var f = item.finding();
                minNotSeen = Math.min(minNotSeen, f.notSeenCoveredDays());
                if (f.windowFrom() != null && (from == null || f.windowFrom().isBefore(from))) from = f.windowFrom();
                if (f.windowTo() != null && (to == null || f.windowTo().isAfter(to))) to = f.windowTo();
            }
            if (minNotSeen < PolicyInsightsUnusedMember.MIN_COVERED_DAYS) continue;
            @SuppressWarnings("unchecked") var reasons = (List<String>) row.get("usageReasons");
            Map<String, Object> counter = new LinkedHashMap<>();
            counter.put("source", "ledger");
            counter.put("rules", rules.size());
            counter.put("minNotSeenCoveredDays", minNotSeen);
            if (from != null) counter.put("rangeStart", from.atStartOfDay(java.time.ZoneOffset.UTC).toInstant().toString());
            if (to != null) counter.put("rangeEnd", to.atStartOfDay(java.time.ZoneOffset.UTC).toInstant().toString());
            counter.put("usageReasons", reasons == null ? List.of() : reasons);
            counter.put("ruleCount", number(row.get("ruleCount"))); counter.put("groupCount", 0);
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I11", "ledger", uid), "I11", SUPPORTED, "package", List.of(), List.of(uid),
                SUPPORTED, NONE, List.of(), List.of(PolicyInsightsUnusedMember.EVIDENCE), Collections.unmodifiableMap(counter)));
        }
    }
    /** True when the rule names the object in its application cell or in a field the ledger does not judge (time, install-on, vpn, content, translated cells...). */
    private static boolean referencedOutsideTheJudgedCells(PolicyDomainIndex index, Rule rule, String uid) {
        for (String ref : rule.application().refs()) if (uid.equals(index.aliases.getOrDefault(ref, ref))) return true;
        for (var field : rule.extras().values()) for (String ref : field) if (uid.equals(index.aliases.getOrDefault(ref, ref))) return true;
        return false;
    }
    /**
     * I14 (amendment section 12; ROU-L9, ROU-L11, D15; design 6.2): a High-permissiveness rule whose cell the usage ledger saw only a
     * narrower set of values in, over at least 30 of the last 90 days. SUPPORTED, never PROVEN. The evidence is the contract
     * wording, the window sentence and the fixed proposal sentence; the counter carries the numbers and, per cell, a closed state
     * with counts only. The proposal's own entries ({@code narrowTo}: reused object ids, prefixes, port ranges) are plain values and
     * are removed by {@link PolicyPrivacy} for a masked role. One insight per rule.
     */
    private static void observedNarrower(PolicySnapshot snapshot, PolicyInsightsObservedNarrowerFacts.Result narrower, List<Insight> out) {
        if (narrower.items().isEmpty()) return;
        Map<String, Rule> byId = new HashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) byId.put(rule.id(), rule);
        var meta = snapshot.metadata();
        for (var item : narrower.items()) {
            var rule = byId.get(item.ruleId());
            if (rule == null) continue;
            var f = item.finding();
            Map<String, Object> counter = new LinkedHashMap<>();
            counter.put("observedDays", f.observedDays()); counter.put("windowDays", f.windowDays());
            counter.put("minValueSetDays", narrower.minValueSetDays());
            counter.put("maxReplacementEntries", PolicyInsightsObservedNarrower.MAX_REPLACEMENT_RULES);
            List<Map<String, Object>> cells = new ArrayList<>();
            Map<String, Object> narrowTo = new LinkedHashMap<>();
            for (var cell : f.cells()) {
                String dimension = cell.dimension().name().toLowerCase(Locale.ROOT);
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("dimension", dimension); row.put("narrowState", cell.state().name());
                row.put("observedDays", cell.observedDays()); row.put("currentEntries", cell.currentEntries());
                row.put("observedEntries", cell.observedEntries()); row.put("narrowToEntries", cell.narrowToEntries());
                row.put("reuseObjects", cell.objectIds().size());
                cells.add(Collections.unmodifiableMap(row));
                if (cell.state() == PolicyInsightsObservedNarrower.CellState.NARROWABLE) {
                    Map<String, Object> proposal = new LinkedHashMap<>();
                    proposal.put("objectIds", cell.objectIds()); proposal.put("entries", cell.entries());
                    narrowTo.put(dimension, Collections.unmodifiableMap(proposal));
                }
            }
            counter.put("mayAllowUnobserved", f.mayAllowUnobserved());
            counter.put("cells", Collections.unmodifiableList(cells));
            counter.put("narrowTo", Collections.unmodifiableMap(narrowTo));
            out.add(new Insight(PolicySnapshot.ref("insight", meta.id(), "I14", rule.id()), "I14", SUPPORTED, "package",
                List.of(new RuleRef(rule.id(), rule.number(), rule.name(), "subject")), List.of(), SUPPORTED, NONE, List.of(),
                f.mayAllowUnobserved()
                    ? List.of(f.evidence(), f.window(), f.proposal(), PolicyInsightsObservedNarrower.COMBINATIONS_WARNING)
                    : List.of(f.evidence(), f.window(), f.proposal()),
                Collections.unmodifiableMap(counter)));
        }
    }
    /**
     * Palo Alto I11 and I12 from the stored inventory (contract 4.1, 4.2). Ids derive from the inventory row ids, which carry
     * the scope: one object has one insight id in every package that lists it. I11 is never PROVEN: the vendor's unused-object
     * report is not collected, so the most an unreferenced object can be is an INDICATED lower bound whose uncounted reference
     * kinds are named; an object that cannot be judged is counted by reason in {@link Report#notEvaluable()}.
     */
    private static void panObjects(PanObjectInsights.Result result, List<Insight> out) {
        for (var unused : result.unused()) {
            Map<String, Object> counter = scopeCounter(unused.scope(), unused.item().type());
            counter.put("usageReasons", PanObjectInsights.USAGE_GAPS);
            out.add(new Insight(PolicySnapshot.ref("insight", "PAN", "I11", unused.id()), "I11", INDICATED, "domain", List.of(), List.of(unused.id()),
                PROVEN, VENDOR_REPORT, List.of(), List.of(PanObjectInsights.INDICATED_EVIDENCE), Collections.unmodifiableMap(counter)));
        }
        for (var set : result.duplicates()) {
            Map<String, Object> counter = scopeCounter(set.scope(), set.type());
            counter.put("objects", set.items().size());
            out.add(new Insight(set.id(), "I12", PROVEN, "domain", List.of(), set.items().stream().map(i -> i.id()).toList(),
                PROVEN, NONE, List.of(INSTALL_STATE_NOT_VERIFIED), List.of(), Collections.unmodifiableMap(counter)));
        }
    }
    private static Map<String, Object> scopeCounter(PanObjectInsights.Scope scope, String type) {
        Map<String, Object> counter = new LinkedHashMap<>();
        counter.put("scopeRef", scope.ref()); counter.put("scopeKind", scope.kind()); counter.put("scopeName", scope.name());
        counter.put("depth", scope.depth()); counter.put("type", type);
        counter.put("collectedAt", scope.collectedAt() == null ? null : scope.collectedAt().toString());
        return counter;
    }

    /** Some target answered and some did not: the rule's counter misses a target (an empty breakdown is "not collected"). */
    private static boolean answeredInPart(PolicySnapshot snapshot, HitCounts h) {
        return h != null && !h.firewalls().isEmpty() && PolicyHygiene.targetMissing(snapshot, h);
    }
    private static int number(Object value) { return value instanceof Number n ? n.intValue() : 0; }

    private static Insight insight(Metadata meta, String type, String grade, Rule rule, List<String> objectIds, String needs, String raise,
            List<String> evidence, Map<String, Object> counter) {
        return new Insight(PolicySnapshot.ref("insight", meta.id(), type, rule.id()), type, grade, "package",
            List.of(new RuleRef(rule.id(), rule.number(), rule.name(), "subject")), objectIds, raise, needs,
            grade.equals(PROVEN) ? List.of(INSTALL_STATE_NOT_VERIFIED) : List.of(), evidence, counter);
    }
}
