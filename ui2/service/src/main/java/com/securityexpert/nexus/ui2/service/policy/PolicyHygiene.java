package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import java.time.*;
import java.util.*;

/** Pure stored-evidence analysis over proven, ordered evaluation scopes. */
public final class PolicyHygiene {
    private PolicyHygiene() {}
    /** The reason of a rule that an earlier, not fully resolved rule keeps from being proven; {@link Assessment#blockingRuleId} names that rule. */
    static final String EARLIER_UNSUPPORTED = "earlier rule has unsupported constraints";
    /**
     * The reason of a rule that an earlier, fully resolved rule may or may not cover depending on application default
     * ports, which are not collected (Palo Alto application-default, {@link PolicyNormalization#holds} undecided).
     */
    static final String DEFAULT_PORTS_UNKNOWN = "application default ports are unknown";
    /**
     * The reason of a rule that an earlier, fully resolved rule covers on every other dimension but may or may not cover
     * on applications, because opaque Palo Alto applications may overlap ({@link PolicyNormalization#holds} undecided,
     * PolicyNormalization.Resolver#contentApplication). Never emitted where an application-default pair is undecided:
     * that pair is {@link #DEFAULT_PORTS_UNKNOWN}.
     */
    static final String APPLICATION_OVERLAP_UNKNOWN = "application overlap is unknown";
    /** The reason of a rule whose selector names an access-role or identity object; kept out of {@link CutoverAssessment#NARROWING_REASONS}. */
    public static final String ACCESS_ROLE_CONSTRAINT = "access-role or identity constraint";
    /** The reason of a rule naming a Check Point gateway or cluster object with no members whose stored address list is not marked complete (PO 2026-11-30, D-1 follow-up). */
    public static final String GATEWAY_ADDRESSES_NOT_COMPLETE = "gateway object address list not marked complete";
    public static final Set<String> CLASSES = Set.of("shadowed", "conflict", "disabled", "unused", "expired", "broad", "unknown");
    public static final Set<String> SEVERITIES = Set.of("HIGH", "MEDIUM", "LOW");
    /** Every shadow reason this class (and PolicyNormalization) can emit; PolicyPrivacy projects these unchanged, so a new reason must be added here. */
    public static final Set<String> REASONS = Set.of(
        "analysis budget", "unsupported rulebase", "negated selector", "missing selector", "enabled state is unknown",
        "non-terminal or unknown action", "time or content constraint", "user or category constraint", ACCESS_ROLE_CONSTRAINT, "zone rule type constraint",
        "unresolved install-on selector", "unsupported rule constraint", "time evidence not collected", "unresolved object",
        "group cycle or depth limit", "empty or dynamic group", "dynamic or unsupported object type", "unsupported address representation",
        "missing address values", "unsupported object members", "ambiguous object values", "unsupported service constraint",
        "unsupported port expression", "invalid port range", "missing service values", EARLIER_UNSUPPORTED, DEFAULT_PORTS_UNKNOWN,
        APPLICATION_OVERLAP_UNKNOWN,
        "zone or install-on coverage is unproven", "zone evidence not collected", "install-on evidence not collected", "snapshot collection incomplete",
        "earlier sections not analysed", "multiple ordered layers not evaluated", "zone membership not evaluated",
        PolicyHygiene.ASA_ACL_USE_UNKNOWN, GATEWAY_ADDRESSES_NOT_COMPLETE);
    /**
     * Evidence for a rule fully covered by an earlier Check Point "Apply Layer" rule: the rule is never reached, but the
     * inline layer's own verdict is not analysed, so the actions are not comparable and this is never a CONFLICT.
     */
    public static final String INLINE_LAYER_COVER = "An earlier Apply Layer rule sends all of this match into its inline layer; this rule is never reached.";
    /** Every fixed finding evidence string; "Shadowing: <reason>." is derived from {@link #REASONS}. */
    /** An ASA ACL with no access-group binding and no other use found by the parser (ASA mapper use "none", A0-ASA-2). */
    public static final String ASA_ACL_NOT_REFERENCED = "ACL has no access-group binding and no other use was found; it is not enforced as an access rule.";
    /** An ASA ACL named only by a configuration line the parser does not read (ASA mapper use "unknown", PO 2026-11-23): never "unused". */
    public static final String ASA_ACL_USE_UNKNOWN = "ACL is named by a configuration feature the parser does not read; whether it is used is UNKNOWN.";
    /** The widest and narrowest expiring horizon the stored setting allows, in whole days (the Administration setting's range). */
    public static final int MIN_EXPIRING_DAYS = 1, MAX_EXPIRING_DAYS = 90;
    /** The finding sentence for a schedule that ends within {@code days} days; the number is the horizon the analysis used. */
    public static String expiringEvidence(long days) { return "Stored schedule expires within " + days + (days == 1 ? " day." : " days."); }
    /** The expiring sentences of every allowed horizon ({@link #MIN_EXPIRING_DAYS} to {@link #MAX_EXPIRING_DAYS}), the closed set {@link #isExpiringEvidence} tests against. */
    private static final Set<String> EXPIRING_EVIDENCE;
    static {
        var sentences = new LinkedHashSet<String>();
        for (int d = MIN_EXPIRING_DAYS; d <= MAX_EXPIRING_DAYS; d++) sentences.add(expiringEvidence(d));
        EXPIRING_EVIDENCE = Collections.unmodifiableSet(sentences);
    }
    /**
     * True when {@code evidence} is the "ends within N days" sentence of some allowed horizon (1 to 90), whatever horizon the
     * operator set; false for "Stored schedule has expired." and for anything else (null, a horizon outside the range).
     */
    public static boolean isExpiringEvidence(String evidence) { return evidence != null && EXPIRING_EVIDENCE.contains(evidence); }
    /**
     * The unused finding of a rule whose counter the manager returned with zero hits and no last-hit date (PO 2026-12-09, design
     * section 9 item 2): unused by the manager's own counter, with no window guessed from the rule's age or from a counter reset.
     */
    public static final String ZERO_HITS_NO_LAST_HIT = "The manager reports zero hits and no last-hit date.";
    /** A Palo Alto rule Panorama has enabled that no firewall's counter list holds: never an unused finding. */
    public static final String NOT_ON_FIREWALL_YET = "Not on the firewall yet: Panorama has the rule, the firewall's counter list does not.";
    /** What a rule's counter covers: nothing is inferred; the values are the ones the management server returned, with its own collection time. */
    public static final String COUNTERS_AS_REPORTED = "Counters as the management server reports them.";
    private static final Set<String> FIXED_EVIDENCE = Set.of(
        "Rule is disabled.", "Enabled state is unknown.", "Stored schedule has expired.",
        "Schedule evidence is incomplete.", "Permissiveness cannot be established from resolved selectors.",
        "Accept rule matches any source, destination, service and application.", "Broad selectors are present; see permissiveness reasons.",
        "Earlier enabled rule fully covers this match with a different action.", "Earlier enabled rule fully covers this match with the same action.",
        PolicyHygiene.INLINE_LAYER_COVER,
        "Hit counts were not collected or are invalid.", "Hit counts are missing for a target.", "Last-hit timestamp is invalid.",
        ZERO_HITS_NO_LAST_HIT, "Last-hit time was not collected.", NOT_ON_FIREWALL_YET,
        "Last hit predates the threshold at counter collection time.", ASA_ACL_NOT_REFERENCED, ASA_ACL_USE_UNKNOWN);
    /** Every closed finding sentence, including the expiring sentence for each allowed horizon (the privacy passthrough list). */
    public static final Set<String> EVIDENCE;
    static {
        var all = new LinkedHashSet<>(FIXED_EVIDENCE);
        all.addAll(EXPIRING_EVIDENCE);
        EVIDENCE = Collections.unmodifiableSet(all);
    }
    /**
     * The finding evidence derived from rule hit counters. Counters are per member (an HA standby reports zero), so a finding
     * carrying one of these strings is member-specific runtime evidence, never proof about an HA pair.
     */
    public static final Set<String> HIT_EVIDENCE = Set.of(
        "Hit counts were not collected or are invalid.", "Hit counts are missing for a target.", "Last-hit timestamp is invalid.",
        ZERO_HITS_NO_LAST_HIT, "Last-hit time was not collected.", NOT_ON_FIREWALL_YET,
        "Last hit predates the threshold at counter collection time.");
    public record Finding(String findingClass, String severity, String evidence) {}
    public record Assessment(String shadowStatus, String shadowReason, String coveringRuleId,
            List<Finding> findings, Map<String, Object> permissiveness, String timeStatus, boolean expiring,
            String counterWindow, String hitSource, String hitsCollectedAt, String blockingRuleId, Integer blockingRuleNumber) {
        /** An assessment no earlier rule blocks (the form every verdict-only caller and test oracle uses). */
        public Assessment(String shadowStatus, String shadowReason, String coveringRuleId, List<Finding> findings,
                Map<String, Object> permissiveness, String timeStatus, boolean expiring, String counterWindow, String hitSource, String hitsCollectedAt) {
            this(shadowStatus, shadowReason, coveringRuleId, findings, permissiveness, timeStatus, expiring, counterWindow, hitSource, hitsCollectedAt, null, null);
        }
    }
    /**
     * {@code objects} is the object map the analysis read for schedules and permissiveness (the snapshot objects, joined with
     * the stored Check Point inventory when one was supplied); null when the producer did not record it.
     */
    public record Result(Map<String, Assessment> rules, boolean budgetReached, Map<String, PolicyObject> objects, Duration expiringHorizon,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        public Result(Map<String, Assessment> rules, boolean budgetReached, Map<String, PolicyObject> objects, Duration expiringHorizon) {
            this(rules, budgetReached, objects, expiringHorizon, Map.of());
        }
        public Result(Map<String, Assessment> rules, boolean budgetReached, Map<String, PolicyObject> objects) {
            this(rules, budgetReached, objects, PolicySchedule.DEFAULT_EXPIRING_HORIZON);
        }
        public Result(Map<String, Assessment> rules, boolean budgetReached) { this(rules, budgetReached, null); }
        /** The horizon this result's {@code expiring} flags were computed with, in whole days (a screen prints only this number). */
        public int expiringHorizonDays() { return (int) expiringHorizon.toDays(); }
    }
    /**
     * Shadowing work limits in {@link Budget} units (one object resolution, range step or candidate comparison each).
     * A rule gets {@link #RULE_WORK} units of its own: a rule that exhausts them is UNKNOWN "analysis budget" alone and
     * later rules keep going. The snapshot stops at {@link #TOTAL_WORK}. Measured on a laptop JVM (2026-11-03) a unit
     * costs about 7 ns when candidate comparisons dominate and 20-25 ns when range walks or object resolution do, so the
     * cap bounds shadowing to roughly 1.5-5 CPU seconds whatever the input, and RULE_WORK one rule to 7-25 ms. A fully
     * resolvable policy reaches the cap only beyond about 20,000 rules sharing one placement key (every rule then
     * compared with every earlier rule of that key); PolicyHygieneScaleTest pins the 10,000-rule runtime.
     */
    public static final int RULE_WORK = 1_000_000, TOTAL_WORK = 200_000_000;
    public static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit) {
        return analyze(snapshot, days, now, workLimit, snapshot.objects());
    }
    /**
     * {@code breadthObjects} is the object map the permissiveness verdict reads: the snapshot objects, optionally with
     * Check Point group members the rulebase dictionary did not carry joined from the same domain's object inventory.
     * Shadowing keeps reading the snapshot objects only (the inventory is collected separately and may be newer).
     * Permissiveness and schedule status are per-rule properties with their own per-rule budget, so the snapshot-wide
     * shadowing budget can no longer turn them into "Analysis budget reached".
     */
    public static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, Map<String, PolicyObject> breadthObjects) {
        return analyze(snapshot, days, now, workLimit, RULE_WORK, breadthObjects);
    }
    /**
     * {@code zones} are the zones of the Palo Alto firewalls the snapshot's rules are pushed to ({@link ZoneUniverse}):
     * with them a rule whose zone is a lone any is decided against an earlier list of zone names. {@link ZoneUniverse#UNKNOWN}
     * (every other caller) leaves that comparison undecided, as it always was.
     */
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, Map<String, PolicyObject> breadthObjects, ZoneUniverse zones) {
        return analyze(snapshot, days, now, workLimit, RULE_WORK, breadthObjects, true, false, zones);
    }
    /** {@code workLimit} caps the whole snapshot's shadowing work, {@code ruleLimit} each rule's own. */
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects) {
        return analyze(snapshot, days, now, workLimit, ruleLimit, breadthObjects, true);
    }
    /**
     * {@code nonContainment} switches X1 (POLICY_UNKNOWN_REDUCTION_PLAN_2026_11_05.md): a partial prior is also passed over
     * when a resolved dimension provably does not contain the rule's ({@link PolicyNormalization#cannotCover}). Production
     * always passes true; false is the reference the differential test compares against.
     */
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects, boolean nonContainment) {
        return analyze(snapshot, days, now, workLimit, ruleLimit, breadthObjects, nonContainment, false);
    }
    /**
     * Legacy mode (POLICY_HYGIENE_MODES_AND_RESOLUTION_DESIGN_2026_11_13.md section 3.2, DRAFT): the analysis of a legacy
     * view ({@link PolicyLegacyView#of}) in which every rule is matched by its upper-bound match
     * ({@link PolicyNormalization#upperBound}: time, schedule, VPN, content, category and source-user dropped). Verdicts
     * that rest on a dropped constraint or an ignored identity/dynamic cell are IP-level, never proven shadowing; the
     * caller flags them ({@link PolicyLegacyView#flagged}). Not wired to the policy screen yet.
     */
    static Result analyzeLegacy(PolicySnapshot legacyView, int days, Instant now, int workLimit) {
        return analyze(legacyView, days, now, workLimit, RULE_WORK, legacyView.objects(), true, true);
    }
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects, boolean nonContainment, boolean upperBound) {
        return analyze(snapshot, days, now, workLimit, ruleLimit, breadthObjects, nonContainment, upperBound, ZoneUniverse.UNKNOWN);
    }
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects, boolean nonContainment, boolean upperBound, ZoneUniverse zones) {
        return analyze(snapshot, days, now, workLimit, ruleLimit, breadthObjects, nonContainment, upperBound, zones, PolicySchedule.DEFAULT_EXPIRING_HORIZON);
    }
    /** The production analysis: {@code zones} as above and {@code horizon} how far ahead a schedule end counts as expiring. */
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, Map<String, PolicyObject> breadthObjects, ZoneUniverse zones, Duration horizon) {
        return analyze(snapshot, days, now, workLimit, breadthObjects, zones, horizon, Map.of());
    }
    /**
     * The production analysis with the cluster members' address bounds ({@link ClusterMemberBounds#of}). They reach only the
     * partial priors, so they can show that an earlier rule does not meet a later one and never that it covers it.
     */
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, Map<String, PolicyObject> breadthObjects, ZoneUniverse zones, Duration horizon,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        return analyzeScoped(snapshot, days, now, workLimit, RULE_WORK, breadthObjects, true, false, zones, horizon, memberBounds);
    }
    static Result analyze(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects, boolean nonContainment, boolean upperBound, ZoneUniverse zones, Duration horizon) {
        // Legacy only: Palo Alto application-default pairs are decided on the applications' standard ports where known
        // (PolicyNormalization#defaultPortsHold); the sound analysis keeps them undecided.
        boolean ports = upperBound && snapshot.metadata().vendor().equals("PAN") && workLimit >= 0;
        if (ports) {
            var portsResolver = Resolver.shadowing(snapshot, new Budget(workLimit));
            PolicyNormalization.DEFAULT_PORTS.set(portsResolver::defaultPorts);
        }
        try { return analyzeScoped(snapshot, days, now, workLimit, ruleLimit, breadthObjects, nonContainment, upperBound, zones, horizon, Map.of()); }
        finally { if (ports) PolicyNormalization.DEFAULT_PORTS.remove(); }
    }
    private static Result analyzeScoped(PolicySnapshot snapshot, int days, Instant now, int workLimit, int ruleLimit, Map<String, PolicyObject> breadthObjects, boolean nonContainment, boolean upperBound, ZoneUniverse zones, Duration horizon,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        if (days < 1 || days > 36500 || workLimit < 0 || ruleLimit < 0) throw new IllegalArgumentException("Invalid hygiene limits");
        Budget budget = new Budget(workLimit), side = budget.side();
        // Covering Palo Alto intrazone/interzone rules is work of its own pool (same total, same per-rule window): it only
        // ever turns a "zone rule type constraint" UNKNOWN into REDUNDANT/CONFLICT, so running out of it leaves that
        // reason and never takes budget from another rule's verdict or from a partial prior.
        Budget typedBudget = new Budget(workLimit);
        // Passing over placement-undecided priors whose selectors cannot contain the rule's (Earlier#undecidedMayCover)
        // is work of its own pool too (same total, same per-rule window): it only ever turns "zone or install-on
        // coverage is unproven" into NOT_SHADOWED, and running out of it leaves that reason.
        Budget passBudget = new Budget(workLimit);
        // Shadowing resolvers: Palo Alto application-default is an opaque service token (PolicyNormalization.APPLICATION_DEFAULT).
        var resolver = Resolver.shadowing(snapshot, budget);
        var sideResolver = Resolver.shadowing(snapshot, side).bounded(memberBounds);
        var typedResolver = Resolver.shadowing(snapshot, typedBudget);
        boolean pan = snapshot.metadata().vendor().equals("PAN");
        boolean placementSupersets = pan || snapshot.metadata().vendor().equals("FGT");
        Map<String, Assessment> results = new LinkedHashMap<>();
        // One Earlier per evaluation scope; a Check Point parent layer's Earlier resumes after its inline layers.
        var scope = new EvaluationScope<Earlier>(snapshot.metadata(), () -> new Earlier(snapshot.objects(), placementSupersets, nonContainment, pan ? zones : ZoneUniverse.UNKNOWN));
        boolean budgetReached = false;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) {
                // Check Point NAT rulebase and Palo Alto NAT/default-rule sections are stored, not analysed: no shadowing,
                // permissiveness or hit-based finding is invented for them, and they do not disturb the security rule
                // ordering (lookup and offline analysis skip them the same way). Before 2026-11-03 a CP NAT section broke
                // the access-layer scope, so 5,494 NAT and 7,156 later access rules read "earlier sections not analysed".
                for (Rule rule : section.rules()) {
                    // "No parsed feature uses this list" is an absence claim: a line the collection lost may name it, so on a
                    // snapshot with a collection failure the list is neither "unused" nor "used" (fail closed, reason below).
                    boolean aclNone = "ASA".equals(snapshot.metadata().vendor()) && List.of("none").equals(rule.extras().get("asa-acl-use"));
                    boolean aclIncomplete = aclNone && !snapshot.failures().isEmpty();
                    List<Finding> findings = Boolean.FALSE.equals(rule.enabled()) ? List.of(finding("disabled", "LOW", "Rule is disabled."))
                        : aclNone && !aclIncomplete ? List.of(finding("unused", "LOW", ASA_ACL_NOT_REFERENCED)) : List.of();
                    boolean aclUseUnknown = "ASA".equals(snapshot.metadata().vendor())
                        && rule.extras().get("asa-acl-use") instanceof List<?> use && use.contains("unknown");
                    results.put(rule.id(), new Assessment("UNKNOWN", aclUseUnknown ? ASA_ACL_USE_UNKNOWN : aclIncomplete ? "snapshot collection incomplete" : "unsupported rulebase", null, findings,
                        PolicyRuleMetrics.permissiveness("Unknown", List.of(), 0), "unknown", false,
                        "Counter window unknown.", "UNKNOWN", null, null, null));
                }
                continue;
            }
            Earlier earlier = scope.advance(section);
            for (Rule rule : section.rules()) {
                List<Finding> findings = new ArrayList<>();
                String status = "UNKNOWN", reason = "analysis budget", covering = null, undecided;
                Rule blocker = null;
                if (Boolean.FALSE.equals(rule.enabled())) findings.add(finding("disabled", "LOW", "Rule is disabled."));
                else if (rule.enabled() == null) findings.add(unknown("Enabled state is unknown."));
                Map<String, Object> broad = PolicyRuleMetrics.permissiveness(rule, breadthObjects, new int[]{PolicyRuleMetrics.RULE_BUDGET}, snapshot.metadata().vendor());
                var joins = breadthObjects == snapshot.objects() ? Set.<String>of() : joined(rule, snapshot.objects(), breadthObjects);
                if (!joins.isEmpty()) {
                    var reasons = new ArrayList<Object>((List<?>) broad.get("reasons")); reasons.addAll(joins);
                    broad = PolicyRuleMetrics.permissiveness(broad.get("level"), List.copyOf(reasons), broad.get("score"));
                }
                // Schedules read the joined map: a Check Point time object the rulebase dictionary left as a stub resolves from the stored inventory.
                var time = PolicyRuleMetrics.time(rule, breadthObjects, now, snapshot.metadata().vendor(), new int[]{PolicyRuleMetrics.RULE_BUDGET}, horizon);
                String timeStatus = time.status(); boolean expiring = time.expiring();
                if (timeStatus.equals("expired")) findings.add(finding("expired", "LOW", "Stored schedule has expired."));
                else if (expiring) findings.add(finding("expired", "LOW", expiringEvidence(horizon.toDays())));
                // A readable schedule whose only open question is the device time zone is not incomplete evidence (Q19 option A): the finding list is what it was before the zone rule.
                else if (timeStatus.equals("unknown") && !time.zoneUnknown()) findings.add(unknown("Schedule evidence is incomplete."));
                if (broad.get("level").equals("Unknown")) findings.add(unknown("Permissiveness cannot be established from resolved selectors."));
                else if (!broad.get("level").equals("Low")) {
                    var reasons = (List<?>) broad.get("reasons");
                    boolean anyAccept = accepting(rule.action()) && reasons.containsAll(List.of("Any source", "Any destination", "Any service"))
                        && (reasons.contains("Any application") || PolicyNormalization.EMPTY_APPLICATION_ANY.contains(snapshot.metadata().vendor()) && rule.application().refs().isEmpty());
                    findings.add(finding("broad", anyAccept ? "HIGH" : "MEDIUM", anyAccept
                        ? "Accept rule matches any source, destination, service and application."
                        : "Broad selectors are present; see permissiveness reasons."));
                }
                Match match = null;
                try {
                    budget.rule(ruleLimit); passBudget.rule(ruleLimit);
                    budget.spend();
                    match = upperBound ? PolicyNormalization.upperBound(snapshot, section, rule, resolver) : normalize(snapshot, section, rule, resolver);
                    budget.spend();
                    reason = match.problem();
                    if (scope.unproven) reason = "earlier sections not analysed";
                    if (reason == null) {
                        status = "NOT_SHADOWED";
                        if (earlier.unknown) { reason = EARLIER_UNSUPPORTED; blocker = earlier.unknownRule; }
                        Match prior = earlier.cover(match, budget);
                        if (prior != null) {
                            covering = prior.rule().id(); status = covered(prior.rule(), rule, findings); reason = null;
                        } else if (earlier.unproven(match, budget) && earlier.undecidedMayCover(match, passBudget)) reason = "zone or install-on coverage is unproven";
                        // An earlier rule that covers this one or not depending on application default ports (not
                        // collected) or on how opaque applications overlap: neither a cover nor a clean verdict is
                        // proven. Never without application-default or an opaque application identity.
                        else if ((undecided = earlier.mayCover(match, budget)) != null) { reason = undecided; blocker = null; }
                        // Only where the former analysis said "earlier rule has unsupported constraints" for want of a full
                        // match: every partial prior must be proven disjoint, or that reason stands.
                        else if (reason == null && earlier.partialOverlap(match, side)) { reason = EARLIER_UNSUPPORTED; blocker = earlier.partialBlocker(match); }
                        if (covering == null && reason != null) status = "UNKNOWN";
                    } else if (reason.equals(ZONE_RULE_TYPE) && earlier.zoneSupersets) {
                        // A Palo Alto intrazone or interzone rule stays UNKNOWN for its rule type unless an earlier universal
                        // rule provably covers every zone pair it matches (PolicyNormalization.zonesCover). It is never an
                        // earlier rule itself, so it remains a partial prior below exactly as before.
                        Match prior = typedCover(snapshot, section, rule, earlier, typedBudget, typedResolver, ruleLimit, upperBound);
                        if (prior != null) { covering = prior.rule().id(); status = covered(prior.rule(), rule, findings); reason = null; }
                    }
                } catch (Unknown limit) { status = "UNKNOWN"; reason = limit.getMessage(); budgetReached = true; }
                // A rule that ran out of budget still constrains later rules: a resolved match stays a coverage
                // candidate, an unresolved one a partial prior or, when nothing of it may be relied on, an earlier
                // unknown -- never silently dropped (fail-closed).
                if (!Boolean.FALSE.equals(rule.enabled())) {
                    if (match != null && match.problem() == null) earlier.add(match);
                    else {
                        Partial partial = null;
                        if (match != null) try { partial = partial(snapshot, section, rule, sideResolver); } catch (Unknown limit) { partial = null; }
                        if (partial != null) earlier.add(partial);
                        else { earlier.unknown = true; if (earlier.unknownRule == null) earlier.unknownRule = rule; }
                    }
                }
                if (status.equals("NOT_SHADOWED") && !snapshot.failures().isEmpty()) {
                    status = "UNKNOWN"; reason = "snapshot collection incomplete";
                }
                if (status.equals("UNKNOWN")) findings.add(unknown("Shadowing: " + reason + "."));
                String window = unused(snapshot, rule, days, findings);
                var hits = rule.hitCounts();
                // Named only where the final verdict is that very reason (a coverage, "unproven" or budget verdict supersedes it).
                boolean blocked = status.equals("UNKNOWN") && EARLIER_UNSUPPORTED.equals(reason) && blocker != null;
                results.put(rule.id(), new Assessment(status, reason, covering, List.copyOf(findings), broad, timeStatus, expiring,
                    window, hits == null ? "UNKNOWN" : hits.source(), hits == null ? null : hits.collectedAt(),
                    blocked ? blocker.id() : null, blocked ? blocker.number() : null));
            }
        }
        return new Result(Collections.unmodifiableMap(results), budgetReached, breadthObjects, horizon, memberBounds);
    }
    /**
     * The enabled, fully resolved earlier rules of one evaluation scope, indexed so a rule does real work only against
     * candidates that can change its result. It answers exactly what the former scan over every earlier rule answered
     * (that scan is kept in the test sources as LegacyPolicyHygiene and compared by PolicyHygieneDifferentialTest):
     * <ul>
     * <li>Only {@code compatible} priors can cover, and compatibility is exact equality of the placement key except an
     * earlier zone of exactly {@code any}, so the up to four keys (zone or any) x (zone or any) x the same install-on
     * are looked up directly. A compatible prior is never {@code disjoint}, so that test is not repeated.</li>
     * <li>The covering rule is the earliest compatible prior containing all four selectors. Within one key a prior
     * whose selectors equal an earlier one's, or any prior after one whose four selectors are all any, can never be
     * that earliest prior and is not kept as a candidate.</li>
     * <li>"Zone or install-on coverage is unproven" needs one overlapping, incompatible prior. Both predicates read the
     * placements only, so each (rule key, earlier key) pair is evaluated once and the answer remembered.</li>
     * <li>A candidate whose selector bounds cannot contain the rule's is rejected before the range walk.</li>
     * </ul>
     * The deliberate differences from that scan:
     * <ul>
     * <li>An earlier rule without a full match no longer makes every later rule UNKNOWN "earlier rule has unsupported
     * constraints" when it is a {@link Partial} prior proven disjoint from the later rule. Partial priors never cover (no
     * REDUNDANT or CONFLICT from them) and are consulted only where the scan would have given that very reason.</li>
     * <li>Palo Alto zone and FortiGate L3 interface supersets ({@link #zoneSupersets}): an earlier universal rule with the
     * same install-on whose from- and to-zones or L3 interface sets ({@link PolicyNormalization#zonesCover}; FortiGate
     * zone and SD-WAN zone placements are rejected before reaching {@code Earlier}, A0-FG-9) hold the later rule's is a
     * coverage candidate too, and no longer makes the rule "zone or install-on coverage is unproven". An overlapping prior
     * with the same install-on whose placements provably do not hold the rule's ({@link PolicyNormalization#zonesCannotCover})
     * cannot cover it and is passed over, as a partially overlapping address or service is; "unproven" remains only where
     * the relation cannot be decided (any mixed with names, a lone any against names without a {@link ZoneUniverse},
     * unequal install-on). The compatible (former) candidates are searched first and win when one covers, so
     * every rule the scan covered keeps its covering rule; superset candidates are consulted only where the scan said
     * "zone or install-on coverage is unproven". For Palo Alto the same candidates may cover a later intrazone or
     * interzone rule, which otherwise stays "zone rule type constraint". Install-on stays exact equality.</li>
     * <li>Selector pass-over ({@link #undecidedMayCover}): a prior whose placement relation to the rule is undecided
     * (the reason for "zone or install-on coverage is unproven") but whose selectors do not contain the rule's on at
     * least one of the four dimensions can never be the single earlier rule that covers it, whatever the placement
     * turns out to be, so it is passed over. "Unproven" stays only where some undecided prior also contains every
     * selector; otherwise the rule is decided exactly as if that prior had not been there (NOT_SHADOWED, or the
     * partial-prior and earlier-unsupported reasons). Both vendors; placements, cover search and every other verdict
     * are unchanged.</li>
     * <li>Palo Alto application-default ({@link PolicyNormalization#APPLICATION_DEFAULT}): a rule whose service is
     * application-default used to be UNKNOWN "missing service values", and so an earlier unknown or partial prior for
     * every later rule. It is now a full match whose service is an opaque token and whose applications are opaque
     * references, compared by {@link PolicyNormalization#holds}: covered by an earlier service any, or by an earlier
     * application-default rule whose applications contain its own by identity; a pair whose cover depends on the
     * (not collected) default ports is UNKNOWN {@link #DEFAULT_PORTS_UNKNOWN} ({@link #mayCover}), never
     * NOT_SHADOWED. Snapshots without the mapper's application-default service answer exactly as before.</li>
     * <li>Palo Alto content-provided applications (PolicyNormalization.Resolver#contentApplication): a rule with
     * explicit or any service naming an application the configuration does not define used to be UNKNOWN "unresolved
     * object", and so an earlier unknown or partial prior for every later rule. It is now a full match whose
     * applications are opaque identities: covered by an earlier rule holding its addresses and ports whose applications
     * are any or contain its own; a pair that holds every other dimension but not the applications by identity is
     * UNKNOWN {@link #APPLICATION_OVERLAP_UNKNOWN} ({@link #mayCover}), never NOT_SHADOWED. Snapshots without such
     * a reference answer exactly as before.</li>
     * <li>Check Point access-role sources (PolicyNormalization.Resolver#accessRoleBound): a partial prior whose source
     * names access roles keeps the union of their networks (and the cell's other addresses) as its source bound, so a
     * later rule whose source is disjoint from it is no longer kept UNKNOWN by it. The bound only proves disjointness;
     * an access-role rule still never covers. Snapshots whose access roles carry no networks values (every snapshot
     * mapped before the mapper read them) answer exactly as before.</li>
     * <li>Palo Alto Panorama targets (PolicyNormalization#targetNarrows): a rule pushed to a subset of the device group's
     * firewalls (devices, tags, virtual systems, negate) used to be no partial prior at all, and so an earlier unknown
     * for every later rule of its scope. It is now a partial prior with all the dimensions that resolve, so a later rule
     * disjoint from it on one of them is no longer kept UNKNOWN by it. A targeted rule still never covers. Snapshots
     * without such targets, and rules with a target shape nobody parsed, answer exactly as before.</li>
     * </ul>
     * Every other verdict stays the scan's.
     */
    private static final class Earlier {
        private record Key(Set<String> from, Set<String> to, Set<String> installOn) {}
        /** Candidates in rule order; their bounds are packed {@link #WIDTH} longs each so the scan stays in one array. */
        private static final class Bucket {
            final Key key; final Match first; final List<Match> matches = new ArrayList<>(); final Set<List<Selector>> seen = new HashSet<>(); boolean closed;
            int[] orders = new int[8]; long[] bounds = new long[8 * WIDTH];
            Bucket(Key key, Match first) { this.key = key; this.first = first; }
            void add(int order, Match match) {
                int n = matches.size();
                if (n == orders.length) { orders = Arrays.copyOf(orders, n * 2); bounds = Arrays.copyOf(bounds, n * 2 * WIDTH); }
                orders[n] = order; System.arraycopy(bounds(match.selectors()), 0, bounds, n * WIDTH, WIDTH); matches.add(match);
            }
        }
        private static final List<String> FAMILIES = List.of("ipv4", "tcp", "udp");
        private static final int WIDTH = 4 * 3 * 2, ADDRESS_WIDTH = 2 * 3 * 2, SERVICE_WIDTH = 3 * 3 * 2;
        private static final Set<String> ANY = Set.of("any");
        private final Map<String, PolicyObject> objects;
        private final Map<Key, Bucket> buckets = new HashMap<>();
        private final List<Bucket> keys = new ArrayList<>();
        private final Map<Key, int[]> overlap = new HashMap<>();
        /**
         * Palo Alto zones and FortiGate L3 interface sets (A0-FG-9; zone/SD-WAN-zone placements fail normalization before
         * reaching {@code Earlier}): placement supersets cover and non-containing overlaps are passed over. Check Point and
         * Cisco ASA placements stay exact (install-on is never a superset).
         */
        final boolean zoneSupersets;
        /**
         * Per install-on key, an inverted zone index of the buckets, each side (from, to) on its own: a lone any, a set
         * mixing any with names (or empty) by the exact set, otherwise under every zone it names. Every bucket whose
         * zones on one side can hold a set lies in at most two of these lists ({@link Side#holders}).
         */
        private static final class Side {
            final List<Bucket> any = new ArrayList<>();
            final Map<String, List<Bucket>> byZone = new HashMap<>();
            final Map<Set<String>, List<Bucket>> bySet = new HashMap<>();
            void add(Set<String> zones, Bucket bucket) {
                if (zones.equals(ANY)) any.add(bucket);
                else if (zones.isEmpty() || zones.contains("any")) bySet.computeIfAbsent(zones, k -> new ArrayList<>()).add(bucket);
                else for (String zone : zones) byZone.computeIfAbsent(zone, k -> new ArrayList<>()).add(bucket);
            }
            /** Lists holding every bucket whose zones on this side may hold {@code inner} (PolicyNormalization.zoneSuperset), and others. */
            List<List<Bucket>> holders(Set<String> inner, ZoneUniverse zones) {
                // A lone any is held by a lone any, and, when the zones of the targets are known, by a list naming all of them.
                if (inner.equals(ANY) && !zones.known()) return List.of(any);
                if (inner.equals(ANY)) inner = zones.zones();
                if (inner.isEmpty() || inner.contains("any")) return List.of(any, bySet.computeIfAbsent(inner, k -> new ArrayList<>()));
                List<Bucket> fewest = null;
                for (String zone : inner) {
                    var list = byZone.computeIfAbsent(zone, k -> new ArrayList<>());
                    if (fewest == null || list.size() < fewest.size()) fewest = list;
                }
                return List.of(any, fewest);
            }
        }
        private static final class Targets { final Side from = new Side(), to = new Side(); }
        private final Map<Set<String>, Targets> byInstallOn = new HashMap<>();
        private record Lookup(Key key, boolean intrazone) {}
        /** One rule key's superset search: the index lists it reads (chosen once, the side with fewer entries), how far each was read, and the hits. */
        private static final class Supersets {
            final List<List<Bucket>> lists; final int[] next; final List<Bucket> buckets = new ArrayList<>();
            Supersets(List<List<Bucket>> lists) { this.lists = lists; this.next = new int[lists.size()]; }
        }
        private final Map<Lookup, Supersets> supersets = new HashMap<>();
        /**
         * For {@link #unproven} of a rule whose zones are names only: per install-on key, every bucket, and the buckets
         * with a set mixing any with names (or empty) on from or to -- with the same install-on, only those can be
         * undecided against such a rule. Per rule key: how far each list was read, and whether an undecided prior was met.
         */
        private final Map<Set<String>, List<Bucket>> byTarget = new LinkedHashMap<>(), mixedByTarget = new HashMap<>();
        private static final class Named { final Map<Set<String>, int[]> read = new HashMap<>(); boolean found; }
        private final Map<Key, Named> named = new HashMap<>();
        private int count;
        /** A fully resolved rule of this scope has application-default as its service. */
        private boolean defaults;
        /** A fully resolved rule of this scope has opaque application identities. */
        private boolean identities;
        /** An enabled earlier rule of this scope had no resolved match and no partial prior, so no later rule can be proven clean. */
        boolean unknown;
        /** The first such rule in rule order: with {@link #unknown} set it keeps every later rule of the scope from being proven. */
        Rule unknownRule;
        /** Distinct partial priors in rule order (equal resolved dimensions answer every disjointness test alike). */
        private final List<Partial> partials = new ArrayList<>();
        private final Set<List<Object>> partialSeen = new HashSet<>();
        /** Each partial prior's placement-key number; placements are disjoint or not per (prior key, rule key), once. */
        private final Map<Map<String, Set<String>>, Integer> partialKeys = new HashMap<>();
        private int[] partialKey = new int[8];
        private final Map<Map<String, Set<String>>, byte[][]> placementMemo = new HashMap<>();
        /** Per later-rule dimensions: partial priors proven disjoint so far, and whether one was not; the answer only grows. */
        private final Map<List<Object>, int[]> partialState = new HashMap<>();
        /** X1: a partial prior whose resolved dimension does not contain the rule's is passed over ({@link PolicyNormalization#cannotCover}). */
        private final boolean nonContainment;
        /** The zones of the firewalls the scope's rules reach; a lone any is decided against them ({@link ZoneUniverse}). */
        private final ZoneUniverse zones;
        Earlier(Map<String, PolicyObject> objects, boolean zoneSupersets, boolean nonContainment, ZoneUniverse zones) {
            this.objects = objects; this.zoneSupersets = zoneSupersets; this.nonContainment = nonContainment; this.zones = zones;
        }
        private static Key key(Match m) { return new Key(m.placements().get("from"), m.placements().get("to"), m.placements().get("install-on")); }
        void add(Match match) {
            var bucket = buckets.computeIfAbsent(key(match), k -> {
                var b = new Bucket(k, match); keys.add(b);
                if (zoneSupersets) {
                    var targets = byInstallOn.computeIfAbsent(k.installOn(), t -> new Targets()); targets.from.add(k.from(), b); targets.to.add(k.to(), b);
                    byTarget.computeIfAbsent(k.installOn(), t -> new ArrayList<>()).add(b);
                    if (mixed(k.from()) || mixed(k.to())) mixedByTarget.computeIfAbsent(k.installOn(), t -> new ArrayList<>()).add(b);
                }
                return b;
            });
            int order = count++;
            defaults |= match.selectors().get(2).applicationDefault();
            identities |= !match.selectors().get(3).tokens().isEmpty();
            if (bucket.closed || !bucket.seen.add(match.selectors())) return;
            bucket.add(order, match);
            bucket.closed = match.selectors().stream().allMatch(Selector::any);
        }
        /**
         * The covering earlier rule, or null. A universal rule is looked up under its compatible keys first (the former
         * index); only when none of those covers, and only for Palo Alto, the buckets whose zones cover the rule's are
         * searched as well. An intrazone or interzone rule ({@link PolicyNormalization#typed}) is searched in the zone
         * superset buckets only. Either search takes the earliest covering prior it finds.
         */
        Match cover(Match match, Budget budget) {
            var key = key(match); long[] inner = bounds(match.selectors());
            String type = PolicyNormalization.ruleType(match.rule());
            Match[] best = {null}; int[] bestOrder = {Integer.MAX_VALUE};
            var lookups = new LinkedHashSet<Key>();
            if (type.equals("universal")) {
                for (var from : List.of(key.from(), ANY)) for (var to : List.of(key.to(), ANY)) lookups.add(new Key(from, to, key.installOn()));
                for (Key lookup : lookups) {
                    var bucket = buckets.get(lookup);
                    if (bucket != null) earliest(bucket, match, inner, best, bestOrder, budget);
                }
            } else if (!Set.of("intrazone", "interzone").contains(type)) return null;
            if (best[0] != null || !zoneSupersets) return best[0];
            for (Bucket bucket : supersets(key, type.equals("intrazone"), budget))
                if (!lookups.contains(bucket.key)) earliest(bucket, match, inner, best, bestOrder, budget);
            return best[0];
        }
        /** The bucket's first prior before {@code bestOrder} that contains all four selectors becomes the best. */
        private static void earliest(Bucket bucket, Match match, long[] inner, Match[] best, int[] bestOrder, Budget budget) {
            int[] orders = bucket.orders; long[] outer = bucket.bounds;
            for (int j = 0, n = bucket.matches.size(); j < n && orders[j] < bestOrder[0]; j++) {
                budget.spend();
                var prior = bucket.matches.get(j);
                // With standard ports (legacy analysis only, PolicyNormalization#defaultPortsHold) an application-default
                // prior can hold a rule, so only its address slots are a necessary condition.
                if (!bounded(outer, j * WIDTH, inner, PolicyNormalization.DEFAULT_PORTS.get() != null && defaults(prior, match) ? ADDRESS_WIDTH : WIDTH)) continue;
                if (Boolean.TRUE.equals(holds(prior.selectors(), match.selectors(), budget))) { best[0] = prior; bestOrder[0] = orders[j]; return; }
            }
        }
        /**
         * The buckets of this install-on key whose zones cover the rule key's. Candidates come from the zone index of one
         * side only -- whichever lists were shorter when the key was first looked up -- and each is tested once, one
         * budget unit each, and remembered; the hits only grow as buckets are added.
         */
        private List<Bucket> supersets(Key key, boolean intrazone, Budget budget) {
            var targets = byInstallOn.get(key.installOn());
            if (targets == null) return List.of();
            var state = supersets.computeIfAbsent(new Lookup(key, intrazone), k -> {
                var from = targets.from.holders(key.from(), zones); var to = targets.to.holders(intrazone ? key.from() : key.to(), zones);
                return new Supersets(size(from) <= size(to) ? from : to);
            });
            for (int i = 0; i < state.lists.size(); i++) {
                var list = state.lists.get(i);
                while (state.next[i] < list.size()) {
                    budget.spend();
                    var bucket = list.get(state.next[i]);
                    if (PolicyNormalization.zonesCover(bucket.key.from(), bucket.key.to(), key.from(), key.to(), intrazone, zones)) state.buckets.add(bucket);
                    state.next[i]++;
                }
            }
            return state.buckets;
        }
        private static int size(List<List<Bucket>> lists) { int n = 0; for (var list : lists) n += list.size(); return n; }
        /**
         * The earlier key's bearing on this rule's key is decided: it can cover (compatible, or Palo Alto with the same
         * install-on and covering zones; the cover search then compares the selectors), or it provably cannot (Palo Alto,
         * same install-on, a zone of the rule the prior does not name). Otherwise it is undecided.
         */
        private boolean placementDecided(Match prior, Match match) {
            if (compatible(prior, match)) return true;
            if (!zoneSupersets || !prior.placements().get("install-on").equals(match.placements().get("install-on"))) return false;
            var from = prior.placements().get("from"); var to = prior.placements().get("to");
            var laterFrom = match.placements().get("from"); var laterTo = match.placements().get("to");
            return PolicyNormalization.zonesCover(from, to, laterFrom, laterTo, false, zones) || PolicyNormalization.zonesCannotCover(from, to, laterFrom, laterTo, zones);
        }
        void add(Partial partial) {
            if (!partialSeen.add(Arrays.asList(partial.selectors(), partial.placements()))) return;
            int n = partials.size();
            if (n == partialKey.length) partialKey = Arrays.copyOf(partialKey, n * 2);
            partialKey[n] = partialKeys.computeIfAbsent(partial.placements(), k -> partialKeys.size());
            partials.add(partial);
        }
        /**
         * True unless every partial prior of this scope is proven {@code disjoint} from the match or (X1) provably unable
         * to cover it ({@link PolicyNormalization#cannotCover}). This is the only question X1 changes: "may some partial
         * prior be the single earlier rule that covers this rule", never whether an earlier rule overlaps it. The work is spent from
         * {@code side} (the rule's own window, a separate pool); running out of it is "not proven", never a budget verdict.
         */
        boolean partialOverlap(Match match, Budget side) {
            if (partials.isEmpty()) return false;
            var state = partialState.computeIfAbsent(List.of(match.selectors(), match.placements()), k -> new int[2]);
            // 0 = not yet evaluated, 1 = placements disjoint, 2 = not disjoint; one entry per partial placement key.
            var memo = placementMemo.computeIfAbsent(match.placements(), k -> new byte[1][0]);
            if (memo[0].length < partialKeys.size()) memo[0] = Arrays.copyOf(memo[0], Math.max(partialKeys.size(), 2 * memo[0].length));
            byte[] placed = memo[0];
            try {
                while (state[1] == 0 && state[0] < partials.size()) {
                    side.spend();
                    var prior = partials.get(state[0]); int key = partialKey[state[0]];
                    if (placed[key] == 0) placed[key] = (byte) (PolicyNormalization.disjoint(prior.placements(), match.placements(), objects) ? 1 : 2);
                    // X1: a prior that provably cannot cover the rule is passed over whatever its placement, as a full prior is.
                    if (placed[key] == 2 && !disjoint(prior, match, side) && !(nonContainment && PolicyNormalization.cannotCover(prior, match, side))) state[1] = 1;
                    else state[0]++;
                }
            } catch (Unknown limit) { return true; }
            return state[1] == 1;
        }
        /**
         * The earliest partial prior (rule order) that {@link #partialOverlap} could not prove disjoint from the match:
         * the scan stops at the first one, or at the one it ran out of work on. Call only after it returned true.
         */
        Rule partialBlocker(Match match) {
            var state = partialState.get(List.of(match.selectors(), match.placements()));
            return state == null || state[0] >= partials.size() ? null : partials.get(state[0]).rule();
        }
        /**
         * True once any earlier key overlaps this rule's key while whether it can cover the rule is undecided
         * ({@link #placementDecided}); the answer only grows. Such a prior (unequal install-on, or zones that cannot be
         * compared) might cover the rule, so the rule stays UNKNOWN.
         */
        boolean unproven(Match match, Budget budget) {
            var key = key(match);
            if (zoneSupersets && names(key.from()) && names(key.to())) return unprovenNamed(match, key, budget);
            var state = overlap.computeIfAbsent(key, k -> new int[2]);
            while (state[1] == 0 && state[0] < keys.size()) {
                budget.spend();
                var prior = keys.get(state[0]).first;
                if (!disjoint(prior, match, objects) && !placementDecided(prior, match)) state[1] = 1;
                state[0]++;
            }
            return state[1] == 1;
        }
        /**
         * {@link #unproven} for a rule whose from- and to-zones are names only. A prior with the same install-on whose zones
         * are names or a lone any on both sides is always decided against it ({@link PolicyNormalization#zoneHolds}), so
         * only the mixed buckets of its own install-on and every bucket of another install-on are read: the same answer as
         * the full scan, without walking every earlier key.
         */
        private boolean unprovenNamed(Match match, Key key, Budget budget) {
            var state = named.computeIfAbsent(key, k -> new Named());
            for (var entry : byTarget.entrySet()) {
                if (state.found) break;
                var list = entry.getKey().equals(key.installOn()) ? mixedByTarget.getOrDefault(entry.getKey(), List.of()) : entry.getValue();
                int[] read = state.read.computeIfAbsent(entry.getKey(), t -> new int[1]);
                while (!state.found && read[0] < list.size()) {
                    budget.spend();
                    var prior = list.get(read[0]).first;
                    if (!disjoint(prior, match, objects) && !placementDecided(prior, match)) state.found = true;
                    read[0]++;
                }
            }
            return state.found;
        }
        /**
         * For a rule {@link #unproven} answered true for: whether some earlier prior whose placement relation to the
         * rule is undecided ({@link #placementDecided} false, placements not disjoint -- the same test) also contains
         * all four of the rule's selectors. Both rules are full matches, so every selector is resolved and {@code
         * contains} is exact: a prior failing it on one dimension leaves a packet of the rule outside the prior (a
         * match is the product of its dimensions, resolved selectors are never empty), so it cannot cover the rule
         * in any placement. Bucket deduplication keeps this exact: a dropped prior repeats a kept prior's selectors or
         * follows a kept all-any prior of its bucket. Work comes from {@code pass}, a pool of its own; running out of
         * it answers true, the former verdict.
         */
        boolean undecidedMayCover(Match match, Budget pass) {
            try {
                var state = undecided.computeIfAbsent(key(match), k -> new Undecided());
                while (state.read < keys.size()) {
                    pass.spend();
                    var bucket = keys.get(state.read);
                    if (!disjoint(bucket.first, match, objects) && !placementDecided(bucket.first, match)) state.buckets.add(bucket);
                    state.read++;
                }
                long[] inner = bounds(match.selectors());
                for (Bucket bucket : state.buckets) {
                    for (int j = 0, n = bucket.matches.size(); j < n; j++) {
                        pass.spend();
                        var prior = bucket.matches.get(j);
                        // Undecided (holds null) may cover too; then only the bounds of the dimensions holds still needs are necessary.
                        if (!bounded(bucket.bounds, j * WIDTH, inner, width(prior, match))) continue;
                        if (!Boolean.FALSE.equals(holds(prior.selectors(), match.selectors(), pass))) return true;
                    }
                }
                return false;
            } catch (Unknown limit) { return true; }
        }
        /** Per rule key: how far the earlier keys were read for {@link #undecidedMayCover}, and the undecided buckets found. */
        private static final class Undecided { int read; final List<Bucket> buckets = new ArrayList<>(); }
        private final Map<Key, Undecided> undecided = new HashMap<>();
        private static boolean names(Set<String> zones) { return !zones.isEmpty() && !zones.contains("any"); }
        private static boolean mixed(Set<String> zones) { return zones.isEmpty() || zones.contains("any") && zones.size() > 1; }
        /**
         * Per selector and range family the lowest start and highest end of the merged (sorted) ranges; [MIN, MAX] for
         * any and [MAX, MIN] for an absent family. Outer [lo, hi] holding inner [lo, hi] for every slot is then a
         * necessary condition for {@code contains}: any holds everything, nothing but any holds any, an absent outer
         * family holds no present inner one, and an absent inner family is held by everything. Other families are
         * not summarised, which only lets more candidates through to the exact range walk.
         */
        private static long[] bounds(List<Selector> selectors) {
            long[] out = new long[WIDTH]; int at = 0;
            for (Selector s : selectors) for (String family : FAMILIES) {
                // A source-port family (PolicyNormalization#sourceFamily) counts towards its protocol's slot: the bound
                // stays a necessary condition for containment whichever source ports either side restricts.
                long lo = Long.MAX_VALUE, hi = Long.MIN_VALUE;
                for (var entry : s.ranges().entrySet()) {
                    if (!PolicyNormalization.protocol(entry.getKey()).equals(family) || entry.getValue().isEmpty()) continue;
                    lo = Math.min(lo, entry.getValue().get(0).start()); hi = Math.max(hi, entry.getValue().get(entry.getValue().size() - 1).end());
                }
                out[at++] = s.any() ? Long.MIN_VALUE : lo;
                out[at++] = s.any() ? Long.MAX_VALUE : hi;
            }
            return out;
        }
        private static boolean bounded(long[] outer, int at, long[] inner) { return bounded(outer, at, inner, WIDTH); }
        /** {@link #bounded} over the first {@code width} slots only ({@link #ADDRESS_WIDTH}: source and destination). */
        private static boolean bounded(long[] outer, int at, long[] inner, int width) {
            for (int k = 0; k < width; k += 2) if (outer[at + k] > inner[k] || outer[at + k + 1] < inner[k + 1]) return false;
            return true;
        }
        private static boolean defaults(Match prior, Match match) {
            return prior.selectors().get(2).applicationDefault() || match.selectors().get(2).applicationDefault();
        }
        private static boolean identities(Match prior, Match match) {
            return !prior.selectors().get(3).tokens().isEmpty() || !match.selectors().get(3).tokens().isEmpty();
        }
        /**
         * The bound slots that are necessary for {@link PolicyNormalization#holds} not to answer FALSE: all four
         * dimensions; with application-default on one side source and destination only; with an opaque application
         * identity on one side source, destination and service (holds then decides the applications without FALSE).
         */
        private static int width(Match prior, Match match) {
            return defaults(prior, match) ? ADDRESS_WIDTH : identities(prior, match) ? SERVICE_WIDTH : WIDTH;
        }
        /**
         * For a rule no earlier rule provably covers: the reason when a coverage candidate ({@link #cover}'s compatible
         * and zone superset buckets, the same placements) may cover it ({@link PolicyNormalization#holds} undecided),
         * else null. {@link #DEFAULT_PORTS_UNKNOWN} when such a pair has application-default on one side, otherwise
         * {@link #APPLICATION_OVERLAP_UNKNOWN}. Only pairs with application-default or an opaque application identity
         * on one side can be undecided, so a scope without either answers null without any work.
         */
        String mayCover(Match match, Budget budget) {
            if (!defaults && !identities && !match.selectors().get(2).applicationDefault() && match.selectors().get(3).tokens().isEmpty()) return null;
            var key = key(match); long[] inner = bounds(match.selectors());
            var lookups = new LinkedHashSet<Key>();
            for (var from : List.of(key.from(), ANY)) for (var to : List.of(key.to(), ANY)) lookups.add(new Key(from, to, key.installOn()));
            List<Bucket> candidates = new ArrayList<>();
            for (Key lookup : lookups) { var bucket = buckets.get(lookup); if (bucket != null) candidates.add(bucket); }
            if (zoneSupersets) for (Bucket bucket : supersets(key, false, budget)) if (!lookups.contains(bucket.key)) candidates.add(bucket);
            boolean overlap = false;
            for (Bucket bucket : candidates)
                for (int j = 0, n = bucket.matches.size(); j < n; j++) {
                    budget.spend();
                    var prior = bucket.matches.get(j);
                    boolean defaults = defaults(prior, match);
                    if (!defaults && (overlap || !identities(prior, match)) || !bounded(bucket.bounds, j * WIDTH, inner, width(prior, match))) continue;
                    if (holds(prior.selectors(), match.selectors(), budget) == null) {
                        if (defaults) return DEFAULT_PORTS_UNKNOWN;
                        overlap = true;
                    }
                }
            return overlap ? APPLICATION_OVERLAP_UNKNOWN : null;
        }
    }
    /**
     * The inventory-join reasons for objects this rule's selectors reach that the join supplied (group members the
     * dictionary did not carry) or filled (dictionary objects without values); empty when none.
     */
    private static Set<String> joined(Rule rule, Map<String, PolicyObject> snapshotObjects, Map<String, PolicyObject> breadthObjects) {
        var out = new LinkedHashSet<String>();
        var pending = new ArrayDeque<String>();
        for (var cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) pending.addAll(cell.refs());
        var seen = new HashSet<String>();
        while (!pending.isEmpty() && seen.size() < PolicyRuleMetrics.RULE_BUDGET) {
            String id = pending.removeFirst();
            if (!seen.add(id)) continue;
            var object = breadthObjects.get(id);
            if (object == null) continue;
            var stored = snapshotObjects.get(id);
            if (!object.equals(stored))
                out.add(stored == null || "UNRESOLVED".equals(stored.status()) ? PolicyRuleMetrics.INVENTORY : PolicyRuleMetrics.VALUES_INVENTORY);
            pending.addAll(object.members());
        }
        return out;
    }
    static final String ZONE_RULE_TYPE = "zone rule type constraint";
    /** The verdict for a rule fully covered by {@code prior}, adding its finding. */
    private static String covered(Rule prior, Rule rule, List<Finding> findings) {
        boolean same = sameAction(prior, rule);
        // An earlier Apply Layer rule makes this rule unreachable, but its inline layer's verdict is not
        // analysed: never reached (REDUNDANT), never an action conflict.
        boolean inlineCover = !same && applyLayer(prior);
        String status = same || inlineCover ? "REDUNDANT" : "CONFLICT";
        findings.add(finding(status.equals("CONFLICT") ? "conflict" : "shadowed", status.equals("CONFLICT") ? "HIGH" : "MEDIUM",
            status.equals("CONFLICT") ? "Earlier enabled rule fully covers this match with a different action."
                : inlineCover ? INLINE_LAYER_COVER : "Earlier enabled rule fully covers this match with the same action."));
        return status;
    }
    /** The earlier universal rule covering an intrazone/interzone rule, or null (not resolvable, not covered, or out of its budget). */
    private static Match typedCover(PolicySnapshot snapshot, Section section, Rule rule, Earlier earlier, Budget typedBudget, Resolver typedResolver, int ruleLimit, boolean upperBound) {
        try {
            typedBudget.rule(ruleLimit);
            var typed = PolicyNormalization.typed(snapshot, section, rule, typedResolver, upperBound);
            return typed == null ? null : earlier.cover(typed, typedBudget);
        } catch (Unknown limit) { return null; }
    }
    private static Finding finding(String cls, String severity, String evidence) { return new Finding(cls, severity, evidence); }
    private static Finding unknown(String evidence) { return finding("unknown", "LOW", evidence); }
    private static boolean accepting(String action) { return PolicyNormalization.ALLOWING_ACTIONS.contains(action); }
    /**
     * Same action for REDUNDANT versus CONFLICT. Two Check Point "Apply Layer" rules act alike only when they apply the
     * same inline layer (same opaque reference); other rules carry no inline-layer reference, so this is action equality.
     */
    /** A resolved coverage candidate with action "Apply Layer" is a Check Point rule naming exactly one inline layer. */
    static boolean applyLayer(Rule rule) {
        return rule.action().equals("Apply Layer") && rule.extras().getOrDefault("inline-layer", List.of()).size() == 1;
    }
    static boolean sameAction(Rule covering, Rule covered) {
        return covering.action().equals(covered.action())
            && covering.extras().getOrDefault("inline-layer", List.of()).equals(covered.extras().getOrDefault("inline-layer", List.of()));
    }
    /**
     * The unused verdict from the counter exactly as the management server returned it (PO 2026-12-09, design section 9 item 2): a
     * rule is unused when the manager's last-hit date is older than the threshold at counter collection time, or when the manager
     * reports zero hits and no last-hit date. No counter window is guessed (no rule-age bound, no reset assumption). A counter the
     * manager did not return, a target that did not answer, an unreadable date, or hits without any last-hit date stay UNKNOWN.
     */
    private static String unused(PolicySnapshot snapshot, Rule rule, int days, List<Finding> findings) {
        var h = rule.hitCounts(); String window = COUNTERS_AS_REPORTED;
        if (h != null && HitCounts.NOT_ON_FIREWALL.equals(h.counterState())) {
            findings.add(unknown(NOT_ON_FIREWALL_YET)); return window;
        }
        if (h == null || h.hits() == null || h.hits() < 0 || parse(h.collectedAt()) == null) {
            findings.add(unknown("Hit counts were not collected or are invalid.")); addGaps(h, findings); return window;
        }
        if (targetMissing(snapshot, h)) {
            findings.add(unknown("Hit counts are missing for a target.")); addGaps(h, findings); return window;
        }
        Instant at = parse(h.collectedAt()), last = parse(h.lastHit());
        if (h.lastHit() != null && (last == null || last.isAfter(at))) {
            findings.add(unknown("Last-hit timestamp is invalid.")); return window;
        }
        if (last != null) {
            if (!last.isAfter(at.minus(Duration.ofDays(days)))) findings.add(finding("unused", "LOW", "Last hit predates the threshold at counter collection time."));
        } else if (h.hits() == 0) findings.add(finding("unused", "LOW", ZERO_HITS_NO_LAST_HIT));
        else findings.add(unknown("Last-hit time was not collected."));
        return window;
    }
    /**
     * A per-target counter breakdown that some target did not answer: a member breakdown with a null counter, or (device
     * counters) a snapshot target with no breakdown row of the same opaque device id and context (design 3.3, "every
     * target answered"). The Palo Alto aggregate leaves the sum null when a target is missing.
     */
    static boolean targetMissing(PolicySnapshot snapshot, HitCounts h) {
        if (h == null) return false;
        return !h.missingGroups().isEmpty() || h.firewalls().stream().anyMatch(f -> f.hits() == null) || "device".equals(h.source()) && snapshot.metadata().targets().stream()
            .anyMatch(t -> h.firewalls().stream().noneMatch(f -> f.deviceId().equals(t.deviceId()) && Objects.equals(f.context(), t.context())));
    }
    private static void addGaps(HitCounts h, List<Finding> findings) {
        PanDescendantHits.gaps(h).forEach(gap -> findings.add(unknown(gap)));
    }
    private static Instant parse(String value) { try { return Instant.parse(value); } catch (RuntimeException invalid) { return null; } }

}
