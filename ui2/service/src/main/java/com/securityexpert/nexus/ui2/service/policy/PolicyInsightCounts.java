package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.*;

import static com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.*;

/**
 * Policy Insights S4 (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED 2026-12-17): the one
 * authority that turns a {@link PolicyInsights.Report} into stored count rows (section 4) and stored rows back into the queue cards
 * (section 4 "What S5/S6 derive from this"). Counts and closed words only: an engine sentence becomes a closed reason code
 * ({@link #reasonCode}), never stored text; an unmapped sentence is {@code UNLISTED} and still counted.
 *
 * <p>The card function is the Java port of {@code policyInsightActions.ts} ({@code belongsToQueue}, {@code defaultSubFilter},
 * {@code queueNotEvaluable}, {@code queueCardSummaries}, {@code extraCardCounts}): a card is a pure function of the rows of one header, so a
 * later card change changes this function, never the stored history. What the stored grain cannot carry is said, not guessed: the
 * Disabled card's "observed 90 days or more" split rests on per-rule observation times that S4 does not store (no I8 sub-kind, Q11).</p>
 */
public final class PolicyInsightCounts {
    private PolicyInsightCounts() {}

    /**
     * Version of the counting rules (which sub-kinds and reason codes exist, how a report becomes rows). A trend never joins two versions
     * silently; a change here makes every current collection due again under the new version.
     * Version 2 (PO 2026-12-23): I10 is offered on the vendor's last-hit date or a vendor rule date, not only after Overwatch's own
     * observation days, so the unused counts of version 1 mean something else.
     * Version 3 (2026-12-25): a Palo Alto rule is judged over its own firewalls and those of the child device groups, so the
     * counts of version 2 mean something else.
     * Version 4 (PO 2026-12-25): a real change of a rule inside the unused window voids the vendor date that proved its age, so
     * the unused counts of version 3 mean something else.
     * Version 5 (PO 2026-12-26): the Check Point port forms {@code >N} and {@code <N} are read as ranges, so rules that
     * were unresolved for them are now judged.
     * Version 6 (2026-12-26): a cluster object's addresses are read from its members (amendment G1 second source), so the
     * shadowing counts of version 5 mean something else.
     * Version 7 (PO 2026-12-26): an allow rule with a large network in source and in destination is High, and a large IPv4
     * range counts as a large network, so the I6 counts of version 6 mean something else.
     * Version 8 (PO 2026-12-30): a narrow rule directly above the wide rule that contains it is no merge, so the I5 merge
     * counts of version 7 mean something else. Such a finding is stored as I5 with the sub-kind REDUNDANT (the sub-kinds are
     * closed by a database check).
     */
    public static final int DEFINITION_VERSION = 8;

    /** Engine sentence or word -> closed reason code; one constant (contract U3), enumerated from source. */
    static final Map<String, String> REASON_CODES = reasonCodes();

    private static Map<String, String> reasonCodes() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(PolicyInsights.I6_UNKNOWN, "I6_PERMISSIVENESS_UNKNOWN");
        m.put(PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE, "LEDGER_UNREADABLE");
        m.put(PolicyInsightsUnusedMemberFacts.LEDGER_EMPTY, "LEDGER_EMPTY");
        m.put(PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, "RULE_KEY_MISSING");
        m.put(PolicyInsightsObservedNarrower.LEDGER_UNREADABLE, "LEDGER_UNREADABLE");
        m.put(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, "UNDER_OBSERVATION");
        m.put(PolicyInsightsObservedNarrower.TOO_DIVERSE_REASON, "TOO_DIVERSE");
        m.put(PolicyInsightsObservedNarrower.TOO_DIVERSE_TO_REPLACE_REASON, "TOO_DIVERSE_TO_REPLACE");
        m.put(PolicyInsightsObservedNarrower.CELL_NOT_RESOLVED_REASON, "CELL_NOT_RESOLVED");
        m.put(PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE, "VALUE_SET_UNREADABLE");
        m.put(PolicyInsightsObservedNarrower.RULE_KEY_MISSING, "RULE_KEY_MISSING");
        m.put(PolicyInsights.I11_LEDGER_PAN, "LEDGER_OBJECT_NOT_EVALUATED_PAN");
        m.put("Hit counts were not collected or are invalid.", "HITS_NOT_COLLECTED");
        m.put(PolicyInsights.HITS_TARGET_MISSING, "HITS_TARGET_MISSING");
        // No stored code of its own: the reason column is closed by a database check, and a rule no firewall lists has no counter.
        m.put(PolicyHygiene.NOT_ON_FIREWALL_YET, "HITS_NOT_COLLECTED");
        m.put(PolicyInsights.I11_NOT_COLLECTED, "OBJECT_INVENTORY_NOT_COLLECTED");
        m.put(PolicyInsights.I12_NOT_COMPARABLE, "OBJECTS_NOT_COMPARABLE");
        m.put(PanObjectInsights.SCOPE_FAILED, "PAN_SCOPE_FAILED");
        m.put(PanObjectInsights.SCOPE_OLDER_RUN, "PAN_SCOPE_OLDER_RUN");
        m.put(PanObjectInsights.NO_SNAPSHOT, "PAN_NO_SNAPSHOT");
        m.put(PanObjectInsights.SNAPSHOT_INCOMPLETE, "PAN_SNAPSHOT_INCOMPLETE");
        m.put(PanObjectInsights.AMBIGUOUS, "PAN_AMBIGUOUS");
        m.put(PanObjectInsights.PRECEDENCE, "PAN_PRECEDENCE");
        m.put(PanObjectInsights.DYNAMIC_OBJECT, "PAN_DYNAMIC_OBJECT");
        m.put(PanObjectInsights.DYNAMIC_GROUP, "PAN_DYNAMIC_GROUP");
        // The I3/I4/I5/I7 passes share one closed reason set (PolicyUnionCover.NOT_EVALUABLE_REASONS) plus the budget word.
        m.put(PolicyUnionCover.UNSUPPORTED_VENDOR, "UNSUPPORTED_RULEBASE");
        m.put(PolicyUnionCover.INCOMPLETE, "SNAPSHOT_INCOMPLETE");
        m.put(PolicyUnionCover.ORDER_UNPROVEN, "ORDER_UNPROVEN");
        m.put(PolicyUnionCover.NOT_RESOLVED, "NOT_RESOLVED");
        m.put(PolicyUnionCover.OPAQUE, "OPAQUE");
        m.put(PolicyUnionCover.BUDGET, "ANALYSIS_BUDGET");
        // Advisory failures of a rule-complete collection (PolicySnapshot.ADVISORY_REASONS) and its explicit UNKNOWN NAT part.
        m.put("POLICY_HITS_UNAVAILABLE", "POLICY_HITS_UNAVAILABLE");
        m.put("POLICY_DB_INVENTORY_WRITE_FAILED", "POLICY_DB_INVENTORY_WRITE_FAILED");
        m.put(PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT_PART_UNKNOWN");
        return Collections.unmodifiableMap(m);
    }

    /** The closed code of an engine sentence or failure word; {@code UNLISTED} for one no code names (counted, never dropped). */
    static String reasonCode(String sentence) {
        String code = sentence == null ? null : REASON_CODES.get(sentence);
        return code != null ? code : UNLISTED;
    }

    /** The stored rule counts and denominators of a counted collection. */
    static Facts facts(PolicySnapshot snapshot, PolicyInsights.Report report) {
        var r = snapshot.ruleCounts();
        var c = report.counts();
        return new Facts(r.access(), r.inlineLayer(), r.nat(), r.other(), r.inheritedAccess(), r.inheritedNat(),
            c.rules(), c.disabledRules(), c.outsideSecurityRules(), c.hitsCollected(), c.hitsMissing());
    }

    /** The I9 sub-kind as stored ({@code policyInsightActions.ts i9SubKind}; the wire name EXPIRING_14D is stored as EXPIRING). */
    static String scheduleSubKind(PolicyInsights.Insight insight) {
        Object explicit = insight.counter() == null ? null : insight.counter().get("scheduleSubKind");
        if (PolicyInsights.EXPIRED.equals(explicit)) return EXPIRED;
        if (PolicyInsights.EXPIRING_14D.equals(explicit)) return EXPIRING;
        if (PolicyInsights.SCHEDULE_UNKNOWN.equals(explicit)) return SCHEDULE_UNKNOWN;
        if (PolicyInsights.NOT_EVALUABLE.equals(insight.grade())) return SCHEDULE_UNKNOWN;
        return insight.evidence().stream().anyMatch(PolicyHygiene::isExpiringEvidence) ? EXPIRING : EXPIRED;
    }

    /** The stored sub-kind of one insight (contract Q11): I9 schedule kind, I1-I4 shadow kind, I10 unused kind; NONE elsewhere. */
    static String subKind(PolicyInsights.Insight insight) {
        String type = insight.type();
        if ("I9".equals(type)) return scheduleSubKind(insight);
        if (PolicyInsights.NOT_EVALUABLE.equals(insight.grade())) return NONE;
        switch (type) {
            case "I1": return REDUNDANT;
            case "I2": return CONFLICT;
            case "I3": {
                Object action = insight.counter() == null ? null : insight.counter().get("coverAction");
                return PolicyUnionCover.DIFFERENT.equals(action) || PolicyUnionCover.INLINE_LAYER.equals(action) ? CONFLICT : REDUNDANT;
            }
            case "I4": return PARTIAL;
            case "I5": return insight.counter() != null && PolicyMerge.NARROW_ABOVE_WIDE.equals(insight.counter().get("mergeResult")) ? REDUNDANT : NONE;
            case "I10": {
                Map<String, Object> counter = insight.counter() == null ? Map.of() : insight.counter();
                Object hits = counter.get("hits");
                boolean zero = hits instanceof Number n && n.longValue() == 0 && n.doubleValue() == 0 || "zero".equals(counter.get("level"));
                Object lastHit = counter.get("lastHit");
                return (lastHit == null || "".equals(lastHit)) && zero ? ZERO_HITS : OLD_LAST_HIT;
            }
            default: return NONE;
        }
    }

    private record FindingKey(String type, String grade, String subKind) {}
    private record NeKey(String type, String reason, String scope) {}

    /**
     * The count rows of one rule-complete collection (contract section 4): 14 TYPE_TOTAL rows, one FINDING row per non-zero (type, grade,
     * sub-kind), one NOT_EVALUABLE row per engine not-evaluable entry (the package list, the I3/I4/I5/I7 pass lists and the shadow
     * engine's not-readable rules), one ADVISORY row per advisory failure reason of the snapshot. A zero is explicit on TYPE_TOTAL only; a
     * type that is not evaluable for the whole package and found nothing has a null total, never 0.
     */
    static List<CountRow> rows(PolicySnapshot snapshot, PolicyInsights.Report report) {
        Map<FindingKey, Integer> findings = new LinkedHashMap<>();
        for (var insight : report.insights()) {
            findings.merge(new FindingKey(insight.type(), insight.grade(), subKind(insight)), 1, Integer::sum);
        }
        Map<NeKey, Integer> notEvaluable = new LinkedHashMap<>();
        Set<NeKey> packageWide = new LinkedHashSet<>();
        for (var ne : report.notEvaluable()) {
            String scope = ne.rules() != null ? SCOPE_RULES : ne.objects() != null ? SCOPE_OBJECTS : SCOPE_PACKAGE;
            var key = new NeKey(ne.insightType(), reasonCode(ne.evidence()), scope);
            if (SCOPE_PACKAGE.equals(scope)) packageWide.add(key);
            else notEvaluable.merge(key, ne.rules() != null ? ne.rules() : ne.objects(), Integer::sum);
        }
        passRows(notEvaluable, "I3", report.unionCover() == null ? List.of() : report.unionCover().notEvaluable(), "unionReason");
        passRows(notEvaluable, "I4", report.partialShadow() == null ? List.of() : report.partialShadow().notEvaluable(), "partialReason");
        passRows(notEvaluable, "I5", report.merge() == null ? List.of() : report.merge().notEvaluable(), "mergeReason");
        passRows(notEvaluable, "I7", report.safeReorder() == null ? List.of() : report.safeReorder().notEvaluable(), "reorderReason");
        // The shadow engine's rules whose own selectors could not be read (the Shadowed card's "+N not evaluable"), stored under I1.
        if (report.counts().notReadable() > 0) notEvaluable.merge(new NeKey("I1", "SHADOW_NOT_READABLE", SCOPE_RULES), report.counts().notReadable(), Integer::sum);

        Set<String> wholePackageTypes = new HashSet<>();
        packageWide.forEach(k -> wholePackageTypes.add(k.type()));
        List<CountRow> out = new ArrayList<>();
        for (String type : PolicyInsights.TYPES) {
            int total = report.byType().getOrDefault(type, 0);
            out.add(new CountRow(TYPE_TOTAL, type, NONE, NONE, NONE, NONE, total == 0 && wholePackageTypes.contains(type) ? null : total));
        }
        findings.forEach((k, n) -> out.add(new CountRow(FINDING, k.type(), k.grade(), k.subKind(), NONE, NONE, n)));
        notEvaluable.forEach((k, n) -> out.add(new CountRow(NOT_EVALUABLE, k.type(), PolicyInsights.NOT_EVALUABLE, NONE, k.reason(), k.scope(), n)));
        // A package-wide row with the same type and code as a counted one is still its own row (scope is part of the key).
        packageWide.forEach(k -> out.add(new CountRow(NOT_EVALUABLE, k.type(), PolicyInsights.NOT_EVALUABLE, NONE, k.reason(), SCOPE_PACKAGE, null)));
        Map<String, Integer> advisory = new LinkedHashMap<>();
        for (var failure : snapshot.failures()) {
            if (PolicySnapshot.ADVISORY_REASONS.contains(failure.reason()) || PolicySnapshot.unknownPart(failure)) {
                advisory.merge(reasonCode(failure.reason()), 1, Integer::sum);
            }
        }
        advisory.forEach((code, n) -> out.add(new CountRow(ADVISORY, NONE, NONE, NONE, code, NONE, n)));
        return List.copyOf(out);
    }

    private static void passRows(Map<NeKey, Integer> into, String type, List<Map<String, Object>> pass, String reasonKey) {
        for (var row : pass) {
            Object reason = row.get(reasonKey), rules = row.get("rules");
            if (rules instanceof Number n && n.intValue() > 0) {
                into.merge(new NeKey(type, reasonCode(reason instanceof String s ? s : null), SCOPE_RULES), n.intValue(), Integer::sum);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------------ card function

    /** The six queue slugs, in card order ({@code ACTION_QUEUE_ORDER}). */
    public static final List<String> QUEUES = List.of("expired", "disabled", "shadowed", "unused", "broad", "reorder");
    private static final Map<String, Set<String>> QUEUE_TYPES = Map.of(
        "expired", Set.of("I9"), "disabled", Set.of("I8"), "shadowed", Set.of("I1", "I2", "I3", "I4"), "unused", Set.of("I10"),
        "broad", Set.of("I6", "I13", "I14"), "reorder", Set.of("I5", "I7"));

    /**
     * One queue card from stored rows. {@code count} is null when the card cannot be counted for this package (whole package not
     * evaluable; Unused with no counter returned); {@code rowCount} is the number of rows the card's default view lists;
     * {@code notEvaluable} is the "+N not evaluable" number (null when only package-wide reasons exist); {@code breakdown} holds the
     * card's sub-counts by closed key.
     */
    public record Card(String queue, Integer count, int rowCount, Integer notEvaluable, boolean wholePackage, Map<String, Integer> breakdown) {}
    /** The two cards no queue owns: object findings (I11, I12) and the findings of grade NOT_EVALUABLE; {@code all} sums every card. */
    public record Extra(int objects, int notEvaluable, int all) {}

    private static int findings(List<CountRow> rows, java.util.function.Predicate<CountRow> test) {
        int n = 0;
        for (var r : rows) if (FINDING.equals(r.rowKind()) && r.itemCount() != null && test.test(r)) n += r.itemCount();
        return n;
    }
    private static boolean ne(CountRow r) { return PolicyInsights.NOT_EVALUABLE.equals(r.evidenceGrade()); }

    /** The "+N" of the package-level NOT_EVALUABLE rows of {@code types} and whether one of them covers the whole package. */
    private record PackageNe(int count, boolean wholePackage) {}
    private static PackageNe packageNe(List<CountRow> rows, Set<String> types) {
        int n = 0; boolean whole = false;
        for (var r : rows) {
            if (!NOT_EVALUABLE.equals(r.rowKind()) || !types.contains(r.insightType())) continue;
            if (SCOPE_PACKAGE.equals(r.scope())) whole = true;
            else if (r.itemCount() != null) n += r.itemCount();
        }
        return new PackageNe(n, whole);
    }

    /**
     * The six cards of one header ({@code queueCardSummaries}). {@code facts} are the header's denominators (null when NOT_COUNTED: then
     * no card is computed and the caller shows UNKNOWN, never zero).
     */
    public static List<Card> cards(List<CountRow> rows, Facts facts) {
        if (facts == null) return List.of();
        List<Card> out = new ArrayList<>();
        // 1. Expired or expiring: I9 rows other than SCHEDULE_UNKNOWN; schedule-unknown rows are the "+N".
        {
            int ended = findings(rows, r -> "I9".equals(r.insightType()) && EXPIRED.equals(r.subKind()));
            int expiring = findings(rows, r -> "I9".equals(r.insightType()) && EXPIRING.equals(r.subKind()));
            int unknown = findings(rows, r -> "I9".equals(r.insightType()) && SCHEDULE_UNKNOWN.equals(r.subKind()));
            var pkg = packageNe(rows, QUEUE_TYPES.get("expired"));
            out.add(card("expired", ended + expiring, unknown + pkg.count(), pkg.wholePackage(),
                Map.of("ended", ended, "expiring", expiring, "scheduleUnknown", unknown)));
        }
        // 2. Disabled: I8 rows of any grade but NOT_EVALUABLE.
        {
            int rowsN = findings(rows, r -> "I8".equals(r.insightType()) && !ne(r));
            int neRows = findings(rows, r -> "I8".equals(r.insightType()) && ne(r));
            var pkg = packageNe(rows, QUEUE_TYPES.get("disabled"));
            out.add(card("disabled", rowsN, neRows + pkg.count(), pkg.wholePackage(), Map.of()));
        }
        // 3. Shadowed: I1-I4 rows other than NOT_EVALUABLE, split redundant / conflict / partial.
        {
            Set<String> types = QUEUE_TYPES.get("shadowed");
            int redundant = findings(rows, r -> types.contains(r.insightType()) && !ne(r) && REDUNDANT.equals(r.subKind()));
            int conflict = findings(rows, r -> types.contains(r.insightType()) && !ne(r) && CONFLICT.equals(r.subKind()));
            int partial = findings(rows, r -> types.contains(r.insightType()) && !ne(r) && PARTIAL.equals(r.subKind()));
            int all = findings(rows, r -> types.contains(r.insightType()) && !ne(r));
            int neRows = findings(rows, r -> types.contains(r.insightType()) && ne(r));
            var pkg = packageNe(rows, types);
            out.add(card("shadowed", all, neRows + pkg.count(), pkg.wholePackage(),
                Map.of("redundant", redundant, "conflict", conflict, "partial", partial)));
        }
        // 4. Unused: I10 rows other than NOT_EVALUABLE; null when the manager returned no counter at all.
        {
            int all = findings(rows, r -> "I10".equals(r.insightType()) && !ne(r));
            int oldLastHit = findings(rows, r -> "I10".equals(r.insightType()) && !ne(r) && OLD_LAST_HIT.equals(r.subKind()));
            int zeroHits = findings(rows, r -> "I10".equals(r.insightType()) && !ne(r) && ZERO_HITS.equals(r.subKind()));
            int neRows = findings(rows, r -> "I10".equals(r.insightType()) && ne(r));
            var pkg = packageNe(rows, QUEUE_TYPES.get("unused"));
            int total = Math.max(facts.hitsMissing(), Math.max(pkg.count(), neRows));
            boolean noHitsCollected = facts.hitsCollected() == 0 && facts.hitsMissing() > 0;
            boolean whole = pkg.wholePackage() || facts.hitsCollected() == 0 && total > 0;
            Map<String, Integer> breakdown = Map.of("oldLastHit", oldLastHit, "zeroHits", zeroHits, "noCounterReturned", total);
            out.add(new Card("unused", noHitsCollected ? null : all, all, whole && total == 0 ? null : total, whole, breakdown));
        }
        // 5. Broad scope: I6, I13, I14 rows other than NOT_EVALUABLE; null only when I6 is package-wide not evaluable and nothing was found.
        {
            Set<String> types = QUEUE_TYPES.get("broad");
            int i6 = findings(rows, r -> "I6".equals(r.insightType()) && !ne(r));
            int i13 = findings(rows, r -> "I13".equals(r.insightType()) && !ne(r));
            int i14 = findings(rows, r -> "I14".equals(r.insightType()) && !ne(r));
            int neRows = findings(rows, r -> types.contains(r.insightType()) && ne(r));
            var pkg = packageNe(rows, types);
            boolean i6Whole = rows.stream().anyMatch(r -> NOT_EVALUABLE.equals(r.rowKind()) && "I6".equals(r.insightType()) && SCOPE_PACKAGE.equals(r.scope()));
            int all = i6 + i13 + i14;
            int neCount = neRows + pkg.count();
            out.add(new Card("broad", i6Whole && all == 0 ? null : all, all, i6Whole && neCount == 0 ? null : neCount, i6Whole,
                Map.of("broad", i6, "unusedMembers", i13, "observedNarrower", i14)));
        }
        // 6. Reorder & merge: I7 moves, I5 merges and I5 narrowed pairs (sub-kind REDUNDANT) other than NOT_EVALUABLE.
        {
            Set<String> types = QUEUE_TYPES.get("reorder");
            int moves = findings(rows, r -> "I7".equals(r.insightType()) && !ne(r));
            int merges = findings(rows, r -> "I5".equals(r.insightType()) && !ne(r) && !REDUNDANT.equals(r.subKind()));
            int narrowed = findings(rows, r -> "I5".equals(r.insightType()) && !ne(r) && REDUNDANT.equals(r.subKind()));
            int neRows = findings(rows, r -> types.contains(r.insightType()) && ne(r));
            var pkg = packageNe(rows, types);
            out.add(card("reorder", moves + merges + narrowed, neRows + pkg.count(), pkg.wholePackage(),
                Map.of("moves", moves, "merges", merges, "narrowed", narrowed)));
        }
        return List.copyOf(out);
    }

    /**
     * Of a card's "+N not evaluable", the number that are rows the queue's list shows: stored findings of grade NOT_EVALUABLE (Expired: the
     * schedule-unknown rows). The rest are engine totals with no row per rule, so nothing can list them.
     */
    public static int listableNotEvaluable(List<CountRow> rows, String queue) {
        Set<String> types = QUEUE_TYPES.get(queue);
        return "expired".equals(queue)
            ? findings(rows, r -> types.contains(r.insightType()) && SCHEDULE_UNKNOWN.equals(r.subKind()))
            : findings(rows, r -> types.contains(r.insightType()) && ne(r));
    }

    private static Card card(String queue, int rowCount, int neCount, boolean whole, Map<String, Integer> breakdown) {
        return new Card(queue, whole ? null : rowCount, rowCount, whole && neCount == 0 ? null : neCount, whole, breakdown);
    }

    /** The Objects and Not evaluated cards and the All insights total ({@code extraCardCounts}, {@code allInsightsTotal}). */
    public static Extra extra(List<CountRow> rows, List<Card> cards) {
        int objects = findings(rows, r -> ("I11".equals(r.insightType()) || "I12".equals(r.insightType())) && !ne(r));
        int notEvaluable = findings(rows, PolicyInsightCounts::ne);
        int all = objects + notEvaluable;
        for (var c : cards) all += c.rowCount();
        return new Extra(objects, notEvaluable, all);
    }
}
