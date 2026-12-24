package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.EvaluationScope;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Match;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Resolver;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Unknown;
import java.util.ArrayList;
import java.util.List;

/**
 * What the rules below a broad allow rule would do with its traffic once the broad rule is gone. While the broad rule stays below the
 * narrower rules nothing changes (they are inside it and carry its action), so only its removal needs this answer: a later allow rule
 * that meets the same traffic keeps it open, and the expected reduction does not happen.
 *
 * <p>Static rulebase only: the later rules of the same evaluation scope ({@link EvaluationScope}: one Check Point layer, or the Palo
 * Alto rule phases), in stored order, up to the first deny rule that covers the whole broad rule. The vendor's implicit and default
 * rules, NAT, routing and other ordered layers are not evaluated. A later rule that cannot be resolved and is not proven disjoint
 * counts as undecided; an unproven order or an exhausted budget makes the whole answer INDETERMINATE.
 */
final class RuleTighteningDownstream {
    private RuleTighteningDownstream() {}
    enum Outcome { NO_LATER_ALLOW, LATER_ALLOW_OVERLAPS, INDETERMINATE }
    static final int LISTED = 20;
    private static final int WORK = 5_000_000;

    /** {@code allowRuleIds} lists at most {@link #LISTED}; {@code allowRules} and {@code undecidedRules} are the full counts. */
    record Result(Outcome outcome, int allowRules, List<String> allowRuleIds, int undecidedRules, boolean coveredByLaterAllow) {
        private static final Result UNKNOWN = new Result(Outcome.INDETERMINATE, 0, List.of(), 0, false);
    }

    static Result evaluate(PolicySnapshot snapshot, Rule broad, Match match) {
        var budget = new Budget(WORK); var resolver = new Resolver(snapshot.objects(), budget);
        var scope = new EvaluationScope<Object>(snapshot.metadata(), Object::new);
        Object own = null; boolean below = false, covered = false; int allow = 0, undecided = 0;
        List<String> ids = new ArrayList<>();
        try {
            for (Section section : snapshot.sections()) {
                if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
                Object state = scope.advance(section);
                // A section whose place in the order is not proven could hold a rule that sits below the broad rule.
                if (scope.unproven) return Result.UNKNOWN;
                if (below && state != own) continue;
                for (Rule rule : section.rules()) {
                    if (!below) { if (rule == broad) { below = true; own = state; } continue; }
                    if (Boolean.FALSE.equals(rule.enabled())) continue;
                    Match later = PolicyNormalization.normalize(snapshot, section, rule, resolver);
                    if (later.problem() != null) {
                        var part = PolicyNormalization.partial(snapshot, section, rule, resolver);
                        if (part == null || !PolicyNormalization.disjoint(part.placements(), match.placements(), snapshot.objects())
                                && !PolicyNormalization.disjoint(part, match, budget)) undecided++;
                        continue;
                    }
                    if (PolicyNormalization.disjoint(later, match, snapshot.objects()) || disjoint(later, match, budget)) continue;
                    boolean covers = Boolean.TRUE.equals(PolicyNormalization.holds(later.selectors(), match.selectors(), budget))
                        && PolicyUnionCover.placementCovers(snapshot.metadata(), later, match);
                    switch (PolicyNormalization.actionClass(rule.action())) {
                        case "ALLOW" -> {
                            allow++; if (ids.size() < LISTED) ids.add(rule.id());
                            if (covers) { covered = true; return result(allow, ids, undecided, covered); }
                        }
                        case "DENY" -> { if (covers) return result(allow, ids, undecided, covered); }
                        default -> undecided++;
                    }
                }
            }
        } catch (Unknown exhausted) { return Result.UNKNOWN; }
        return below ? result(allow, ids, undecided, covered) : Result.UNKNOWN;
    }

    private static Result result(int allow, List<String> ids, int undecided, boolean covered) {
        return new Result(allow > 0 ? Outcome.LATER_ALLOW_OVERLAPS : undecided > 0 ? Outcome.INDETERMINATE : Outcome.NO_LATER_ALLOW, allow, List.copyOf(ids), undecided, covered);
    }
    private static boolean disjoint(Match a, Match b, Budget budget) {
        for (int i = 0; i < 4; i++) if (PolicyNormalization.disjoint(a.selectors().get(i), b.selectors().get(i), budget)) return true;
        return false;
    }
}
