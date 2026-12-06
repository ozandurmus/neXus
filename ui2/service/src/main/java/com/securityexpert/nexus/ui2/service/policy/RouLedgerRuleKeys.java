package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.MemberFact;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The ledger's rule set and member set (amendment sections 7.1, 7.2; ROU-L6). The rule key itself is built in one place only,
 * {@link RouRuleKeys} (shapes per vendor are listed there): this class asks it for every key, so the usage rows written by the day
 * intake, the coverage rows and the readers (rule table, rule drawer) share one key per rule and never re-derive it.
 *
 * <p>Cisco ASA, and any vendor not listed there, has no key: the ASA rule id is a line number (R9); the ledger leaves ASA out until
 * the amendment's question Q3a is decided ({@code NOT_EVALUABLE}).
 */
final class RouLedgerRuleKeys {
    /** Members of one rule listed per cell at most this many (the object limit of the one-rule usage list). */
    static final int MAX_MEMBERS_PER_RULE = OfflineAnalysis.Usage.MAX;
    private static final int MAX_DEPTH = 32;

    private RouLedgerRuleKeys() {}

    /** The ledger key of a rule and whether it is a name-fallback key. */
    record Keyed(String key, boolean identityFallback) {}

    /** A rule of the snapshot that has a ledger key, with its section. */
    record KeyedRule(Keyed keyed, Section section, Rule rule) {}

    /** True when the vendor has a stable rule identity the ledger can key (Check Point, Palo Alto, FortiGate). */
    static boolean evaluable(String vendor) {
        return "CP".equals(vendor) || "PAN".equals(vendor) || "FGT".equals(vendor);
    }

    /** The ledger key of a rule, as {@link RouRuleKeys} builds it, and whether it is a name-fallback key. */
    static Optional<Keyed> key(PolicySnapshot snapshot, Section section, Rule rule) {
        return RouRuleKeys.of(snapshot, section, rule).map(key -> new Keyed(key, RouRuleKeys.identityFallback(snapshot, rule)));
    }

    /** Every rule of the snapshot's security rulebases that has a key, by key. A duplicate key (two rules of one identity) is dropped from both: it cannot be told apart. */
    static Map<String, KeyedRule> keyedRules(PolicySnapshot snapshot) {
        Map<String, KeyedRule> out = new LinkedHashMap<>();
        Set<String> ambiguous = new LinkedHashSet<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                Optional<Keyed> key = key(snapshot, section, rule);
                if (key.isEmpty()) continue;
                if (out.putIfAbsent(key.get().key(), new KeyedRule(key.get(), section, rule)) != null) ambiguous.add(key.get().key());
            }
        }
        out.keySet().removeAll(ambiguous);
        return out;
    }

    /**
     * The members of one rule: every object of the source, destination and service cells and, below a group, every member at any depth
     * (a group is a member too: 7.2). One object reached twice is one member. An object the snapshot does not hold is still listed, so
     * its later state can say "not in snapshot"; a cycle or a depth over 32 stops that branch. A group with an exclusion contributes its
     * include operand (as the one-rule usage list does). The application cell is not evaluated and is not listed.
     */
    static List<MemberFact> members(PolicySnapshot snapshot, String ruleKey, Rule rule) {
        Set<MemberFact> out = new LinkedHashSet<>();
        cell(snapshot, ruleKey, Dimension.SOURCE, rule.source().refs(), out);
        cell(snapshot, ruleKey, Dimension.DESTINATION, rule.destination().refs(), out);
        cell(snapshot, ruleKey, Dimension.SERVICE, rule.service().refs(), out);
        return new ArrayList<>(out);
    }

    private static void cell(PolicySnapshot snapshot, String ruleKey, Dimension dimension, List<String> refs, Set<MemberFact> out) {
        for (String id : refs) walk(snapshot, ruleKey, dimension, id, new java.util.HashSet<>(), out);
    }

    private static void walk(PolicySnapshot snapshot, String ruleKey, Dimension dimension, String id, Set<String> path, Set<MemberFact> out) {
        if (id == null || id.isEmpty() || out.size() >= MAX_MEMBERS_PER_RULE * 3 || path.size() >= MAX_DEPTH || !path.add(id)) return;
        out.add(new MemberFact(ruleKey, dimension, id));
        PolicyObject object = snapshot.objects().get(id);
        if (object != null) {
            if (OfflineAnalysis.Usage.exclusion(object)) {
                String[] operands = OfflineAnalysis.Usage.operands(object);
                if (operands != null) walk(snapshot, ruleKey, dimension, operands[0], path, out);
            } else {
                for (String child : object.members()) walk(snapshot, ruleKey, dimension, child, path, out);
            }
        }
        path.remove(id);
    }
}
