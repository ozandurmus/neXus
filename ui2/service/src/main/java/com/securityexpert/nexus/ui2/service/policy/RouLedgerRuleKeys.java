package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref;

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
 * The ledger's rule key and member set (amendment sections 7.1, 7.2; ROU-L6). A key is an opaque value built with
 * {@link PolicySnapshot#ref} from the vendor's stable rule identity, never parsed or normalized and never derived from a name when
 * the vendor gives a stable identity: a re-created rule has a new uid, uuid or policy id and so a new key and an empty history.
 *
 * <ul>
 * <li>Check Point: {@code ref("cp", policy, rule uid)}. The amendment also names the layer uid; a Check Point uid is unique in the
 * management database and the stored rule does not carry its layer, so the layer adds nothing a uid does not already prove.</li>
 * <li>Palo Alto: {@code ref("pan", policy, rule uuid)}; a rule without a uuid gets {@code ref("pan-name", policy, section id, name)}
 * and is flagged {@code identityFallback} (a rename is then a new rule).</li>
 * <li>FortiGate: {@code ref("fgt", policy, rule id, uuid)}: the stored rule id is the vendor's device, vdom and policy id; the same
 * policy id with another uuid is another rule.</li>
 * <li>Cisco ASA, and any vendor not listed: no key. The ASA rule id is a line number (R9); the ledger leaves ASA out until the
 * amendment's question Q3a is decided ({@code NOT_EVALUABLE}).</li>
 * </ul>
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

    static Optional<Keyed> key(PolicySnapshot snapshot, Section section, Rule rule) {
        return key(snapshot.metadata().vendor(), snapshot.metadata().id(), rule.uuid(), rule.id(), rule.name(), section.id());
    }

    /**
     * The one key function: the ledger key from a rule's identity parts, without a snapshot rule object (the removed-rules read has only
     * the parts the rule history kept). {@code uuid} is the vendor uid or uuid, {@code ruleId} the stored rule id; {@code name} and
     * {@code sectionId} only matter for the Palo Alto name fallback. A part that is not known is {@code null}.
     */
    static Optional<Keyed> key(String vendor, String policy, String ruleUuid, String ruleId, String name, String sectionId) {
        boolean uuid = ruleUuid != null && !ruleUuid.isBlank();
        if ("CP".equals(vendor)) return uuid ? Optional.of(new Keyed(ref("cp", policy, ruleUuid), false)) : Optional.empty();
        if ("PAN".equals(vendor)) {
            if (uuid) return Optional.of(new Keyed(ref("pan", policy, ruleUuid), false));
            if (name == null || name.isBlank() || sectionId == null) return Optional.empty();
            return Optional.of(new Keyed(ref("pan-name", policy, sectionId, name), true));
        }
        if ("FGT".equals(vendor)) return ruleId == null ? Optional.empty() : Optional.of(new Keyed(ref("fgt", policy, ruleId, uuid ? ruleUuid : ""), false));
        return Optional.empty();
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
