package com.securityexpert.nexus.ui2.accesspath;

import java.util.List;
import java.util.Optional;

/**
 * What a path engine can add to a rule of a {@link PathAnswer} beyond what the answer itself says: the current rule number,
 * the engine's own rule id and the members of the groups the rule names. An engine that offers no detail returns empty; an
 * engine that offers detail but could not read a rule or one of its objects says so, and a permit behind it is then not
 * trusted (PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md).
 */
@FunctionalInterface
public interface RuleDetails {

    /** At most this many members of one rule are kept; {@link Members#total()} always says how many there are. */
    int MEMBER_CAP = 2000;

    RuleDetails NOT_OFFERED = (device, rule) -> Optional.empty();

    Optional<Detail> of(PathAnswer.Device device, PathAnswer.Rule rule);

    /**
     * One leaf of a rule's source, destination or service. {@code group} is the group the rule names, empty for an object the
     * rule names directly; {@code path} is the groups from there down to the member; {@code value} is an address, network,
     * range or port, empty when the object has none, and {@code null} when the object could not be read.
     */
    record Member(String group, String member, String value, List<String> path) {
        public Member {
            path = List.copyOf(path);
        }
    }

    record Members(int total, List<Member> members) {
        public static final Members NONE = new Members(0, List.of());

        public Members {
            members = List.copyOf(members);
        }
    }

    /** Why a rule's detail is not to be trusted. */
    enum Unreadable { RULE_NOT_READ, OBJECT_NOT_READ }

    /**
     * {@code ruleNumber} and {@code tufinRuleId} are {@code null} when the rule was not read. {@code forUsers}: a source or
     * destination object, also a nested one, is an identity or access role.
     */
    record Detail(String ruleNumber, String tufinRuleId, boolean sourceNegated, boolean destinationNegated,
            boolean serviceNegated, Members sources, Members destinations, Members services, boolean forUsers,
            Unreadable unreadable) {

        public static Detail notRead() {
            return new Detail(null, null, false, false, false, Members.NONE, Members.NONE, Members.NONE, false,
                    Unreadable.RULE_NOT_READ);
        }
    }
}
