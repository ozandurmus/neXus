package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.accesspath.RuleDetails;

/**
 * What one query found on one firewall or policy. {@code notReadReason} set: nothing was evaluated and the other fields are
 * empty; such a firewall is never shown as having no open rule.
 */
public record RuleQueryResult(String notReadReason, List<Row> hits, List<Row> notEvaluated, Summary summary,
        List<AddressAnswer> addresses) {

    public static final String ANY_SOURCE = "ANY_SOURCE";
    public static final String SPECIFIC_EXTERNAL_SOURCE = "SPECIFIC_EXTERNAL_SOURCE";
    public static final String ANY_DESTINATION = "ANY_DESTINATION";
    public static final String SPECIFIC_EXTERNAL_DESTINATION = "SPECIFIC_EXTERNAL_DESTINATION";
    public static final String ANY_ANY = "ANY_ANY";
    public static final String MATCH = "MATCH";
    public static final String NOT_EVALUATED = "NOT_EVALUATED";
    /** The groups of the list of every rule. */
    public static final String RULE = "RULE";
    public static final String DISABLED_RULE = "DISABLED_RULE";

    /** Rows kept per firewall and list; the counts stay whole. The list of every rule is never cut. */
    public static final int MAX_ROWS = 5000;
    /** Matching rules kept per asked address and firewall. */
    public static final int MAX_ADDRESS_RULES = 100;

    static RuleQueryResult notRead(String reason) {
        return new RuleQueryResult(reason, List.of(), List.of(), Summary.EMPTY, List.of());
    }

    /** A drop rule above that takes all the traffic of the row's rule. */
    public record Cover(String ruleNumber, String name, String uid) {
    }

    /**
     * One rule. {@code openPorts} are the asked ports the rule opens, or all it opens when none was asked;
     * {@code opensNonWeb} {@code null} means it could not be decided; a member list's {@code total} also counts members
     * beyond the kept number.
     *
     * @param notEvaluatedReasons empty for a hit
     * @param askedSources        the asked source addresses the rule matches (address query only)
     * @param defaultPortsReadAt  set when the ports of an application-default rule include application default ports taken
     *                            from Overwatch's stored Panorama snapshots: the date of that read
     * @param unknownPortApplications applications of an application-default rule whose default ports are not known
     * @param users               the names in the rule's user column; empty when the source gave none
     */
    public record Row(String group, List<String> notEvaluatedReasons, String firewall, String vendor, String policy,
            String ruleNumber, String ruleName, String ruleUid, String tufinRuleId, String action, String ruleType,
            List<String> sources, boolean sourceNegated, List<String> sourceZones, List<String> destinations,
            boolean destinationNegated, List<String> destinationZones, String sourceZoneType, String destinationZoneType,
            List<String> ownNetworks, List<String> openPorts, Boolean opensNonWeb, List<String> services,
            boolean serviceNegated, List<String> applications, List<String> urlCategories, RuleDetails.Members sourceMembers,
            RuleDetails.Members destinationMembers, RuleDetails.Members serviceMembers, Cover coveringDrop, String comment,
            List<String> askedSources, List<String> askedDestinations, String defaultPortsReadAt,
            List<String> unknownPortApplications, List<String> users) {
    }

    /**
     * @param permitsRead       enabled permit rules of the policy
     * @param leftOut           why a permit is in neither list, as reason to number of rules
     * @param nonWeb            of {@code hits}, the rules that certainly open a port other than 80 and 8080, per group
     * @param innerSourceRules  outbound query: rules left out only because their inner sources are not on the firewall's
     *                          own interfaces
     */
    public record Summary(int rulesRead, int permitsRead, int disabled, Map<String, Integer> hits, int excludedUserRules,
            Map<String, Integer> leftOut, int innerSourceRules, int notEvaluated, int hitsNotKept, int notEvaluatedNotKept,
            Map<String, Integer> nonWeb) {

        static final Summary EMPTY = new Summary(0, 0, 0, Map.of(), 0, Map.of(), 0, 0, 0, 0, Map.of());
    }

    public record RuleRef(String firewall, String policy, String ruleNumber, String name, String uid) {
    }

    /**
     * The rules of this firewall for one asked address.
     *
     * @param side      {@code SOURCE} or {@code DESTINATION}
     * @param uncertain rules that could match it but were not evaluated, or whose addresses could not all be read
     */
    public record AddressAnswer(String side, String address, int matched, List<RuleRef> rules, int uncertain) {
    }
}
