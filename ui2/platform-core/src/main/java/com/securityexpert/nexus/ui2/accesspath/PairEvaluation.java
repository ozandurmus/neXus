package com.securityexpert.nexus.ui2.accesspath;

import java.util.List;

/** The answer for one source-destination pair. */
public record PairEvaluation(Verdict verdict, List<Route> routes, List<String> blockingFirewalls, List<RuleRow> rules,
        int excludedUserRules, int ciscoListsIgnored, int unverifiedSourceRules, boolean pathIncomplete) {

    public PairEvaluation {
        routes = List.copyOf(routes);
        blockingFirewalls = List.copyOf(blockingFirewalls);
        rules = List.copyOf(rules);
    }

    /** UNKNOWN is never turned into BLOCKED. */
    public enum Verdict { BLOCKED, OPEN_ROUTE, NO_ROUTE, UNKNOWN }

    public enum RouteVerdict { BLOCKED, OPEN, UNKNOWN }

    /**
     * Why a route is not decided by a firewall alone: the mandatory firewalls permit no service in common, or a service
     * definition that decides it is missing.
     */
    public enum RouteReason { NO_COMMON_SERVICE, SERVICE_NOT_RESOLVED }

    /** In order: the strictest first. Of several rule lists on one firewall the strictest wins. */
    public enum FirewallVerdict { BLOCKS, UNKNOWN, PERMITS_SPECIFIC, PERMITS_ALL_EXCEPT, PERMITS_ALL }

    /** Why a firewall is {@link FirewallVerdict#UNKNOWN}. */
    public enum UnknownReason { NO_RULES, ACTION_NOT_EVALUATED, RULE_NOT_READ, OBJECT_NOT_READ }

    public enum Role { BLOCKING, NOTE }

    /** What a rule does where it stands. */
    public enum Note { PERMITS, PERMITS_ALL, BLOCKS_REMAINING, BLOCKS_SERVICES, ACTION_NOT_EVALUATED }

    public record Hop(String name, String type, String vendor) {
    }

    /** {@code mandatory}: every way of this route from its entry to the destination passes the firewall. */
    public record Firewall(String name, String vendor, boolean mandatory, FirewallVerdict verdict, UnknownReason unknownReason) {
    }

    /**
     * {@code commonServices}: what every firewall on the way of an open route permits; {@code commonServicesComplete} is false
     * when some of it has no known definition, so there can be more.
     */
    public record Route(RouteVerdict verdict, List<Hop> hops, List<Firewall> firewalls, RouteReason reason,
            List<String> commonServices, boolean commonServicesComplete) {
        public Route {
            hops = List.copyOf(hops);
            firewalls = List.copyOf(firewalls);
            commonServices = List.copyOf(commonServices);
        }
    }

    /** A name of a rule's source, destination, service or application with its stored object type ({@code null}: not known). */
    public record Value(String name, String type) {
    }

    /** {@code detail}: what the engine added to the rule, {@code null} when it offers none. */
    public record RuleRow(String firewall, String vendor, Role role, String ruleNumber, String name, String uid,
            List<Value> sources, boolean sourceNegated, List<Value> destinations, boolean destinationNegated,
            List<Value> services, boolean serviceNegated, List<Value> applications, String action, String listName, Note note,
            boolean sourceTypeNotVerified, RuleDetails.Detail detail) {
        public RuleRow {
            sources = List.copyOf(sources);
            destinations = List.copyOf(destinations);
            services = List.copyOf(services);
            applications = List.copyOf(applications);
        }
    }
}
