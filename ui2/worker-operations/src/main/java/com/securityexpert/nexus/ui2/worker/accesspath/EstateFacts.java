package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;

/**
 * What Overwatch's own database holds behind a Tufin name: the interface networks of a firewall or of the firewalls bound to
 * a policy, the interfaces and zones that face the internet, the policy installed on a firewall, and which firewalls a
 * policy, device or cluster name stands for. Read from the database only.
 */
interface EstateFacts {

    /**
     * @param problem     why nothing is known: {@code NOT_IN_INVENTORY}, {@code AMBIGUOUS_IN_INVENTORY} or
     *                    {@code NO_SNAPSHOT}; {@code null}: the firewall was found
     * @param collectedAt the oldest of the inventory snapshots used
     * @param byVirtualSystemName the networks are those of a Check Point virtual system its gateways report under this name
     */
    record Facts(String problem, List<String> interfaceNetworks, Set<String> outsideInterfaces,
            Map<String, Boolean> externalZones, String installedPolicy, Instant collectedAt, boolean byVirtualSystemName) {

        Facts(String problem, List<String> interfaceNetworks, Set<String> outsideInterfaces,
                Map<String, Boolean> externalZones, String installedPolicy, Instant collectedAt) {
            this(problem, interfaceNetworks, outsideInterfaces, externalZones, installedPolicy, collectedAt, false);
        }

        static Facts missing(String problem) {
            return new Facts(problem, List.of(), Set.of(), Map.of(), null, null);
        }
    }

    /**
     * One firewall Overwatch holds, to be found in the Tufin device list. Its names and address are compared by the worker
     * and are neither stored nor shown.
     *
     * @param names   observed hostname and declared name
     * @param cluster the name of its cluster; {@code null}: none
     * @param address management address; {@code null}: none, or one that several firewalls of Overwatch carry
     */
    record Firewall(FirewallContext.Family family, List<String> names, String cluster, String address) {
        @Override
        public String toString() {
            return "Firewall[" + family + "]";
        }
    }

    /**
     * What one asked name stands for in Overwatch.
     *
     * @param via          {@code POLICY}, {@code DEVICE_NAME} or {@code CLUSTER_NAME}
     * @param notEnrolled  targets of the policy that are no firewall of Overwatch and have no name to look up
     * @param targetNames  targets of the policy that are no enrolled device, to be looked up in the Tufin list by name
     * @param allFirewalls a policy of that name is installed on "All", whose firewalls are not bound
     */
    record Named(String via, List<Firewall> firewalls, int notEnrolled, List<TargetName> targetNames, boolean allFirewalls) {
    }

    /** The name a policy installation target carries; compared by the worker and never stored or shown. */
    record TargetName(FirewallContext.Family family, String name) {
        @Override
        public String toString() {
            return "TargetName[" + family + "]";
        }
    }

    /**
     * The own networks of the firewalls Overwatch binds to a holder's policy.
     *
     * @param bound        firewalls (or virtual systems) bound
     * @param unknown      of them without a snapshot or without an interface network in the bound context
     * @param allFirewalls a policy is installed on "All", so there may be firewalls that are not counted
     */
    record Holder(Facts facts, int bound, int unknown, boolean allFirewalls) {
    }

    Facts find(String name, FirewallContext.Family family);

    /** The Tufin device list of the run, for the join by management address. */
    default void listed(List<TufinDevice> devices) {
    }

    /** In the order they are to be tried: the policies of that name first, then the devices or the cluster. */
    default List<Named> named(String name) {
        return List.of();
    }

    /** The names of the Overwatch policies that have installation targets; for suggestions only. */
    default List<String> policyNames() {
        return List.of();
    }

    /** The observed and declared names of Overwatch's firewalls; for suggestions only. */
    default List<String> deviceNames() {
        return List.of();
    }

    /** The names of Overwatch's clusters of firewalls; for suggestions only. */
    default List<String> clusterNames() {
        return List.of();
    }

    /** {@code names}: the management domain or device group and the holders below it. */
    default Holder holder(List<String> names, FirewallContext.Family family) {
        return new Holder(Facts.missing(null), 0, 0, false);
    }
}
