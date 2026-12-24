package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;

/**
 * What Overwatch's own inventory holds of the firewall a Tufin device name stands for: its interface networks, the interfaces
 * and zones that face the internet, and the policy installed on it. Read from the database only.
 */
interface EstateFacts {

    /**
     * @param problem     why nothing is known: {@code NOT_IN_INVENTORY}, {@code AMBIGUOUS_IN_INVENTORY} or
     *                    {@code NO_SNAPSHOT}; {@code null}: the firewall was found
     * @param collectedAt the oldest of the inventory snapshots used
     */
    record Facts(String problem, List<String> interfaceNetworks, Set<String> outsideInterfaces,
            Map<String, Boolean> externalZones, String installedPolicy, Instant collectedAt) {

        static Facts missing(String problem) {
            return new Facts(problem, List.of(), Set.of(), Map.of(), null, null);
        }
    }

    Facts find(String name, FirewallContext.Family family);
}
