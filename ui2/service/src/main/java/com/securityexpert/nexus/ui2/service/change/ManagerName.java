package com.securityexpert.nexus.ui2.service.change;

import java.util.Map;

/**
 * The name a rule change answer gives a manager: the hostname the Policy page shows for the same device. A name is shown
 * only; the stored manager id is what every record and comparison keeps.
 */
public final class ManagerName {

    /** Said for a manager without a known name; never its id. */
    public static final String NOT_KNOWN = "name not known";

    private ManagerName() {
    }

    /**
     * @param hostnames by device id; null when there is no device directory, and the name stored at collection stands
     * @param stored    the name stored with the policy, never shown when it is the id itself
     */
    public static String of(Map<String, String> hostnames, String managerId, String stored) {
        String name = hostnames == null ? stored : hostnames.get(managerId);
        return name == null || name.isBlank() || name.equals(managerId) ? NOT_KNOWN : name;
    }
}
