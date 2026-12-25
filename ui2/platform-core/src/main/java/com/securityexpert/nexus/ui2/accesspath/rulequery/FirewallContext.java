package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What is known of the firewall (or policy) whose rules are judged, beyond the rules themselves.
 *
 * @param installedPolicy   Check Point gateway: only the rules of this policy count; {@code null}: all rules
 * @param policyHolder      the management domain or device group the rules were read from
 * @param interfaceNetworks the networks on the firewall's own interfaces ({@code a.b.c.d/len}); empty for a policy
 * @param outsideInterfaces Cisco: interface names that face the internet, in lower case; empty: not known
 * @param externalZones     Palo Alto: zone name to whether it faces the internet; a zone not named here is unknown
 */
public record FirewallContext(String firewall, String vendor, Family family, String policyHolder, String installedPolicy,
        List<String> interfaceNetworks, Set<String> outsideInterfaces, Map<String, Boolean> externalZones) {

    public enum Family {
        CHECK_POINT, PALO_ALTO, CISCO
    }
}
