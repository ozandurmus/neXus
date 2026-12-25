package com.securityexpert.nexus.ui2.service.device;

import java.util.Locale;

import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The viewer's form of a stored value on a Generic Device page (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 6):
 * VRF and interface names are pseudonyms and addresses keep their subnet relations for the replay viewer; everyone else sees
 * them as stored. Names of APIC and NetScaler objects are stored as labels only, so they are the same for every viewer.
 */
record DeviceValues(boolean masked, TopologyNamePseudonymizer names, SubnetPreservingIpMasker addresses) {

    /** The context the switch read stores for a VRF name it could not read. */
    private static final String UNREADABLE_VRF = "(unknown)";

    String vrf(String name) {
        if (name == null) return null;
        if (UNREADABLE_VRF.equals(name)) return "UNKNOWN";
        return masked ? names.maskPolicyName("vrf", name) : name;
    }

    String iface(String name) {
        return name == null || !masked ? name : names.maskPolicyName("interface", name);
    }

    String address(String value) {
        return value == null || !masked ? value : addresses.mask(value);
    }

    /** Networks seen in this answer, so that a bare next hop is masked inside its subnet like on the other screens. */
    void register(String network) {
        if (masked && network != null && network.indexOf('/') > 0) addresses.registerSubnet(network);
    }

    /** A stored code as words ({@code COMMAND_REFUSED} is "command refused"). */
    static String words(String code) {
        return code == null ? "reason not recorded" : code.replace('_', ' ').toLowerCase(Locale.ROOT);
    }
}
