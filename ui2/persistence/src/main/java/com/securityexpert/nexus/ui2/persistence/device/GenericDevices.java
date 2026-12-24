package com.securityexpert.nexus.ui2.persistence.device;

import java.util.Set;

/**
 * The vendors whose devices are Generic Devices (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md
 * section 1): switches, ACI, NetScaler and F5. They are not part of Inventory and never of a firewall count; they are
 * listed under Generic Devices with their connection state.
 */
public final class GenericDevices {

    public static final Set<String> VENDORS = Set.of("cisco_nxos", "cisco_apic", "citrix_adc", "f5_bigip");

    /** The same set as a SQL value list, for the queries that exclude or select these devices. */
    public static final String SQL_VENDORS = "('cisco_apic', 'cisco_nxos', 'citrix_adc', 'f5_bigip')";

    private GenericDevices() {
    }

    public static boolean isGeneric(String vendorHint) {
        return vendorHint != null && VENDORS.contains(vendorHint);
    }
}
