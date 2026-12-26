package com.securityexpert.nexus.ui2.persistence.device;

import java.util.Set;

/**
 * The vendors whose devices are Generic Devices (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md
 * section 1): switches, ACI, NetScaler and F5, and Cisco IOS XR and IOS routers (PO 2026-12-25, read by hand since PO
 * 2026-12-26). They are not part of Inventory and never of a firewall count; they are
 * listed under Generic Devices with their connection state.
 */
public final class GenericDevices {

    public static final Set<String> VENDORS = Set.of("cisco_nxos", "cisco_apic", "citrix_adc", "f5_bigip",
            "cisco_iosxr", "cisco_ios");

    /** The same set as a SQL value list, for the queries that exclude or select these devices. */
    public static final String SQL_VENDORS = "('cisco_apic', 'cisco_ios', 'cisco_iosxr', 'cisco_nxos', 'citrix_adc', 'f5_bigip')";

    /**
     * The Generic Devices whose connection check reads the SSH identification line (port 22), as they are read; the others are
     * HTTPS. An F5 is registered by its HTTPS endpoint and read over SSH (F5 contract section 3).
     */
    public static final Set<String> SSH_CHECKED_VENDORS = Set.of("cisco_nxos", "cisco_iosxr", "cisco_ios", "f5_bigip");

    private GenericDevices() {
    }

    public static boolean isGeneric(String vendorHint) {
        return vendorHint != null && VENDORS.contains(vendorHint);
    }
}
