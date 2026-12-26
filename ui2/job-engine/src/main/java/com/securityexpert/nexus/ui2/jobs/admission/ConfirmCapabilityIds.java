package com.securityexpert.nexus.ui2.jobs.admission;

import java.util.Set;

/**
 * PO_DECISION_RECORD_2026_09_14B (FROZEN) EC-J1: "exactly one job kind is
 * admissible against a {@code DRAFT} device: the enrollment confirm."
 * {@link JobAdmissionService} consults this closed set to grant the one
 * narrow exception EC-J1 authorizes; every other capability id keeps F4's
 * unconditional {@code DRAFT} refusal (EC-J2), unchanged, except the four topology measurements of the 2026-12-23
 * successor ({@link TopologyMeasurementTargets}). Declared here,
 * in {@code job-engine}, so both the admission check and a worker's own
 * claim-time re-check (mirroring the same rule) share one definition
 * rather than each re-deriving it.
 */
public final class ConfirmCapabilityIds {

    public static final String DEVICE_CONFIRM_CHECK_POINT = "device_confirm_check_point";
    public static final String DEVICE_CONFIRM_PALO_ALTO = "device_confirm_palo_alto";

    /** Vendors reached over HTTPS (V64): Infoblox, Radware -- routed by the device's vendor. */
    public static final String DEVICE_CONFIRM_HTTPS = "device_confirm_https";

    /** Cisco ASA over SSH (V78, CISCO_ASA_CONTRACT.md): show version on an interactive shell. */
    public static final String DEVICE_CONFIRM_CISCO_ASA = "device_confirm_cisco_asa";

    /** FortiGate over SSH (V80, FORTINET_CONTRACT.md): get system status on an interactive shell. */
    public static final String DEVICE_CONFIRM_FORTIGATE = "device_confirm_fortigate";

    /**
     * Cisco ACI APIC over its REST API (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md 4.2): pinned certificate, login,
     * one page of A1, logout; the fabric identity stays UNKNOWN. Started by hand only.
     */
    public static final String DEVICE_CONFIRM_CISCO_APIC = "device_confirm_cisco_apic";

    /**
     * NetScaler over its NITRO API (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md 4.1): pinned certificate, login, one
     * {@code nsmode} read, logout; the unit identity stays UNKNOWN. Started by hand only.
     */
    public static final String DEVICE_CONFIRM_CITRIX_ADC = "device_confirm_citrix_adc";

    /** Cisco Nexus switch over SSH (V442): show version and show inventory; the chassis serial is the identity. */
    public static final String DEVICE_CONFIRM_CISCO_NXOS = "device_confirm_cisco_nxos";

    /**
     * F5 BIG-IP over SSH (F5_REGULAR_READ_CONTRACT_2026_12_25.md section 3): host key, one login, one {@code show sys
     * version}; the unit identity stays UNKNOWN. Started by hand only.
     */
    public static final String DEVICE_CONFIRM_F5_BIGIP = "device_confirm_f5_bigip";

    /**
     * Cisco IOS XR or IOS router over SSH (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md): the approved read in one
     * session, whose chassis serial becomes the identity. Started by hand only.
     */
    public static final String DEVICE_CONFIRM_CISCO_ROUTER = "device_confirm_cisco_router";

    public static final Set<String> ALL = Set.of(DEVICE_CONFIRM_CHECK_POINT, DEVICE_CONFIRM_PALO_ALTO, DEVICE_CONFIRM_HTTPS,
            DEVICE_CONFIRM_CISCO_ASA, DEVICE_CONFIRM_FORTIGATE, DEVICE_CONFIRM_CISCO_NXOS, DEVICE_CONFIRM_CISCO_APIC,
            DEVICE_CONFIRM_CITRIX_ADC, DEVICE_CONFIRM_F5_BIGIP, DEVICE_CONFIRM_CISCO_ROUTER);

    private ConfirmCapabilityIds() {
    }

    public static boolean isConfirmCapability(String capabilityId) {
        return ALL.contains(capabilityId);
    }
}
