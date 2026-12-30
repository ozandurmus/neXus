package com.securityexpert.nexus.ui2.worker.inventory;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The closed set of literal commands/calls {@code inventory_collect} may
 * ever send, transcribed from {@code PO_DECISION_RECORD_2026_09_14D}
 * CF-1..CF-4 exactly (successor to {@code PO_DECISION_RECORD_2026_09_14C}
 * §3, which this class no longer mirrors) -- the same closed-set-of-
 * literals pattern {@code worker.confirm.DeviceFirstContactCommandSet}
 * already establishes for the enrollment confirm. Named here for the gate
 * rows a later movement authors (14D §3); this movement issues none of
 * these against a real device (CAP_OFFLINE, FIXTURE_ONLY).
 *
 * <p><b>Check Point (CF-1..CF-4).</b> The landing shell is Expert; reads
 * run as typed, no {@code clish -c}, no {@code expert} step (CF-1). A
 * fresh session may land in a non-zero virtual-system context, so no read
 * ever relies on the session's own landing context (CF-2): the physical
 * read set ({@link #CHECK_POINT_PHYSICAL_READS}) is issued through {@link
 * #checkPointPhysicalCommand} -- {@code <prefix>vsenv 0 && <read>} on a
 * VSX host, bare on a non-VSX gateway (where {@code vsenv} does not
 * exist) -- and the per-virtual-system reads are issued through {@link
 * #checkPointVsidSteps} as four {@code <prefix>vsenv <VSID> && ...}
 * calls, the VSID validated as digits before substitution. The
 * sourced-profile form is never used (it does not define {@code vsenv},
 * a shell function of the interactive login profile, not a binary).</p>
 *
 * <p>Executor order (14D §3's gate-consequence note): {@code vsx stat -v}
 * runs first, bare, to decide VSX by text (CF-4) before any other read's
 * form is chosen; the remaining five physical reads then run wrapped or
 * bare per that decision; per-VSID reads run last, one VSID at a time,
 * VS0 never re-entered.</p>
 *
 * <p><b>Palo Alto (14E PF-1..PF-3, PM-1..PM-4).</b> The three
 * {@link #PALO_ALTO_BASE_STEPS} XML API calls run unscoped -- {@code show
 * interface all}/{@code show routing route} already return every vsys's
 * own entries in one response, so {@code worker.inventory.pan}'s parsers
 * assign context per entry rather than this movement issuing a second,
 * narrower call per vsys. PF-2 measured that {@code &vsys=<id>} narrows
 * only the interface list and leaves the route list byte-identical, so
 * that form is dropped from the closed set entirely -- there is no
 * per-vsys request literal left to declare, measured or otherwise.</p>
 */
public final class InventoryReadPlan {

    private static final Pattern DIGITS_ONLY = Pattern.compile("\\d+");

    private InventoryReadPlan() {
    }

    // -- Check Point (14D CF-1..CF-4) ---------------------------------------

    /** Superseded 2026-09-21 by {@link #CP_FW_GETIFS} -- kept only as the literal three already-issued
     * gate_registry rows (V15) still name; never issued again. */
    public static final String CP_IP_ADDR_SHOW_V4 = "ip -details -4 addr show";
    public static final String CP_IP_ADDR_SHOW_V6 = "ip -6 addr show";
    /** Product Owner correction (2026-09-21): {@code ip addr show}/{@code ip -4 addr show} do not reliably
     * re-scope to a virtual system when a later {@code vsenv <VSID>} switch shares a process with an earlier
     * one (measured live: VS-1 and VS-2 both returned the same address sequence from the same base). {@code
     * fw getifs} is the Check Point-native interface/address read, correct on both a physical member (bare)
     * and a virtual system ({@code vsenv <VSID> && fw getifs}), per the Product Owner's own live reproduction.
     * Tracked as cp_vsx_interfaces_identical_to_physical; supersedes {@link #CP_IP_ADDR_SHOW_V4}/{@link
     * #CP_IP_ADDR_SHOW_V6} for both the physical and per-VSID interface reads. */
    public static final String CP_FW_GETIFS = "fw getifs";
    /** Product Owner correction (2026-09-21): {@code fw getifs} carries no up/down state column
     * at all, and {@code cphaprob -a if}'s own "Interface Name: Status:" table only lists a
     * "Required interfaces" subset, not every interface -- so on a cluster member, this bare
     * {@code ip -4 addr show} is issued a second time per VSID for its state flags alone (never
     * its address, which is the exact thing measured wrong on a VSX cluster member). */
    public static final String CP_IP_ADDR_SHOW_STATE_ONLY = "ip -4 addr show";
    public static final String CP_IP_ROUTE_SHOW = "ip -4 route show table all";
    /** PO 2026-10-15 (V148, gate {@code cp_inventory_ip_link_show}): each interface's link-layer address, read once
     * per device per run on the physical context only -- {@code fw getifs} and {@code ip -4 addr show} carry none. */
    public static final String CP_IP_LINK_SHOW = "ip -o link show";
    public static final String CP_CPHAPROB_STAT = "cphaprob stat";
    /** Product Owner direction (2026-09-21): {@code cphaprob -a if} is the correct command. An earlier trial of
     * this same literal, on four sampled devices, returned zero bytes -- identical to {@code cphaprob -a -m if}
     * -- so the diagnostic log at the call site stays on to gather more devices before drawing a conclusion.
     * Tracked as cp_cluster_vip_never_observed_in_fleet. */
    public static final String CP_CPHAPROB_CLUSTER_IF = "cphaprob -a if";
    public static final String CP_VSX_STAT = "vsx stat -v";
    /** Platform identity facts (PLATFORM_IDENTITY_FACTS_CONTRACT §3), bare Expert reads, never vsenv-wrapped. */
    /** A login shell: over the bare exec channel cpinfo is not on PATH (the Check Point environment is sourced by the
     *  login profile) and the command answered exit 0 with no output on every gateway (measured live 2026-09-22). */
    public static final String CP_CPINFO_HOTFIXES = CheckPointCommand.PREFIX + "cpinfo -y all";
    /** A management server's cpinfo, sent directly in the interactive Expert shell (V195 gate
     *  cp_identity_cpinfo_hotfixes_mds, PO approval 2026-11-07): on the R82 management server the login-shell form
     *  answered nothing within 60 s; the interactive shell already carries the Check Point environment. */
    public static final String CP_CPINFO_HOTFIXES_MDS = "cpinfo -y all";
    /**
     * Lifecycle reads, group A (PO chat approval 2026-11-10, docs/design/LIFECYCLE_READS_GROUP_A_COMMAND_GATE_ENTRIES.md,
     * V198 gates cp_lifecycle_*). Sent only behind {@link LifecycleReadSwitch}, after every other read of the run. A gateway
     * gets the login-shell form, a VSX gateway the CF-2 {@code vsenv 0} form, a management server the bare literal in the
     * interactive Expert shell (as {@link #CP_CPINFO_HOTFIXES_MDS}), a Quantum Spark only {@link #SPARK_SHOW_LICENSE}.
     */
    public static final String CP_CPLIC_PRINT_BARE = "cplic print";
    public static final String CP_CPLP_LIST_BARE = "cplp list";
    public static final String CP_CPLIC_PRINT = CheckPointCommand.PREFIX + CP_CPLIC_PRINT_BARE;
    public static final String CP_CPLP_LIST = CheckPointCommand.PREFIX + CP_CPLP_LIST_BARE;
    /** Gate cp_lifecycle_cplic_print_mds / cp_lifecycle_cplp_list_mds. */
    public static final String CP_CPLIC_PRINT_MDS = CP_CPLIC_PRINT_BARE;
    public static final String CP_CPLP_LIST_MDS = CP_CPLP_LIST_BARE;
    /** Gate cp_lifecycle_spark_show_license: interactive clish, like {@code show software-version}. */
    public static final String SPARK_SHOW_LICENSE = "show license";
    /** The 60 s every lifecycle read is approved for. */
    public static final java.time.Duration LIFECYCLE_READ_TIMEOUT = java.time.Duration.ofSeconds(60);

    /** the prefixed {@code cplic print}, or on a VSX host the prefixed {@code vsenv 0 && cplic print}. */
    public static String cplicPrintGateway(boolean vsxHost) {
        return vsxHost ? checkPointPhysicalCommand(CP_CPLIC_PRINT_BARE, true) : CP_CPLIC_PRINT;
    }

    /** the prefixed {@code cplp list}, or on a VSX host the prefixed {@code vsenv 0 && cplp list}. */
    public static String cplpListGateway(boolean vsxHost) {
        return vsxHost ? checkPointPhysicalCommand(CP_CPLP_LIST_BARE, true) : CP_CPLP_LIST;
    }

    public static final String CP_UPTIME = "uptime";
    /** Installed policy name and install time (V60, POLICY_INSTALL_TIME_COMMAND_GATE_ENTRIES.md #1); a login shell like cpinfo. */
    public static final String CP_CPSTAT_POLICY = CheckPointCommand.PREFIX + "cpstat -f policy fw";
    /**
     * GI-1 (PO 2026-12-30, gate {@code cp_policy_install_cpstat_vsid_inventory}): the same read inside one virtual system,
     * in exactly the non-login form the P1 monitoring contract fixes for it. It is deliberately not built with
     * {@link CheckPointCommand#PREFIX}: the approved literal is sent as it is (see the delivery note).
     */
    public static String checkPointVsidPolicyRead(String vsid) {
        return ". /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv " + requireDigitsOnly(vsid)
                + " >/dev/null && cpstat -f policy fw";
    }

    /** A management server's own HA role (V194 gate cp_identity_mds_ha_status, PO approval 2026-11-07): the Management
     *  API at Multi-Domain Server level, issued in the interactive Expert shell where mgmt_cli has its environment. */
    public static final String CP_MDS_HA_STATUS = "mgmt_cli -r true -f json show-ha-status";
    /** Every inventory run of a Check Point gateway (V246 gate cp_install_history_inventory, PO approval 2026-11-17
     *  "Evet, onaylıyorum"; supersedes the V245 one-off): the base-install and Jumbo-install dates from /opt/CPInstLog.
     *  Plain expert shell exactly like {@link #CP_UPTIME}; never prefixed, vsenv-wrapped or sent through any login shell. */
    public static final String CP_INSTALL_HISTORY = "unset BASH_ENV ENV; cd /opt/CPInstLog 2>/dev/null || exit 0; for f in $(ls -1tr install_fw1_R*.elg install_SecurePlatform_HOTFIX_*JUMBO*.log 2>/dev/null | tail -n 20); do echo \"$(date -r \"$f\" +%Y-%m-%dT%H:%M:%S) $f $(grep -a -o -m1 -E 'Bundle_T[0-9]+' \"$f\" | head -n1)\"; done";

    /** One-off (V196 gate cp_identity_mds_ha_status_accept_once, PO approval 2026-11-09 "Yes, send it once"): the same
     *  read once with the management API certificate fingerprint accepted automatically, after the MDS certificate changed
     *  and every MDS-level mgmt_cli read stopped at the fingerprint prompt. Sent only while the worker runs with
     *  UI2_CP_MDS_FINGERPRINT_ACCEPT_ONCE=1, which is set for one inventory run and removed right after. */
    public static final String CP_MDS_HA_STATUS_ACCEPT_ONCE = "mgmt_cli -r true --unsafe-auto-accept true -f json show-ha-status";
    public static final String CP_SHOW_ASSET_SYSTEM = "clish -c 'show asset system'";
    /** The Gaia version (PO 2026-09-25: observed facts follow every read); the configuration path's gated literal. */
    public static final String CP_SHOW_VERSION_ALL = "clish -c 'show version all'";
    /** The Gaia hostname (same rule); the configuration path's gated literal. The presented SSH identity is a host-key
     *  fingerprint on this estate, never a name -- it is not a hostname. */
    public static final String CP_SHOW_HOSTNAME = "clish -c 'show hostname'";


    /** Physical read order (amended 2026-09-21, cp_vsx_interfaces_identical_to_physical): interfaces
     * ({@code fw getifs}, superseding the old v4/v6 {@code ip addr show} pair), routes, HA state, cluster
     * VIPs, then VSX enumeration. */
    public static final List<String> CHECK_POINT_PHYSICAL_READS = List.of(
            CP_FW_GETIFS, CP_IP_ADDR_SHOW_STATE_ONLY, CP_IP_LINK_SHOW, CP_IP_ROUTE_SHOW, CP_CPHAPROB_STAT, CP_CPHAPROB_CLUSTER_IF, CP_VSX_STAT);

    /**
     * CF-2's environment wrapper: {@code <prefix>vsenv 0 && <read>} on a
     * VSX host, the bare literal on a non-VSX gateway.
     */
    public static String checkPointPhysicalCommand(String read, boolean vsxHost) {
        return vsxHost ? vsenvWrap("0", read) : read;
    }

    /** {@link #CHECK_POINT_PHYSICAL_READS}, each wrapped through {@link #checkPointPhysicalCommand}. */
    public static List<String> checkPointPhysicalSteps(boolean vsxHost) {
        return CHECK_POINT_PHYSICAL_READS.stream().map(read -> checkPointPhysicalCommand(read, vsxHost)).toList();
    }

    /**
     * The per-VSID reads, {@code <VSID>} substituted after digit validation -- one prefixed call per line, in
     * CF-3's per-virtual-system order: routes, interfaces, cluster VIPs, HA state. Index constants: {@link
     * #VSID_ROUTES}, {@link #VSID_INTERFACES}, {@link #VSID_CLUSTER_INTERFACES}, {@link #VSID_HA_STATE}.
     *
     * <p>Path analysis G6 (PO approval 2026-11-04, {@code PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md} row 1, gate row
     * {@code cp_inventory_vsid_ip_route_show_table_all}, V187): the route read is the approved literal {@code <prefix>vsenv <VSID> &&
     * ip -4 route show table all} -- every routing table of the virtual system, not only {@code main}.
     * It replaces the {@code fw getifs && ip -4 route show} composite, so the interface read is its own call (gate row
     * {@code cp_inventory_vsid_fw_getifs}, the same read the composite already ran) and the two outputs no longer share
     * a buffer.</p>
     */
    public static List<String> checkPointVsidSteps(String vsid) {
        String validated = requireDigitsOnly(vsid);
        return List.of(
                vsenvWrap(validated, CP_IP_ROUTE_SHOW),
                vsenvWrap(validated, CP_FW_GETIFS),
                vsenvWrap(validated, CP_CPHAPROB_CLUSTER_IF),
                vsenvWrap(validated, CP_CPHAPROB_STAT));
    }

    /** Positions in {@link #checkPointVsidSteps}. */
    public static final int VSID_ROUTES = 0;
    public static final int VSID_INTERFACES = 1;
    public static final int VSID_CLUSTER_INTERFACES = 2;
    public static final int VSID_HA_STATE = 3;

    /** {@code ip -4 addr show}, kept only for its header line's {@code <...,UP,LOWER_UP>} flags
     * (Product Owner correction, 2026-09-21): on a cluster member this is the one read that still
     * carries a real per-interface up/down state for every interface, not only the "Required
     * interfaces" subset {@code cphaprob -a if}'s own status table lists. Its address is never
     * used here -- that came back wrong on a VSX cluster member
     * (cp_vsx_interfaces_identical_to_physical) -- only CheckPointIpAddrParser's own {@code state}
     * field, parsed from this same output text. */
    public static String checkPointVsidStateRead(String vsid) {
        String validated = requireDigitsOnly(vsid);
        return vsenvWrap(validated, CP_IP_ADDR_SHOW_STATE_ONLY);
    }

    private static String vsenvWrap(String vsid, String reads) {
        return CheckPointCommand.withVsenv(vsid, reads);
    }

    private static String requireDigitsOnly(String vsid) {
        if (vsid == null || !DIGITS_ONLY.matcher(vsid).matches()) {
            throw new IllegalArgumentException("VSID must be digits only: " + vsid);
        }
        return vsid;
    }

    // -- Palo Alto -----------------------------------------------------------

    /**
     * PO 2026-10-21 ({@code PanSystemInfoRetirement}): sent to a Panorama only (gate row pan_panorama_show_system_info),
     * never to a firewall -- the firewall row pan_inventory_show_system_info is BLOCKED (V171) and this literal is not
     * in {@link #PALO_ALTO_BASE_STEPS} any more.
     */
    public static final String PAN_SHOW_SYSTEM_INFO = "<show><system><info/></system></show>";
    /** The job list; the latest finished commit is the policy install time (V60, gate entry #2). Not a base step: optional. */
    public static final String PAN_SHOW_JOBS_ALL = "<show><jobs><all/></jobs></show>";
    public static final String PAN_SHOW_HA_STATE = "<show><high-availability><state/></high-availability></show>";
    public static final String PAN_SHOW_INTERFACE_ALL = "<show><interface>all</interface></show>";
    public static final String PAN_SHOW_ROUTING_ROUTE = "<show><routing><route/></routing></show>";

    /**
     * PO 2026-10-21 ({@code PanTypeVersion}): the firewall's identity read, the documented XML API request type
     * {@code type=version} (gate row pan_identity_version), for every PAN-OS version. It is a form request, not a
     * {@code cmd}: {@code POST /api/}, body {@code type=version}, key in the {@code X-PAN-KEY} header.
     */
    public static final String PAN_TYPE_VERSION = "type=version";

    /**
     * A firewall's reads, 14E PF-1's order: the identity read ({@code type=version} since PO 2026-10-21, in place of
     * the retired {@code show system info}), then HA state, interfaces, routes. Each once, unscoped (PF-2).
     */
    public static final List<String> PALO_ALTO_BASE_STEPS =
            List.of(PAN_TYPE_VERSION, PAN_SHOW_HA_STATE, PAN_SHOW_INTERFACE_ALL, PAN_SHOW_ROUTING_ROUTE);

    /**
     * Lifecycle reads, group B (PO chat approval 2026-11-10, docs/design/LIFECYCLE_READS_GROUP_B_COMMAND_GATE_ENTRIES.md, V199
     * gates pan_lifecycle_license_info / pan_lifecycle_support_info): {@code type=op} requests, sent like
     * {@link #PAN_SHOW_HA_STATE}, only behind {@link LifecycleReadSwitch}, only to a firewall whose PAN-OS major version,
     * observed in the same run, is known and below 12, and after every other read of the run.
     */
    public static final String PAN_REQUEST_LICENSE_INFO = "<request><license><info/></license></request>";
    public static final String PAN_REQUEST_SUPPORT_INFO = "<request><support><info/></support></request>";
    /** Lifecycle reads, group B, FortiGate (gates fgt_lifecycle_update_info_contract / fgt_lifecycle_autoupdate_versions) and FortiManager (fmg_lifecycle_fmupdate_dbcontract). */
    public static final String FGT_DIAGNOSE_UPDATE_INFO_CONTRACT = "diagnose test update info contract";
    public static final String FGT_DIAGNOSE_AUTOUPDATE_VERSIONS = "diagnose autoupdate versions";
    public static final String FMG_DIAGNOSE_FMUPDATE_DBCONTRACT = "diagnose fmupdate dbcontract";

    /** A Panorama's inventory reads (V83 gate rows, Panorama scope): system info, then HA state. Out of the 2026-10-21 scope. */
    public static final List<String> PANORAMA_STEPS = List.of(PAN_SHOW_SYSTEM_INFO, PAN_SHOW_HA_STATE);
}
