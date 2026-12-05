package com.securityexpert.nexus.ui2.capability;

import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * A {@code gate_registry} row (C4 §3.2) -- the runtime, queryable form of
 * one {@code docs/AI_DEVELOPMENT_PROTOCOL.md} "Network-device command gate"
 * entry. {@code gate_id} values are source-committed (adjudication F2: the
 * table is created in this movement's own {@code V4} migration, seeded from
 * a version-controlled fixture) -- never an author-typed free-text string a
 * capability spec can invent (C4 §3.2).
 */
public record GateRow(
        String gateId,
        String vendor,
        String platformRoleScope,
        String shellContext,
        String transportKind,
        String canonicalCommandKey,
        ActionClass actionClass,
        SignOffState signOffState,
        int timeoutS,
        String retryRule,
        String maxFrequency,
        String sessionReuseRule,
        String unsupportedBehaviorRef,
        String secretOutputRisk,
        List<String> safeTelemetryFields,
        String sourceDocumentPointer) {

    public GateRow {
        Objects.requireNonNull(gateId, "gateId");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(platformRoleScope, "platformRoleScope");
        Objects.requireNonNull(shellContext, "shellContext");
        Objects.requireNonNull(transportKind, "transportKind");
        Objects.requireNonNull(canonicalCommandKey, "canonicalCommandKey");
        Objects.requireNonNull(actionClass, "actionClass");
        Objects.requireNonNull(signOffState, "signOffState");
        safeTelemetryFields = safeTelemetryFields == null ? List.of() : List.copyOf(safeTelemetryFields);
    }

    /**
     * The key this row answers for -- compared against a step's own
     * {@link CanonicalCommandKey} by exact record equality only (C4 §3.3
     * step 3).
     */
    public CanonicalCommandKey key() {
        return new CanonicalCommandKey(vendor, platformRoleScope, shellContext, transportKind, canonicalCommandKey);
    }

    /** The FortiGate failover write (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §3, FROZEN): gate id and exact literal. */
    public static final String FGT_RESET_UPTIME_GATE = "fgt_failover_reset_uptime";
    public static final String FGT_RESET_UPTIME_COMMAND = "diagnose sys ha reset-uptime";

    /**
     * C4 §3.3 step 7 keeps the class 2/3/4 denylist, except for exact
     * failover forms approved by the frozen vendor contracts.
     */
    public boolean violatesWriteMarkerDenylist() {
        boolean isSignedOff = signOffState == SignOffState.SIGNED_OFF;
        boolean isHighClass = (actionClass == ActionClass.CLASS_2_OPERATIONAL_STATE_CHANGE
                && !("check_point".equals(vendor) && "cp_gaia_gateway".equals(platformRoleScope)
                    && "expert".equals(shellContext) && "SSH_EXEC".equals(transportKind)
                    && (("cp_failover_down".equals(gateId) && "clusterXL_admin down".equals(canonicalCommandKey))
                    || ("cp_failover_up".equals(gateId) && "clusterXL_admin up".equals(canonicalCommandKey))
                    || ("cp_failover_down_vsid".equals(gateId)
                        && CheckPointCommand.withVsenv("<VSID>", "clusterXL_admin down").equals(canonicalCommandKey))
                    || ("cp_failover_up_vsid".equals(gateId)
                        && CheckPointCommand.withVsenv("<VSID>", "clusterXL_admin up").equals(canonicalCommandKey))
                    // PO 2026-11-19 (PO_DECISION_RECORD_2026_11_19_VSX_CHASSIS_FAILOVER.md, RATIFIED): the VS0 forms (VS0 run, PO 2026-11-23).
                    || (CP_CHASSIS_DOWN_GATE.equals(gateId) && CP_CHASSIS_DOWN_COMMAND.equals(canonicalCommandKey))
                    || (CP_CHASSIS_UP_GATE.equals(gateId) && CP_CHASSIS_UP_COMMAND.equals(canonicalCommandKey))))
                && !("palo_alto".equals(vendor) && "pan_firewall".equals(platformRoleScope)
                    && "not_applicable".equals(shellContext) && "PAN_XML_API".equals(transportKind)
                    && (("pan_failover_suspend".equals(gateId)
                        && "<request><high-availability><state><suspend/></state></high-availability></request>".equals(canonicalCommandKey))
                    || ("pan_failover_functional".equals(gateId)
                        && "<request><high-availability><state><functional/></state></high-availability></request>".equals(canonicalCommandKey))))
                // PO 2026-12-02 (PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md, RATIFIED): the one FortiGate form.
                && !("fortinet".equals(vendor) && "fortigate".equals(platformRoleScope)
                    && "top_or_global".equals(shellContext) && "SSH_EXEC".equals(transportKind)
                    && FGT_RESET_UPTIME_GATE.equals(gateId) && FGT_RESET_UPTIME_COMMAND.equals(canonicalCommandKey))
                || actionClass == ActionClass.CLASS_3_CONFIGURATION_WRITE && !isPanConfigSync()
                || actionClass == ActionClass.CLASS_4_POLICY_DEPLOYMENT);
        return isSignedOff && isHighClass;
    }

    /** The exact VSX chassis forms (PO_DECISION_RECORD_2026_11_19_VSX_CHASSIS_FAILOVER.md §7, RATIFIED); nothing near them. */
    public static final String CP_CHASSIS_DOWN_GATE = "cp_failover_down_vsenv0";
    public static final String CP_CHASSIS_DOWN_COMMAND = CheckPointCommand.PREFIX + "vsenv 0 && clusterXL_admin down";
    public static final String CP_CHASSIS_UP_GATE = "cp_failover_up_vsenv0";
    public static final String CP_CHASSIS_UP_COMMAND = CheckPointCommand.PREFIX + "vsenv 0 && clusterXL_admin up";
    /**
     * PO 2026-11-23 (PO_DECISION_RECORD_2026_11_23_VSX_VS0_INDEPENDENT.md, RATIFIED; V265): VS0 is its own failover unit,
     * independent of every virtual system, in VSX HA and VSLS mode alike. The allowed frequency/context of the two VS0
     * writes, and the purpose clause V265 puts on every VS0 read of that run, exactly as seeded and in the fixture.
     */
    public static final String CP_CHASSIS_DOWN_MAX_FREQUENCY =
            "once per VS0 failover run on the active member of a VSX chassis in HA or VSLS mode (PO 2026-11-23)";
    public static final String CP_CHASSIS_UP_MAX_FREQUENCY =
            "once per VS0 failover run (or its one resumed return) on the former active member of a VSX chassis in HA or VSLS mode (PO 2026-11-23)";
    public static final String CP_VS0_RUN_READ_PURPOSE = "VS0 failover run of a VSX chassis in HA or VSLS mode (PO 2026-11-23)";

    /** The exact PAN config-sync form (PO_DECISION_RECORD_2026_10_24_PAN_CONFIG_SYNC.md, RATIFIED); nothing near it. */
    public static final String PAN_CONFIG_SYNC_GATE = "pan_failover_config_sync";
    public static final String PAN_CONFIG_SYNC_COMMAND =
            "<request><high-availability><sync-to-remote><running-config/></sync-to-remote></high-availability></request>";

    private boolean isPanConfigSync() {
        return "palo_alto".equals(vendor) && "pan_firewall".equals(platformRoleScope)
                && "not_applicable".equals(shellContext) && "PAN_XML_API".equals(transportKind)
                && PAN_CONFIG_SYNC_GATE.equals(gateId) && PAN_CONFIG_SYNC_COMMAND.equals(canonicalCommandKey);
    }
}
