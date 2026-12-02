package com.securityexpert.nexus.ui2.jobs.failover;

/**
 * The FortiGate failover execution switch (docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2, FROZEN):
 * a database setting (V297 {@code failover_vendor_execution_switch}), default OFF, changed only by a {@code security_admin}
 * through the audited path. The service reads it before every FortiGate approval request and start; the worker reads it
 * again before any device contact and immediately before the write. An unreadable or missing setting is OFF. It never
 * replaces the global {@link FailoverMutationSwitch}: both must allow.
 */
@FunctionalInterface
public interface FgtFailoverExecutionSwitch {
    /** The refusal and stop code when the switch is off (or cannot be read). */
    String OFF_CODE = "FGT_FAILOVER_EXECUTION_OFF";
    FgtFailoverExecutionSwitch OFF = () -> false;

    boolean enabled();
}
