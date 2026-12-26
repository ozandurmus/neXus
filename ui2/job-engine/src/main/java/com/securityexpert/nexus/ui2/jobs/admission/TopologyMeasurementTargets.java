package com.securityexpert.nexus.ui2.jobs.admission;

import java.util.Map;

import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The device states the topology measurement jobs may target (PO 2026-12-23;
 * docs/design/PO_DECISION_RECORD_2026_12_23_TOPOLOGY_MEASUREMENT_DRAFT_ADMISSION.md, the narrow successor of EC-J1, which names
 * the Nexus, F5 and APIC three; the Citrix ADC measurement is admitted the same way by the PO's 2026-12-23 task for it). A
 * topology source is registered {@code DRAFT} and has no enrollment confirm, so its own measurement, and nothing else, may run
 * while it is {@code DRAFT}: the capability must be one of these, the device's vendor token must be that capability's own and
 * the device must not be disabled. The SSH form of the F5 measurement (PO 2026-12-24,
 * PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md) is admitted the same way: the same unit, the same vendor token. The
 * router command trial (PO 2026-12-26, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md) is admitted the same way for a
 * {@code DRAFT} router of either kind: a router has no enrollment confirm either.
 * {@link DeviceEnrollmentState#permitsReadCollection()} is not widened (EC-J2).
 *
 * <p>This class holds no role check: the measurement is started by a security_admin only, which the diagnostics route's
 * controller enforces before it reaches the measurement services, the only callers of {@link
 * JobAdmissionService#submitTopologyMeasurement}. The diagnostics route also admits the masked persona for the approved reads
 * (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS).</p>
 */
public final class TopologyMeasurementTargets {
    private TopologyMeasurementTargets() {}

    private static final Map<String, String> VENDOR_BY_CAPABILITY = Map.of(
            NexusCommandMeasurement.CAPABILITY, NexusCommandMeasurement.VENDOR,
            F5BigIpCommandMeasurement.CAPABILITY, F5BigIpCommandMeasurement.VENDOR,
            F5BigIpSshMeasurement.CAPABILITY, F5BigIpSshMeasurement.VENDOR,
            ApicCommandMeasurement.CAPABILITY, ApicCommandMeasurement.VENDOR,
            CitrixAdcCommandMeasurement.CAPABILITY, CitrixAdcCommandMeasurement.VENDOR);

    /** True only for one of the measurement capabilities against a not disabled {@code DRAFT} device of its own vendor. */
    public static boolean isDraftTarget(String capabilityId, String vendorHint, DeviceEnrollmentState state, boolean disabled) {
        if (capabilityId == null || vendorHint == null || disabled || state != DeviceEnrollmentState.DRAFT) return false;
        if (RouterCommandTrial.CAPABILITY.equals(capabilityId)) return RouterCommandTrial.VENDORS.contains(vendorHint);
        return vendorHint.equals(VENDOR_BY_CAPABILITY.get(capabilityId));
    }

    /** What the worker asks before any contact: an enrolled, enabled device, or the {@code DRAFT} case above. */
    public static boolean permits(String capabilityId, String vendorHint, DeviceEnrollmentState state, boolean disabled) {
        return (!disabled && state != null && state.permitsReadCollection())
                || isDraftTarget(capabilityId, vendorHint, state, disabled);
    }
}
