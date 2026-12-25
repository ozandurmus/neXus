package com.securityexpert.nexus.ui2.jobs.switchread;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The configuration text read of the one registered Cisco NX-OS switch (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT):
 * one literal, one class 0 gate row, one job of its own, so that a failure of it never touches the eight-command read
 * ({@link NxosSwitchRead}). Started by hand only; no schedule. The approval covers one switch, named by its device id in the
 * {@value #APPROVED_DEVICE_SETTING} server setting: for any other switch nothing is sent until a further approval.
 */
public final class NxosSwitchConfigRead {
    private NxosSwitchConfigRead() {}

    public static final String CAPABILITY = "nxos_configuration_read";
    public static final String VENDOR = NxosSwitchRead.VENDOR;
    /** The server setting holding the device id of the switch the approval was given for. */
    public static final String APPROVED_DEVICE_SETTING = "UI2_SWITCH_CONFIGURATION_DEVICE_ID";
    private static final Pattern DEVICE_ID =
            Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    public static final String PLATFORM_ROLE_SCOPE = "cisco_nxos_switch_config";
    public static final String SHELL_CONTEXT = NxosSwitchRead.SHELL_CONTEXT;
    public static final String TRANSPORT_KIND = NxosSwitchRead.TRANSPORT_KIND;
    public static final String PAGER_MARKER = NxosSwitchRead.PAGER_MARKER;
    public static final String GATE_ID = "nxos_config_c1";
    public static final String LITERAL = "show running-config";
    public static final int TIMEOUT_S = 300;
    /** The bound of one answer in UTF-8 bytes; a longer one is not complete and replaces nothing. */
    public static final long MAX_BYTES = 32L * 1024 * 1024;
    /** Stored versions that differ; the oldest one goes when an eleventh arrives. */
    public static final int KEPT_VERSIONS = 10;

    /** The header lines NX-OS writes anew on every read; they do not make a configuration different. */
    public static final List<String> PER_READ_HEADERS =
            List.of("!Time:", "!Running configuration last done at:", "!No configuration change since last restart");

    public static boolean isPerReadHeader(String line) {
        return PER_READ_HEADERS.stream().anyMatch(line::startsWith);
    }

    /** Whether the approval names this device. Unset or malformed names none; the id is compared as it is written. */
    public static boolean approvedFor(String approvedDeviceId, String deviceId) {
        return approvedDeviceId != null && DEVICE_ID.matcher(approvedDeviceId).matches() && approvedDeviceId.equals(deviceId);
    }

    public static CanonicalCommandKey key() {
        return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, LITERAL);
    }

    /** The signed-off class 0 gate; empty when the row is missing, ambiguous, or differs in any field. */
    public static Optional<GateResolution.Known> gate(GateRegistryPort registry) {
        if (registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key());
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = GATE_ID.equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope()) && SHELL_CONTEXT.equals(found.shellContext())
                    && TRANSPORT_KIND.equals(found.transportKind()) && LITERAL.equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.SIGNED_OFF && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == TIMEOUT_S && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }
}
