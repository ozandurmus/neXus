package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The approved Cisco ACI APIC requests in regular use (docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section
 * 3.2; approval docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2): sixteen
 * requests, A0a, A1-A14 and A0b, as SIGNED_OFF gate rows (V443). The method, path, query, class set, wire form and limits are
 * those of {@link ApicCommandMeasurement}: the measurement and the regular read send the same bytes, under gate rows of their
 * own platform scope. The token refresh (A0c) and the endpoint security group count (A15) are not approved and are not here.
 *
 * <p>Two jobs issue them, the confirm started by hand only: {@value #CONFIRM_CAPABILITY} (A0a, one page of A1, A0b) and
 * {@value #CAPABILITY} (all sixteen, in {@link #ISSUE_ORDER}). The read also runs once a day at 06:00 (REAL_ENV_VALIDATED 2026-12-25).</p>
 */
public final class ApicRead {
    private ApicRead() {}

    public static final String CAPABILITY = "apic_topology_read";
    /** {@code ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC}. */
    public static final String CONFIRM_CAPABILITY = "device_confirm_cisco_apic";
    public static final String VENDOR = ApicCommandMeasurement.VENDOR;
    public static final String PLATFORM_ROLE_SCOPE = "cisco_apic_topology_source";
    public static final String DEVICE_ROLE = ApicCommandMeasurement.DEVICE_ROLE;
    /** Contract 3.2: at most two source runs at once. */
    public static final int MAX_CONCURRENT_RUNS = 2;

    /** Contract 3.2, issue order. A0b is sent last in a {@code finally} path. */
    public static final List<Row> ISSUE_ORDER = List.of(Row.A0A, Row.A1, Row.A2, Row.A3, Row.A4, Row.A5, Row.A6, Row.A7,
            Row.A9, Row.A10, Row.A8, Row.A11, Row.A12, Row.A13, Row.A14, Row.A0B);
    /** Contract 4.2: the confirm is the session start, one page of A1 and the session end. */
    public static final List<Row> CONFIRM_ROWS = List.of(Row.A0A, Row.A1, Row.A0B);

    public static String gateId(Row row) {
        if (!ISSUE_ORDER.contains(row)) throw new IllegalArgumentException("not an approved request: " + row);
        return "apic_read_" + row.token().toLowerCase(Locale.ROOT);
    }

    public static CanonicalCommandKey key(Row row) {
        return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, ApicCommandMeasurement.SHELL_CONTEXT,
                ApicCommandMeasurement.TRANSPORT_KIND, row.literal());
    }

    /**
     * The SIGNED_OFF gate of one approved request; empty when the request is not one of the sixteen, or its row is missing,
     * ambiguous, not signed off, not a class 0 read, carries another literal, scope, gate id or timeout, or trips the
     * write-marker denylist. Every request is resolved again right before it is sent.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null || !ISSUE_ORDER.contains(row)) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key(row));
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = gateId(row).equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope())
                    && ApicCommandMeasurement.SHELL_CONTEXT.equals(found.shellContext())
                    && ApicCommandMeasurement.TRANSPORT_KIND.equals(found.transportKind())
                    && row.literal().equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.SIGNED_OFF && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == row.timeoutS() && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }
}
