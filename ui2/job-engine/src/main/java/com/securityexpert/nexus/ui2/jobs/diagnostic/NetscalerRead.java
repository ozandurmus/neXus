package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The approved NetScaler requests in regular use (docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1;
 * approval docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3): fifteen
 * requests, N0a, the thirteen reads and N0b, as SIGNED_OFF gate rows (V446). The method, path, query, wire form and limits are
 * those of {@link CitrixAdcCommandMeasurement}: the measurement and the regular read send the same bytes, under gate rows of
 * their own platform scope. No identity, partition, bound-policy, paged or {@code stat} request is approved, and none is here.
 *
 * <p>Two jobs issue them, the confirm started by hand only: {@value #CONFIRM_CAPABILITY} (N0a, N15, N0b) and {@value #CAPABILITY}
 * (all fifteen, in {@link #ISSUE_ORDER}). The read also runs once a day at 06:00 (REAL_ENV_VALIDATED 2026-12-25).</p>
 */
public final class NetscalerRead {
    private NetscalerRead() {}

    public static final String CAPABILITY = "netscaler_topology_read";
    /** {@code ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC}. */
    public static final String CONFIRM_CAPABILITY = "device_confirm_citrix_adc";
    public static final String VENDOR = CitrixAdcCommandMeasurement.VENDOR;
    public static final String PLATFORM_ROLE_SCOPE = "citrix_adc_topology_source";
    /** The registered role: a load balancer in the data path. */
    public static final String DEVICE_ROLE = "gateway";
    /** Contract 3.2: at most two source runs at once. */
    public static final int MAX_CONCURRENT_RUNS = 2;

    /** Contract 3.1, issue order. N0b is sent last in a {@code finally} path. */
    public static final List<Row> ISSUE_ORDER = CitrixAdcCommandMeasurement.ISSUE_ORDER;
    /** Contract 4.1: the confirm is the session start, one {@code nsmode} read and the session end. */
    public static final List<Row> CONFIRM_ROWS = List.of(Row.N0A, Row.N15, Row.N0B);

    public static String gateId(Row row) {
        return "citrix_read_" + row.token().toLowerCase(Locale.ROOT);
    }

    public static CanonicalCommandKey key(Row row) {
        return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, CitrixAdcCommandMeasurement.SHELL_CONTEXT,
                CitrixAdcCommandMeasurement.TRANSPORT_KIND, row.literal());
    }

    /**
     * The SIGNED_OFF gate of one approved request; empty when its row is missing, ambiguous, not signed off, not a class 0
     * read, carries another literal, scope, gate id or timeout, or trips the write-marker denylist. Every request is resolved
     * again right before it is sent; the logout's gate before the session is opened.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key(row));
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = gateId(row).equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope())
                    && CitrixAdcCommandMeasurement.SHELL_CONTEXT.equals(found.shellContext())
                    && CitrixAdcCommandMeasurement.TRANSPORT_KIND.equals(found.transportKind())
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
