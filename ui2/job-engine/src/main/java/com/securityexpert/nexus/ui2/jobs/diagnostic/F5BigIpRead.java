package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The approved F5 BIG-IP tmsh reads in regular use (docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md sections 3 and 4;
 * approval docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md): S1..S10 as SIGNED_OFF gate rows of their own
 * platform scope. The literals and timeouts are those of {@link F5BigIpSshMeasurement}: the measurement and the regular read
 * send the same bytes.
 *
 * <p>Two jobs issue from here, both started by hand only: the confirm ({@value #CONFIRM_CAPABILITY}: S1 once) and the regular
 * read ({@value #CAPABILITY}: S1 to S10). No schedule exists.</p>
 */
public final class F5BigIpRead {
    private F5BigIpRead() {}

    public static final String CAPABILITY = "f5_bigip_topology_read";
    /** {@code ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP}. */
    public static final String CONFIRM_CAPABILITY = "device_confirm_f5_bigip";
    public static final String VENDOR = F5BigIpSshMeasurement.VENDOR;
    public static final String PLATFORM_ROLE_SCOPE = "f5_bigip_topology_source";
    /** The registered role: a load balancer in the data path. */
    public static final String DEVICE_ROLE = "gateway";
    /** Contract 4.3: after one unit has logged in, at most two source runs at once; before that, one. */
    public static final int MAX_CONCURRENT_RUNS = 2;
    /** Contract 4.1: the confirm is one login, S1 once and the end of the session. */
    public static final List<Row> CONFIRM_ROWS = List.of(Row.S1);

    /**
     * The only jobs that may be admitted against an F5 unit (contract 3 and 8): its confirm, its read and the two approved
     * measurements. Inventory, backup, configuration, compliance, failover and every other job are refused at admission.
     */
    public static final Set<String> DEVICE_CAPABILITIES = Set.of(CONFIRM_CAPABILITY, CAPABILITY,
            F5BigIpSshMeasurement.CAPABILITY, F5BigIpCommandMeasurement.CAPABILITY);

    /**
     * The jobs that log in with the unit's account over SSH (contract 4.3): the confirm, the regular read and the SSH
     * measurement, which may run on an enrolled unit and follows the same hold and one-login rules (lane V1).
     */
    public static final List<String> LOGIN_JOB_TYPES = List.of(CONFIRM_CAPABILITY, CAPABILITY, F5BigIpSshMeasurement.CAPABILITY);

    public static String gateId(Row row) {
        return "f5_read_" + row.name().toLowerCase(Locale.ROOT);
    }

    public static CanonicalCommandKey key(Row row) {
        return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, F5BigIpSshMeasurement.SHELL_CONTEXT,
                F5BigIpSshMeasurement.TRANSPORT_KIND, row.literal());
    }

    /**
     * The SIGNED_OFF gate of one approved read; empty when its row is missing, ambiguous, not signed off, not a class 0
     * read, carries another literal, scope, gate id or timeout, or trips the write-marker denylist.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key(row));
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = gateId(row).equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope())
                    && F5BigIpSshMeasurement.SHELL_CONTEXT.equals(found.shellContext())
                    && F5BigIpSshMeasurement.TRANSPORT_KIND.equals(found.transportKind())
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
