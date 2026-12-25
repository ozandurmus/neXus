package com.securityexpert.nexus.ui2.jobs.switchread;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The regular read of one Cisco NX-OS switch (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS;
 * docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1): the closed set of eight literals in issue order,
 * each a signed-off class 0 gate row (V442). Manual runs, and one scheduled run a day at 06:00 (REAL_ENV_VALIDATED 2026-12-25). The rows are under their own platform role scope so
 * the measurement rows of the same literals ({@code cisco_nxos_switch}, MEASUREMENT_ONLY) stay what they are.
 */
public final class NxosSwitchRead {
    private NxosSwitchRead() {}

    /** The read job; the enrollment confirm is {@code ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS} and sends N1 and N2. */
    public static final String CAPABILITY = "nxos_inventory_read";
    public static final String VENDOR = "cisco_nxos";
    public static final String PLATFORM_ROLE_SCOPE = "cisco_nxos_switch_read";
    public static final String SHELL_CONTEXT = "exec";
    public static final String TRANSPORT_KIND = "SSH_INTERACTIVE";
    /** The NX-OS pager prompt; the shell answers it with a space in session. */
    public static final String PAGER_MARKER = "--More--";

    /** The eight rows, declared in the issue order of the contract: identity first. */
    public enum Row {
        N1("show version | json", 30),
        N2("show inventory | json", 30),
        N10("show feature | json", 30),
        N3("show vdc | json", 30),
        N4("show vrf | json", 30),
        N5("show ip interface vrf all | json", 60),
        N6("show ip route vrf all | json", 120),
        N7("show hsrp brief", 30);

        private final String literal;
        private final int timeoutS;

        Row(String literal, int timeoutS) {
            this.literal = literal;
            this.timeoutS = timeoutS;
        }

        public String literal() { return literal; }
        public int timeoutS() { return timeoutS; }
        public String gateId() { return "nxos_read_" + name().toLowerCase(Locale.ROOT); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal);
        }
    }

    /** What the enrollment confirm sends: the two identity reads. */
    public static final List<Row> CONFIRM_ROWS = List.of(Row.N1, Row.N2);

    /**
     * The signed-off class 0 gate of one row; empty when the row is missing, ambiguous, not signed off, not a read, carries
     * another literal, scope, gate id or timeout, or trips the write-marker denylist.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(row.key());
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = row.gateId().equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope()) && SHELL_CONTEXT.equals(found.shellContext())
                    && TRANSPORT_KIND.equals(found.transportKind()) && row.literal().equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.SIGNED_OFF && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == row.timeoutS() && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }
}
