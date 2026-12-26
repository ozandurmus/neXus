package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The one trial run of the approved Cisco router read commands (PO APPROVED 2026-12-26,
 * docs/design/PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md; ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md, FROZEN,
 * sections 1 to 7): the closed set of the eleven IOS XR and nine IOS literals, in the contract's order, and the only way to
 * resolve one.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} class 0 gate row: {@code GateResolver} resolves it {@code
 *       UNKNOWN}, so no other job can issue it.</li>
 *   <li>Started by hand only; no schedule exists and no regular read is part of this job.</li>
 *   <li>XR8, XR9, IO6 and IO7 are sent only when their size row of the same session allows it (contract section 5).</li>
 *   <li>No {@code configure}, {@code enable}, terminal setting or any other literal exists here.</li>
 * </ul>
 */
public final class RouterCommandTrial {
    private RouterCommandTrial() {}

    public static final String CAPABILITY = "router_command_trial";
    public static final String VENDOR_IOSXR = "cisco_iosxr";
    public static final String VENDOR_IOS = "cisco_ios";
    public static final Set<String> VENDORS = Set.of(VENDOR_IOSXR, VENDOR_IOS);
    public static final String DEVICE_ROLE = "gateway";
    public static final String SHELL_CONTEXT = "exec";
    public static final String TRANSPORT_KIND = "SSH_INTERACTIVE";
    /** The pager is answered with a space, as on the switch; no terminal setting is changed. */
    public static final String PAGER_MARKER = "--More--";
    /** The bound of one held answer (contract section 5: cut off at 16 MB). */
    public static final int RESPONSE_CAP_CHARS = 16 * 1024 * 1024;
    /** Run ceiling of one job. */
    public static final long RUN_CEILING_MS = 15L * 60L * 1000L;
    /** A route row is sent only when the known size is at most this (contract section 5). */
    public static final long ROUTE_LIMIT = 50_000L;
    /** IO7 is sent only when IO3 lists at most this many tables. */
    public static final long TABLE_LIMIT = 20L;

    /** The twenty rows in the approved order per kind: literal and timeout in seconds. */
    public enum Row {
        XR1(VENDOR_IOSXR, "show version", 30),
        XR2(VENDOR_IOSXR, "show inventory", 30),
        XR3(VENDOR_IOSXR, "show vrf all", 30),
        XR4(VENDOR_IOSXR, "show ipv4 interface", 60),
        XR5(VENDOR_IOSXR, "show ipv4 vrf all interface", 60),
        XR6(VENDOR_IOSXR, "show route ipv4 unicast summary", 30),
        XR7(VENDOR_IOSXR, "show route vrf all ipv4 unicast summary", 30),
        XR8(VENDOR_IOSXR, "show route ipv4 unicast", 120),
        XR9(VENDOR_IOSXR, "show route vrf all ipv4 unicast", 120),
        XR10(VENDOR_IOSXR, "show hsrp brief", 30),
        XR11(VENDOR_IOSXR, "show vrrp brief", 30),
        IO1(VENDOR_IOS, "show version", 30),
        IO2(VENDOR_IOS, "show inventory", 30),
        IO3(VENDOR_IOS, "show vrf", 30),
        IO4(VENDOR_IOS, "show ip interface", 60),
        IO5(VENDOR_IOS, "show ip route summary", 30),
        IO6(VENDOR_IOS, "show ip route", 120),
        IO7(VENDOR_IOS, "show ip route vrf *", 120),
        IO8(VENDOR_IOS, "show standby brief", 30),
        IO9(VENDOR_IOS, "show vrrp brief", 30);

        private final String vendor;
        private final String literal;
        private final int timeoutS;

        Row(String vendor, String literal, int timeoutS) {
            this.vendor = vendor;
            this.literal = literal;
            this.timeoutS = timeoutS;
        }

        public String vendor() { return vendor; }
        public String literal() { return literal; }
        public int timeoutS() { return timeoutS; }

        public String gateId() {
            return (VENDOR_IOSXR.equals(vendor) ? "iosxr_read_" : "ios_read_") + name().toLowerCase(Locale.ROOT);
        }

        /** The {@code system_log_measurement.source} of this row's result. */
        public String source() { return gateId(); }

        /** The platform scope is the vendor token of the kind. */
        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(vendor, vendor, SHELL_CONTEXT, TRANSPORT_KIND, literal);
        }

        /** The row of the same session whose answer decides whether this one is sent; empty for an unguarded row. */
        public Optional<Row> sizeRow() {
            return switch (this) {
                case XR8 -> Optional.of(XR6);
                case XR9 -> Optional.of(XR7);
                case IO6 -> Optional.of(IO5);
                case IO7 -> Optional.of(IO3);
                default -> Optional.empty();
            };
        }

        /** The limit on the size row's count: tables for IO7, routes for the other guarded rows. */
        public long sizeLimit() { return this == IO7 ? TABLE_LIMIT : ROUTE_LIMIT; }
    }

    /** The rows of one router kind in issue order; empty for any other vendor. */
    public static List<Row> rows(String vendor) {
        return Arrays.stream(Row.values()).filter(row -> row.vendor().equals(vendor)).toList();
    }

    /**
     * The MEASUREMENT_ONLY read gate of one row; empty when the row is missing, ambiguous, signed off for something else,
     * not a class 0 read, carries another literal, scope, gate id or timeout, or trips the write-marker denylist.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(row.key());
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = row.gateId().equals(found.gateId()) && row.vendor().equals(found.vendor())
                    && row.vendor().equals(found.platformRoleScope()) && SHELL_CONTEXT.equals(found.shellContext())
                    && TRANSPORT_KIND.equals(found.transportKind()) && row.literal().equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.MEASUREMENT_ONLY && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == row.timeoutS() && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }
}
