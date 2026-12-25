package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

/**
 * The SSH (tmsh) form of the F5 BIG-IP measurement (PO 2026-12-24, one run on the one registered unit, whose iControl REST
 * port accepts TCP and never answers; docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md). The closed set of the
 * ten read-only tmsh literals S1..S10, in the approved order, and the only way to resolve one. Same pattern as
 * {@link NexusCommandMeasurement}; the REST form ({@link F5BigIpCommandMeasurement}) is unchanged.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} class 0 gate row (V437): {@code GateResolver} resolves it
 *       {@code UNKNOWN}, so no other job can issue it.</li>
 *   <li>A row is issuable only while the server setting {@value #ALLOWED_SETTING} names it; empty or unset (the default) means
 *       nothing runs, and an unknown token makes the whole setting refuse.</li>
 *   <li>It runs on one unit only: the opaque device id the server setting {@value #DEVICE_SETTING} names (2026-12-25, D-5);
 *       empty or unset (the default) means no unit.</li>
 *   <li>No {@code show running-config}, {@code modify}, {@code create}, {@code cd} or shell command exists here.</li>
 * </ul>
 */
public final class F5BigIpSshMeasurement {
    private F5BigIpSshMeasurement() {}

    public static final String CAPABILITY = "f5_bigip_ssh_measurement";
    public static final String VENDOR = F5BigIpCommandMeasurement.VENDOR;
    public static final String PLATFORM_ROLE_SCOPE = F5BigIpCommandMeasurement.PLATFORM_ROLE_SCOPE;
    /** The login shell must be tmsh itself; nothing switches into it. */
    public static final String SHELL_CONTEXT = "tmsh";
    public static final String TRANSPORT_KIND = "SSH_INTERACTIVE";
    /** SSH on the registered address; the registered endpoint itself is the unit's HTTPS one. */
    public static final int SSH_PORT = 22;
    /** The bound of one held answer, as for the Nexus measurement. */
    public static final int RESPONSE_CAP_CHARS = 16 * 1024 * 1024;
    /** Run ceiling, as for the REST form. */
    public static final long RUN_CEILING_MS = 15L * 60L * 1000L;
    /** One row per enabled literal, comma separated row ids ({@code S1,S2}); empty = nothing runs. */
    public static final String ALLOWED_SETTING = "UI2_F5_SSH_MEASURE_ALLOWED";

    /** The opaque device id of the one unit the measurement may run on; empty = no unit. */
    public static final String DEVICE_SETTING = "UI2_F5_SSH_MEASURE_DEVICE";

    /** The ten rows in the approved order: literal and timeout (the Nexus limits: 30, 60 or 120 s). */
    public enum Row {
        S1("show sys version", 30),
        S2("list auth partition", 30),
        S3("list net route-domain id parent partition strict vlans", 30),
        S4("list net self", 60),
        S5("list net route", 60),
        S6("show net route static dynamic field-fmt", 120),
        S7("list ltm virtual recursive", 120),
        S8("list ltm pool recursive", 120),
        S9("list ltm snatpool recursive", 60),
        S10("list ltm snat-translation recursive", 60);

        private final String literal;
        private final int timeoutS;

        Row(String literal, int timeoutS) {
            this.literal = literal; this.timeoutS = timeoutS;
        }

        public String literal() { return literal; }
        public int timeoutS() { return timeoutS; }
        /** S1: the version command, of which only the major.minor number is reported. */
        public boolean version() { return this == S1; }
        /** The answer is printed as brace blocks ({@code component name { ... }}); {@code show sys version} is a table. */
        public boolean braced() { return this != S1; }
        public String gateId() { return "f5_ssh_measure_" + name().toLowerCase(Locale.ROOT); }
        /** The {@code system_log_measurement.source} of this row's projection (V437). */
        public String source() { return gateId(); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal);
        }
    }

    /** The approved order is the declaration order. */
    public static final List<Row> ISSUE_ORDER = List.of(Row.values());

    /** The row of an exact literal; empty for anything that is not one of the ten (no trimming, no case folding). */
    public static Optional<Row> rowForLiteral(String literal) {
        if (literal == null) return Optional.empty();
        for (Row row : Row.values()) if (row.literal.equals(literal)) return Optional.of(row);
        return Optional.empty();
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
            boolean exact = row.gateId().equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope()) && SHELL_CONTEXT.equals(found.shellContext())
                    && TRANSPORT_KIND.equals(found.transportKind()) && row.literal().equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.MEASUREMENT_ONLY && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == row.timeoutS() && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }

    /** The gate a literal may be sent under in this job: one of the ten, enabled by the setting, its row resolving. */
    public static Optional<GateResolution.Known> issuable(String literal, Settings settings, GateRegistryPort registry) {
        Optional<Row> row = rowForLiteral(literal);
        if (row.isEmpty() || settings == null || !settings.allowedRows().contains(row.get())) return Optional.empty();
        return gate(row.get(), registry);
    }

    /** The server-side setting, read once per process; empty by default. */
    public static final class Settings {
        private static final Pattern TOKEN = Pattern.compile("S(?:[1-9]|10)");
        private final List<Row> allowedRows;
        private final boolean allowedSettingInvalid;

        private final String deviceId;

        public Settings(String allowed) {
            this(allowed, null);
        }

        public Settings(String allowed, String deviceId) {
            this.deviceId = deviceId == null ? "" : deviceId.strip();
            boolean invalid = false;
            Set<Row> named = EnumSet.noneOf(Row.class);
            if (allowed != null && !allowed.isBlank()) {
                for (String raw : allowed.split(",")) {
                    String token = raw.strip();
                    if (token.isEmpty()) continue;
                    if (!TOKEN.matcher(token).matches()) { invalid = true; break; }
                    named.add(Row.valueOf(token));
                }
            }
            List<Row> rows = new ArrayList<>();
            if (!invalid) for (Row row : ISSUE_ORDER) if (named.contains(row)) rows.add(row);
            this.allowedRows = Collections.unmodifiableList(rows);
            this.allowedSettingInvalid = invalid;
        }

        public static Settings fromEnvironment() {
            return from(System::getenv);
        }

        public static Settings from(Function<String, String> environment) {
            return new Settings(OverwatchEnv.get(environment, ALLOWED_SETTING), OverwatchEnv.get(environment, DEVICE_SETTING));
        }

        /** True only for the exact device id the setting names (identifiers are opaque); false while it is empty. */
        public boolean permitsDevice(String candidate) { return !deviceId.isEmpty() && deviceId.equals(candidate); }

        /** The enabled rows in the approved issue order; empty when the setting is unset, empty or names an unknown token. */
        public List<Row> allowedRows() { return allowedRows; }

        /** True when the setting named a token that is not S1..S10: nothing runs. */
        public boolean allowedSettingInvalid() { return allowedSettingInvalid; }
    }
}
