package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
 * Cisco Nexus (NX-OS) read-only driver in measurement mode (PO 2026-12-16; docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md
 * sections 1-3, DRAFT; authority PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md Q3). The closed set of the 16 literals
 * N1..N16, exactly as the proposal writes them, and the only way to resolve one.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} gate row (V396). {@code GateResolver} resolves such a row
 *       {@code UNKNOWN}, so no other job can issue it; {@link #gate} is the only resolver that accepts it, and only for the row's
 *       own gate id, literal, key, class 0 and timeout.</li>
 *   <li>A row is issuable only while the server setting {@value #ALLOWED_SETTING} names it ({@link Settings}); empty or unset
 *       (the default) means nothing runs. An unknown token makes the whole setting refuse (fail closed).</li>
 *   <li>Rows run in the approved issue order {@link #ISSUE_ORDER} (N10 first; N3 only when the setting names it, Nexus 7000).</li>
 *   <li>Any literal that is not one of the 16 is refused ({@link #rowForLiteral}). No {@code terminal} setting, no
 *       {@code configure}, no retry exists here.</li>
 * </ul>
 */
public final class NexusCommandMeasurement {
    private NexusCommandMeasurement() {}

    public static final String CAPABILITY = "nexus_command_measurement";
    public static final String VENDOR = "cisco_nxos";
    public static final String PLATFORM_ROLE_SCOPE = "cisco_nxos_switch";
    /** EXEC mode of the landing context; no enable step, no context switch. */
    public static final String SHELL_CONTEXT = "exec";
    public static final String TRANSPORT_KIND = "SSH_INTERACTIVE";
    /** The NX-OS pager prompt; the shell answers it with a space in session (as for ASA, PO 2026-11-15). */
    public static final String PAGER_MARKER = "--More--";
    /** One row per enabled literal, comma separated row ids ({@code N10,N1}); empty = nothing runs. */
    public static final String ALLOWED_SETTING = "UI2_NEXUS_MEASURE_ALLOWED";
    /**
     * The locally supplied identity values the identity rows (N1, N2) are compared with, as SHA-256 hex digests of the
     * whitespace-trimmed value: {@code <device id>:<row id>:<64 hex>}, comma separated. The value itself is never configured,
     * stored or shown; only {@code MATCH}/{@code MISMATCH}/{@code MISSING}/{@code NOT_EVALUABLE} leaves the worker.
     */
    public static final String IDENTITY_SETTING = "UI2_NEXUS_MEASURE_IDENTITY_SHA256";

    /** The 16 rows of the gate proposal section 2: literal, timeout (gate item 4), JSON form, identity row. */
    public enum Row {
        N1("show version | json", 30, true, true),
        N2("show inventory | json", 30, true, true),
        N3("show vdc | json", 30, true, false),
        N4("show vrf | json", 30, true, false),
        N5("show ip interface vrf all | json", 60, true, false),
        N6("show ip route vrf all | json", 120, true, false),
        N7("show hsrp brief", 30, false, false),
        N8("show vrrp | json", 30, true, false),
        N9("show vrrpv3 | json", 30, true, false),
        N10("show feature | json", 30, true, false),
        N11("show vpc | json", 30, true, false),
        N12("show vpc role | json", 30, true, false),
        N13("show ip access-lists | json", 120, true, false),
        N14("show ip access-lists summary | json", 60, true, false),
        N15("show object-group | json", 60, true, false),
        N16("show ip policy vrf all | json", 30, true, false);

        private final String literal;
        private final int timeoutS;
        private final boolean json;
        private final boolean identity;

        Row(String literal, int timeoutS, boolean json, boolean identity) {
            this.literal = literal; this.timeoutS = timeoutS; this.json = json; this.identity = identity;
        }

        public String literal() { return literal; }
        public int timeoutS() { return timeoutS; }
        /** The row asks for {@code | json}; only N7 ({@code show hsrp brief}) is text (NQ-5). */
        public boolean json() { return json; }
        /** N1 ({@code proc_board_id}) and N2 (chassis serial) carry an identity compared locally. */
        public boolean identity() { return identity; }
        public String gateId() { return "nxos_measure_" + name().toLowerCase(Locale.ROOT); }
        /** The {@code system_log_measurement.source} of this row's projection (V396). */
        public String source() { return gateId(); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal);
        }
    }

    /** Gate proposal section 2, "Issue order within one session". */
    public static final List<Row> ISSUE_ORDER = List.of(Row.N10, Row.N1, Row.N2, Row.N3, Row.N4, Row.N5, Row.N6, Row.N7,
            Row.N8, Row.N9, Row.N11, Row.N12, Row.N13, Row.N14, Row.N15, Row.N16);

    /** The row of an exact literal; empty for anything that is not one of the 16 (no trimming, no case folding). */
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

    /**
     * The gate a literal may be sent under in this job: the literal is one of the 16, the setting enables its row, and its
     * MEASUREMENT_ONLY row resolves. Every send goes through here.
     */
    public static Optional<GateResolution.Known> issuable(String literal, Settings settings, GateRegistryPort registry) {
        Optional<Row> row = rowForLiteral(literal);
        if (row.isEmpty() || settings == null || !settings.allowedRows().contains(row.get())) return Optional.empty();
        return gate(row.get(), registry);
    }

    /** The two server-side settings, read once per process; both empty by default. */
    public static final class Settings {
        private static final Pattern TOKEN = Pattern.compile("N(?:[1-9]|1[0-6])");
        private static final Pattern DIGEST = Pattern.compile("[0-9a-fA-F]{64}");
        private final List<Row> allowedRows;
        private final boolean allowedSettingInvalid;
        private final Map<String, String> identityDigests;

        public Settings(String allowed, String identity) {
            List<Row> rows = new ArrayList<>();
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
            if (!invalid) for (Row row : ISSUE_ORDER) if (named.contains(row)) rows.add(row);
            this.allowedRows = Collections.unmodifiableList(rows);
            this.allowedSettingInvalid = invalid;
            Map<String, String> digests = new HashMap<>();
            if (identity != null && !identity.isBlank()) {
                for (String raw : identity.split(",")) {
                    String entry = raw.strip();
                    int last = entry.lastIndexOf(':');
                    int middle = last <= 0 ? -1 : entry.lastIndexOf(':', last - 1);
                    if (middle <= 0) continue;
                    String device = entry.substring(0, middle);
                    String row = entry.substring(middle + 1, last);
                    String digest = entry.substring(last + 1);
                    if (!TOKEN.matcher(row).matches() || !Row.valueOf(row).identity() || !DIGEST.matcher(digest).matches()) continue;
                    // A hex digest is our own encoding, not the identifier: its case carries no meaning.
                    digests.put(device + ":" + row, digest.toLowerCase(Locale.ROOT));
                }
            }
            this.identityDigests = Map.copyOf(digests);
        }

        public static Settings fromEnvironment() {
            return from(System::getenv);
        }

        public static Settings from(Function<String, String> environment) {
            return new Settings(OverwatchEnv.get(environment, ALLOWED_SETTING), OverwatchEnv.get(environment, IDENTITY_SETTING));
        }

        /** The enabled rows in the approved issue order; empty when the setting is unset, empty or names an unknown token. */
        public List<Row> allowedRows() { return allowedRows; }

        /** True when the setting named a token that is not N1..N16: nothing runs. */
        public boolean allowedSettingInvalid() { return allowedSettingInvalid; }

        /** The configured SHA-256 hex digest of the expected identity value of one identity row of one device. */
        public Optional<String> identityDigest(String deviceId, Row row) {
            if (deviceId == null || row == null || !row.identity()) return Optional.empty();
            return Optional.ofNullable(identityDigests.get(deviceId + ":" + row.name()));
        }
    }
}
