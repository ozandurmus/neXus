package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

/**
 * F5 BIG-IP read-only driver in measurement mode (PO 2026-12-17: onboarding order network, then load balancer, then APIC;
 * docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-4, DRAFT; same pattern as
 * {@link NexusCommandMeasurement}). The closed set of the proposal's ten request literals F0a and F1..F9, exactly as the
 * proposal writes them, and the only way to resolve one.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} gate row (V408). {@code GateResolver} resolves such a row
 *       {@code UNKNOWN}, so no other job can issue it; {@link #gate} is the only resolver that accepts it, and only for the row's
 *       own gate id, literal, key, class 0 and timeout.</li>
 *   <li>A row is issuable only while the server setting {@value #ALLOWED_SETTING} names it ({@link Settings}); empty or unset
 *       (the default) means nothing runs. An unknown token, or a read row named without the session row F0a (no read can be
 *       sent without its token), makes the whole setting refuse (fail closed).</li>
 *   <li>Rows run in the proposal's issue order {@link #ISSUE_ORDER}: F0a, F3, F1, F2, F7, F6, F5, F4, then F8, F9 (the two
 *       optional rows of PO question FQ-3, only when the setting names them).</li>
 *   <li>F0b (logout) is not a row: the proposal does not propose it, the token is left to expire. No {@code PUT},
 *       {@code PATCH} or {@code DELETE} exists here, no retry, no paging and no {@code $filter}.</li>
 * </ul>
 *
 * <p>A literal is sent byte for byte as written ("Literal wire form", section 2): {@code $select} with a literal {@code $} and
 * unencoded commas. A client that re-encodes the query sends a different literal, which is not approved.</p>
 */
public final class F5BigIpCommandMeasurement {
    private F5BigIpCommandMeasurement() {}

    public static final String CAPABILITY = "f5_bigip_command_measurement";
    public static final String VENDOR = "f5_bigip";
    /** The LTM module of one BIG-IP unit, read over iControl REST. */
    public static final String PLATFORM_ROLE_SCOPE = "f5_bigip_ltm";
    /** iControl REST has no shell or context switch. */
    public static final String SHELL_CONTEXT = "not_applicable";
    public static final String TRANSPORT_KIND = "HTTPS";
    /** Gate item 4: 30 s per request. */
    public static final int REQUEST_TIMEOUT_S = 30;
    /** Gate item 4: response cap 16 MiB. */
    public static final int RESPONSE_CAP_BYTES = 16 * 1024 * 1024;
    /** Gate item 4: run ceiling 15 minutes. */
    public static final long RUN_CEILING_MS = 15L * 60L * 1000L;
    /** Gate item 6: at most 2 requests per second, so at least 500 ms between two request starts. */
    public static final long MIN_REQUEST_SPACING_MS = 500L;
    /** One row per enabled literal, comma separated row ids ({@code F0a,F3,F1}); empty = nothing runs. */
    public static final String ALLOWED_SETTING = "UI2_F5_MEASURE_ALLOWED";

    /** F0a request header, exactly as the proposal writes it. */
    public static final String LOGIN_CONTENT_TYPE = "application/json";
    /**
     * F0a request body template, exactly as the proposal writes it. {@code <USER>} and {@code <SECRET>} are filled only by the
     * channel, in memory, from the credential-store reference (kind {@code api_password}); never a literal anywhere.
     */
    public static final String LOGIN_BODY_TEMPLATE = "{\"username\":\"<USER>\",\"password\":\"<SECRET>\",\"loginProviderName\":\"tmos\"}";
    /** The header the one F0a token is sent in on every read row of the run. */
    public static final String TOKEN_HEADER = "X-F5-Auth-Token";

    /**
     * The ten rows of the gate proposal section 3: method, path and query exactly as the proposal writes them, whether the row
     * carries {@code $select} (a 400 is then {@code QUERY_FORM_REJECTED}), and the parse-scope key names the measurement compares
     * the answer with (item level, {@code parent.child} one level below; every one {@code UNVERIFIED} until measured).
     */
    public enum Row {
        F0A("POST", "/mgmt/shared/authn/login", List.of("token", "token.token", "token.timeout")),
        F1("GET", "/mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup",
                List.of("name", "partition", "fullPath", "address", "vlan", "floating", "trafficGroup")),
        F2("GET", "/mgmt/tm/net/route?$select=name,partition,fullPath,network,gw,tmInterface,blackhole,pool",
                List.of("name", "partition", "fullPath", "network", "gw", "tmInterface", "blackhole", "pool")),
        F3("GET", "/mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans",
                List.of("name", "partition", "fullPath", "id", "parent", "strict", "vlans")),
        F4("GET", "/mgmt/tm/ltm/virtual?expandSubcollections=true",
                List.of("name", "partition", "fullPath", "destination", "mask", "source", "ipProtocol", "pool",
                        "sourceAddressTranslation", "sourceAddressTranslation.type", "sourceAddressTranslation.pool",
                        "translateAddress", "translatePort", "vlansEnabled", "vlansDisabled", "vlans", "enabled", "disabled",
                        "ipForward", "l2Forward", "reject", "stateless", "internal", "dhcpRelay", "rules", "policiesReference")),
        F5("GET", "/mgmt/tm/ltm/pool?expandSubcollections=true",
                List.of("name", "partition", "fullPath", "allowSnat", "allowNat", "membersReference",
                        "membersReference.items", "membersReference.items.name", "membersReference.items.address",
                        "membersReference.items.ephemeral", "membersReference.items.fqdn")),
        F6("GET", "/mgmt/tm/ltm/snatpool?$select=name,partition,fullPath,members",
                List.of("name", "partition", "fullPath", "members")),
        F7("GET", "/mgmt/tm/ltm/snat-translation?$select=name,partition,fullPath,address",
                List.of("name", "partition", "fullPath", "address")),
        F8("GET", "/mgmt/tm/ltm/snat?$select=name,partition,fullPath,origins,translation,snatpool,automap,vlans,vlansEnabled,vlansDisabled",
                List.of("name", "partition", "fullPath", "origins", "translation", "snatpool", "automap", "vlans", "vlansEnabled",
                        "vlansDisabled")),
        F9("GET", "/mgmt/tm/ltm/nat?$select=name,partition,fullPath,originatingAddress,translationAddress,vlans,vlansEnabled,vlansDisabled,enabled,disabled",
                List.of("name", "partition", "fullPath", "originatingAddress", "translationAddress", "vlans", "vlansEnabled",
                        "vlansDisabled", "enabled", "disabled"));

        private final String method;
        private final String pathAndQuery;
        private final List<String> documentedKeys;

        Row(String method, String pathAndQuery, List<String> documentedKeys) {
            this.method = method; this.pathAndQuery = pathAndQuery; this.documentedKeys = List.copyOf(documentedKeys);
        }

        public String method() { return method; }
        /** The request target sent byte for byte, never re-encoded. */
        public String pathAndQuery() { return pathAndQuery; }
        /** The gate literal: method, one space, path and query. */
        public String literal() { return method + " " + pathAndQuery; }
        public int timeoutS() { return REQUEST_TIMEOUT_S; }
        /** F0a: the session start, the only {@code POST}. */
        public boolean session() { return this == F0A; }
        /** A row whose query carries {@code $select}: a 400 is {@code QUERY_FORM_REJECTED}, and no other form is a fallback. */
        public boolean select() { return pathAndQuery.contains("?$select="); }
        /** The subcollection whose items' key names are reported one more level down (F5 pool members only). */
        public Optional<String> expandedSubcollection() { return this == F5 ? Optional.of("membersReference") : Optional.empty(); }
        public List<String> documentedKeys() { return documentedKeys; }
        /** The setting token: {@code F0a}, {@code F1} .. {@code F9}. */
        public String token() { return this == F0A ? "F0a" : name(); }
        public String gateId() { return "f5_measure_" + token().toLowerCase(Locale.ROOT); }
        /** The {@code system_log_measurement.source} of this row's projection (V408). */
        public String source() { return gateId(); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal());
        }
    }

    /** Gate proposal section 3.2, "Issue order within the one run". */
    public static final List<Row> ISSUE_ORDER = List.of(Row.F0A, Row.F3, Row.F1, Row.F2, Row.F7, Row.F6, Row.F5, Row.F4,
            Row.F8, Row.F9);

    /** The row of an exact literal; empty for anything that is not one of the ten (no trimming, no case folding, no decoding). */
    public static Optional<Row> rowForLiteral(String literal) {
        if (literal == null) return Optional.empty();
        for (Row row : Row.values()) if (row.literal().equals(literal)) return Optional.of(row);
        return Optional.empty();
    }

    /**
     * The MEASUREMENT_ONLY gate of one row; empty when the row is missing, ambiguous, signed off for something else, not a class 0
     * read, carries another literal, scope, gate id or timeout, or trips the write-marker denylist.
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
     * The gate a literal may be sent under in this job: the literal is one of the ten, the setting enables its row, and its
     * MEASUREMENT_ONLY row resolves. Every request goes through here.
     */
    public static Optional<GateResolution.Known> issuable(String literal, Settings settings, GateRegistryPort registry) {
        Optional<Row> row = rowForLiteral(literal);
        if (row.isEmpty() || settings == null || !settings.allowedRows().contains(row.get())) return Optional.empty();
        return gate(row.get(), registry);
    }

    /** The server-side setting, read once per process; empty by default. */
    public static final class Settings {
        private final List<Row> allowedRows;
        private final boolean allowedSettingInvalid;

        public Settings(String allowed) {
            boolean invalid = false;
            Set<Row> named = EnumSet.noneOf(Row.class);
            if (allowed != null && !allowed.isBlank()) {
                for (String raw : allowed.split(",")) {
                    String token = raw.strip();
                    if (token.isEmpty()) continue;
                    Optional<Row> row = rowForToken(token);
                    if (row.isEmpty()) { invalid = true; break; }
                    named.add(row.get());
                }
            }
            // A read row cannot be sent without the F0a token: naming one without F0a is a setting error, nothing runs.
            if (!invalid && !named.isEmpty() && !named.contains(Row.F0A)) invalid = true;
            List<Row> rows = new ArrayList<>();
            if (!invalid) for (Row row : ISSUE_ORDER) if (named.contains(row)) rows.add(row);
            this.allowedRows = Collections.unmodifiableList(rows);
            this.allowedSettingInvalid = invalid;
        }

        /** Exact tokens only: {@code F0a}, {@code F1} .. {@code F9}. */
        private static Optional<Row> rowForToken(String token) {
            for (Row row : Row.values()) if (row.token().equals(token)) return Optional.of(row);
            return Optional.empty();
        }

        public static Settings fromEnvironment() {
            return from(System::getenv);
        }

        public static Settings from(Function<String, String> environment) {
            return new Settings(OverwatchEnv.get(environment, ALLOWED_SETTING));
        }

        /** The enabled rows in the approved issue order; empty when the setting is unset, empty or invalid. */
        public List<Row> allowedRows() { return allowedRows; }

        /** True when the setting named a token that is not a row, or a read row without F0a: nothing runs. */
        public boolean allowedSettingInvalid() { return allowedSettingInvalid; }
    }
}
