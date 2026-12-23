package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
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
 * Citrix ADC (NetScaler) read-only driver in measurement mode (PO 2026-12-23: one NetScaler test device;
 * docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md sections 2-4, DRAFT; same pattern as
 * {@link F5BigIpCommandMeasurement}). The closed set of the proposal's fifteen NITRO request literals -- login, thirteen reads,
 * logout -- exactly as the proposal writes them, and the only way to resolve one.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} gate row (V421). {@code GateResolver} resolves such a row
 *       {@code UNKNOWN}, so no other job can issue it; {@link #gate} is the only resolver that accepts it, and only for the row's
 *       own gate id, literal, key, class 0 and timeout.</li>
 *   <li>A row is issuable only while the server setting {@value #ALLOWED_SETTING} names it ({@link Settings}); empty or unset
 *       (the default) means nothing runs. An unknown token, or anything named without both the login row N0a and the logout row
 *       N0b (no session is opened that the run may not close), makes the whole setting refuse (fail closed).</li>
 *   <li>Rows run in the proposal's issue order {@link #ISSUE_ORDER}: N0a, the named reads, N0b.</li>
 *   <li>{@code GET} only, apart from the two session requests. No paging, no retry, no redirect.</li>
 * </ul>
 */
public final class CitrixAdcCommandMeasurement {
    private CitrixAdcCommandMeasurement() {}

    public static final String CAPABILITY = "citrix_adc_command_measurement";
    public static final String VENDOR = "citrix_adc";
    /** The load-balancing configuration of one unit, read over NITRO. */
    public static final String PLATFORM_ROLE_SCOPE = "citrix_adc_lb";
    /** NITRO has no shell or context switch. */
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
    /** Comma separated row tokens ({@code N0a,N5,N9,N0b}); empty = nothing runs. */
    public static final String ALLOWED_SETTING = "UI2_CITRIX_ADC_MEASURE_ALLOWED";

    /** The {@code Content-Type} of the login and logout requests. */
    public static final String CONTENT_TYPE = "application/json";
    /**
     * N0a request body template, exactly as the proposal writes it. {@code <USER>} and {@code <SECRET>} are filled only by the
     * channel, in memory, from the credential-store reference (kind {@code api_password}); never a literal anywhere.
     */
    public static final String LOGIN_BODY_TEMPLATE = "{\"login\":{\"username\":\"<USER>\",\"password\":\"<SECRET>\"}}";
    /** N0b request body, exactly as the proposal writes it. */
    public static final String LOGOUT_BODY = "{\"logout\":{}}";
    /** The cookie the login answer sets and every later request of the run carries. */
    public static final String SESSION_COOKIE = "NITRO_AUTH_TOKEN";

    private static final String CONFIG = "/nitro/v1/config/";

    /**
     * The fifteen rows of the gate proposal section 3: setting token, method, the path and query under
     * {@code /nitro/v1/config/} exactly as the proposal writes them, and the documented key names the measurement compares a
     * read's answer with (every one {@code UNVERIFIED} until measured).
     */
    public enum Row {
        N0A("N0a", "POST", "login", List.of()),
        N15("N15", "GET", "nsmode", List.of("mode", "l2", "usip", "mbf", "usnip", "l3")),
        N5("N5", "GET", "nsip?attrs=ipaddress,netmask,type,td,state,arp",
                List.of("ipaddress", "netmask", "type", "td", "state", "arp")),
        N6("N6", "GET", "vlan_nsip_binding?bulkbindings=yes", List.of("id", "ipaddress", "netmask", "td", "ownergroup")),
        N7("N7", "GET", "route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct",
                List.of("network", "netmask", "gateway", "vlan", "td", "distance", "routetype", "state", "dynamic", "Static",
                        "permanent", "direct")),
        N9("N9", "GET",
                "lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile",
                List.of("name", "ipv46", "ippattern", "ipmask", "range", "ipset", "port", "servicetype", "td", "m", "curstate",
                        "backupvserver", "listenpolicy", "netprofile")),
        N11A("N11a", "GET", "lbvserver_servicegroup_binding?bulkbindings=yes",
                List.of("name", "servicegroupname", "servicename", "weight", "order")),
        N11B("N11b", "GET", "lbvserver_service_binding?bulkbindings=yes",
                List.of("name", "servicename", "servicegroupname", "port", "ipv46", "servicetype", "curstate", "weight", "order")),
        N12A("N12a", "GET", "servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile",
                List.of("servicegroupname", "servicetype", "usip", "td", "autoscale", "netprofile")),
        N12B("N12b", "GET", "servicegroup_servicegroupmember_binding?bulkbindings=yes",
                List.of("servicegroupname", "ip", "port", "servername", "state")),
        N12C("N12c", "GET", "service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2",
                List.of("name", "ip", "ipaddress", "servername", "port", "servicetype", "usip", "td", "netprofile",
                        "serviceconftype2")),
        N12D("N12d", "GET", "server?attrs=name,ipaddress,domain,td", List.of("name", "ipaddress", "domain", "td")),
        N13A("N13a", "GET",
                "csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile",
                List.of("name", "ipv46", "ippattern", "ipmask", "range", "ipset", "port", "servicetype", "td", "listenpolicy",
                        "netprofile")),
        N13B("N13b", "GET", "csvserver_lbvserver_binding?bulkbindings=yes", List.of("name", "lbvserver", "targetvserver")),
        N0B("N0b", "POST", "logout", List.of());

        private final String token;
        private final String method;
        private final String target;
        private final List<String> documentedKeys;

        Row(String token, String method, String target, List<String> documentedKeys) {
            this.token = token; this.method = method; this.target = target; this.documentedKeys = List.copyOf(documentedKeys);
        }

        public String method() { return method; }
        /** The request target sent byte for byte, never re-encoded. */
        public String pathAndQuery() { return CONFIG + target; }
        /** The gate literal: method, one space, path and query. */
        public String literal() { return method + " " + pathAndQuery(); }
        public int timeoutS() { return REQUEST_TIMEOUT_S; }
        /** N0a: the session start. */
        public boolean login() { return this == N0A; }
        /** N0b: the session end. */
        public boolean logout() { return this == N0B; }
        /** A {@code GET} row. */
        public boolean read() { return !login() && !logout(); }
        /** A row whose literal carries a query: a 400 is {@code QUERY_FORM_REJECTED}, and no other form is a fallback. */
        public boolean query() { return target.indexOf('?') >= 0; }
        /** The NITRO resource name: the key of a read's answer that carries the objects. */
        public String resource() {
            int query = target.indexOf('?');
            return query < 0 ? target : target.substring(0, query);
        }
        public List<String> documentedKeys() { return documentedKeys; }
        /** The setting token: {@code N0a}, {@code N15}, {@code N5} .. {@code N0b}. */
        public String token() { return token; }
        public String gateId() { return "citrix_measure_" + token.toLowerCase(java.util.Locale.ROOT); }
        /** The {@code system_log_measurement.source} of this row's projection (V421). */
        public String source() { return gateId(); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal());
        }
    }

    /** Gate proposal section 3, "Issue order within the one run": the order of {@link Row}. */
    public static final List<Row> ISSUE_ORDER = List.of(Row.values());

    /** The row of an exact literal; empty for anything that is not one of them (no trimming, no case folding, no decoding). */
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
     * The gate a literal may be sent under in this job: the literal is one of the rows, the setting enables its row, and its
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
            // A read needs the N0a session, and a session that is opened must be closed: both or nothing.
            if (!invalid && !named.isEmpty() && !(named.contains(Row.N0A) && named.contains(Row.N0B))) invalid = true;
            List<Row> rows = new ArrayList<>();
            if (!invalid) for (Row row : ISSUE_ORDER) if (named.contains(row)) rows.add(row);
            this.allowedRows = Collections.unmodifiableList(rows);
            this.allowedSettingInvalid = invalid;
        }

        /** Exact tokens only. */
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

        /** True when the setting named a token that is not a row, or anything without both N0a and N0b: nothing runs. */
        public boolean allowedSettingInvalid() { return allowedSettingInvalid; }
    }
}
