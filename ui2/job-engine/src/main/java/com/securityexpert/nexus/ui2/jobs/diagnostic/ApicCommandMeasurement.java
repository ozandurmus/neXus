package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
 * Cisco ACI APIC read-only driver in measurement mode (PO 2026-12-17: onboarding order network, then load balancer, then APIC;
 * docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 1-3, DRAFT; same pattern as {@link NexusCommandMeasurement}
 * and the F5 BIG-IP measurement). The closed set of 31 request literals -- the proposal's session rows A0a, A0c, A0b and reads
 * A1..A15, and the 13 count reads C1..C13 (PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md) -- exactly as written there,
 * and the only way to resolve one.
 *
 * <ul>
 *   <li>Every row is a {@link SignOffState#MEASUREMENT_ONLY} gate row (V410; C1..C13: V448). {@code GateResolver} resolves such a row
 *       {@code UNKNOWN}, so no other job can issue it; {@link #gate} is the only resolver that accepts it, and only for the row's
 *       own gate id, literal, key, class 0 and timeout.</li>
 *   <li>A row is issuable only while the server setting {@value #ALLOWED_SETTING} names it ({@link Settings}); empty or unset
 *       (the default) means nothing runs. An unknown token, or any other row named without the session start A0a (no read can
 *       be sent without its token), makes the whole setting refuse (fail closed).</li>
 *   <li>Rows run in the issue order {@link #ISSUE_ORDER}: A0a, A15, C1..C13, A1..A7, A9, A10, A8, A11..A14, then A0b in a
 *       {@code finally} path. A0c (refresh) is not in the sequence: when the setting names it (PO question AQ-3 option a) it
 *       is sent before a read once half of the login answer's {@code refreshTimeoutSeconds} has elapsed.</li>
 *   <li>A0a and A0b are the only {@code POST}s: they start and end an API session for the read account and change no fabric
 *       object. No {@code PUT} or {@code DELETE}, no {@code query-target-filter}, no {@code rsp-prop-include}, no retry.</li>
 * </ul>
 *
 * <p>Wire form (proposal section 1): a gate literal is shown unencoded, with {@code <N>} for the page number. The request target
 * sent is {@link Row#requestTarget(int)}: {@code <N>} replaced by the loop's zero-based page number (never a value from a user
 * or a page), then {@code |} encoded as {@code %7C} and {@code ,} as {@code %2C}; nothing else changes.</p>
 */
public final class ApicCommandMeasurement {
    private ApicCommandMeasurement() {}

    public static final String CAPABILITY = "apic_command_measurement";
    public static final String VENDOR = "cisco_apic";
    /** One APIC cluster, read over the APIC REST API at one registered endpoint per run. */
    public static final String PLATFORM_ROLE_SCOPE = "cisco_apic_cluster";
    /** The REST API has no shell or context switch. */
    public static final String SHELL_CONTEXT = "not_applicable";
    public static final String TRANSPORT_KIND = "HTTPS";
    /** The device role the controller is registered with: it is not in the data path. */
    public static final String DEVICE_ROLE = "management_server";
    /** Gate item 4: 30 s per request. */
    public static final int REQUEST_TIMEOUT_S = 30;
    /** Gate item 4: response cap 16 MiB. */
    public static final int RESPONSE_CAP_BYTES = 16 * 1024 * 1024;
    /** Gate item 4: run ceiling 15 minutes. */
    public static final long RUN_CEILING_MS = 15L * 60L * 1000L;
    /** Gate item 4: at most 200 pages per class. */
    public static final int MAX_PAGES = 200;
    /** "Paging" row of section 1: {@code page-size=500}. */
    public static final int PAGE_SIZE = 500;
    /** Gate item 6: at most 2 requests per second, so at least 500 ms between two request starts. */
    public static final long MIN_REQUEST_SPACING_MS = 500L;
    /** AQ-3 option b: without A0c a run ends 60 s before the login answer's {@code refreshTimeoutSeconds}. */
    public static final long SESSION_MARGIN_MS = 60_000L;
    /** One token per enabled row, comma separated ({@code A0a,A15,A1,A0b}); empty = nothing runs. */
    public static final String ALLOWED_SETTING = "UI2_APIC_MEASURE_ALLOWED";
    /** The page placeholder of a paged literal. */
    public static final String PAGE_PLACEHOLDER = "<N>";
    /** The one class a count answer is expected to carry; allowed on {@link Kind#COUNT} rows only. */
    public static final String COUNT_CLASS = "moCount";

    /**
     * A0a request body template, exactly as the proposal writes it. {@code <USER>} and {@code <SECRET>} are filled only by the
     * channel, in memory, from the credential-store reference (kind {@code api_password}); never a literal anywhere.
     */
    public static final String LOGIN_BODY_TEMPLATE = "{\"aaaUser\":{\"attributes\":{\"name\":\"<USER>\",\"" + "p" + "wd\":\"<SECRET>\"}}}";
    /** A0b request body template, exactly as the proposal writes it; {@code <USER>} filled by the channel. */
    public static final String LOGOUT_BODY_TEMPLATE = "{\"aaaUser\":{\"attributes\":{\"name\":\"<USER>\"}}}";
    /** The cookie the session token is sent in on every request after A0a (APIC-REST R-L1). */
    public static final String SESSION_COOKIE = "APIC-cookie";

    /** What a row does in the one session. */
    public enum Kind { SESSION_START, SESSION_REFRESH, SESSION_END, READ, COUNT }

    private static final String Q = "&page=" + PAGE_PLACEHOLDER + "&page-size=500";

    /**
     * The 18 rows of the gate proposal section 2 and the 13 count rows of the ACI contracts amendment section 7 B (C1..C13, its
     * order, fvESg being A15): method, path and query exactly as written there (unencoded), the
     * class the read names and the classes its {@code rsp-subtree-class} names. Every class and property name is
     * {@code UNVERIFIED} until measured (proposal section 1, "Parse scope").
     */
    public enum Row {
        A0A(Kind.SESSION_START, "POST", "/api/aaaLogin.json", null, List.of()),
        A0C(Kind.SESSION_REFRESH, "GET", "/api/aaaRefresh.json", null, List.of()),
        A0B(Kind.SESSION_END, "POST", "/api/aaaLogout.json", null, List.of()),
        A1(Kind.READ, "GET", "/api/class/fvCtx.json?order-by=fvCtx.dn|asc" + Q, "fvCtx", List.of()),
        A2(Kind.READ, "GET", "/api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn|asc" + Q,
                "fvBD", List.of("fvSubnet", "fvRsCtx")),
        A3(Kind.READ, "GET", "/api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet"
                + "&order-by=fvAEPg.dn|asc" + Q, "fvAEPg", List.of("fvRsBd", "fvRsProv", "fvRsCons", "fvSubnet")),
        A4(Kind.READ, "GET", "/api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn|asc" + Q,
                "l3extOut", List.of("l3extRsEctx")),
        A5(Kind.READ, "GET", "/api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons"
                + "&order-by=l3extInstP.dn|asc" + Q, "l3extInstP", List.of("l3extSubnet", "fvRsProv", "fvRsCons")),
        A6(Kind.READ, "GET", "/api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp"
                + "&order-by=l3extRsPathL3OutAtt.dn|asc" + Q, "l3extRsPathL3OutAtt", List.of("l3extMember", "l3extIp")),
        A7(Kind.READ, "GET", "/api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn|asc" + Q,
                "ipRouteP", List.of("ipNexthopP")),
        A8(Kind.READ, "GET", "/api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,"
                + "vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn|asc" + Q, "vzBrCP",
                List.of("vzSubj", "vzRsSubjFiltAtt", "vzRsSubjGraphAtt", "vzInTerm", "vzOutTerm", "vzRsFiltAtt",
                        "vzRsInTermGraphAtt", "vzRsOutTermGraphAtt")),
        A9(Kind.READ, "GET", "/api/class/vzEntry.json?order-by=vzEntry.dn|asc" + Q, "vzEntry", List.of()),
        A10(Kind.READ, "GET", "/api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons"
                + "&order-by=vzAny.dn|asc" + Q, "vzAny", List.of("vzRsAnyToProv", "vzRsAnyToCons")),
        A11(Kind.READ, "GET", "/api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode"
                + "&order-by=vnsAbsGraph.dn|asc" + Q, "vnsAbsGraph", List.of("vnsAbsNode")),
        A12(Kind.READ, "GET", "/api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,"
                + "vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn|asc" + Q, "vnsLDevCtx",
                List.of("vnsLIfCtx", "vnsRsLIfCtxToSvcRedirectPol", "vnsRsLIfCtxToBD", "vnsRsLIfCtxToInstP", "vnsRsLDevCtxToLDev")),
        A13(Kind.READ, "GET", "/api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest"
                + "&order-by=vnsSvcRedirectPol.dn|asc" + Q, "vnsSvcRedirectPol", List.of("vnsRedirectDest")),
        A14(Kind.READ, "GET", "/api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst"
                + "&order-by=vnsGraphInst.dn|asc" + Q, "vnsGraphInst", List.of("vnsNodeInst")),
        A15(Kind.COUNT, "GET", "/api/class/fvESg.json?rsp-subtree-include=count", "fvESg", List.of()),
        C1(Kind.COUNT, "GET", "/api/class/fvRsProtBy.json?rsp-subtree-include=count", "fvRsProtBy", List.of()),
        C2(Kind.COUNT, "GET", "/api/class/fvRsConsIf.json?rsp-subtree-include=count", "fvRsConsIf", List.of()),
        C3(Kind.COUNT, "GET", "/api/class/vzRsAnyToConsIf.json?rsp-subtree-include=count", "vzRsAnyToConsIf", List.of()),
        C4(Kind.COUNT, "GET", "/api/class/fvRsSecInherited.json?rsp-subtree-include=count", "fvRsSecInherited", List.of()),
        C5(Kind.COUNT, "GET", "/api/class/fvRsIntraEpg.json?rsp-subtree-include=count", "fvRsIntraEpg", List.of()),
        C6(Kind.COUNT, "GET", "/api/class/vzProvLbl.json?rsp-subtree-include=count", "vzProvLbl", List.of()),
        C7(Kind.COUNT, "GET", "/api/class/vzConsLbl.json?rsp-subtree-include=count", "vzConsLbl", List.of()),
        C8(Kind.COUNT, "GET", "/api/class/vzProvSubjLbl.json?rsp-subtree-include=count", "vzProvSubjLbl", List.of()),
        C9(Kind.COUNT, "GET", "/api/class/vzConsSubjLbl.json?rsp-subtree-include=count", "vzConsSubjLbl", List.of()),
        C10(Kind.COUNT, "GET", "/api/class/vzProvCtrctLbl.json?rsp-subtree-include=count", "vzProvCtrctLbl", List.of()),
        C11(Kind.COUNT, "GET", "/api/class/vzConsCtrctLbl.json?rsp-subtree-include=count", "vzConsCtrctLbl", List.of()),
        C12(Kind.COUNT, "GET", "/api/class/vzException.json?rsp-subtree-include=count", "vzException", List.of()),
        C13(Kind.COUNT, "GET", "/api/class/l2extInstP.json?rsp-subtree-include=count", "l2extInstP", List.of());

        private final Kind kind;
        private final String method;
        private final String pathAndQuery;
        private final String mainClass;
        private final List<String> subtreeClasses;

        Row(Kind kind, String method, String pathAndQuery, String mainClass, List<String> subtreeClasses) {
            this.kind = kind; this.method = method; this.pathAndQuery = pathAndQuery; this.mainClass = mainClass;
            this.subtreeClasses = List.copyOf(subtreeClasses);
        }

        public Kind kind() { return kind; }
        public String method() { return method; }
        /** The path and query exactly as the proposal writes it, unencoded, with {@code <N>} on a paged row. */
        public String pathAndQuery() { return pathAndQuery; }
        /** The gate literal: method, one space, path and query. */
        public String literal() { return method + " " + pathAndQuery; }
        public int timeoutS() { return REQUEST_TIMEOUT_S; }
        /** A0a, A0c, A0b: the session rows (start, refresh, end); they read no configuration object. */
        public boolean session() { return kind == Kind.SESSION_START || kind == Kind.SESSION_REFRESH || kind == Kind.SESSION_END; }
        /** A1..A14: a class read paged with {@code page=<N>}. */
        public boolean paged() { return pathAndQuery.contains(PAGE_PLACEHOLDER); }
        /** The class the read names ({@code /api/class/<class>.json}); {@code null} for a session row. */
        public String mainClass() { return mainClass; }
        /** The classes the read's {@code rsp-subtree-class} names. */
        public List<String> subtreeClasses() { return subtreeClasses; }
        /** The classes the literal names: the class allowlist of the row's answer (proposal section 1, "Output handling"). */
        public Set<String> literalClasses() {
            if (mainClass == null) return Set.of();
            List<String> all = new ArrayList<>(subtreeClasses);
            all.add(mainClass);
            return Set.copyOf(all);
        }

        /**
         * The request target sent for one page: {@code <N>} replaced by {@code page}, then {@code |} as {@code %7C} and {@code ,}
         * as {@code %2C} (proposal section 1, "Wire form"). A row without {@code <N>} ignores the page number.
         */
        public String requestTarget(int page) {
            if (page < 0 || page >= MAX_PAGES) throw new IllegalArgumentException("page out of range");
            return pathAndQuery.replace(PAGE_PLACEHOLDER, Integer.toString(page)).replace("|", "%7C").replace(",", "%2C");
        }

        /** The setting token: {@code A0a}, {@code A0b}, {@code A0c}, {@code A1} .. {@code A15}, {@code C1} .. {@code C13}. */
        public String token() {
            return switch (this) {
                case A0A -> "A0a";
                case A0B -> "A0b";
                case A0C -> "A0c";
                default -> name();
            };
        }

        public String gateId() { return "apic_measure_" + token().toLowerCase(Locale.ROOT); }
        /** The {@code system_log_measurement.source} of this row's projection (V410; C1..C13: V448). */
        public String source() { return gateId(); }

        public CanonicalCommandKey key() {
            return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, literal());
        }
    }

    /**
     * Proposal section 2, "Issue order within the one session", with the count rows C1..C13 behind A15; A0c is interleaved by
     * elapsed time, not listed.
     */
    public static final List<Row> ISSUE_ORDER = List.of(Row.A0A, Row.A15, Row.C1, Row.C2, Row.C3, Row.C4, Row.C5, Row.C6,
            Row.C7, Row.C8, Row.C9, Row.C10, Row.C11, Row.C12, Row.C13, Row.A1, Row.A2, Row.A3, Row.A4, Row.A5, Row.A6, Row.A7,
            Row.A9, Row.A10, Row.A8, Row.A11, Row.A12, Row.A13, Row.A14, Row.A0B);

    private static final List<String> BOOLEAN = List.of("true", "false", "yes", "no");
    private static final List<String> MATCH_TYPES = List.of("All", "AtleastOne", "AtmostOne", "None");
    private static final List<String> FUNC_TYPES = List.of("None", "GoTo", "GoThrough", "L2", "L1");
    /** {@code routingMode} is counted with case (proposal section 3: {@code Redirect} and {@code redirect} apart, M-A2). */
    private static final List<String> ROUTING_MODES = List.of("unspecified", "Redirect", "redirect");

    /**
     * The closed-vocabulary properties of the parse scope, {@code class.property} -> the documented values (T1 draft section 3,
     * via the proposal). Only these values are ever counted by name; any other value is {@code OTHER}, never printed. A flag is
     * counted against both spellings the sources use ({@code true}/{@code false} and {@code yes}/{@code no}).
     */
    public static final Map<String, List<String>> VOCABULARIES;
    /** Comma-separated bitmask properties: every member is counted against the vocabulary. */
    public static final Map<String, List<String>> BITMASKS;
    /** Address-bearing properties: present / empty / IPv4 / IPv6 / other counts only, never an address. */
    public static final Set<String> ADDRESS_PROPERTIES = Set.of("fvSubnet.ip", "l3extSubnet.ip", "l3extRsPathL3OutAtt.addr",
            "l3extMember.addr", "l3extIp.addr", "ipRouteP.ip", "ipNexthopP.nhAddr", "vnsRedirectDest.ip", "vnsRedirectDest.ip2");
    /** Identifier properties compared only, never stored or reported: present / empty counts only. */
    public static final Set<String> PRESENCE_PROPERTIES = Set.of("vnsRedirectDest.mac");

    static {
        Map<String, List<String>> v = new LinkedHashMap<>();
        v.put("fvCtx.pcEnfPref", List.of("enforced", "unenforced"));
        v.put("fvCtx.pcEnfDir", List.of("ingress", "egress", "mixed"));
        v.put("fvBD.unicastRoute", BOOLEAN);
        v.put("fvSubnet.virtual", BOOLEAN);
        v.put("fvAEPg.pcEnfPref", List.of("enforced", "unenforced"));
        v.put("fvAEPg.prefGrMemb", List.of("include", "exclude"));
        v.put("fvAEPg.isAttrBasedEPg", BOOLEAN);
        v.put("fvRsProv.matchT", MATCH_TYPES);
        v.put("l3extInstP.prefGrMemb", List.of("include", "exclude"));
        v.put("l3extInstP.pcEnfPref", List.of("enforced", "unenforced"));
        v.put("l3extRsPathL3OutAtt.ifInstT", List.of("unspecified", "sub-interface", "l3-port", "ext-svi"));
        v.put("l3extMember.side", List.of("A", "B"));
        v.put("ipNexthopP.type", List.of("prefix", "none"));
        v.put("vzBrCP.scope", List.of("application-profile", "tenant", "context", "global"));
        v.put("vzSubj.revFltPorts", BOOLEAN);
        v.put("vzSubj.consMatchT", MATCH_TYPES);
        v.put("vzSubj.provMatchT", MATCH_TYPES);
        v.put("vzRsSubjFiltAtt.action", List.of("permit", "deny"));
        v.put("vzEntry.etherT", List.of("unspecified", "ip", "ipv4", "ipv6", "arp"));
        v.put("vzEntry.prot", List.of("unspecified"));
        v.put("vzEntry.dFromPort", List.of("unspecified"));
        v.put("vzEntry.dToPort", List.of("unspecified"));
        v.put("vzEntry.sFromPort", List.of("unspecified"));
        v.put("vzEntry.sToPort", List.of("unspecified"));
        v.put("vzAny.prefGrMemb", List.of("enabled", "disabled"));
        v.put("vnsAbsNode.funcType", FUNC_TYPES);
        v.put("vnsAbsNode.routingMode", ROUTING_MODES);
        v.put("vnsAbsNode.isCopy", BOOLEAN);
        v.put("vnsLDevCtx.ctrctNameOrLbl", List.of("any"));
        v.put("vnsLDevCtx.graphNameOrLbl", List.of("any"));
        v.put("vnsLDevCtx.nodeNameOrLbl", List.of("any"));
        v.put("vnsLIfCtx.connNameOrLbl", List.of("any"));
        v.put("vnsLIfCtx.l3Dest", BOOLEAN);
        v.put("vnsSvcRedirectPol.hashingAlgorithm", List.of("sip-dip-prototype", "sip", "dip"));
        v.put("vnsSvcRedirectPol.thresholdDownAction", List.of("deny", "permit", "bypass"));
        v.put("vnsSvcRedirectPol.destType", List.of("L3", "L2", "L1"));
        v.put("vnsSvcRedirectPol.AnycastEnabled", BOOLEAN);
        v.put("vnsSvcRedirectPol.programLocalPodOnly", BOOLEAN);
        v.put("vnsSvcRedirectPol.isL3OutPbr", BOOLEAN);
        v.put("vnsSvcRedirectPol.resilientHashEnabled", BOOLEAN);
        v.put("vnsSvcRedirectPol.thresholdEnable", BOOLEAN);
        v.put("vnsGraphInst.configSt", List.of("none", "applying", "applied", "failed-to-apply"));
        v.put("vnsNodeInst.funcType", FUNC_TYPES);
        v.put("vnsNodeInst.routingMode", ROUTING_MODES);
        VOCABULARIES = Collections.unmodifiableMap(v);
        Map<String, List<String>> b = new LinkedHashMap<>();
        b.put("fvSubnet.scope", List.of("public", "private", "shared"));
        b.put("fvSubnet.ctrl", List.of("unspecified", "querier", "nd", "no-default-gateway"));
        b.put("l3extSubnet.scope", List.of("import-rtctrl", "export-rtctrl", "import-security", "shared-security", "shared-rtctrl"));
        BITMASKS = Collections.unmodifiableMap(b);
    }

    /** The row of an exact literal; empty for anything that is not one of the 31 (no trimming, no case folding, no decoding). */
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
     * The gate a literal may be sent under in this job: the literal is one of the 31, the setting enables its row, and its
     * MEASUREMENT_ONLY row resolves. Every request goes through here.
     */
    public static Optional<GateResolution.Known> issuable(String literal, Settings settings, GateRegistryPort registry) {
        Optional<Row> row = rowForLiteral(literal);
        if (row.isEmpty() || settings == null || !settings.enables(row.get())) return Optional.empty();
        return gate(row.get(), registry);
    }

    /** The server-side setting, read once per process; empty by default. */
    public static final class Settings {
        private final Set<Row> named;
        private final List<Row> allowedRows;
        private final boolean allowedSettingInvalid;

        public Settings(String allowed) {
            boolean invalid = false;
            Set<Row> rows = EnumSet.noneOf(Row.class);
            if (allowed != null && !allowed.isBlank()) {
                for (String raw : allowed.split(",")) {
                    String token = raw.strip();
                    if (token.isEmpty()) continue;
                    Optional<Row> row = rowForToken(token);
                    if (row.isEmpty()) { invalid = true; break; }
                    rows.add(row.get());
                }
            }
            // Every other row needs the A0a session: naming one without A0a is a setting error, nothing runs.
            if (!invalid && !rows.isEmpty() && !rows.contains(Row.A0A)) invalid = true;
            List<Row> ordered = new ArrayList<>();
            if (!invalid) for (Row row : ISSUE_ORDER) if (rows.contains(row)) ordered.add(row);
            this.named = invalid ? EnumSet.noneOf(Row.class) : rows;
            this.allowedRows = Collections.unmodifiableList(ordered);
            this.allowedSettingInvalid = invalid;
        }

        /** Exact tokens only: {@code A0a}, {@code A0b}, {@code A0c}, {@code A1} .. {@code A15}, {@code C1} .. {@code C13}. */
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

        /** The enabled rows of the sequence in the approved issue order (A0c excluded); empty when unset, empty or invalid. */
        public List<Row> allowedRows() { return allowedRows; }

        /** True when the setting names this row (A0c included) and is valid. */
        public boolean enables(Row row) { return row != null && named.contains(row); }

        /** AQ-3 option a: the refresh row is enabled. */
        public boolean refreshEnabled() { return named.contains(Row.A0C); }

        /** True when the setting named a token that is not a row, or another row without A0a: nothing runs. */
        public boolean allowedSettingInvalid() { return allowedSettingInvalid; }
    }
}
