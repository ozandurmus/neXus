package com.securityexpert.nexus.ui2.worker.inventory.aci;

import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.address;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.destinationAddress;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.bits;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.flag;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.map;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.number;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.opaque;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.prefix;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.relation;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.word;
import static com.securityexpert.nexus.ui2.worker.inventory.aci.AciFields.words;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciAnswer.Node;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects.*;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciValue.Unknown;

/**
 * The fourteen parsers of the APIC class reads A1-A14. Each is a pure function of the page texts, in page order; a job that runs
 * the page loop itself takes {@link Parser#answer()}, feeds it and calls {@link Parser#read(AciAnswer)}.
 */
public final class AciParsers {
    private AciParsers() {}

    /** One row's parser: the properties it keeps and the mapping of one top-level object. */
    public static final class Parser<T> {
        private final Row row;
        private final Set<String> scope;
        private final BiFunction<Node, Set<String>, T> map;

        private Parser(Row row, String scope, BiFunction<Node, Set<String>, T> map) {
            this.row = row;
            this.scope = Arrays.stream(scope.trim().split("\\s+")).collect(Collectors.toUnmodifiableSet());
            this.map = map;
        }

        public Row row() { return row; }

        public AciAnswer answer() { return new AciAnswer(row, scope); }

        public AciRead<T> read(AciAnswer answer) {
            if (answer.row() != row) throw new IllegalArgumentException(answer.row().name());
            return answer.finish(map);
        }

        /** All pages at once. A page the loop asks for and the list does not have makes the read {@code INCOMPLETE}. */
        public AciRead<T> read(List<byte[]> pages) {
            AciAnswer answer = answer();
            for (byte[] page : pages) answer.page(page);
            return read(answer);
        }
    }

    private static final Map<String, MatchType> MATCH = Map.of("All", MatchType.ALL, "AtleastOne", MatchType.ATLEAST_ONE,
            "AtmostOne", MatchType.ATMOST_ONE, "None", MatchType.NONE);
    private static final Map<String, FunctionType> FUNCTION = Map.of("None", FunctionType.NONE, "GoTo", FunctionType.GOTO,
            "GoThrough", FunctionType.GOTHROUGH, "L2", FunctionType.L2, "L1", FunctionType.L1);
    private static final Map<String, Side> SIDE = Map.of("A", Side.A, "B", Side.B);
    private static final Map<String, DestinationType> DESTINATION_TYPE =
            Map.of("L3", DestinationType.L3, "L2", DestinationType.L2, "L1", DestinationType.L1);
    private static final Map<String, Integer> PROTOCOLS = Map.ofEntries(Map.entry("icmp", 1), Map.entry("igmp", 2),
            Map.entry("tcp", 6), Map.entry("egp", 8), Map.entry("igp", 9), Map.entry("udp", 17), Map.entry("icmpv6", 58),
            Map.entry("eigrp", 88), Map.entry("ospfigp", 89), Map.entry("pim", 103), Map.entry("l2tp", 115));
    private static final Map<String, Integer> PORTS = Map.of("ftpData", 20, "ssh", 22, "smtp", 25, "dns", 53, "http", 80,
            "pop3", 110, "https", 443, "rtsp", 554);
    // The documented values of vzEntry (Cisco model metadata, class vz:Entry), kept as the fabric writes them.
    private static final Map<String, String> ICMPV4_TYPES = same("unspecified", "echo-rep", "dst-unreach", "src-quench", "echo",
            "time-exceeded");
    private static final Map<String, String> ICMPV6_TYPES = same("unspecified", "dst-unreach", "time-exceeded", "echo-req",
            "echo-rep", "nbr-solicit", "nbr-advert", "redirect");
    private static final Map<String, String> DSCP = same("unspecified", "CS0", "CS1", "CS2", "CS3", "CS4", "CS5", "CS6", "CS7",
            "AF11", "AF12", "AF13", "AF21", "AF22", "AF23", "AF31", "AF32", "AF33", "AF41", "AF42", "AF43", "EF", "VA");

    public static final Parser<Vrf> VRFS = new Parser<>(Row.A1, "fvCtx.dn fvCtx.pcEnfPref fvCtx.pcEnfDir",
            (n, seen) -> new Vrf(dn(n), word(n, "pcEnfPref", words(Enforcement.class)),
                    word(n, "pcEnfDir", words(PolicyDirection.class))));

    public static final Parser<BridgeDomain> BRIDGE_DOMAINS = new Parser<>(Row.A2,
            "fvBD.dn fvBD.unicastRoute fvSubnet.ip fvSubnet.scope fvSubnet.virtual fvSubnet.ctrl fvRsCtx.tDn",
            (n, seen) -> new BridgeDomain(dn(n), flag(n, "unicastRoute"), relation(n, "fvRsCtx"),
                    n.children("fvSubnet").stream().map(s -> new Subnet(prefix(s, "ip"), bits(s, "scope", SubnetScope.class),
                            flag(s, "virtual"), bits(s, "ctrl", SubnetControl.class))).toList()));

    public static final Parser<Epg> EPGS = new Parser<>(Row.A3,
            "fvAEPg.dn fvAEPg.pcEnfPref fvAEPg.prefGrMemb fvAEPg.isAttrBasedEPg fvRsBd.tDn fvRsProv.tDn fvRsProv.matchT "
                    + "fvRsCons.tDn fvSubnet.ip fvAEPg.shutdown",
            (n, seen) -> new Epg(dn(n), word(n, "pcEnfPref", words(Enforcement.class)),
                    word(n, "prefGrMemb", words(GroupMembership.class)), flag(n, "isAttrBasedEPg"), relation(n, "fvRsBd"),
                    providers(n), consumers(n), n.children("fvSubnet").stream().map(s -> prefix(s, "ip")).toList(),
                    flag(n, "shutdown")));

    public static final Parser<L3Out> L3OUTS = new Parser<>(Row.A4, "l3extOut.dn l3extRsEctx.tDn",
            (n, seen) -> new L3Out(dn(n), relation(n, "l3extRsEctx")));

    public static final Parser<ExternalEpg> EXTERNAL_EPGS = new Parser<>(Row.A5,
            "l3extInstP.dn l3extInstP.prefGrMemb l3extInstP.pcEnfPref l3extSubnet.ip l3extSubnet.scope fvRsProv.tDn "
                    + "fvRsProv.matchT fvRsCons.tDn",
            (n, seen) -> new ExternalEpg(dn(n), word(n, "prefGrMemb", words(GroupMembership.class)),
                    word(n, "pcEnfPref", words(Enforcement.class)),
                    n.children("l3extSubnet").stream()
                            .map(s -> new ExternalSubnet(prefix(s, "ip"), bits(s, "scope", ExternalScope.class))).toList(),
                    providers(n), consumers(n)));

    public static final Parser<L3OutInterface> L3OUT_INTERFACES = new Parser<>(Row.A6,
            "l3extRsPathL3OutAtt.dn l3extRsPathL3OutAtt.addr l3extRsPathL3OutAtt.ifInstT l3extRsPathL3OutAtt.tDn "
                    + "l3extMember.side l3extMember.addr l3extIp.addr",
            (n, seen) -> new L3OutInterface(dn(n), prefix(n, "addr"), word(n, "ifInstT", words(InterfaceType.class)),
                    opaque(n, "tDn"),
                    n.children("l3extMember").stream()
                            .map(m -> new Member(word(m, "side", SIDE), prefix(m, "addr"), secondary(m))).toList(),
                    secondary(n)));

    public static final Parser<StaticRoute> STATIC_ROUTES = new Parser<>(Row.A7,
            "ipRouteP.dn ipRouteP.ip ipRouteP.pref ipNexthopP.nhAddr ipNexthopP.type ipNexthopP.pref",
            (n, seen) -> new StaticRoute(dn(n), prefix(n, "ip"), number(n, "pref", 1, 255), withoutNextHop(n, seen),
                    n.children("ipNexthopP").stream().map(AciParsers::nextHop).toList()));

    public static final Parser<Contract> CONTRACTS = new Parser<>(Row.A8,
            "vzBrCP.dn vzBrCP.scope vzSubj.revFltPorts vzSubj.consMatchT vzSubj.provMatchT vzRsSubjFiltAtt.tDn "
                    + "vzRsSubjFiltAtt.action vzRsSubjGraphAtt.tDn vzRsFiltAtt.tDn vzRsInTermGraphAtt.tDn "
                    + "vzRsOutTermGraphAtt.tDn vzRsSubjFiltAtt.priorityOverride vzRsFiltAtt.action "
                    + "vzRsFiltAtt.priorityOverride",
            (n, seen) -> new Contract(dn(n), word(n, "scope", words(ContractScope.class)),
                    n.children("vzSubj").stream().map(AciParsers::subject).toList()));

    public static final Parser<FilterEntry> FILTER_ENTRIES = new Parser<>(Row.A9,
            "vzEntry.dn vzEntry.etherT vzEntry.prot vzEntry.dFromPort vzEntry.dToPort vzEntry.sFromPort vzEntry.sToPort "
                    + "vzEntry.tcpRules vzEntry.stateful vzEntry.applyToFrag vzEntry.icmpv4T vzEntry.icmpv6T "
                    + "vzEntry.matchDscp",
            (n, seen) -> new FilterEntry(dn(n), word(n, "etherT", etherTypes()), protocol(n), port(n, "dFromPort"),
                    port(n, "dToPort"), port(n, "sFromPort"), port(n, "sToPort"), bits(n, "tcpRules", TcpRule.class),
                    flag(n, "stateful"), flag(n, "applyToFrag"), word(n, "icmpv4T", ICMPV4_TYPES),
                    word(n, "icmpv6T", ICMPV6_TYPES), word(n, "matchDscp", DSCP)));

    public static final Parser<VrfWide> VRF_WIDE = new Parser<>(Row.A10,
            "vzAny.dn vzAny.prefGrMemb vzRsAnyToProv.tDn vzRsAnyToProv.matchT vzRsAnyToCons.tDn",
            (n, seen) -> new VrfWide(dn(n), word(n, "prefGrMemb", words(PreferredGroup.class)),
                    refs(n, "vzRsAnyToProv", true), refs(n, "vzRsAnyToCons", false)));

    public static final Parser<ServiceGraph> SERVICE_GRAPHS = new Parser<>(Row.A11,
            "vnsAbsGraph.dn vnsAbsNode.funcType vnsAbsNode.routingMode vnsAbsNode.isCopy",
            (n, seen) -> new ServiceGraph(dn(n),
                    n.children("vnsAbsNode").stream().map(c -> serviceNode(c, flag(c, "isCopy"))).toList()));

    public static final Parser<DeviceSelection> DEVICE_SELECTIONS = new Parser<>(Row.A12,
            "vnsLDevCtx.dn vnsLDevCtx.ctrctNameOrLbl vnsLDevCtx.graphNameOrLbl vnsLDevCtx.nodeNameOrLbl "
                    + "vnsLIfCtx.connNameOrLbl vnsLIfCtx.l3Dest vnsRsLIfCtxToSvcRedirectPol.tDn vnsRsLIfCtxToBD.tDn "
                    + "vnsRsLIfCtxToInstP.tDn vnsRsLDevCtxToLDev.tDn",
            (n, seen) -> new DeviceSelection(dn(n), selector(n, "ctrctNameOrLbl"), selector(n, "graphNameOrLbl"),
                    selector(n, "nodeNameOrLbl"), relation(n, "vnsRsLDevCtxToLDev"),
                    n.children("vnsLIfCtx").stream().map(c -> new Connector(selector(c, "connNameOrLbl"), flag(c, "l3Dest"),
                            relation(c, "vnsRsLIfCtxToSvcRedirectPol"), relation(c, "vnsRsLIfCtxToBD"),
                            relation(c, "vnsRsLIfCtxToInstP"))).toList()));

    public static final Parser<RedirectPolicy> REDIRECT_POLICIES = new Parser<>(Row.A13,
            "vnsSvcRedirectPol.dn vnsSvcRedirectPol.hashingAlgorithm vnsSvcRedirectPol.resilientHashEnabled "
                    + "vnsSvcRedirectPol.thresholdEnable vnsSvcRedirectPol.thresholdDownAction "
                    + "vnsSvcRedirectPol.minThresholdPercent vnsSvcRedirectPol.maxThresholdPercent vnsSvcRedirectPol.destType "
                    + "vnsSvcRedirectPol.AnycastEnabled vnsSvcRedirectPol.programLocalPodOnly vnsSvcRedirectPol.isL3OutPbr "
                    + "vnsRedirectDest.ip vnsRedirectDest.ip2 vnsRedirectDest.podId vnsRedirectDest.weight",
            (n, seen) -> new RedirectPolicy(dn(n), word(n, "hashingAlgorithm", words(Hashing.class)),
                    flag(n, "resilientHashEnabled"), flag(n, "thresholdEnable"),
                    word(n, "thresholdDownAction", words(DownAction.class)), number(n, "minThresholdPercent", 0, 100),
                    number(n, "maxThresholdPercent", 0, 100), word(n, "destType", DESTINATION_TYPE), flag(n, "AnycastEnabled"),
                    flag(n, "programLocalPodOnly"), flag(n, "isL3OutPbr"),
                    n.children("vnsRedirectDest").stream().map(d -> new Destination(destinationAddress(d, "ip"),
                            destinationAddress(d, "ip2"),
                            number(d, "podId", 1, 255), number(d, "weight", 1, 10))).toList()));

    public static final Parser<GraphInstance> GRAPH_INSTANCES = new Parser<>(Row.A14,
            "vnsGraphInst.dn vnsGraphInst.configSt vnsNodeInst.funcType vnsNodeInst.routingMode",
            (n, seen) -> new GraphInstance(dn(n), word(n, "configSt", words(RenderState.class)),
                    n.children("vnsNodeInst").stream()
                            .map(c -> serviceNode(c, AciValue.<Boolean>unknown(Unknown.MISSING))).toList()));

    /** A1..A14 in row order. */
    public static final List<Parser<?>> ALL = List.of(VRFS, BRIDGE_DOMAINS, EPGS, L3OUTS, EXTERNAL_EPGS, L3OUT_INTERFACES,
            STATIC_ROUTES, CONTRACTS, FILTER_ENTRIES, VRF_WIDE, SERVICE_GRAPHS, DEVICE_SELECTIONS, REDIRECT_POLICIES,
            GRAPH_INSTANCES);

    private static AciValue<AciOpaque> dn(Node n) { return opaque(n, "dn"); }

    private static List<ContractRef> providers(Node n) { return refs(n, "fvRsProv", true); }

    private static List<ContractRef> consumers(Node n) { return refs(n, "fvRsCons", false); }

    /** Contract relations; a consumer relation has no match type in the parse scope. */
    private static List<ContractRef> refs(Node n, String childClass, boolean provider) {
        return n.children(childClass).stream().map(c -> new ContractRef(opaque(c, "tDn"),
                provider ? word(c, "matchT", MATCH) : AciValue.<MatchType>unknown(Unknown.MISSING))).toList();
    }

    private static List<AciValue<AciOpaque>> targets(Node n, String childClass) {
        return n.children(childClass).stream().map(c -> opaque(c, "tDn")).toList();
    }

    private static List<AciValue<AciOpaque>> secondary(Node n) {
        return n.children("l3extIp").stream().map(ip -> prefix(ip, "addr")).toList();
    }

    /** T1 A-I2: a route with no next hop is a null route. Not concluded when the answer shows no next hop at all. */
    private static AciValue<NextHopKind> withoutNextHop(Node n, Set<String> seen) {
        if (!n.children("ipNexthopP").isEmpty()) return AciValue.unknown(Unknown.MISSING);
        return seen.contains("ipNexthopP") ? AciValue.of(NextHopKind.DISCARD) : AciValue.unknown(Unknown.NOT_SEEN);
    }

    private static NextHop nextHop(Node n) {
        AciValue<NextHopKind> kind = word(n, "type", Map.of("prefix", NextHopKind.IP, "none", NextHopKind.DISCARD));
        AciValue<AciOpaque> address = kind.value() == NextHopKind.IP ? address(n, "nhAddr")
                : AciValue.unknown(Unknown.MISSING);
        AciValue<Integer> preference = "unspecified".equals(n.text("pref").value())
                ? AciValue.unknown(Unknown.UNSPECIFIED) : number(n, "pref", 1, 255);
        return new NextHop(kind, address, preference);
    }

    private static Subject subject(Node n) {
        return new Subject(flag(n, "revFltPorts"), word(n, "consMatchT", MATCH), word(n, "provMatchT", MATCH),
                filterRefs(n, "vzRsSubjFiltAtt"),
                targets(n, "vzRsSubjGraphAtt"),
                n.children("vzInTerm").stream()
                        .map(t -> new Term(filterRefs(t, "vzRsFiltAtt"), targets(t, "vzRsInTermGraphAtt"))).toList(),
                n.children("vzOutTerm").stream()
                        .map(t -> new Term(filterRefs(t, "vzRsFiltAtt"), targets(t, "vzRsOutTermGraphAtt"))).toList());
    }

    private static List<FilterRef> filterRefs(Node n, String childClass) {
        return n.children(childClass).stream().map(f -> new FilterRef(opaque(f, "tDn"),
                word(f, "action", words(FilterAction.class)),
                word(f, "priorityOverride", words(PriorityOverride.class)))).toList();
    }

    private static Map<String, String> same(String... words) {
        return Arrays.stream(words).collect(Collectors.toUnmodifiableMap(w -> w, w -> w));
    }

    private static Map<String, EtherType> etherTypes() {
        Map<String, EtherType> words = new HashMap<>();
        for (EtherType type : EtherType.values()) words.put(type.name().toLowerCase(Locale.ROOT), type);
        return words;
    }

    private static AciValue<Protocol> protocol(Node n) {
        return map(n.text("prot"), text -> {
            if (text.equals("unspecified")) return new Protocol(true, 0);
            Integer number = PROTOCOLS.containsKey(text) ? PROTOCOLS.get(text) : AciFields.inRange(text, 0, 255);
            // The model gives the number 0 the meaning "unspecified".
            return number == null ? null : new Protocol(number == 0, number);
        }, Unknown.UNKNOWN_WORD);
    }

    private static AciValue<Port> port(Node n, String name) {
        return map(n.text(name), text -> {
            if (text.equals("unspecified")) return new Port(true, 0);
            Integer number = PORTS.containsKey(text) ? PORTS.get(text) : AciFields.inRange(text, 0, 65535);
            return number == null ? null : new Port(number == 0, number);
        }, Unknown.UNKNOWN_WORD);
    }

    /** T1 A-N1: the Cisco example writes {@code redirect} in lower case, so the mode is read without case. */
    private static ServiceNode serviceNode(Node n, AciValue<Boolean> copy) {
        AciValue<RoutingMode> routing = map(n.text("routingMode"),
                text -> words(RoutingMode.class).get(text.toLowerCase(Locale.ROOT)), Unknown.UNKNOWN_WORD);
        return new ServiceNode(word(n, "funcType", FUNCTION), routing, copy);
    }

    private static AciValue<Selector> selector(Node n, String name) {
        return map(n.text(name), text -> text.equals("any") ? new Selector(true, null) : new Selector(false, new AciOpaque(text)),
                Unknown.MALFORMED);
    }
}
