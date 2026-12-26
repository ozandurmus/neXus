package com.securityexpert.nexus.ui2.worker.inventory.aci;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects.*;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciValue.Unknown;

/** Synthetic answers only: invented names and documentation addresses. */
class AciParsersTest {

    private static final String VRF_DN = "uni/tn-TANGO/ctx-V1";
    private static final String BD_DN = "uni/tn-TANGO/BD-B1";
    private static final String BRC_DN = "uni/tn-TANGO/brc-C1";
    private static final String OUT_DN = "uni/tn-TANGO/out-O1";
    private static final String FLT_DN = "uni/tn-TANGO/flt-F1";
    private static final String PBR_DN = "uni/tn-TANGO/svcCont/svcRedirectPol-P1";

    // ------------------------------------------------------------------ builders: ' is written for "

    private static String mo(String cls, String attributes, String... children) {
        return "{'" + cls + "':{'attributes':{" + attributes + "}"
                + (children.length == 0 ? "" : ",'children':[" + String.join(",", children) + "]") + "}}";
    }

    private static byte[] page(long total, String... objects) {
        return bytes("{'totalCount':'" + total + "','imdata':[" + String.join(",", objects) + "]}");
    }

    private static byte[] bytes(String text) {
        return text.replace('\'', '"').getBytes(StandardCharsets.UTF_8);
    }

    private static <T> AciRead<T> one(AciParsers.Parser<T> parser, String... objects) {
        return parser.read(List.of(page(objects.length, objects)));
    }

    private static <T> T only(AciRead<T> read) {
        assertEquals(AciRead.State.COMPLETE, read.state());
        assertEquals(1, read.objects().size());
        return read.objects().get(0);
    }

    private static String raw(AciValue<AciOpaque> value) {
        return value.value().raw();
    }

    private static String vrf(String dn) {
        return mo("fvCtx", "'dn':'" + dn + "','pcEnfPref':'enforced','pcEnfDir':'ingress','ownerKey':'x','descr':'d'");
    }

    // ------------------------------------------------------------------ one good answer per class

    @Test
    void a1VrfAndA2BridgeDomain() {
        Vrf vrf = only(one(AciParsers.VRFS, vrf(VRF_DN)));
        assertEquals(Enforcement.ENFORCED, vrf.enforcement().value());
        assertEquals(PolicyDirection.INGRESS, vrf.direction().value());

        BridgeDomain bd = only(one(AciParsers.BRIDGE_DOMAINS, mo("fvBD", "'dn':'" + BD_DN + "','unicastRoute':'yes'",
                mo("fvRsCtx", "'tDn':'" + VRF_DN + "'"),
                mo("fvSubnet", "'ip':'192.0.2.1/24','scope':'public,shared','virtual':'no','ctrl':'nd'"),
                mo("fvSubnet", "'ip':'2001:db8::1/64','scope':'private','virtual':'no','ctrl':'no-default-gateway'"))));
        assertTrue(bd.unicastRoute().value());
        assertEquals("192.0.2.1/24", raw(bd.subnets().get(0).prefix()));
        assertEquals(Set.of(SubnetScope.PUBLIC, SubnetScope.SHARED), bd.subnets().get(0).scope().value());
        assertEquals(Set.of(SubnetControl.NO_DEFAULT_GATEWAY), bd.subnets().get(1).control().value());
        assertEquals(vrf, AciJoin.on(one(AciParsers.VRFS, vrf(VRF_DN))).target(bd.vrf()).value());
    }

    @Test
    void a3EpgA4L3OutA5ExternalEpg() {
        Epg epg = only(one(AciParsers.EPGS, mo("fvAEPg",
                "'dn':'uni/tn-TANGO/ap-A/epg-E','pcEnfPref':'unenforced','prefGrMemb':'exclude','isAttrBasedEPg':'no'",
                mo("fvRsBd", "'tDn':'" + BD_DN + "'"), mo("fvRsProv", "'tDn':'" + BRC_DN + "','matchT':'AtleastOne'"),
                mo("fvRsCons", "'tDn':'" + BRC_DN + "'"), mo("fvSubnet", "'ip':'198.51.100.1/24'"))));
        assertEquals(Enforcement.UNENFORCED, epg.intraEpg().value());
        assertEquals(GroupMembership.EXCLUDE, epg.preferredGroup().value());
        assertFalse(epg.attributeBased().value());
        assertEquals(MatchType.ATLEAST_ONE, epg.provided().get(0).match().value());
        assertEquals(BRC_DN, raw(epg.consumed().get(0).contract()));
        assertEquals("198.51.100.1/24", raw(epg.subnets().get(0)));

        L3Out out = only(one(AciParsers.L3OUTS, mo("l3extOut", "'dn':'" + OUT_DN + "'",
                mo("l3extRsEctx", "'tDn':'" + VRF_DN + "'"))));
        assertEquals(VRF_DN, raw(out.vrf()));

        ExternalEpg external = only(one(AciParsers.EXTERNAL_EPGS, mo("l3extInstP",
                "'dn':'" + OUT_DN + "/instP-X','prefGrMemb':'include','pcEnfPref':'unenforced'",
                mo("l3extSubnet", "'ip':'0.0.0.0/0','scope':'import-security,export-rtctrl'"),
                mo("fvRsCons", "'tDn':'" + BRC_DN + "'"))));
        assertEquals(Set.of(ExternalScope.IMPORT_SECURITY, ExternalScope.EXPORT_RTCTRL), external.subnets().get(0).scope().value());
        assertEquals(out, AciJoin.on(one(AciParsers.L3OUTS, mo("l3extOut", "'dn':'" + OUT_DN + "'",
                mo("l3extRsEctx", "'tDn':'" + VRF_DN + "'")))).owner(external.dn()).value());
    }

    @Test
    void a6InterfaceAndA7Routes() {
        L3OutInterface itf = only(one(AciParsers.L3OUT_INTERFACES, mo("l3extRsPathL3OutAtt",
                "'dn':'" + OUT_DN + "/lnodep-N/lifp-I/rspathL3OutAtt-[topology/pod-1/paths-101/pathep-[eth1/1]]',"
                        + "'addr':'192.0.2.2/29','ifInstT':'ext-svi','tDn':'topology/pod-1/paths-101/pathep-[eth1/1]'",
                mo("l3extMember", "'side':'A','addr':'192.0.2.3/29'", mo("l3extIp", "'addr':'192.0.2.4/29'")),
                mo("l3extIp", "'addr':'192.0.2.5/29'"))));
        assertEquals(InterfaceType.EXT_SVI, itf.type().value());
        assertEquals(Side.A, itf.members().get(0).side().value());
        assertEquals("192.0.2.4/29", raw(itf.members().get(0).secondary().get(0)));
        assertEquals("192.0.2.5/29", raw(itf.secondary().get(0)));

        String base = OUT_DN + "/lnodep-N/rsnodeL3OutAtt-[topology/pod-1/node-101]/rt-[";
        AciRead<StaticRoute> routes = one(AciParsers.STATIC_ROUTES,
                mo("ipRouteP", "'dn':'" + base + "198.51.100.0/24]','ip':'198.51.100.0/24','pref':'1'",
                        mo("ipNexthopP", "'nhAddr':'192.0.2.9','type':'prefix','pref':'unspecified'"),
                        mo("ipNexthopP", "'nhAddr':'0.0.0.0','type':'none','pref':'5'")),
                mo("ipRouteP", "'dn':'" + base + "203.0.113.0/24]','ip':'203.0.113.0/24','pref':'200'"));
        NextHop hop = routes.objects().get(0).nextHops().get(0);
        assertEquals(NextHopKind.IP, hop.kind().value());
        assertEquals("192.0.2.9", raw(hop.address()));
        assertEquals(Unknown.UNSPECIFIED, hop.preference().reason());
        assertEquals(NextHopKind.DISCARD, routes.objects().get(0).nextHops().get(1).kind().value());
        assertEquals(NextHopKind.DISCARD, routes.objects().get(1).withoutNextHop().value());
        AciRead<L3Out> outs = one(AciParsers.L3OUTS, mo("l3extOut", "'dn':'" + OUT_DN + "'"));
        assertEquals(outs.objects().get(0), AciJoin.on(outs).owner(routes.objects().get(0).dn()).value());
    }

    @Test
    void a8ContractA9EntriesA10VrfWide() {
        Contract contract = only(one(AciParsers.CONTRACTS, mo("vzBrCP", "'dn':'" + BRC_DN + "','scope':'context'",
                mo("vzSubj", "'revFltPorts':'yes','consMatchT':'AtleastOne','provMatchT':'All'",
                        mo("vzRsSubjFiltAtt", "'tDn':'" + FLT_DN + "','action':'permit'"),
                        mo("vzRsSubjGraphAtt", "'tDn':'uni/tn-TANGO/AbsGraph-G'"),
                        mo("vzInTerm", "'name':''", mo("vzRsFiltAtt", "'tDn':'" + FLT_DN + "'"),
                                mo("vzRsInTermGraphAtt", "'tDn':'uni/tn-TANGO/AbsGraph-G'")),
                        mo("vzOutTerm", "'name':''", mo("vzRsOutTermGraphAtt", "'tDn':'uni/tn-TANGO/AbsGraph-G'"))))));
        Subject subject = contract.subjects().get(0);
        assertEquals(ContractScope.CONTEXT, contract.scope().value());
        assertEquals(FilterAction.PERMIT, subject.filters().get(0).action().value());
        assertEquals(1, subject.inTerms().get(0).filters().size());
        assertEquals(1, subject.outTerms().get(0).graphs().size());

        AciRead<FilterEntry> entries = one(AciParsers.FILTER_ENTRIES, mo("vzEntry", "'dn':'" + FLT_DN + "/e-web',"
                + "'etherT':'ip','prot':'tcp','dFromPort':'https','dToPort':'8443','sFromPort':'unspecified','sToPort':'0'"));
        FilterEntry entry = only(entries);
        assertEquals(EtherType.IP, entry.etherType().value());
        assertEquals(new Protocol(false, 6), entry.protocol().value());
        assertEquals(new Port(false, 443), entry.destinationFrom().value());
        assertEquals(new Port(false, 8443), entry.destinationTo().value());
        assertEquals(new Port(true, 0), entry.sourceFrom().value());
        assertEquals(List.of(entry), AciJoin.entries(subject.filters().get(0).filter(), entries).value());

        VrfWide any = only(one(AciParsers.VRF_WIDE, mo("vzAny", "'dn':'" + VRF_DN + "/any','prefGrMemb':'disabled'",
                mo("vzRsAnyToProv", "'tDn':'" + BRC_DN + "','matchT':'AtleastOne'"),
                mo("vzRsAnyToCons", "'tDn':'" + BRC_DN + "'"))));
        assertEquals(PreferredGroup.DISABLED, any.preferredGroup().value());
        AciRead<Vrf> vrfs = one(AciParsers.VRFS, vrf(VRF_DN));
        assertEquals(vrfs.objects().get(0), AciJoin.on(vrfs).owner(any.dn()).value());
    }

    @Test
    void a11GraphA12SelectionA13PolicyA14Instance() {
        ServiceGraph graph = only(one(AciParsers.SERVICE_GRAPHS, mo("vnsAbsGraph", "'dn':'uni/tn-TANGO/AbsGraph-G'",
                mo("vnsAbsNode", "'funcType':'GoTo','routingMode':'redirect','isCopy':'no'"))));
        assertEquals(RoutingMode.REDIRECT, graph.nodes().get(0).routing().value());
        assertEquals(FunctionType.GOTO, graph.nodes().get(0).function().value());

        DeviceSelection selection = only(one(AciParsers.DEVICE_SELECTIONS, mo("vnsLDevCtx",
                "'dn':'uni/tn-TANGO/ldevCtx-c-C1-g-G-n-N','ctrctNameOrLbl':'C1','graphNameOrLbl':'any','nodeNameOrLbl':'N'",
                mo("vnsRsLDevCtxToLDev", "'tDn':'uni/tn-TANGO/lDevVip-FW-TANGO-04'"),
                mo("vnsLIfCtx", "'connNameOrLbl':'consumer','l3Dest':'yes'",
                        mo("vnsRsLIfCtxToSvcRedirectPol", "'tDn':'" + PBR_DN + "'"),
                        mo("vnsRsLIfCtxToBD", "'tDn':'" + BD_DN + "'")))));
        assertTrue(selection.graph().value().any());
        assertEquals("C1", selection.contract().value().name().raw());
        Connector connector = selection.connectors().get(0);
        assertEquals(Unknown.NOT_SEEN, connector.externalEpg().reason());

        AciRead<RedirectPolicy> policies = one(AciParsers.REDIRECT_POLICIES, mo("vnsSvcRedirectPol",
                "'dn':'" + PBR_DN + "','hashingAlgorithm':'sip-dip-prototype','resilientHashEnabled':'no','thresholdEnable':'no',"
                        + "'thresholdDownAction':'permit','minThresholdPercent':'0','maxThresholdPercent':'0','destType':'L3',"
                        + "'AnycastEnabled':'no','programLocalPodOnly':'no','isL3OutPbr':'no'",
                mo("vnsRedirectDest", "'ip':'192.0.2.20','ip2':'0.0.0.0','mac':'00:00:5E:00:53:01','podId':'1','weight':'1'")));
        RedirectPolicy policy = AciJoin.on(policies).target(connector.redirectPolicy()).value();
        assertEquals(Hashing.SIP_DIP_PROTOTYPE, policy.hashing().value());
        assertEquals(DownAction.PERMIT, policy.downAction().value());
        assertEquals("192.0.2.20", raw(policy.destinations().get(0).address()));
        assertFalse(policy.toString().contains("192.0.2.20") || policy.toString().contains("TANGO"));

        GraphInstance instance = only(one(AciParsers.GRAPH_INSTANCES, mo("vnsGraphInst",
                "'dn':'uni/tn-TANGO/GraphInst_C-G-S','configSt':'applied','configInfo':'free text'",
                mo("vnsNodeInst", "'funcType':'GoTo','routingMode':'Redirect'"))));
        assertEquals(RenderState.APPLIED, instance.state().value());
        assertEquals(RoutingMode.REDIRECT, instance.nodes().get(0).routing().value());
    }

    // ------------------------------------------------------------------ contract details of the same answers

    @Test
    void anUnspecifiedRedirectAddressIsNotAnAddress() {
        RedirectPolicy policy = only(one(AciParsers.REDIRECT_POLICIES, mo("vnsSvcRedirectPol",
                "'dn':'" + PBR_DN + "','destType':'L3'",
                mo("vnsRedirectDest", "'ip':'192.0.2.20','ip2':'0.0.0.0'"),
                mo("vnsRedirectDest", "'ip':'192.0.2.21','ip2':'198.51.100.21'"),
                mo("vnsRedirectDest", "'ip':'192.0.2.22'"),
                mo("vnsRedirectDest", "'ip':'0.0.0.0','ip2':'::'"))));
        var destinations = policy.destinations();
        assertEquals("192.0.2.20", raw(destinations.get(0).address()));
        assertEquals(Unknown.UNSPECIFIED, destinations.get(0).secondAddress().reason());
        assertEquals("198.51.100.21", raw(destinations.get(1).secondAddress()));
        assertFalse(destinations.get(2).secondAddress().known());
        assertEquals(Unknown.UNSPECIFIED, destinations.get(3).address().reason());
        assertEquals(Unknown.UNSPECIFIED, destinations.get(3).secondAddress().reason());
    }

    @Test
    void theContractDetailsOfTheApprovedAnswersAreKeptAsClosedWords() {
        Epg epg = only(one(AciParsers.EPGS,
                mo("fvAEPg", "'dn':'uni/tn-TANGO/ap-A/epg-E','shutdown':'yes','descr':'synthetic-marker'")));
        assertTrue(epg.shutDown().value());

        Contract contract = only(one(AciParsers.CONTRACTS, mo("vzBrCP", "'dn':'" + BRC_DN + "'",
                mo("vzSubj", "'consMatchT':'None','provMatchT':'AtmostOne'",
                        mo("vzRsSubjFiltAtt", "'tDn':'" + FLT_DN + "','action':'deny','priorityOverride':'level3'"),
                        mo("vzInTerm", "'name':''", mo("vzRsFiltAtt",
                                "'tDn':'" + FLT_DN + "','action':'permit','priorityOverride':'default'"))))));
        Subject subject = contract.subjects().get(0);
        assertEquals(MatchType.NONE, subject.consumerMatch().value());
        assertEquals(PriorityOverride.LEVEL3, subject.filters().get(0).priorityOverride().value());
        FilterRef term = subject.inTerms().get(0).filters().get(0);
        assertEquals(FilterAction.PERMIT, term.action().value());
        assertEquals(PriorityOverride.DEFAULT, term.priorityOverride().value());

        FilterEntry entry = only(one(AciParsers.FILTER_ENTRIES, mo("vzEntry", "'dn':'" + FLT_DN + "/e-web',"
                + "'tcpRules':'syn,ack','stateful':'yes','applyToFrag':'no','icmpv4T':'echo-rep','icmpv6T':'nbr-advert',"
                + "'matchDscp':'AF11'")));
        assertEquals(Set.of(TcpRule.SYN, TcpRule.ACK), entry.tcpRules().value());
        assertTrue(entry.stateful().value());
        assertFalse(entry.applyToFragments().value());
        assertEquals("echo-rep", entry.icmpv4Type().value());
        assertEquals("nbr-advert", entry.icmpv6Type().value());
        assertEquals("AF11", entry.dscp().value());
        assertFalse(epg.toString().contains("synthetic-marker"), "a description is not kept");
    }

    @Test
    void aContractDetailThatIsUnknownOrMissingSaysWhich() {
        FilterEntry odd = only(one(AciParsers.FILTER_ENTRIES, mo("vzEntry", "'dn':'" + FLT_DN + "/e-odd',"
                + "'tcpRules':'syn,other','stateful':'maybe','icmpv4T':'ECHO','matchDscp':'46'")));
        assertEquals(Unknown.UNKNOWN_WORD, odd.tcpRules().reason());
        assertEquals(Unknown.UNKNOWN_WORD, odd.stateful().reason());
        assertEquals(Unknown.UNKNOWN_WORD, odd.icmpv4Type().reason());
        assertEquals(Unknown.UNKNOWN_WORD, odd.dscp().reason());
        assertEquals(Unknown.MISSING, odd.applyToFragments().reason());
        assertEquals(Unknown.MISSING, odd.icmpv6Type().reason());
        assertEquals(Unknown.MISSING,
                only(one(AciParsers.EPGS, mo("fvAEPg", "'dn':'uni/tn-TANGO/ap-A/epg-E'"))).shutDown().reason());
    }

    // ------------------------------------------------------------------ empty, pages, unknowns, errors, limits

    @Test
    void everyParserReadsAnEmptyClassAsEmptyAndAnErrorAsAnError() {
        assertEquals(14, AciParsers.ALL.size());
        for (AciParsers.Parser<?> parser : AciParsers.ALL) {
            AciRead<?> empty = parser.read(List.of(page(0)));
            assertEquals(AciRead.State.EMPTY, empty.state(), parser.row().name());
            assertEquals(Set.copyOf(parser.row().subtreeClasses()), empty.classesNotSeen());
            AciRead<?> error = parser.read(List.of(page(1, mo("error", "'code':'400','text':'synthetic-marker'"))));
            assertEquals(AciRead.State.ERROR_ANSWER, error.state());
            assertFalse(error.toString().contains("synthetic-marker"));
            assertEquals(AciRead.State.INCOMPLETE, parser.read(List.of()).state());
        }
    }

    private static String[] vrfs(int from, int to) {
        return IntStream.range(from, to).mapToObj(i -> vrf("uni/tn-TANGO/ctx-" + i)).toArray(String[]::new);
    }

    @Test
    void twoPagesAreCompleteAndAMissingPageIsNotUsed() {
        AciAnswer answer = AciParsers.VRFS.answer();
        assertTrue(answer.page(page(501, vrfs(0, 500))));
        assertFalse(answer.page(page(501, vrfs(500, 501))));
        AciRead<Vrf> both = AciParsers.VRFS.read(answer);
        assertEquals(AciRead.State.COMPLETE, both.state());
        assertEquals(501, both.objects().size());

        AciRead<Vrf> missing = AciParsers.VRFS.read(List.of(page(501, vrfs(0, 500))));
        assertEquals(AciRead.State.INCOMPLETE, missing.state());
        assertTrue(missing.objects().isEmpty());
        assertEquals(Unknown.TARGET_NOT_READ, AciJoin.on(missing).target(AciValue.of(new AciOpaque(VRF_DN))).reason());

        assertEquals(AciRead.State.INCONSISTENT,
                AciParsers.VRFS.read(List.of(page(501, vrfs(0, 500)), page(502, vrfs(500, 502)))).state());
        assertEquals(AciRead.State.INCONSISTENT,
                AciParsers.VRFS.read(List.of(page(501, vrfs(0, 500)), page(501, vrfs(0, 1)))).state());
    }

    @Test
    void anAbsentChildClassIsNotSeenNotNone() {
        AciRead<BridgeDomain> read = one(AciParsers.BRIDGE_DOMAINS, mo("fvBD", "'dn':'" + BD_DN + "','unicastRoute':'yes'"));
        assertEquals(Set.of("fvSubnet", "fvRsCtx"), read.classesNotSeen());
        assertEquals(Unknown.NOT_SEEN, read.objects().get(0).vrf().reason());
        StaticRoute route = only(one(AciParsers.STATIC_ROUTES, mo("ipRouteP", "'ip':'198.51.100.0/24','pref':'1'")));
        assertEquals(Unknown.NOT_SEEN, route.withoutNextHop().reason());
    }

    @Test
    void unknownWordsMissingAndWronglyTypedValuesAreUnknown() {
        Vrf vrf = only(one(AciParsers.VRFS, mo("fvCtx", "'dn':'" + VRF_DN + "','pcEnfPref':'sometimes'")));
        assertEquals(Unknown.UNKNOWN_WORD, vrf.enforcement().reason());
        assertEquals(Unknown.MISSING, vrf.direction().reason());
        Vrf typed = only(one(AciParsers.VRFS, mo("fvCtx", "'dn':7,'pcEnfPref':['enforced'],'pcEnfDir':''")));
        assertEquals(Unknown.NOT_TEXT, typed.dn().reason());
        assertEquals(Unknown.NOT_TEXT, typed.enforcement().reason());
        assertEquals(Unknown.MISSING, typed.direction().reason());
        BridgeDomain bd = only(one(AciParsers.BRIDGE_DOMAINS, mo("fvBD", "'dn':'" + BD_DN + "','unicastRoute':'maybe'",
                mo("fvSubnet", "'ip':'192.0.2.999/24','scope':'private,other'"))));
        assertEquals(Unknown.UNKNOWN_WORD, bd.unicastRoute().reason());
        assertEquals(Unknown.MALFORMED, bd.subnets().get(0).prefix().reason());
        assertEquals(Unknown.UNKNOWN_WORD, bd.subnets().get(0).scope().reason());
    }

    @Test
    void badShapesUnexpectedClassesAndSecretNamesDiscardTheRead() {
        assertEquals(AciRead.State.NOT_JSON, state("{'totalCount':'0','imdata':["));
        assertEquals(AciRead.State.NOT_JSON, state("{'totalCount':'0','imdata':[]} {}"));
        assertEquals(AciRead.State.NOT_JSON, state("{'totalCount':'0','totalCount':'0','imdata':[]}"));
        assertEquals(AciRead.State.MALFORMED, state("{'imdata':[]}"));
        assertEquals(AciRead.State.MALFORMED, state("{'totalCount':'0'}"));
        assertEquals(AciRead.State.MALFORMED, state("{'totalCount':'1','imdata':['x']}"));
        assertEquals(AciRead.State.UNEXPECTED_CONTENT, one(AciParsers.VRFS, mo("fvTenant", "'dn':'uni/tn-TANGO'")).state());
        String secretName = "'" + "pass" + "word':'x'";
        assertEquals(AciRead.State.SECRET_SHAPED, one(AciParsers.VRFS, mo("fvCtx", secretName)).state());
    }

    private static AciRead.State state(String text) {
        return AciParsers.VRFS.read(List.of(bytes(text))).state();
    }

    @Test
    void overLimitAnswersAreRefused() {
        assertEquals(AciRead.State.OVER_LIMIT,
                AciParsers.VRFS.read(List.of(new byte[16 * 1024 * 1024 + 1])).state());
        assertEquals(AciRead.State.OVER_LIMIT, state("{'totalCount':'0','imdata':[],'x':" + "[".repeat(40) + "]".repeat(40) + "}"));
        Vrf longValue = only(one(AciParsers.VRFS, mo("fvCtx", "'dn':'" + "a".repeat(5000) + "'")));
        assertEquals(Unknown.TOO_LONG, longValue.dn().reason());
        String attributes = IntStream.range(0, 300).mapToObj(i -> "'a" + i + "':''").collect(Collectors.joining(","));
        assertEquals(AciRead.State.OVER_LIMIT, one(AciParsers.VRFS, mo("fvCtx", attributes)).state());
        AciAnswer answer = AciParsers.VRFS.answer();
        List<Boolean> more = new ArrayList<>();
        for (int i = 0; i < 200; i++) more.add(answer.page(page(200_000, vrfs(i * 500, i * 500 + 500))));
        assertEquals(199, more.stream().filter(Boolean::booleanValue).count());
        assertEquals(AciRead.State.TRUNCATED, AciParsers.VRFS.read(answer).state());
    }
}
