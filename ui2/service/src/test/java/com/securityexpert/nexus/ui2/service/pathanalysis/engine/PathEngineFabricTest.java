package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.CutoverPathTargets;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricTopologySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.StoredFabricTopologySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyConfiguration;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * ACI fabric VRFs as routing nodes (ACI-nodes amendment 2026-12-24). Synthetic estate, documentation addresses only:
 * FW-TANGO-04 (clients 198.51.100.0/24) -- 192.0.2.0/29 -- fabric -- 192.0.2.8/29 -- FW-BRAVO-02 (servers
 * 203.0.113.0/24). Behind the fabric: bridge domains 192.0.2.64/27 ("web") and 192.0.2.96/27 ("app"). The stored read
 * is built from the V439 row records and fed through the production source.
 */
class PathEngineFabricTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final PathQuery WEB_TO_APP = PathQuery.of("192.0.2.70", "192.0.2.100", "tcp", 443);
    private static final Instant READ_AT = Instant.parse("2026-11-04T06:30:00Z");
    private static final String APIC_NAME = "LABFABRIC-RAW-01";

    // ---- routing through the fabric -------------------------------------------------------------------------------

    @Test
    void firewallFabricFirewallInLine() {
        TopologyGraph g = graph(firewalls(), inLine());
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-apic", "dev-b02"), devices(g, r.branches().get(0)));
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals("FABRIC_VRF", hop.nodeKind());
        assertEquals(ROUTING_ONLY, hop.ownVerdict());
        assertEquals(List.of(FABRIC_CONFIG_DERIVED_ROUTING, FABRIC_CONTRACTS_NOT_EVALUATED, FABRIC_ESG_MULTISITE_NOT_READ),
                hop.caveats());
        assertTrue(hop.security().isEmpty() && hop.nat().isEmpty(), "the fabric neither allows nor denies");
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain());
        assertEquals(PathReasons.SYMMETRIC, r.branches().get(0).returnPath().status());
    }

    @Test
    void anEndpointNetworkBehindABridgeDomainIsDeliveredByTheFabric() {
        TopologyGraph g = graph(firewalls(), inLine());
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.70", "tcp", 443));
        assertEquals(List.of("dev-t04", "dev-apic"), devices(g, r.branches().get(0)));
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(ALLOWED, r.verdict());
        PathResult back = run(g, PathQuery.of("192.0.2.70", "198.51.100.20", "tcp", 443));
        assertEquals(List.of("dev-apic", "dev-t04"), devices(g, back.branches().get(0)));
    }

    @Test
    void aDestinationOnlyALearnedRouteCouldExplainIsUnknownNeverTheDefaultRoute() {
        Fabric fabric = inLine().l3Out("red", "out2")
                .staticRoute("out", "0.0.0.0/0", "192.0.2.10")
                .external("out2", "192.0.2.128/26", "import-security");
        List<String> firewalls = firewalls("192.0.2.128/26");
        TopologyGraph g = graph(firewalls, fabric);
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.130", "tcp", 443));
        assertEquals(List.of("dev-t04", "dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(FABRIC_DYNAMIC_ROUTE_NOT_READ, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
        // A static route that covers an external network forwards it: the network is then not "learned only".
        PathResult covered = run(g, TO_SERVER);
        assertEquals("DELIVERED", covered.branches().get(0).termination());
    }

    @Test
    void routesNeverReadEndTheWalkOutsideConnectedNetworks() {
        TopologyGraph g = graph(firewalls(), inLine().without(Request.A7));
        PathResult r = run(g, TO_SERVER);
        assertEquals(FABRIC_ROUTES_NOT_READ, r.branches().get(0).termination());
        assertTrue(r.branches().get(0).hops().get(1).caveats().contains(FABRIC_EVIDENCE_INCOMPLETE));
    }

    @Test
    void anOldReadMarksTheHop() {
        TopologyGraph g = graph(firewalls(), inLine().readAt(COMPUTED_AT.minus(Duration.ofHours(25))));
        assertTrue(run(g, TO_SERVER).branches().get(0).hops().get(1).caveats().contains(FABRIC_EVIDENCE_STALE));
    }

    @Test
    void theSameNetworkInTwoVrfsIsNeverJoined() {
        Fabric fabric = inLine().vrf("blue", "enforced").bridgeDomain("blue", "blue-web", "192.0.2.64/27", "192.0.2.65");
        TopologyGraph g = graph(firewalls(), fabric);
        List<TopologyGraph.Node> nodes = g.nodes().stream()
                .filter(n -> n.kind() == TopologyGraph.NodeKind.FABRIC_VRF).toList();
        assertEquals(2, nodes.size());
        for (String segment : g.attachments().stream().map(TopologyGraph.Attachment::segmentId).distinct().toList()) {
            assertTrue(g.attachments().stream().filter(a -> a.segmentId().equals(segment))
                    .filter(a -> nodes.stream().anyMatch(n -> n.nodeId().equals(a.nodeId())))
                    .map(TopologyGraph.Attachment::nodeId).distinct().count() <= 1, "one VRF per segment");
        }
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.70", "tcp", 443));
        assertEquals(1, r.branches().size());
        assertEquals("DELIVERED", r.branches().get(0).termination());
        PathResult fromInside = run(g, PathQuery.of("192.0.2.70", "198.51.100.20", "tcp", 443));
        assertEquals(AMBIGUOUS_INGRESS, fromInside.ingress().status());
        assertEquals(UNKNOWN, fromInside.verdict());
    }

    // ---- redirect to a service device ------------------------------------------------------------------------------

    @Test
    void oneMatchingFirewallIsTheNextHopAndTheReplyTakesItToo() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10"));
        PathResult r = run(g, WEB_TO_APP);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        PathResult.Hop redirect = branch.hops().get(0);
        assertTrue(redirect.caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT), redirect.caveats().toString());
        assertEquals(ROUTING_ONLY, redirect.ownVerdict());
        assertTrue(redirect.route().isEmpty());
        assertFalse(branch.hops().get(2).caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT));
        assertEquals("DELIVERED", branch.termination());
        assertEquals(ALLOWED, r.verdict());
        assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status());
        assertEquals(3, branch.returnPath().branches().get(0).hops().size());
    }

    @Test
    void trafficTheContractFilterDoesNotTakeIsRouted() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10"));
        PathResult r = run(g, PathQuery.of("192.0.2.70", "192.0.2.100", "tcp", 8443));
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(NO_FIREWALL_ON_PATH, r.reason());
    }

    @Test
    void aRedirectAddressNoFirewallHoldsEndsTheWalk() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.12"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(FABRIC_REDIRECT_BINDING_MISSING, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aStoredUnspecifiedSecondAddressIsLeftOutAndTaintsNothing() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10").destination("0.0.0.0"));
        PathResult r = run(g, WEB_TO_APP);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        assertFalse(branch.hops().get(0).reasons().contains(PBR_HASH_SYMMETRY_UNVERIFIED));
        assertEquals(ALLOWED, r.verdict());

        TopologyGraph nobody = graph(serviceFirewalls(), redirecting("192.0.2.12").destination("0.0.0.0"));
        assertEquals(FABRIC_REDIRECT_BINDING_MISSING, run(nobody, WEB_TO_APP).branches().get(0).termination());
    }

    @Test
    void aRedirectAddressTwoFirewallsHoldEndsTheWalk() {
        List<String> two = new ArrayList<>(serviceFirewalls());
        two.add(serviceFirewall("dev-j06", "FW-JULIET-06"));
        TopologyGraph g = graph(two, redirecting("192.0.2.10"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(FABRIC_REDIRECT_BINDING_AMBIGUOUS, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aRedirectAddressHeldByBothSitesLeadsToTheMainFirewallAndSaysSo() {
        List<String> both = new ArrayList<>(serviceFirewalls());
        both.add(serviceFirewall("dev-j06", "FW-BRAVO-02-ODM"));
        TopologyGraph g = graph(both, redirecting("192.0.2.10")).withPassiveSite(Set.of("odm"));
        PathResult r = run(g, WEB_TO_APP);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        assertTrue(branch.hops().get(0).caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertTrue(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain());
        assertTrue(r.executiveSummary().headline().startsWith("Assuming the passive site carries no traffic: "));
        assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status());
    }

    @Test
    void twoMainFirewallsBesideAPassiveOneStayAmbiguousAndAPassiveOneAloneIsUsed() {
        List<String> three = new ArrayList<>(serviceFirewalls());
        three.add(serviceFirewall("dev-j06", "FW-JULIET-06"));
        three.add(serviceFirewall("dev-z09", "FW-ZULU-09-ODM"));
        PathResult ambiguous = run(graph(three, redirecting("192.0.2.10")).withPassiveSite(Set.of("odm")), WEB_TO_APP);
        assertEquals(FABRIC_REDIRECT_BINDING_AMBIGUOUS, ambiguous.branches().get(0).termination());
        assertEquals(UNKNOWN, ambiguous.verdict());

        TopologyGraph alone = graph(List.of(serviceFirewall("dev-b02", "FW-BRAVO-02-ODM")), redirecting("192.0.2.10"));
        PathResult only = run(alone.withPassiveSite(Set.of("odm")), WEB_TO_APP);
        assertFalse(only.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals(PathResultView.body(run(alone, WEB_TO_APP)), PathResultView.body(only));
    }

    @Test
    void withNoNamePartsARedirectHeldByBothSitesAnswersAsBefore() {
        List<String> both = new ArrayList<>(serviceFirewalls());
        both.add(serviceFirewall("dev-j06", "FW-BRAVO-02-ODM"));
        TopologyGraph g = graph(both, redirecting("192.0.2.10"));
        PathResult off = run(g.withPassiveSite(Set.of()), WEB_TO_APP);
        assertEquals(FABRIC_REDIRECT_BINDING_AMBIGUOUS, off.branches().get(0).termination());
        assertEquals(PathResultView.body(run(g, WEB_TO_APP)), PathResultView.body(off));
    }

    @Test
    void whatIsNotModelledEndsTheWalkWithItsOwnReason() {
        assertEquals(FABRIC_REDIRECT_DIRECTION_UNPROVEN, ending(redirecting("192.0.2.10"),
                PathQuery.of("192.0.2.100", "192.0.2.70", "tcp", 443)));
        assertEquals(FABRIC_REDIRECT_NOT_EVALUABLE, ending(redirecting("192.0.2.10").without(Request.A8), WEB_TO_APP));
        assertEquals(FABRIC_REDIRECT_NOT_EVALUABLE, ending(redirecting("192.0.2.10").without(Request.A13), WEB_TO_APP));
    }

    @Test
    void anUnenforcedVrfRedirectsNothing() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10", "unenforced"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertTrue(r.branches().get(0).hops().get(0).caveats().contains(FABRIC_VRF_UNENFORCED));
    }

    // ---- redirect through the VRF-wide group (vzAny) ---------------------------------------------------------------

    @Test
    void aVrfWideRedirectLeadsToTheFirewallInBothDirections() {
        TopologyGraph g = graph(serviceFirewalls(), wideRedirecting("192.0.2.10"));
        for (PathQuery query : List.of(WEB_TO_APP, PathQuery.of("192.0.2.100", "192.0.2.70", "tcp", 443))) {
            PathResult r = run(g, query);
            PathResult.Branch branch = r.branches().get(0);
            assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
            assertTrue(branch.hops().get(0).caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT));
            assertEquals("DELIVERED", branch.termination());
            assertEquals(ALLOWED, r.verdict());
            assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status());
        }
    }

    /** The store holds the template's node rows and the instance's own; only the template's are the graph's nodes. */
    @Test
    void templateAndInstanceRowsAreOneNode() {
        Fabric fabric = wideRedirecting("192.0.2.10");
        assertEquals(2, fabric.rows.get(Request.A11).size() + fabric.rows.get(Request.A14).size());
        List<FabricModel.Graph> graphs = List.copyOf(fabric.source().load().get(0).policy().graphs().values());
        assertEquals(1, graphs.size());
        assertEquals(1, graphs.get(0).nodes().size());
        assertRedirect(fabric, "192.0.2.70", "192.0.2.100");
    }

    @Test
    void theVrfWideRedirectIsOnlyBetweenTwoGroups() {
        assertRedirect(wideRedirecting("192.0.2.10"), "192.0.2.70", "192.0.2.100");
        assertEquals(FabricRedirect.Outcome.NONE, outcome(wideRedirecting("192.0.2.10"), "192.0.2.70", "192.0.2.71"));
        // An address in no group at all is not one of the two groups.
        assertEquals(FABRIC_POLICY_NOT_MODELLED,
                outcome(wideRedirecting("192.0.2.10"), "198.51.100.20", "192.0.2.100").unknown());
        // Classified by the default external EPG, it is in the VRF-wide group.
        assertRedirect(wideRedirecting("192.0.2.10").l3Out("red", "in").external("in", "0.0.0.0/0", "import-security"),
                "198.51.100.20", "192.0.2.100");
    }

    @Test
    void aContractNamingTheGroupsOutranksTheVrfWideRedirect() {
        Fabric pair = wideRedirecting("192.0.2.10").filterContract("direct", 443, "permit")
                .consumes(epgKey("web"), "direct").provides(epgKey("app"), "direct");
        assertEquals(FabricRedirect.Outcome.NONE, outcome(pair, "192.0.2.70", "192.0.2.100"));
        Fabric oneSide = wideRedirecting("192.0.2.10").filterContract("direct", 443, "permit")
                .consumes(epgKey("web"), "direct").provides(wideKey("red"), "direct");
        assertEquals(FabricRedirect.Outcome.NONE, outcome(oneSide, "192.0.2.70", "192.0.2.100"));
        Fabric otherPort = wideRedirecting("192.0.2.10").filterContract("direct", 8443, "permit")
                .consumes(epgKey("web"), "direct").provides(epgKey("app"), "direct");
        assertRedirect(otherPort, "192.0.2.70", "192.0.2.100");
    }

    @Test
    void aContractWhoseOrderIsNotSettledStaysUnknown() {
        Fabric deny = wideRedirecting("192.0.2.10").filterContract("direct", 443, "deny")
                .consumes(epgKey("web"), "direct").provides(epgKey("app"), "direct");
        Fabric otherWayRound = wideRedirecting("192.0.2.10").filterContract("direct", 8443, "permit")
                .consumes(epgKey("app"), "direct").provides(epgKey("web"), "direct");
        Fabric sameLevel = wideRedirecting("192.0.2.10").filterContract("open", 443, "permit")
                .consumes(wideKey("red"), "open").provides(wideKey("red"), "open");
        for (Fabric fabric : List.of(deny, otherWayRound, sameLevel)) {
            assertEquals(FABRIC_CONTRACT_PRIORITY_UNPROVEN, outcome(fabric, "192.0.2.70", "192.0.2.100").unknown());
        }
    }

    @Test
    void whatElseTheVrfWideRedirectCannotProveStaysUnknown() {
        Fabric oneSide = webAndApp("enforced").vrfWide("red").graphContract("contract", 443, "192.0.2.10", "applied")
                .consumes(wideKey("red"), "contract").provides(epgKey("app"), "contract");
        assertEquals(FABRIC_POLICY_NOT_MODELLED, outcome(oneSide, "192.0.2.70", "192.0.2.100").unknown());
        assertEquals(FABRIC_POLICY_NOT_MODELLED, outcome(wide(webAndApp("enforced"), "context", "failed"),
                "192.0.2.70", "192.0.2.100").unknown());
        assertEquals(FABRIC_POLICY_NOT_MODELLED, outcome(wide(webAndApp("enforced"), "UNKNOWN", "applied"),
                "192.0.2.70", "192.0.2.100").unknown());
        // An entry that restricts the source port only may take the packet.
        Fabric may = wideRedirecting("192.0.2.10");
        may.rows.get(Request.A9).clear();
        may.add(Request.A9, new TopologyRow.FilterEntry(may.seal(Namespace.FILTER, "contract").key(), "ip", "6", "1024",
                "65535", "443", "443"));
        assertEquals(FABRIC_REDIRECT_NOT_EVALUABLE, outcome(may, "192.0.2.70", "192.0.2.100").unknown());
    }

    @Test
    void aVrfWithoutTheContractIsRoutedAsBefore() {
        Fabric fabric = webAndApp("enforced").vrfWide("red").vrf("blue", "enforced").vrfWide("blue")
                .graphContract("contract", 443, "192.0.2.10", "applied")
                .consumes(wideKey("blue"), "contract").provides(wideKey("blue"), "contract");
        assertEquals(FabricRedirect.Outcome.NONE, outcome(fabric, "192.0.2.70", "192.0.2.100"));
    }

    // ---- which groups an address may belong to (ACI-contracts amendment 2026-12-25 §3.2) ----------------------------

    /** "db" shares the web bridge domain; web has a narrower subnet of its own and alone has the redirect contract. */
    @Test
    void aNarrowerEpgSubnetKeepsItsSiblingsACandidate() {
        Fabric fabric = redirecting("192.0.2.10").epg("db", "web").epgSubnet("web", "192.0.2.64/28", "192.0.2.66");
        assertEquals(FABRIC_REDIRECT_SELECTOR_AMBIGUOUS, outcome(fabric, "192.0.2.70", "192.0.2.100").unknown());
        // Every EPG of the domain under the same contract: the redirect holds.
        assertRedirect(fabric.consumes(epgKey("db"), "contract"), "192.0.2.70", "192.0.2.100");
    }

    @Test
    void theStoredRowsNameTheBridgeDomainsAndTheClassifyingPrefixes() {
        Fabric fabric = webAndApp("enforced").epg("db", "web").epgSubnet("db", "192.0.2.80/28", "192.0.2.81")
                .l3Out("red", "in").external("in", "198.51.100.0/24", "import-security")
                .external("in", "203.0.113.0/24", "export-rtctrl").external("in", "203.0.113.128/25", "UNKNOWN");
        FabricModel.Addressing addressing = fabric.source().load().get(0).policy().addressing();
        assertTrue(addressing.bridgeDomainsRead() && addressing.externalsRead());
        // web holds web and db, app holds app, svc holds no EPG.
        assertEquals(List.of(0, 1, 2),
                addressing.bridgeDomains().stream().map(d -> d.epgKeys().size()).sorted().toList());
        assertEquals(List.of(false, true),
                addressing.externalPrefixes().stream().map(FabricModel.ExternalPrefix::unknownFlag).toList());
        FabricModel.BridgeDomain web = addressing.bridgeDomains().stream()
                .filter(d -> d.networks().contains("192.0.2.64/27")).findFirst().orElseThrow();
        assertEquals(List.of("192.0.2.64/27", "192.0.2.80/28"), web.networks());
        assertEquals(2, web.epgKeys().size());
        assertFalse(fabric.without(Request.A5).source().load().get(0).policy().addressing().externalsRead());
    }

    /** Which term is consumer-to-provider is not stated: a filter on one term only is never taken as either. */
    @Test
    void aOneDirectionTermIsReadBothWays() {
        for (String direction : List.of("IN", "OUT")) {
            Fabric graph = redirecting("192.0.2.10").terms("contract", direction);
            assertEquals(FABRIC_REDIRECT_DIRECTION_UNPROVEN,
                    outcome(graph, "192.0.2.70", "192.0.2.100").unknown(), direction);
            Fabric beside = redirecting("192.0.2.10").filterContract("direct", 443, "permit")
                    .consumes(epgKey("web"), "direct").provides(epgKey("app"), "direct").terms("direct", direction);
            assertEquals(FABRIC_CONTRACT_PRIORITY_UNPROVEN,
                    outcome(beside, "192.0.2.70", "192.0.2.100").unknown(), direction);
        }
        Fabric otherPort = redirecting("192.0.2.10").filterContract("direct", 8443, "permit")
                .consumes(epgKey("web"), "direct").provides(epgKey("app"), "direct").terms("direct", "OUT");
        assertRedirect(otherPort, "192.0.2.70", "192.0.2.100");
    }

    private static Fabric webAndApp(String enforcement) {
        return new Fabric().vrf("red", enforcement)
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65")
                .bridgeDomain("red", "app", "192.0.2.96/27", "192.0.2.97")
                .bridgeDomain("red", "svc", "192.0.2.8/29", "192.0.2.9")
                .epg("web").epg("app");
    }

    /** vzAny consumes and provides one contract on tcp/443 with a one-node redirect graph to {@code destination}. */
    private static Fabric wideRedirecting(String destination) {
        return webAndApp("enforced").vrfWide("red").graphContract("contract", 443, destination, "applied")
                .consumes(wideKey("red"), "contract").provides(wideKey("red"), "contract");
    }

    private static Fabric wide(Fabric fabric, String scope, String state) {
        fabric.vrfWide("red").graphContract("contract", 443, "192.0.2.10", state)
                .consumes(wideKey("red"), "contract").provides(wideKey("red"), "contract");
        fabric.rows.get(Request.A8).removeIf(row -> row instanceof TopologyRow.Contract);
        return fabric.add(Request.A8, new TopologyRow.Contract(fabric.seal(Namespace.CONTRACT, "contract"),
                fabric.seal(Namespace.CONTRACT_NAME, "contract").key(), fabric.seal(Namespace.TENANT, "tenant"), scope));
    }

    private static FabricRedirect.Outcome outcome(Fabric fabric, String source, String destination) {
        FabricModel.Facts facts = fabric.source().load().get(0);
        FabricModel.Vrf vrf = facts.vrfs().stream()
                .filter(v -> v.key().equals(fabric.column(Request.A1, "object_key", 0))).findFirst().orElseThrow();
        return FabricRedirect.evaluate(new FabricModel.VrfPolicy(vrf.key(), vrf.enforcement(), facts.policy()),
                new HopPolicyEvaluator.Tuple(source, destination, "tcp", 443));
    }

    private static void assertRedirect(Fabric fabric, String source, String destination) {
        FabricRedirect.Outcome outcome = outcome(fabric, source, destination);
        assertTrue(outcome.redirect(), String.valueOf(outcome.unknown()));
        assertEquals(Set.of("192.0.2.10"), outcome.bindings().get(0).consumer());
        assertEquals(Set.of("192.0.2.10"), outcome.bindings().get(0).provider());
    }

    private static TopologyNameSealer.Key epgKey(String name) {
        return new Fabric().seal(Namespace.EPG, name).key();
    }

    private static TopologyNameSealer.Key wideKey(String vrf) {
        return new Fabric().seal(Namespace.VRF, vrf + "-any").key();
    }

    // ---- the setting, and the masked view -----------------------------------------------------------------------------

    @Test
    void offReadsNoApicAndAFabricThatRoutesNothingChangesNothing() {
        assertSame(FabricTopologySource.NONE, new TopologyConfiguration().fabricTopologySource(false, true,
                mock(DeviceRepository.class), mock(DeviceDeclaredNameRepository.class), mock(TransactionBoundary.class)));
        assertTrue(FabricTopologySource.NONE.load().isEmpty() && FabricTopologySource.NONE.stamps().isEmpty());
        TopologyGraph without = graph(firewalls());
        TopologyGraph with = graph(firewalls(), new Fabric().vrf("red", "enforced"));
        assertEquals(TopologyView.topology(Optional.of(without), Optional.empty()),
                TopologyView.topology(Optional.of(with), Optional.empty()));
        assertEquals(PathResultView.body(run(without, TO_SERVER)), PathResultView.body(run(with, TO_SERVER)));
        String body = PathResultView.body(run(without, TO_SERVER)).toString();
        assertFalse(body.contains("evidence_collected_at"));
        assertFalse(body.contains("hostname"));
    }

    @Test
    void aiviewSeesTheFabricUnderTheDeviceListPseudonym() throws Exception {
        byte[] key = String.join("-", "synthetic", "fabric", "mask", "key", "0001").getBytes(StandardCharsets.UTF_8);
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(key);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph(firewalls(), inLine());
        ObjectMapper json = new ObjectMapper();
        String path = json.writeValueAsString(advice.beforeBodyWrite(PathResultView.body(run(g, TO_SERVER)), null, null, null,
                aiview, null));
        String topology = json.writeValueAsString(advice.beforeBodyWrite(
                TopologyView.topology(Optional.of(g), Optional.empty()), null, null, null, aiview, null));
        String shown = names.maskDeviceName(APIC_NAME, null, "dev-apic");
        for (String body : List.of(path, topology)) {
            assertFalse(body.contains(APIC_NAME), body);
            assertTrue(body.contains(shown), body);
        }
    }

    // ---- the contract answer on the fabric step (ACI-contracts amendment 2026-12-25 §6) -----------------------------

    @Test
    void offAsksNoContractAndLeavesFactsStampAndBodyAsTheyWere() {
        Fabric off = contracts("BOTH-reversed");
        FabricModel.Facts facts = off.source().load().get(0);
        assertEquals(null, facts.policy().proof());
        assertFalse(facts.stamp().contains("run@"), facts.stamp());
        assertEquals(facts.stamp(), off.source().stamps().get("dev-apic"));
        String body = PathResultView.body(run(graph(firewalls(), off), WEB_TO_APP)).toString();
        assertFalse(body.contains("fabric_contracts"), body);
        assertTrue(body.contains(FABRIC_CONTRACTS_NOT_EVALUATED));

        Fabric on = contracts("BOTH-reversed").asked();
        FabricModel.Facts asked = on.source().load().get(0);
        assertTrue(asked.stamp().endsWith("|run@run-apic"), asked.stamp());
        assertEquals(asked.stamp(), on.source().stamps().get("dev-apic"));
    }

    @Test
    void theStoredReadAloneProvesNothingInAnEnforcedVrfAndSaysWhatIsMissing() {
        PathResult r = run(graph(firewalls(), contracts("BOTH-reversed").asked()), WEB_TO_APP);
        PathResult.Hop hop = r.branches().get(0).hops().get(0);
        PathResult.FabricContracts answer = hop.fabricContracts().orElseThrow();
        assertEquals("UNKNOWN", answer.answer());
        assertEquals(Optional.of(FABRIC_CONTRACT_NOT_READ), answer.reason());
        assertTrue(answer.notRead().containsAll(List.of("TABOO", "ENDPOINT_SECURITY_GROUP", "MULTI_SITE")),
                answer.notRead().toString());
        assertEquals(1, answer.pairCount());
        assertTrue(answer.pairs().get(0).sourceGroup().startsWith("EPG-"), answer.pairs().toString());
        assertTrue(hop.caveats().contains(FABRIC_CONTRACTS_NOT_EVALUATED), "an unknown answer drops no caveat");
    }

    @Test
    void thePermittedBlockedAndPartlyAnswersStayOnTheirStep() {
        for (String shape : List.of("BOTH-reversed", "none", "BOTH-as-written")) {
            Fabric off = contracts(shape);
            PathResult before = run(graph(firewalls(), off), WEB_TO_APP);
            PathResult after = run(graph(firewalls(), contracts(shape).proven()), WEB_TO_APP);
            PathResult.Hop hop = after.branches().get(0).hops().get(0);
            PathResult.FabricContracts answer = hop.fabricContracts().orElseThrow();
            switch (shape) {
                case "BOTH-reversed" -> {
                    assertEquals("PERMITTED", answer.answer(), answer.toString());
                    assertEquals(Optional.empty(), answer.reason());
                }
                case "none" -> {
                    assertEquals("BLOCKED", answer.answer(), answer.toString());
                    assertEquals(Optional.of(FABRIC_CONTRACT_NO_PERMIT), answer.reason());
                }
                default -> {
                    assertEquals("PARTLY", answer.answer(), answer.toString());
                    assertEquals(Optional.of(FABRIC_CONTRACT_RETURN_BLOCKED), answer.reason());
                }
            }
            assertEquals(List.of(FABRIC_CONFIG_DERIVED_ROUTING, FABRIC_CONTRACTS_FROM_APIC_INTENT,
                    FABRIC_GROUP_BY_ADDRESS), hop.caveats());
            // The path's verdict, its reasons and the hop's own verdict do not move with the fabric's answer.
            assertEquals(before.verdict(), after.verdict());
            assertEquals(before.reason(), after.reason());
            assertEquals(before.branches().get(0).termination(), after.branches().get(0).termination());
            assertEquals(ROUTING_ONLY, hop.ownVerdict());
            assertEquals(ROUTING_ONLY, hop.verdict());
        }
    }

    @Test
    void candidatePairsThatAnswerDifferentlyAreUnknownWithTheList() {
        Fabric fabric = contracts("BOTH-reversed").epg("db", "web").proven();
        PathResult.FabricContracts answer = step(graph(firewalls(), fabric), WEB_TO_APP, 0);
        assertEquals("UNKNOWN", answer.answer());
        assertEquals(Optional.of(FABRIC_GROUP_AMBIGUOUS), answer.reason());
        assertEquals(2, answer.pairCount());
        assertEquals(Set.of("PERMITTED", "BLOCKED"),
                answer.pairs().stream().map(PathResult.FabricPair::answer).collect(Collectors.toSet()));
    }

    @Test
    void onlyTheFirstTenPairsAreListedAndAllAreCounted() {
        Fabric fabric = contracts("none");
        for (int i = 0; i < 11; i++) {
            fabric.epg("more" + i, "web");
        }
        PathResult.FabricContracts answer = step(graph(firewalls(), fabric.proven()), WEB_TO_APP, 0);
        assertEquals(12, answer.pairCount());
        assertEquals(10, answer.pairs().size());
        assertEquals("BLOCKED", answer.answer());
    }

    @Test
    void anUnenforcedVrfPermitsWithNothingElseProven() {
        Fabric fabric = webAndApp("unenforced").vrfWide("red").asked();
        TopologyGraph g = graph(serviceFirewalls(), fabric);
        PathResult.Hop hop = run(g, WEB_TO_APP).branches().get(0).hops().get(0);
        PathResult.FabricContracts answer = hop.fabricContracts().orElseThrow();
        assertEquals("PERMITTED", answer.answer(), answer.toString());
        assertTrue(hop.caveats().containsAll(List.of(FABRIC_VRF_UNENFORCED, FABRIC_CONTRACTS_FROM_APIC_INTENT)));
        assertFalse(hop.caveats().contains(FABRIC_CONTRACTS_NOT_EVALUATED));
    }

    @Test
    void aServiceGraphPermitHandsOverToItsRedirectAndTheReturnIsNotAskedAgain() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10").vrfWide("red").proven());
        PathResult.Branch branch = run(g, WEB_TO_APP).branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        PathResult.FabricContracts answer = branch.hops().get(0).fabricContracts().orElseThrow();
        assertEquals("PERMITTED", answer.answer(), answer.toString());
        assertTrue(branch.hops().get(0).caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT));
        assertTrue(branch.hops().get(2).fabricContracts().isEmpty(), "back from its service device");
        assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status(), "the detour is still taken on the way back");
    }

    @Test
    void aServiceGraphPermitWhoseRedirectCannotBeResolvedIsUnknownWithThatReason() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.12").vrfWide("red").proven());
        PathResult.FabricContracts answer = step(g, WEB_TO_APP, 0);
        assertEquals("UNKNOWN", answer.answer());
        assertEquals(Optional.of(FABRIC_REDIRECT_BINDING_MISSING), answer.reason());
    }

    /** VRF red sends the servers through FW-BRAVO-02, which hands them to VRF blue: each entry is asked by its own side. */
    @Test
    void aSecondEntryIsAskedAgainBySideOfThatEntry() {
        Fabric fabric = new Fabric().vrf("red", "enforced").vrf("blue", "enforced")
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65").epg("web").vrfWide("red")
                .l3Out("red", "out").l3OutAddress("out", "192.0.2.9/29")
                .staticRoute("out", "203.0.113.0/24", "192.0.2.10")
                .external("out", "203.0.113.0/24", "import-security")
                .l3Out("blue", "back").l3OutAddress("back", "192.0.2.17/29")
                .external("back", "192.0.2.64/27", "import-security")
                .bridgeDomain("blue", "servers", "203.0.113.0/24", "203.0.113.1").epg("servers").vrfWide("blue")
                .proven();
        String firewall = """
                {"device_id": "dev-b02", "vendor": "check_point", "hostname": "FW-BRAVO-02",
                 "run": {"run_id": "run-b02", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "192.0.2.10/29", "role": "member"}]},
                     {"name": "eth3", "addresses": [{"address": "192.0.2.18/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.8/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.16/29", "interface": "eth3", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "next_hop": "192.0.2.17", "interface": "eth3", "protocol": "static", "kind": "IP", "active": true},
                     {"destination": "192.0.2.64/27", "next_hop": "192.0.2.9", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """;
        TopologyGraph g = graph(List.of(firewall), fabric);
        PathResult.Branch branch = run(g, PathQuery.of("192.0.2.70", "203.0.113.10", "tcp", 443)).branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        PathResult.FabricContracts first = branch.hops().get(0).fabricContracts().orElseThrow();
        PathResult.FabricContracts second = branch.hops().get(2).fabricContracts().orElseThrow();
        for (PathResult.FabricContracts answer : List.of(first, second)) {
            assertEquals("BLOCKED", answer.answer(), answer.toString());
            assertEquals(1, answer.pairCount(), answer.toString());
        }
        // Red: bridge domain to external group; blue: the same source address now enters on an L3Out.
        assertTrue(first.pairs().get(0).sourceGroup().startsWith("EPG-"));
        assertTrue(first.pairs().get(0).destinationGroup().startsWith("EXT-"));
        assertTrue(second.pairs().get(0).sourceGroup().startsWith("EXT-"));
        assertTrue(second.pairs().get(0).destinationGroup().startsWith("EPG-"));
    }

    @Test
    void aiviewSeesTheContractAnswerWithPseudonymsOnly() throws Exception {
        byte[] key = String.join("-", "synthetic", "fabric", "mask", "key", "0001").getBytes(StandardCharsets.UTF_8);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key),
                new TopologyNamePseudonymizer(key));
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph(firewalls(), contracts("none").proven());
        PathResult r = run(g, WEB_TO_APP);
        PathResult.FabricPair pair = r.branches().get(0).hops().get(0).fabricContracts().orElseThrow().pairs().get(0);
        String body = new ObjectMapper().writeValueAsString(
                advice.beforeBodyWrite(PathResultView.body(r), null, null, null, aiview, null));
        for (String kept : List.of("fabric_contracts", "BLOCKED", FABRIC_CONTRACT_NO_PERMIT, pair.sourceGroup(),
                pair.destinationGroup())) {
            assertTrue(body.contains(kept), kept + " " + body);
        }
        for (String raw : List.of(APIC_NAME, "192.0.2.70", "192.0.2.100")) {
            assertFalse(body.contains(raw), body);
        }
        assertFalse(body.matches("(?s).*[0-9a-f]{64}.*"), "no group key is in the body");
    }

    /**
     * Web to app on tcp/443: {@code BOTH-reversed} permits both ways, {@code BOTH-as-written} has no reversed ports, so
     * the reply is dropped, and {@code none} has no contract between them.
     */
    private static Fabric contracts(String shape) {
        Fabric fabric = webAndApp("enforced").vrfWide("red");
        if (shape.equals("none")) {
            return fabric;
        }
        var filter = fabric.seal(Namespace.FILTER, "c").key();
        fabric.add(Request.A8, new TopologyRow.Contract(fabric.seal(Namespace.CONTRACT, "c"),
                fabric.seal(Namespace.CONTRACT_NAME, "c").key(), fabric.seal(Namespace.TENANT, "tenant"), "context"));
        fabric.add(Request.A8, new TopologyRow.ContractClause(fabric.seal(Namespace.CONTRACT, "c").key(),
                fabric.seal(Namespace.SUBJECT, "c").key(), "FILTER", "BOTH", filter, "permit",
                shape.equals("BOTH-reversed") ? "yes" : "no", null));
        return fabric.add(Request.A9, entry(filter, 443))
                .consumes(epgKey("web"), "c").provides(epgKey("app"), "c");
    }

    /** A filter entry with every match field stored, as the read after V452 keeps it. */
    private static TopologyRow.FilterEntry entry(TopologyNameSealer.Key filter, int port) {
        return new TopologyRow.FilterEntry(filter, "ip", "6", "unspecified", "unspecified", String.valueOf(port),
                String.valueOf(port), List.of("unspecified"), "no", "no", "unspecified", "unspecified", "unspecified");
    }

    private static PathResult.FabricContracts step(TopologyGraph g, PathQuery query, int hop) {
        return run(g, query).branches().get(0).hops().get(hop).fabricContracts().orElseThrow();
    }

    /**
     * The facts with every construct of §2 proven absent, which no stored data does yet: zero counts of the latest run, a
     * fabric confirmed as one site, no shut down EPG and ingress enforcement.
     */
    private static FabricModel.Facts allAbsent(FabricModel.Facts f) {
        FabricModel.Policy p = f.policy();
        var proof = p.proof();
        Map<String, FabricModel.ObjectCount> counts = new LinkedHashMap<>();
        for (String apicClass : List.of("fvRsProtBy", "fvRsConsIf", "vzRsAnyToConsIf", "fvRsSecInherited",
                "fvRsIntraEpg", "vzProvLbl", "vzConsLbl", "vzProvSubjLbl", "vzConsSubjLbl", "vzProvCtrctLbl",
                "vzConsCtrctLbl", "vzException", "fvESg", "l2extInstP")) {
            counts.put(apicClass, new FabricModel.ObjectCount(0, new FabricModel.Read("run-apic", READ_AT)));
        }
        Map<String, String> shutDown = p.groups().stream().filter(x -> x.kind() == FabricModel.GroupKind.EPG)
                .collect(Collectors.toMap(FabricModel.Group::key, x -> "no"));
        Map<String, String> directions = f.vrfs().stream()
                .collect(Collectors.toMap(FabricModel.Vrf::key, x -> "ingress"));
        FabricModel.Policy proven = new FabricModel.Policy(p.contractsRead(), p.complete(), p.groups(), p.relations(),
                p.contracts(), p.clauses(), p.filters(), p.graphs(), p.instances(), p.selections(), p.redirects(),
                p.addressing(), new FabricModel.Proof(proof.latestRunId(), proof.classes(), counts, true, shutDown,
                        directions, proof.labels()));
        return new FabricModel.Facts(f.deviceId(), f.name(), f.evidenceAt(), f.vrfs(), proven, f.flags(), f.stamp());
    }

    // ---- a fabric without a route is not a start next to a firewall (PO 2026-12-26) --------------------------------

    /** Source 192.0.2.64/27 on FW-TANGO-04 and in the fabric; the servers 203.0.113.0/24 on the firewall only. */
    private static final PathQuery SHARED_TO_SERVER = PathQuery.of("192.0.2.70", "203.0.113.10", "tcp", 443);

    @Test
    void aFabricWithoutARouteIsSetAsideAndTheAnswerSaysSo() {
        for (boolean joined : new boolean[] {false, true}) {
            TopologyGraph g = graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, joined)), sharedNetwork());
            PathResult r = run(g, SHARED_TO_SERVER);
            assertEquals(RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE, r.ingress().status(), "joined=" + joined);
            assertEquals(1, r.ingress().candidates().size());
            assertEquals(1, r.ingress().setAside().size());
            assertEquals("dev-apic", r.ingress().setAside().get(0).unit().deviceId());
            assertEquals(1, r.branches().size());
            assertEquals(List.of("dev-t04"), devices(g, r.branches().get(0)));
            assertEquals(ALLOWED, r.verdict());
            assertFalse(r.plain(), "an assumption is never plain");
            assertTrue(r.caveats().contains(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE), r.caveats().toString());
            assertTrue(r.executiveSummary().headline().startsWith("Assuming the path starts at the firewall"),
                    r.executiveSummary().headline());
            var decision = CutoverPathTargets.decision(r);
            assertEquals("WOULD_ALLOW", decision.decision());
            assertEquals(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE, decision.reason());
        }
    }

    @Test
    void withFabricNodesOffNothingChanges() {
        PathResult r = run(graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false))), SHARED_TO_SERVER);
        assertEquals("RESOLVED", r.ingress().status());
        assertTrue(r.ingress().setAside().isEmpty());
        assertTrue(r.plain(), r.caveats().toString());
        assertFalse(PathResultView.body(r).toString().contains("set_aside"));
        assertEquals("Traffic is ALLOWED across 1 hop(s)", r.executiveSummary().headline());
    }

    @Test
    void aFabricThatHasSomethingToSayKeepsTheStartAmbiguous() {
        Map<String, Fabric> kept = new LinkedHashMap<>();
        kept.put("a route", sharedNetwork().l3Out("red", "out").l3OutAddress("out", "192.0.2.9/29")
                .staticRoute("out", "203.0.113.0/24", "192.0.2.10"));
        kept.put("a connected destination", sharedNetwork().bridgeDomain("red", "app", "203.0.113.0/24", "203.0.113.2"));
        kept.put("routes not read", sharedNetwork().without(Request.A7));
        kept.put("a learned route only", sharedNetwork().l3Out("red", "out")
                .external("out", "203.0.113.0/24", "import-security"));
        kept.put("a stale read", sharedNetwork().readAt(COMPUTED_AT.minus(Duration.ofHours(25))));
        kept.forEach((name, fabric) -> {
            TopologyGraph g = graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false)), fabric);
            PathResult r = run(g, SHARED_TO_SERVER);
            assertEquals(AMBIGUOUS_INGRESS, r.ingress().status(), name);
            assertEquals(2, r.ingress().candidates().size(), name);
            assertTrue(r.ingress().setAside().isEmpty(), name);
            assertFalse(r.caveats().contains(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE), name);
        });
        PathResult unread = run(graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false)),
                sharedNetwork().without(Request.A7)), SHARED_TO_SERVER);
        assertEquals(UNKNOWN, unread.verdict());
        assertEquals(AMBIGUOUS_INGRESS, unread.reason());
    }

    @Test
    void twoFirewallsStayTwoCandidates() {
        TopologyGraph g = graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false),
                holder("dev-b02", "FW-BRAVO-02", 67, false)), sharedNetwork());
        PathResult r = run(g, SHARED_TO_SERVER);
        assertEquals(2, r.ingress().candidates().size());
        assertEquals(1, r.ingress().setAside().size());
        assertTrue(r.caveats().contains(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE), r.caveats().toString());
        assertTrue(r.branches().stream().noneMatch(b -> devices(g, b).contains("dev-apic")));
    }

    @Test
    void whenOnlyFabricsHoldTheNetworkNothingIsSetAside() {
        Fabric fabric = sharedNetwork().vrf("blue", "enforced").bridgeDomain("blue", "blue-web", "192.0.2.64/27",
                "192.0.2.65");
        PathResult r = run(graph(firewalls(), fabric), PathQuery.of("192.0.2.70", "198.51.100.20", "tcp", 443));
        assertEquals(AMBIGUOUS_INGRESS, r.ingress().status());
        assertEquals(2, r.ingress().candidates().size());
        assertTrue(r.ingress().setAside().isEmpty());
    }

    @Test
    void aSwitchOnTheNetworkIsNotTouched() {
        var address = new InventoryAddress("sw-a", "192.0.2.68/27", InventoryAddress.FAMILY_IPV4,
                InventoryAddress.ROLE_MEMBER);
        var svi = new InventoryInterface("sw-if", "Vlan30", Optional.empty(), InventoryInterface.KIND_VLAN,
                InventoryInterface.STATE_UP, List.of(address), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.of("default"), Optional.of(InventoryInterface.GRADE_RUNTIME));
        // As stored: a direct route names the switch's own address as next hop.
        var direct = new InventoryRoute("sw-r", "192.0.2.64/27", Optional.of("192.0.2.68"), Optional.of("Vlan30"),
                InventoryRoute.PROTOCOL_CONNECTED, Optional.empty(), Optional.of(true), Optional.of(false),
                Optional.empty(), Optional.of(InventoryRoute.NEXT_HOP_IP));
        var facts = new TopologyInput.SwitchFacts("dev-sw1", Optional.of("SW-ALPHA"), READ_AT,
                List.of(new InventoryContext("default", List.of(svi), List.of(direct))), Map.of("sw-r", "direct"), List.of(),
                Set.of(), "read-sw1");
        PathResult alone = run(graph(firewalls(), List.of(facts), sharedNetwork()),
                PathQuery.of("192.0.2.70", "203.0.113.10", "tcp", 443));
        assertEquals(2, alone.ingress().candidates().size());
        assertTrue(alone.ingress().setAside().isEmpty(), "no firewall holds the network");
        PathResult r = run(graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false)), List.of(facts), sharedNetwork()),
                SHARED_TO_SERVER);
        assertEquals(2, r.ingress().candidates().size(), "the switch and the firewall");
        assertEquals(1, r.ingress().setAside().size());
        assertEquals(AMBIGUOUS_INGRESS, r.ingress().status());
    }

    @Test
    void theReplyStartsByTheSameRule() {
        PathQuery toShared = PathQuery.of("203.0.113.10", "192.0.2.70", "tcp", 443);
        TopologyGraph g = graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, true)), sharedNetwork());
        PathResult r = run(g, toShared);
        PathResult.ReturnPath reply = r.branches().get(0).returnPath();
        assertEquals(1, reply.setAside().size(), reply.toString());
        assertEquals(PathReasons.SYMMETRIC, reply.status());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain());
        assertTrue(r.caveats().contains(RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE), r.caveats().toString());
        assertTrue(r.executiveSummary().headline().startsWith("Assuming the reply starts at the firewall"));
        // With a route back the fabric stays a start of the reply.
        Fabric routed = sharedNetwork().l3Out("red", "out").l3OutAddress("out", "192.0.2.9/29")
                .staticRoute("out", "203.0.113.0/24", "192.0.2.10");
        PathResult kept = run(graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, true)), routed), toShared);
        assertTrue(kept.branches().get(0).returnPath().setAside().isEmpty());
        assertEquals(2, kept.branches().get(0).returnPath().branches().size());
        assertFalse(kept.caveats().contains(RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE));
    }

    @Test
    void theBodyNamesTheSetAsideFabricAndAiviewSeesItsPseudonym() throws Exception {
        byte[] key = String.join("-", "synthetic", "fabric", "mask", "key", "0002").getBytes(StandardCharsets.UTF_8);
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(key);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph(List.of(holder("dev-t04", "FW-TANGO-04", 66, false)), sharedNetwork());
        ObjectMapper json = new ObjectMapper();
        String raw = json.writeValueAsString(PathResultView.body(run(g, SHARED_TO_SERVER)));
        for (String kept : List.of("set_aside", APIC_NAME, RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE,
                INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE)) {
            assertTrue(raw.contains(kept), kept + " " + raw);
        }
        String masked = json.writeValueAsString(advice.beforeBodyWrite(PathResultView.body(run(g, SHARED_TO_SERVER)), null,
                null, null, aiview, null));
        assertFalse(masked.contains(APIC_NAME), masked);
        assertFalse(masked.contains("192.0.2.70"), masked);
        assertTrue(masked.contains("set_aside"), masked);
        assertTrue(masked.contains(names.maskDeviceName(APIC_NAME, null, "dev-apic")), masked);
    }

    /** A fabric with the source network on a bridge domain and no route of any kind. */
    private static Fabric sharedNetwork() {
        return new Fabric().vrf("red", "enforced").bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65");
    }

    /**
     * A firewall with the source network on eth1 and the servers on eth2. {@code joined}: a route through the fabric's
     * gateway corroborates the two, so they share one segment.
     */
    private static String holder(String id, String name, int host, boolean joined) {
        String through = joined ? """
                , {"destination": "198.18.0.0/15", "next_hop": "192.0.2.65", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}"""
                : "";
        return """
                {"device_id": "%s", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-%s", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "192.0.2.%d/27", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "203.0.113.%d/24", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.64/27", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true}%s]}]}}
                """.formatted(id, name, id, host, host - 65, through);
    }

    // ---- estate ----------------------------------------------------------------------------------------------------

    private static String ending(Fabric fabric, PathQuery query) {
        return run(graph(serviceFirewalls(), fabric), query).branches().get(0).termination();
    }

    private static PathResult run(TopologyGraph g, PathQuery query) {
        Policies policies = new Policies();
        for (String device : List.of("dev-t04", "dev-b02", "dev-j06")) {
            policies.bind(device, checkPoint(List.of(cpAccess("r1", 1, "any", "any", "any", "Accept")), List.of(), device),
                    cpDevice(device));
        }
        return PathEngine.analyze(g, policies, query, COMPUTED_AT);
    }

    private static List<String> devices(TopologyGraph g, PathResult.Branch branch) {
        return branch.hops().stream().map(h -> g.node(h.nodeId()).orElseThrow().members().get(0).deviceId()).toList();
    }

    /** FW-TANGO-04 toward the fabric for the servers and the bridge domains, and FW-BRAVO-02 behind the fabric. */
    private static List<String> firewalls(String... extraBehindFabric) {
        List<String> behind = new ArrayList<>(List.of("203.0.113.0/24", "192.0.2.64/27"));
        behind.addAll(Arrays.asList(extraBehindFabric));
        String routes = behind.stream().map(d -> """
                {"destination": "%s", "next_hop": "192.0.2.3", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}"""
                .formatted(d)).collect(Collectors.joining(","));
        return List.of(
                """
                {"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
                 "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "198.51.100.1/24", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "198.51.100.0/24", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     %s]}]}}
                """.formatted(routes),
                """
                {"device_id": "dev-b02", "vendor": "check_point", "hostname": "FW-BRAVO-02",
                 "run": {"run_id": "run-b02", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "192.0.2.10/29", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "203.0.113.1/24", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.8/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "198.51.100.0/24", "next_hop": "192.0.2.9", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """);
    }

    /** A one-arm service firewall on the fabric's service bridge domain, returning everything to the fabric. */
    private static String serviceFirewall(String id, String name) {
        return """
                {"device_id": "%s", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-%s", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [{"name": "eth1", "addresses": [{"address": "192.0.2.10/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.8/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "0.0.0.0/0", "next_hop": "192.0.2.9", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """.formatted(id, name, id);
    }

    private static List<String> serviceFirewalls() {
        return List.of(serviceFirewall("dev-b02", "FW-BRAVO-02"));
    }

    /** VRF red: an L3Out toward FW-TANGO-04, one toward FW-BRAVO-02 with the servers behind it, and the web domain. */
    private static Fabric inLine() {
        return new Fabric().vrf("red", "enforced")
                .l3Out("red", "in").l3OutAddress("in", "192.0.2.3/29")
                .l3Out("red", "out").l3OutAddress("out", "192.0.2.9/29")
                .staticRoute("out", "203.0.113.0/24", "192.0.2.10")
                .staticRoute("in", "198.51.100.0/24", "192.0.2.1")
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65");
    }

    private static Fabric redirecting(String destination) {
        return redirecting(destination, "enforced");
    }

    /** Web consumes, app provides one contract on tcp/443 with a one-node redirect graph to {@code destination}. */
    private static Fabric redirecting(String destination, String enforcement) {
        return new Fabric().vrf("red", enforcement)
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65")
                .bridgeDomain("red", "app", "192.0.2.96/27", "192.0.2.97")
                .bridgeDomain("red", "svc", "192.0.2.8/29", "192.0.2.9")
                .epg("web").epg("app")
                .redirectContract("web", "app", 443, destination);
    }

    private static TopologyGraph graph(List<String> firewalls, Fabric... fabrics) {
        return graph(firewalls, List.of(), fabrics);
    }

    private static TopologyGraph graph(List<String> firewalls, List<TopologyInput.SwitchFacts> switches,
            Fabric... fabrics) {
        try {
            var estate = new ObjectMapper().readTree("{\"devices\": [" + String.join(",", firewalls) + "]}");
            List<FabricModel.Facts> facts = new ArrayList<>();
            for (Fabric fabric : fabrics) {
                fabric.source().load().forEach(f -> facts.add(fabric.proven ? allAbsent(f) : f));
            }
            return TopologyBuilder.build(new TopologyInput("tps-fabric", BUILT_AT, TopologyFixtures.devices(estate), List.of(),
                    SALT, List.of(), Map.of(), switches, facts));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** One APIC's stored read, as the V439 rows the parsers write. */
    private static final class Fabric {
        private final TopologyNameSealer sealer = new TopologyNameSealer(
                String.join("-", "synthetic", "fabric", "seal", "key", "0001").getBytes(StandardCharsets.UTF_8));
        private final Map<Request, List<TopologyRow>> rows = new EnumMap<>(Request.class);
        private Instant readAt = READ_AT;
        private boolean contracts;
        private boolean proven;

        private Fabric() {
            for (Request request : Request.values()) {
                if (request.data() && request.kind() == TopologySourceRepository.SourceKind.ACI_APIC) {
                    rows.put(request, new ArrayList<>());
                }
            }
        }

        private Sealed seal(Namespace namespace, String name) {
            return sealer.seal(namespace, name);
        }

        private Fabric add(Request request, TopologyRow row) {
            rows.get(request).add(row);
            return this;
        }

        Fabric without(Request request) {
            rows.remove(request);
            return this;
        }

        /** The contract evaluation setting is on. */
        Fabric asked() {
            contracts = true;
            return this;
        }

        /** On, and every unread construct proven absent. */
        Fabric proven() {
            proven = true;
            return asked();
        }

        Fabric readAt(Instant at) {
            readAt = at;
            return this;
        }

        private Fabric object(Request request, String kind, Namespace namespace, String name,
                TopologyNameSealer.Key parent, String enforcement, String routing) {
            return add(request, new TopologyRow.AciObject(kind, seal(namespace, name), seal(Namespace.TENANT, "tenant"),
                    parent, enforcement, "no", "no", routing));
        }

        Fabric vrf(String name, String enforcement) {
            return object(Request.A1, "VRF", Namespace.VRF, name, null, enforcement, null);
        }

        Fabric bridgeDomain(String vrf, String name, String network, String gateway) {
            object(Request.A2, "BD", Namespace.BRIDGE_DOMAIN, name, seal(Namespace.VRF, vrf).key(), null, "yes");
            return add(Request.A2, new TopologyRow.AciSubnet("BD", seal(Namespace.BRIDGE_DOMAIN, name).key(), network,
                    gateway, List.of("private")));
        }

        /** An EPG of the bridge domain of the same name. */
        Fabric epg(String name) {
            return object(Request.A3, "EPG", Namespace.EPG, name, seal(Namespace.BRIDGE_DOMAIN, name).key(), null, null);
        }

        /** A further EPG of another bridge domain's name. */
        Fabric epg(String name, String bridgeDomain) {
            return object(Request.A3, "EPG", Namespace.EPG, name, seal(Namespace.BRIDGE_DOMAIN, bridgeDomain).key(),
                    null, null);
        }

        Fabric epgSubnet(String epg, String network, String gateway) {
            return add(Request.A3, new TopologyRow.AciSubnet("EPG", seal(Namespace.EPG, epg).key(), network, gateway,
                    List.of("private")));
        }

        /** Moves the filters of a contract from the subject itself to one term. */
        Fabric terms(String contract, String direction) {
            var key = seal(Namespace.CONTRACT, contract).key();
            var filter = seal(Namespace.FILTER, contract).key();
            rows.get(Request.A8).removeIf(row -> row instanceof TopologyRow.ContractClause clause
                    && key.hex().equals(clause.columns().get("contract_key"))
                    && "FILTER".equals(clause.columns().get("kind")));
            return add(Request.A8, new TopologyRow.ContractClause(key, seal(Namespace.SUBJECT, contract).key(), "FILTER",
                    direction, filter, "permit", "yes", null));
        }

        Fabric l3Out(String vrf, String name) {
            return object(Request.A4, "L3OUT", Namespace.L3OUT, name, seal(Namespace.VRF, vrf).key(), null, null);
        }

        Fabric l3OutAddress(String l3Out, String address) {
            return add(Request.A6, new TopologyRow.Address("ACI_L3OUT_IF", seal(Namespace.L3OUT, l3Out).key(), address, null,
                    null));
        }

        Fabric staticRoute(String l3Out, String destination, String nextHop) {
            return add(Request.A7, new TopologyRow.Route(seal(Namespace.L3OUT, l3Out).key(), null, destination, "IP",
                    nextHop, null));
        }

        Fabric external(String l3Out, String network, String flag) {
            object(Request.A5, "EXTERNAL_EPG", Namespace.EXTERNAL_EPG, l3Out + network,
                    seal(Namespace.L3OUT, l3Out).key(), null, null);
            return add(Request.A5, new TopologyRow.AciSubnet("EXTERNAL_EPG",
                    seal(Namespace.EXTERNAL_EPG, l3Out + network).key(), network, null, List.of(flag)));
        }

        Fabric redirectContract(String consumer, String provider, int port, String destination) {
            return graphContract("contract", port, destination, "applied")
                    .consumes(seal(Namespace.EPG, consumer).key(), "contract")
                    .provides(seal(Namespace.EPG, provider).key(), "contract");
        }

        /** The VRF-wide group (vzAny). */
        Fabric vrfWide(String vrf) {
            return object(Request.A10, "VZANY", Namespace.VRF, vrf + "-any", seal(Namespace.VRF, vrf).key(), null, null);
        }

        Fabric consumes(TopologyNameSealer.Key group, String contract) {
            return add(Request.A3,
                    new TopologyRow.ContractRelation(group, "CONSUMES", seal(Namespace.CONTRACT, contract).key()));
        }

        Fabric provides(TopologyNameSealer.Key group, String contract) {
            return add(Request.A3,
                    new TopologyRow.ContractRelation(group, "PROVIDES", seal(Namespace.CONTRACT, contract).key()));
        }

        /** A contract of one both-directions filter on {@code port}, without a graph. */
        Fabric filterContract(String name, int port, String action) {
            var filter = seal(Namespace.FILTER, name).key();
            add(Request.A8, new TopologyRow.Contract(seal(Namespace.CONTRACT, name),
                    seal(Namespace.CONTRACT_NAME, name).key(), seal(Namespace.TENANT, "tenant"), "context"));
            add(Request.A8, new TopologyRow.ContractClause(seal(Namespace.CONTRACT, name).key(),
                    seal(Namespace.SUBJECT, name).key(), "FILTER", "BOTH", filter, action, "yes", null));
            return add(Request.A9, entry(filter, port));
        }

        /** A permit contract with a one-node redirect graph: template node row, instance node row, device selections. */
        Fabric graphContract(String name, int port, String destination, String state) {
            var contract = seal(Namespace.CONTRACT, name).key();
            var contractName = seal(Namespace.CONTRACT_NAME, name).key();
            Sealed graph = seal(Namespace.GRAPH, "graph");
            var graphName = seal(Namespace.GRAPH_NAME, "graph").key();
            Sealed policy = seal(Namespace.REDIRECT_POLICY, "policy");
            filterContract(name, port, "permit");
            add(Request.A8, new TopologyRow.ContractClause(contract, seal(Namespace.SUBJECT, name).key(), "GRAPH", "BOTH",
                    null, null, "yes", graph.key()));
            add(Request.A11, new TopologyRow.GraphNode(graph, graphName, seal(Namespace.GRAPH_NODE, "node").key(), null,
                    null, "GoTo", "Redirect", null));
            add(Request.A14, new TopologyRow.GraphNode(graph, graphName, seal(Namespace.GRAPH_NODE, "instance-node").key(),
                    null, contract, "GoTo", "Redirect", state));
            for (String connector : List.of("consumer", "provider")) {
                add(Request.A12, new TopologyRow.DeviceSelection(seal(Namespace.DEVICE_SELECTION, connector).key(),
                        contractName, graphName, null, connector, policy.key(), null, null, null));
            }
            add(Request.A13, new TopologyRow.RedirectPolicy(policy, "sip-dip-protocol", "no", "no", "deny", "L3"));
            return add(Request.A13, new TopologyRow.RedirectDestination(policy.key(), destination));
        }

        /** One more address of the redirect policy, as stored. */
        Fabric destination(String address) {
            return add(Request.A13,
                    new TopologyRow.RedirectDestination(seal(Namespace.REDIRECT_POLICY, "policy").key(), address));
        }

        String column(Request request, String column, int row) {
            return String.valueOf(rows.get(request).get(row).columns().get(column));
        }

        FabricTopologySource source() {
            DeviceSummaryRecord apic = new DeviceSummaryRecord("dev-apic", "controller", "cisco_apic",
                    DeviceEnrollmentState.ENROLLED, Optional.of(APIC_NAME), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), false);
            DeviceRepository devices = mock(DeviceRepository.class);
            when(devices.listGeneric()).thenReturn(List.of(apic));
            TopologySourceRepository sources = mock(TopologySourceRepository.class);
            when(sources.read("dev-apic")).thenReturn(snapshot());
            when(sources.latestFinishedRun("dev-apic")).thenReturn(Optional.of(new TopologySourceRepository.Run(
                    "run-apic", TopologySourceRepository.SourceKind.ACI_APIC,
                    TopologySourceRepository.RunState.COMPLETE, null, readAt, readAt)));
            when(sources.classCounts("dev-apic")).thenReturn(snapshot().classes().entrySet().stream()
                    .map(e -> new TopologySourceRepository.ClassCount(e.getKey(), e.getValue().rowCount(),
                            e.getValue().readAt()))
                    .toList());
            return new StoredFabricTopologySource(devices, mock(DeviceDeclaredNameRepository.class), sources,
                    contracts);
        }

        /** The rows as the repository returns them: column name to text, arrays as JSON text. */
        private Snapshot snapshot() {
            Map<Request, ClassRead> classes = new EnumMap<>(Request.class);
            Map<String, List<Map<String, String>>> tables = new LinkedHashMap<>();
            rows.forEach((request, list) -> {
                classes.put(request, new ClassRead("run-apic", readAt, list.size()));
                for (TopologyRow row : list) {
                    Map<String, String> text = new LinkedHashMap<>();
                    text.put("request_id", request.name());
                    row.columns().forEach((column, value) -> text.put(column, value == null ? null
                            : value instanceof String[] words
                                    ? Arrays.stream(words).map(w -> "\"" + w + "\"").collect(Collectors.joining(", ", "[", "]"))
                                    : value.toString()));
                    tables.computeIfAbsent(row.table(), k -> new ArrayList<>()).add(text);
                }
            });
            return new Snapshot(classes, tables);
        }
    }
}
