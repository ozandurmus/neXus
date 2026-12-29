package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroJoin.Backends;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroJoin.Gap;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroJoin.RealServer;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroJoin.Via;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.NextHopKind;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.OwnAddresses;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.Role;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.Route;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.RouteState;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroRead.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.RedirectionMode;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.VirtualServer;

/** Synthetic answers only. */
class NitroParsersTest {

    private static byte[] ok(String resource, String objects) {
        return bytes("{\"errorcode\":0,\"message\":\"Done\",\"severity\":\"NONE\",\"" + resource + "\":" + objects + "}");
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static final byte[] NSMODE = ok("nsmode", """
            {"mode":["FR","L3"],"l2":false,"l3":true,"usip":false,"usnip":true,"mbf":false}""");
    private static final byte[] NSIP = ok("nsip", """
            [{"ipaddress":"192.0.2.10","netmask":"255.255.255.0","type":"SNIP","td":"0","state":"ENABLED","arp":"ENABLED"},
             {"ipaddress":"198.51.100.10","netmask":"255.255.255.255","type":"VIP","td":"0","state":"ENABLED"},
             {"ipaddress":"192.0.2.1","netmask":"255.255.255.0","type":"NSIP","td":"0","state":"ENABLED"},
             {"ipaddress":"192.0.2.11","netmask":"255.255.255.0","type":"SNIP","td":"0","state":"DISABLED"}]""");
    private static final byte[] VLANS = ok("vlan_nsip_binding", """
            [{"id":"10","ipaddress":"192.0.2.10","netmask":"255.255.255.0","stateflag":"1"}]""");
    private static final byte[] ROUTES = ok("route", """
            [{"network":"0.0.0.0","netmask":"0.0.0.0","gateway":"192.0.2.254","td":"0","state":"UP"},
             {"network":"203.0.113.0","netmask":"255.255.255.0","gateway":"null","td":0},
             {"network":"198.51.100.0","netmask":"255.255.255.0","vlan":"10"},
             {"network":"198.51.100.0","netmask":"255.0.255.0"}]""");
    private static final byte[] LBVSERVERS = ok("lbvserver", """
            [{"name":"VS-TANGO","ipv46":"198.51.100.10","ippattern":"0.0.0.0","ipmask":"0.0.0.0","range":"1","port":443,
              "servicetype":"SSL","td":"0","m":"IP","curstate":"DOWN","listenpolicy":"NONE"},
             {"name":"VS-ROMEO","ipv46":"198.51.100.11","port":80,"servicetype":"QUANTUM","m":"SIDEWAYS",
              "curstate":"SLEEPING","listenpolicy":"CLIENT.VLAN.ID.EQ(10)","backupvserver":"VS-TANGO","netprofile":"np"},
             {"name":"VS-EMPTY","port":"eighty","curstate":"DISABLED"}]""");
    private static final byte[] GROUP_BINDINGS = ok("lbvserver_servicegroup_binding", """
            [{"name":"VS-TANGO","servicegroupname":"SG-TANGO","servicename":"SG-TANGO"}]""");
    private static final byte[] SERVICE_BINDINGS = ok("lbvserver_service_binding", """
            [{"name":"VS-ROMEO","servicename":"SVC-ROMEO"}]""");
    private static final byte[] GROUPS = ok("servicegroup", """
            [{"servicegroupname":"SG-TANGO","servicetype":"SSL","usip":"NO","td":"0"}]""");
    private static final byte[] MEMBERS = ok("servicegroup_servicegroupmember_binding", """
            [{"servicegroupname":"SG-TANGO","ip":"192.0.2.21","port":8443,"servername":"SRV-1","state":"ENABLED"},
             {"servicegroupname":"SG-TANGO","ip":"192.0.2.22","port":8443,"servername":"SRV-2","state":"DISABLED"},
             {"servicegroupname":"SG-TANGO","ip":"0.0.0.0","port":8443,"servername":"SRV-DNS"}]""");
    private static final byte[] SERVICES = ok("service", """
            [{"name":"SVC-ROMEO","ipaddress":"192.0.2.31","servername":"SRV-3","port":80,"servicetype":"HTTP","td":"0"},
             {"name":"SVC-IP","ip":"192.0.2.32","port":80},
             {"name":"SVC-TWO","ip":"192.0.2.33","ipaddress":"192.0.2.34","port":80}]""");
    private static final byte[] SERVERS = ok("server", """
            [{"name":"SRV-1","ipaddress":"192.0.2.21","td":"0"},
             {"name":"SRV-2","ipaddress":"192.0.2.22","td":"0"},
             {"name":"SRV-3","ipaddress":"192.0.2.31","td":"0"},
             {"name":"SRV-DNS","domain":"host.example.invalid","td":"0"}]""");

    private static NitroRead<List<Backends>> join(byte[] servers, byte[] groupBindings, byte[] serviceBindings,
            byte[] members) {
        return NitroJoin.join(NitroVirtualServerParsers.loadBalancing(servers),
                NitroVirtualServerParsers.serviceGroupBindings(groupBindings),
                NitroVirtualServerParsers.serviceBindings(serviceBindings), NitroBackendParsers.members(members),
                NitroBackendParsers.services(SERVICES), NitroBackendParsers.servers(SERVERS));
    }

    @Test void modesAndAddresses() {
        var modes = NitroNetworkParsers.modes(NSMODE).value();
        assertFalse(modes.useSourceIp().value());
        assertTrue(modes.useSubnetIp().value());
        assertTrue(modes.layer3().value());
        assertFalse(modes.layer2().value());
        assertFalse(modes.macBasedForwarding().value());

        OwnAddresses own = NitroNetworkParsers.ownAddresses(NitroNetworkParsers.addresses(NSIP),
                NitroNetworkParsers.vlanBindings(VLANS)).value();
        assertEquals(List.of(Role.SNIP, Role.VIP), own.attached().stream().map(a -> a.role()).toList());
        assertEquals(10, own.attached().get(0).vlanId().value());
        assertEquals(Unknown.NOT_LISTED, own.attached().get(1).vlanId().reason());
        assertFalse(own.clusterAddress().value());
        assertEquals(0, own.notEvaluable());
    }

    @Test void anUnknownAddressTypeLeavesTheClusterQuestionOpenAndAClusterAddressAnswersIt() {
        var unknown = ok("nsip", "[{\"ipaddress\":\"192.0.2.9\",\"type\":\"MIP\"}]");
        var own = NitroNetworkParsers.ownAddresses(NitroNetworkParsers.addresses(unknown),
                NitroNetworkParsers.vlanBindings(VLANS)).value();
        assertEquals(Unknown.UNKNOWN_WORD, own.clusterAddress().reason());
        assertEquals(1, own.notEvaluable());
        var cluster = ok("nsip", "[{\"ipaddress\":\"192.0.2.9\",\"type\":\"CLIP\"}]");
        own = NitroNetworkParsers.ownAddresses(NitroNetworkParsers.addresses(cluster),
                NitroNetworkParsers.vlanBindings(VLANS)).value();
        assertTrue(own.clusterAddress().value());
        assertTrue(own.attached().isEmpty());
    }

    @Test void aVlanIsNotAttachedWhenTwoEntriesShareTheSubnetOrTheBindingsWereNotRead() {
        var twice = ok("nsip", """
                [{"ipaddress":"192.0.2.10","netmask":"255.255.255.0","type":"SNIP","td":"0","state":"ENABLED"},
                 {"ipaddress":"192.0.2.10","netmask":"255.255.255.0","type":"SNIP","td":"1","state":"ENABLED"}]""");
        var own = NitroNetworkParsers.ownAddresses(NitroNetworkParsers.addresses(twice),
                NitroNetworkParsers.vlanBindings(VLANS)).value();
        assertEquals(Unknown.AMBIGUOUS, own.attached().get(0).vlanId().reason());
        own = NitroNetworkParsers.ownAddresses(NitroNetworkParsers.addresses(NSIP),
                NitroNetworkParsers.vlanBindings(bytes("{\"errorcode\":0}"))).value();
        assertEquals(Unknown.NOT_READ, own.attached().get(0).vlanId().reason());
    }

    @Test void routes() {
        List<Route> routes = NitroNetworkParsers.routes(ROUTES).value();
        assertEquals(List.of(NextHopKind.IP, NextHopKind.DISCARD, NextHopKind.INTERFACE, NextHopKind.UNKNOWN),
                routes.stream().map(Route::nextHopKind).toList());
        assertEquals("0.0.0.0/0", routes.get(0).destination().value());
        assertEquals("192.0.2.254", routes.get(0).nextHop().value());
        assertEquals(Unknown.MISSING, routes.get(2).td().reason());
        assertEquals(Unknown.BAD_VALUE, routes.get(3).destination().reason());
    }

    @Test void layer2ModeAndMacBasedForwardingAreNeverAssumedOff() {
        var on = NitroNetworkParsers.modes(ok("nsmode", "{\"l2\":true,\"mbf\":true}")).value();
        assertTrue(on.layer2().value());
        assertTrue(on.macBasedForwarding().value());

        var absent = NitroNetworkParsers.modes(ok("nsmode", "{\"mode\":[\"L3\"],\"l3\":true}")).value();
        assertEquals(Unknown.MISSING, absent.layer2().reason());
        assertEquals(Unknown.MISSING, absent.macBasedForwarding().reason());

        var unreadable = NitroNetworkParsers.modes(ok("nsmode", "{\"l2\":\"false\",\"mbf\":0}")).value();
        assertEquals(Unknown.WRONG_TYPE, unreadable.layer2().reason());
        assertEquals(Unknown.WRONG_TYPE, unreadable.macBasedForwarding().reason());
    }

    @Test void routeDistanceAndStateAreReadOrUnknown() {
        List<Route> routes = NitroNetworkParsers.routes(ok("route", """
                [{"network":"203.0.113.0","netmask":"255.255.255.0","gateway":"192.0.2.254","distance":1,"state":"UP"},
                 {"network":"203.0.113.0","netmask":"255.255.255.0","gateway":"192.0.2.253","distance":"10","state":"DOWN"},
                 {"network":"198.51.100.0","netmask":"255.255.255.0","gateway":"192.0.2.254"},
                 {"network":"198.51.100.0","netmask":"255.255.255.0","gateway":"192.0.2.254","distance":256,
                  "state":"up"}]""")).value();

        assertEquals(1, routes.get(0).distance().value());
        assertEquals(RouteState.UP, routes.get(0).state().value());
        assertEquals(10, routes.get(1).distance().value());
        assertEquals(RouteState.DOWN, routes.get(1).state().value());
        assertEquals(Unknown.MISSING, routes.get(2).distance().reason());
        assertEquals(Unknown.MISSING, routes.get(2).state().reason());
        assertEquals(Unknown.BAD_VALUE, routes.get(3).distance().reason());
        assertEquals(Unknown.UNKNOWN_WORD, routes.get(3).state().reason());
    }

    @Test void virtualServersKeepUnknownWordsAsUnknown() {
        List<VirtualServer> servers = NitroVirtualServerParsers.loadBalancing(LBVSERVERS).value().rows();
        VirtualServer good = servers.get(0);
        assertEquals("SSL", good.serviceType().value());
        assertEquals(RedirectionMode.IP, good.redirectionMode().value());
        assertTrue(good.enabled().value());
        assertFalse(good.listenPolicy().value());
        assertEquals(Unknown.MISSING, good.backupServer().reason());
        VirtualServer odd = servers.get(1);
        assertEquals(Unknown.UNKNOWN_WORD, odd.serviceType().reason());
        assertEquals(Unknown.UNKNOWN_WORD, odd.redirectionMode().reason());
        assertEquals(Unknown.UNKNOWN_WORD, odd.enabled().reason());
        assertTrue(odd.listenPolicy().value());
        assertTrue(odd.backupServer().value());
        assertTrue(odd.netProfile().value());
        assertEquals(Unknown.MISSING, odd.td().reason());
        assertFalse(servers.get(2).enabled().value());
        assertEquals(Unknown.BAD_VALUE, servers.get(2).port().reason());
        assertFalse(good.toString().contains("TANGO"));
    }

    @Test void contentSwitching() {
        var cs = NitroVirtualServerParsers.contentSwitching(ok("csvserver",
                "[{\"name\":\"CS-TANGO\",\"ipv46\":\"198.51.100.20\",\"port\":80,\"servicetype\":\"HTTP\"}]")).value();
        assertEquals(Unknown.NOT_READ, cs.rows().get(0).enabled().reason());
        var bindings = NitroVirtualServerParsers.contentSwitchingBindings(ok("csvserver_lbvserver_binding",
                "[{\"name\":\"CS-TANGO\",\"lbvserver\":\"VS-TANGO\"}]")).value();
        assertEquals("VS-TANGO", bindings.get(0).defaultTarget().value().identity());
        assertEquals(Unknown.MISSING, bindings.get(0).policyTarget().reason());
    }

    @Test void backends() {
        var group = NitroBackendParsers.serviceGroups(GROUPS).value().rows().get(0);
        assertFalse(group.useSourceIp().value());
        var services = NitroBackendParsers.services(SERVICES).value().rows();
        assertEquals("192.0.2.31", services.get(0).address().value());
        assertEquals(Unknown.MISSING, services.get(0).useSourceIp().reason());
        assertEquals(Unknown.MISSING, services.get(1).address().reason());
        assertEquals(Unknown.CONFLICT, services.get(2).address().reason());
        var servers = NitroBackendParsers.servers(SERVERS).value().rows();
        assertEquals(Unknown.MISSING, servers.get(0).dnsNamed().reason());
        assertTrue(servers.get(3).dnsNamed().value());
        assertEquals(Unknown.DNS_NAMED, servers.get(3).address().reason());
    }

    @Test void theJoinListsDisabledAndDnsNamedMembersAndSaysWhatIsNotKnown() {
        List<Backends> joined = join(LBVSERVERS, GROUP_BINDINGS, SERVICE_BINDINGS, MEMBERS).value();
        List<RealServer> tango = joined.get(0).realServers();
        assertEquals(3, tango.size());
        assertEquals("192.0.2.22", tango.get(1).address().value());
        assertEquals(Unknown.DNS_NAMED, tango.get(2).address().reason());
        assertEquals(Set.of(), joined.get(0).gaps());
        assertEquals(Via.SERVICE, joined.get(1).realServers().get(0).via());
        assertEquals("192.0.2.31", joined.get(1).realServers().get(0).address().value());
        assertTrue(joined.get(2).realServers().isEmpty());
        assertEquals(Set.of(Gap.NO_MEMBERS_SEEN), joined.get(2).gaps());
    }

    @Test void noObjectsReturnedIsNeverNone() {
        byte[] absent = bytes("{\"errorcode\":0,\"message\":\"Done\"}");
        List<Backends> joined = join(LBVSERVERS, GROUP_BINDINGS, absent, absent).value();
        assertEquals(Set.of(Gap.SERVICE_BINDINGS_NOT_READ, Gap.MEMBERS_NOT_READ, Gap.NO_MEMBERS_SEEN),
                joined.get(0).gaps());
        assertEquals(State.NO_OBJECTS_RETURNED, join(absent, GROUP_BINDINGS, absent, MEMBERS).state());
    }

    private static final List<Function<byte[], NitroRead<?>>> PARSERS = List.of(
            NitroNetworkParsers::modes, NitroNetworkParsers::addresses, NitroNetworkParsers::vlanBindings,
            NitroNetworkParsers::routes, NitroVirtualServerParsers::loadBalancing,
            NitroVirtualServerParsers::serviceGroupBindings, NitroVirtualServerParsers::serviceBindings,
            NitroBackendParsers::serviceGroups, NitroBackendParsers::members, NitroBackendParsers::services,
            NitroBackendParsers::servers, NitroVirtualServerParsers::contentSwitching,
            NitroVirtualServerParsers::contentSwitchingBindings);

    private static void everyParser(byte[] body, State state) {
        for (Function<byte[], NitroRead<?>> parser : PARSERS) {
            NitroRead<?> read = parser.apply(body);
            assertEquals(state, read.state());
            assertNull(read.value());
        }
    }

    @Test void refusedAnswersYieldNothing() {
        everyParser(bytes("{\"errorcode\":0,\"message\":\"Done\"}"), State.NO_OBJECTS_RETURNED);
        everyParser(bytes("{\"errorcode\":258,\"message\":\"No such resource\"}"), State.ERROR_CODE);
        everyParser(bytes("{\"message\":\"Done\"}"), State.MALFORMED);
        everyParser(bytes("{\"errorcode\":\"0\"}"), State.MALFORMED);
        everyParser(bytes(""), State.NOT_JSON);
        everyParser(bytes("{\"errorcode\":0"), State.NOT_JSON);
        everyParser(bytes("{\"errorcode\":0} trailing"), State.NOT_JSON);
        everyParser(bytes("{\"errorcode\":0,\"errorcode\":0}"), State.NOT_JSON);
        everyParser(bytes("[1]"), State.NOT_JSON);
        everyParser(bytes("{\"errorcode\":0,\"x\":" + "[".repeat(40) + "]".repeat(40) + "}"), State.OVER_LIMIT);
        everyParser(new byte[NitroAnswer.MAX_BYTES + 1], State.OVER_LIMIT);
        everyParser(bytes("{\"errorcode\":0,\"x\":{\"pass" + "word\":\"v\"}}"), State.SECRET_SHAPED);
    }

    @Test void theOneExemptNameTooManyObjectsAndDuplicateNames() {
        assertTrue(NitroVirtualServerParsers.loadBalancing(
                ok("lbvserver", "[{\"name\":\"VS-TANGO\",\"bypassaaaa\":\"NO\"}]")).read());
        String many = "[" + "{},".repeat(NitroAnswer.MAX_OBJECTS) + "{}]";
        assertEquals(State.OVER_LIMIT, NitroNetworkParsers.routes(ok("route", many)).state());
        assertEquals(State.MALFORMED, NitroBackendParsers.servers(
                ok("server", "[{\"name\":\"SRV-1\"},{\"name\":\"SRV-1\"}]")).state());
        assertEquals(1, NitroBackendParsers.servers(ok("server", "[{\"name\":\" \"}]")).value().unnamed());
    }
}
