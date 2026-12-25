package com.securityexpert.nexus.ui2.worker.inventory.f5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.Grade;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.NextHopKind;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.Route;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.SelfAddress;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5SystemParsers.RouteDomain;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** Synthetic answers only. */
class F5ParsersTest {

    private static final String VERSION = """

            Sys::Version
            Main Package
              Product     BIG-IP
              Version     21.1.0
              Build       0.0.5
            """;
    private static final String ONE_PARTITION = """
            auth partition Common {
                description "synthetic { with a brace
                and } a \\" second line"
            }
            """;
    private static final String ONE_DOMAIN = """
            net route-domain 0 {
                id 0
                partition Common
                strict enabled
                vlans {
                    tango-vlan
                    "romeo vlan"
                }
            }
            """;
    private static final F5Scope SCOPE = scope(ONE_PARTITION, ONE_DOMAIN);

    private static F5Scope scope(String partitions, String domains) {
        return F5Scope.of(F5SystemParsers.partitions(partitions), F5SystemParsers.routeDomains(domains));
    }

    private static List<SelfAddress> selfs(String text, F5Scope scope) {
        return F5NetworkParsers.selfAddresses(text, scope).value();
    }

    private static List<Route> routes(String text) {
        return F5NetworkParsers.configuredRoutes(text, SCOPE).value();
    }

    private static <T> NitroValue<T> unknown(Unknown reason) {
        return NitroValue.unknown(reason);
    }

    private static List<Function<String, F5Read<?>>> blockParsers() {
        return List.of(F5SystemParsers::partitions, F5SystemParsers::routeDomains,
                text -> F5NetworkParsers.selfAddresses(text, SCOPE),
                text -> F5NetworkParsers.configuredRoutes(text, SCOPE),
                text -> F5NetworkParsers.deviceRoutes(text, SCOPE));
    }

    private static void allAre(State state, String text) {
        for (Function<String, F5Read<?>> parser : blockParsers()) {
            F5Read<?> read = parser.apply(text);
            assertEquals(state, read.state());
            assertNull(read.value());
        }
    }

    @Test
    void theVersionIsMajorMinorOnly() {
        assertEquals("21.1", F5SystemParsers.version(VERSION).value());
        assertEquals(State.NO_OBJECTS_RETURNED, F5SystemParsers.version(" \n").state());
        assertEquals(State.REFUSED, F5SystemParsers.version("Syntax Error: \"version\" unknown property\n").state());
        assertEquals(State.MALFORMED, F5SystemParsers.version("Sys::Version\n  Build 0.0.5\n").state());
        assertEquals(State.MALFORMED, F5SystemParsers.version(VERSION + "  Version 17.5.1\n").state());
    }

    @Test
    void aBlankAnswerIsNotAnEmptyClass() {
        allAre(State.NO_OBJECTS_RETURNED, "");
        allAre(State.NO_OBJECTS_RETURNED, "\n  \n");
    }

    @Test
    void unbalancedBracesOrQuotesAreNotComplete() {
        allAre(State.NOT_COMPLETE, "net self TANGO {\n    address 192.0.2.10/24\n");
        allAre(State.NOT_COMPLETE, "net self TANGO {\n}\n}\n");
        allAre(State.NOT_COMPLETE, "net self TANGO {\n    description \"open\n}\n");
    }

    @Test
    void anErrorLineIsRefused() {
        allAre(State.REFUSED, "Syntax Error: unexpected argument \"{\"\n");
        allAre(State.REFUSED, "01020036:3: The requested object was not found.\n");
        allAre(State.REFUSED, "net self TANGO {\n}\nData Input Error: synthetic\n");
    }

    @Test
    void aSecretShapedPropertyNameDiscardsTheWholeAnswer() {
        String property = "pa" + "ss" + "phrase";
        allAre(State.SECRET_SHAPED, "net self TANGO {\n    address 192.0.2.10/24\n    " + property + " synthetic\n}\n");
        allAre(State.SECRET_SHAPED,
                "net self TANGO {\n    nested {\n        inner {\n            " + property + " synthetic\n"
                        + "        }\n    }\n}\n");
    }

    @Test
    void anObjectNameShapedLikeASecretIsNotAProperty() {
        String name = "tango-" + "ke" + "y";
        assertTrue(F5NetworkParsers.selfAddresses(
                "net self " + name + " {\n    allow-service {\n        " + name + " { }\n        " + name
                        + "\n    }\n}\n", SCOPE).read());
    }

    @Test
    void textOutsideAnObjectOrAnotherComponentIsMalformed() {
        assertEquals(State.MALFORMED, F5NetworkParsers.selfAddresses("synthetic text\n", SCOPE).state());
        assertEquals(State.MALFORMED, F5NetworkParsers.selfAddresses("net route TANGO {\n}\n", SCOPE).state());
        assertEquals(State.MALFORMED,
                F5SystemParsers.partitions("auth partition Common {\n}\nauth partition Common {\n}\n").state());
    }

    @Test
    void thePartitionsAreOnlyCounted() {
        assertEquals(1, F5SystemParsers.partitions(ONE_PARTITION).value());
        assertEquals(2, F5SystemParsers.partitions(ONE_PARTITION + "auth partition ROMEO { }\n").value());
    }

    @Test
    void aRouteDomainIsReadWithItsNestedAndQuotedNames() {
        RouteDomain domain = F5SystemParsers.routeDomains(ONE_DOMAIN).value().get(0);
        assertEquals(new NitroName("0"), domain.name());
        assertEquals(0, domain.id().value());
        assertTrue(domain.strict().value());
        assertEquals(List.of(new NitroName("tango-vlan"), new NitroName("romeo vlan")), domain.vlans().value());
        assertEquals(unknown(Unknown.MISSING), domain.parent());

        RouteDomain bare = F5SystemParsers.routeDomains("net route-domain 1 {\n    strict sometimes\n}\n").value().get(0);
        assertEquals(unknown(Unknown.UNKNOWN_WORD), bare.strict());
        assertEquals(unknown(Unknown.MISSING), bare.id());
        assertEquals(unknown(Unknown.MISSING), bare.vlans());
    }

    @Test
    void theScopeNeedsOnePartitionAndOneRouteDomain() {
        assertEquals(0, SCOPE.routeDomain().value());
        assertTrue(SCOPE.negativesTrusted());

        F5Scope domains = scope(ONE_PARTITION, ONE_DOMAIN + "net route-domain 1 {\n    id 1\n}\n");
        assertEquals(unknown(Unknown.AMBIGUOUS), domains.routeDomain());
        assertTrue(domains.negativesTrusted());

        F5Scope partitions = scope(ONE_PARTITION + "auth partition ROMEO { }\n", ONE_DOMAIN);
        assertEquals(unknown(Unknown.AMBIGUOUS), partitions.routeDomain());
        assertFalse(partitions.negativesTrusted());

        F5Scope unread = scope("", ONE_DOMAIN);
        assertEquals(unknown(Unknown.NOT_READ), unread.routeDomain());
        assertFalse(unread.negativesTrusted());
        assertEquals(unknown(Unknown.NOT_READ), scope(ONE_PARTITION, "").routeDomain());
    }

    @Test
    void selfAddressesIncludingIpv6() {
        List<SelfAddress> read = selfs("""
                net self tango-float {
                    address 192.0.2.10/24
                    allow-service {
                        tcp:ssh
                    }
                    floating enabled
                    traffic-group traffic-group-1
                    unit 1
                    vlan "romeo vlan"
                }
                net self tango-v6 {
                    address 2001:db8::10/64
                    allow-service none
                    vlan tango-vlan
                }
                """, SCOPE);
        SelfAddress floating = read.get(0);
        assertEquals("192.0.2.10", floating.address().value());
        assertEquals(24, floating.prefixLength().value());
        assertEquals(0, floating.routeDomain().value());
        assertTrue(floating.floating().value());
        assertEquals(new NitroName("romeo vlan"), floating.vlan().value());
        assertEquals(new NitroName("traffic-group-1"), floating.trafficGroup().value());
        SelfAddress six = read.get(1);
        assertEquals("2001:db8::10", six.address().value());
        assertEquals(64, six.prefixLength().value());
        assertEquals(unknown(Unknown.MISSING), six.floating());
    }

    @Test
    void aRouteDomainSuffixMakesTheAddressUnknown() {
        SelfAddress self = selfs("net self tango {\n    address 192.0.2.10%1/24\n    floating disabled\n}\n", SCOPE).get(0);
        assertFalse(self.address().known());
        assertFalse(self.prefixLength().known());
        assertFalse(self.routeDomain().known());
        assertFalse(self.floating().value());

        for (String body : List.of("network 198.51.100.0/24%1\n    gw 192.0.2.1", "network default%1\n    gw 192.0.2.1",
                "network 198.51.100.0/24\n    gw 192.0.2.1%1")) {
            Route route = routes("net route tango {\n    " + body + "\n}\n").get(0);
            assertFalse(route.destination().known());
            assertFalse(route.routeDomain().known());
            assertFalse(route.nextHop().known());
            assertEquals(NextHopKind.UNKNOWN, route.nextHopKind());
        }
    }

    @Test
    void anUnprovenScopeLeavesTheAddressWithoutADomain() {
        F5Scope two = scope(ONE_PARTITION + "auth partition ROMEO { }\n", ONE_DOMAIN);
        SelfAddress self = selfs("net self tango {\n    address 192.0.2.10/24\n}\n", two).get(0);
        assertEquals("192.0.2.10", self.address().value());
        assertFalse(self.routeDomain().known());
    }

    @Test
    void configuredRoutesWithDefaultAndIpv6() {
        List<Route> read = routes("""
                net route tango-default {
                    gw 192.0.2.254
                    network default
                }
                net route tango-v6 {
                    gw 2001:db8::1
                    network 2001:db8:1::/48
                }
                net route tango-other {
                    network 203.0.113.0/24
                }
                net route tango-word {
                    gw 192.0.2.254
                    network synthetic-word
                }
                net route tango-mixed {
                    gw 2001:db8::1
                    network default
                }
                net route tango-unspecified {
                    gw 0.0.0.0
                    network 198.51.100.0/33
                }
                """);
        assertEquals(new Route(NitroValue.of("0.0.0.0/0"), NitroValue.of(0), NextHopKind.IP, NitroValue.of("192.0.2.254"),
                Grade.CONFIGURED), read.get(0));
        assertEquals("2001:db8:1::/48", read.get(1).destination().value());
        assertEquals("2001:db8::1", read.get(1).nextHop().value());
        assertEquals(NextHopKind.UNKNOWN, read.get(2).nextHopKind());
        assertEquals(unknown(Unknown.MISSING), read.get(2).nextHop());
        assertEquals(unknown(Unknown.BAD_VALUE), read.get(3).destination());
        assertEquals(unknown(Unknown.CONFLICT), read.get(4).destination());
        assertEquals(unknown(Unknown.BAD_VALUE), read.get(5).destination());
        assertEquals(NextHopKind.UNKNOWN, read.get(5).nextHopKind());
    }

    @Test
    void theDeviceTableKeepsItsOwnGradeAndIgnoresTheTypeWord() {
        List<Route> read = F5NetworkParsers.deviceRoutes("""
                net route 198.51.100.0/24 {
                    gw 192.0.2.1
                    id 198.51.100.0/24
                    mtu 0
                    network 198.51.100.0/24
                    type synthetic
                }
                net route 198.51.100.0/24 {
                    gw 192.0.2.2
                    network 198.51.100.0/24
                }
                """, SCOPE).value();
        assertEquals(2, read.size());
        assertEquals(Grade.DEVICE_TABLE, read.get(0).grade());
        assertEquals(NextHopKind.IP, read.get(0).nextHopKind());
        assertEquals("192.0.2.2", read.get(1).nextHop().value());
    }
}
