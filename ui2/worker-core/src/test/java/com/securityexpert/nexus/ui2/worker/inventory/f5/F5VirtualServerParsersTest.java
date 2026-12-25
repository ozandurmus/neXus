package com.securityexpert.nexus.ui2.worker.inventory.f5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.Kind;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.Protocol;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.SourceTranslation;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.VirtualServer;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.VlanMode;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** Synthetic answers only. */
class F5VirtualServerParsersTest {

    private static final F5Scope SCOPE = new F5Scope(NitroValue.of(0), true);

    private static F5Read<List<VirtualServer>> read(String answer) {
        return F5VirtualServerParsers.virtualServers(answer, SCOPE);
    }

    private static VirtualServer one(String... lines) {
        return read("ltm virtual tango-vs {\n    " + String.join("\n    ", lines) + "\n}\n").value().get(0);
    }

    private static <T> NitroValue<T> unknown(Unknown reason) {
        return NitroValue.unknown(reason);
    }

    private static NitroValue<Optional<NitroName>> pool(String name) {
        return NitroValue.of(Optional.ofNullable(name).map(NitroName::new));
    }

    @Test
    void everyPropertyOfAVirtualServerIsRead() {
        VirtualServer server = one("creation-time 2026-01-01:00:00:00", "destination 192.0.2.10:https",
                "ip-protocol tcp", "mask 255.255.255.255", "pool tango-pool", "profiles {", "    tcp { }", "}",
                "policies {", "    tango-policy { }", "}", "rules {", "    tango-rule", "}", "source 0.0.0.0/0",
                "source-address-translation {", "    type automap", "}", "translate-address enabled",
                "translate-port disabled", "vlans {", "    tango-vlan", "}", "vlans-enabled", "vs-index 2");
        assertEquals(new VirtualServer(new NitroName("tango-vs"), Kind.UNKNOWN, NitroValue.of(true),
                NitroValue.of("192.0.2.10"), NitroValue.of(443), NitroValue.of("255.255.255.255"),
                NitroValue.of(Protocol.TCP), NitroValue.of("0.0.0.0/0"), NitroValue.of(0), NitroValue.of(VlanMode.ENABLED),
                NitroValue.of(List.of(new NitroName("tango-vlan"))), pool("tango-pool"), NitroValue.of(true),
                NitroValue.of(true), NitroValue.of(true), NitroValue.of(false), NitroValue.of(SourceTranslation.AUTOMAP),
                unknown(Unknown.NOT_LISTED)), server);
    }

    @Test
    void onlyTheFourDocumentedDefaultsStandForAnAbsentProperty() {
        VirtualServer bare = one("description synthetic");
        assertEquals(NitroValue.of(true), bare.enabled());
        assertEquals(NitroValue.of(VlanMode.DISABLED), bare.vlanMode());
        assertEquals(pool(null), bare.pool());
        assertEquals(NitroValue.of(false), bare.rules());

        assertEquals(Kind.UNKNOWN, bare.kind());
        for (NitroValue<?> value : List.of(bare.address(), bare.port(), bare.mask(), bare.protocol(), bare.source(),
                bare.vlans(), bare.policies(), bare.translateAddress(), bare.translatePort(), bare.sourceTranslation(),
                bare.snatPool())) {
            assertEquals(unknown(Unknown.MISSING), value);
        }
    }

    @Test
    void aWrittenValueReplacesTheDefault() {
        VirtualServer server = one("disabled", "vlans-disabled", "pool none", "rules none", "policies none");
        assertEquals(NitroValue.of(false), server.enabled());
        assertEquals(NitroValue.of(VlanMode.DISABLED), server.vlanMode());
        assertEquals(pool(null), server.pool());
        assertEquals(NitroValue.of(false), server.rules());
        assertEquals(NitroValue.of(false), server.policies());

        VirtualServer odd = one("enabled", "disabled", "vlans-enabled", "vlans-disabled", "rules tango-rule");
        assertEquals(unknown(Unknown.CONFLICT), odd.enabled());
        assertEquals(unknown(Unknown.CONFLICT), odd.vlanMode());
        assertEquals(unknown(Unknown.WRONG_TYPE), odd.rules());
    }

    @Test
    void eachSourceTranslationForm() {
        assertTranslation("type automap", NitroValue.of(SourceTranslation.AUTOMAP), unknown(Unknown.NOT_LISTED));
        assertTranslation("pool tango-snat\n    type snat", NitroValue.of(SourceTranslation.SNAT),
                NitroValue.of(new NitroName("tango-snat")));
        assertTranslation("type snat", NitroValue.of(SourceTranslation.SNAT), unknown(Unknown.MISSING));
        assertTranslation("type none", NitroValue.of(SourceTranslation.NONE), unknown(Unknown.NOT_LISTED));
        assertTranslation("pool tango-lsn\n    type lsn", unknown(Unknown.UNKNOWN_WORD), unknown(Unknown.UNKNOWN_WORD));
        assertTranslation("", unknown(Unknown.MISSING), unknown(Unknown.MISSING));
        assertEquals(unknown(Unknown.WRONG_TYPE), one("source-address-translation automap").sourceTranslation());
    }

    private static void assertTranslation(String block, NitroValue<SourceTranslation> mode, NitroValue<NitroName> snat) {
        VirtualServer server = one("source-address-translation {", block, "}");
        assertEquals(mode, server.sourceTranslation());
        assertEquals(snat, server.snatPool());
    }

    @Test
    void destinationsOfBothFamilies() {
        VirtualServer six = one("destination 2001:db8::10.https", "mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "source ::/0");
        assertEquals("2001:db8::10", six.address().value());
        assertEquals(443, six.port().value());
        assertEquals("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", six.mask().value());
        assertEquals("::/0", six.source().value());
        assertEquals(8080, one("destination 192.0.2.10:8080").port().value());
        assertEquals(0, one("destination 192.0.2.10:0").port().value());

        for (String destination : List.of("192.0.2.10", "2001:db8::10", "tango-address:80", "/Common/192.0.2.10:80",
                "::ffff:192.0.2.10")) {
            VirtualServer server = one("destination " + destination);
            assertFalse(server.address().known(), destination);
            assertFalse(server.port().known(), destination);
        }
        assertEquals(unknown(Unknown.BAD_VALUE), one("destination 192.0.2.10:65536").port());
        VirtualServer mixed = one("destination 192.0.2.10:80", "mask ffff::", "source 198.51.100.0");
        assertEquals(unknown(Unknown.CONFLICT), mixed.mask());
        assertEquals(unknown(Unknown.BAD_VALUE), mixed.source());
    }

    @Test
    void anUnknownPortOrProtocolWordStaysUnknown() {
        for (String word : List.of("tango-service", "any", "HTTPS", "http-alt")) {
            VirtualServer server = one("destination 192.0.2.10:" + word, "ip-protocol any");
            assertEquals("192.0.2.10", server.address().value());
            assertEquals(unknown(Unknown.UNKNOWN_WORD), server.port(), word);
            assertEquals(unknown(Unknown.UNKNOWN_WORD), server.protocol());
        }
    }

    @Test
    void aForwardingServer() {
        VirtualServer server = one("destination 0.0.0.0:any", "ip-forward", "mask any", "source 0.0.0.0/0",
                "translate-address disabled", "translate-port disabled", "vlans {", "    tango-vlan", "}",
                "vlans-enabled");
        assertEquals(Kind.FORWARDING, server.kind());
        assertEquals("0.0.0.0", server.address().value());
        assertEquals(unknown(Unknown.UNKNOWN_WORD), server.port());
        assertEquals(unknown(Unknown.BAD_VALUE), server.mask());
        assertEquals(pool(null), server.pool());
        assertEquals(NitroValue.of(false), server.translateAddress());
    }

    @Test
    void aRouteDomainSuffixMakesTheValueAndTheDomainUnknown() {
        VirtualServer destination = one("destination 192.0.2.10%1:80", "source 0.0.0.0/0");
        assertFalse(destination.address().known());
        assertFalse(destination.port().known());
        assertFalse(destination.routeDomain().known());
        VirtualServer source = one("destination 192.0.2.10:80", "source 0.0.0.0%1/0");
        assertFalse(source.source().known());
        assertFalse(source.routeDomain().known());
    }

    @Test
    void aSecretShapedPropertyDiscardsTheWholeAnswer() {
        String property = "se" + "cret";
        F5Read<List<VirtualServer>> read = read("ltm virtual tango-vs {\n    destination 192.0.2.10:80\n}\n"
                + "ltm virtual romeo-vs {\n    " + property + " synthetic\n}\n");
        assertEquals(State.SECRET_SHAPED, read.state());
        assertNull(read.value());
    }

    @Test
    void twoPartitionsAreBothReadAndTheirRouteDomainIsNotProven() {
        F5Scope two = F5Scope.of(F5SystemParsers.partitions("auth partition Common { }\nauth partition ROMEO { }\n"),
                F5SystemParsers.routeDomains("net route-domain 0 {\n    id 0\n}\n"));
        List<VirtualServer> servers = F5VirtualServerParsers.virtualServers("""
                ltm virtual tango-vs {
                    destination 192.0.2.10:80
                }
                ltm virtual romeo-folder/tango-vs {
                    destination 198.51.100.10:80
                }
                """, two).value();
        assertEquals(List.of(new NitroName("tango-vs"), new NitroName("romeo-folder/tango-vs")),
                servers.stream().map(VirtualServer::name).toList());
        for (VirtualServer server : servers) {
            assertEquals(unknown(Unknown.AMBIGUOUS), server.routeDomain());
            assertEquals(80, server.port().value());
        }
    }

    @Test
    void anAnswerThatIsNotAVirtualServerListIsNotRead() {
        assertEquals(State.NO_OBJECTS_RETURNED, read("\n").state());
        assertEquals(State.REFUSED, read("Syntax Error: synthetic\n").state());
        assertEquals(State.NOT_COMPLETE, read("ltm virtual tango-vs {\n").state());
        assertEquals(State.MALFORMED, read("ltm pool tango-pool {\n}\n").state());
        assertEquals(State.MALFORMED, read("ltm virtual tango-vs {\n}\nltm virtual tango-vs {\n}\n").state());
    }
}
