package com.securityexpert.nexus.ui2.worker.inventory.f5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.Kind;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.Protocol;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.Setting;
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

    private static <T> NitroValue<Optional<T>> written(T value) {
        return NitroValue.of(Optional.of(value));
    }

    private static <T> NitroValue<Optional<T>> any() {
        return NitroValue.of(Optional.empty());
    }

    @Test
    void everyPropertyOfAVirtualServerIsRead() {
        VirtualServer server = one("creation-time 2026-01-01:00:00:00", "destination 192.0.2.10:https",
                "ip-protocol tcp", "mask 255.255.255.255", "pool tango-pool", "profiles {", "    tcp { }", "}",
                "policies {", "    tango-policy { }", "}", "rules {", "    tango-rule", "}", "source 0.0.0.0/0",
                "source-address-translation {", "    type automap", "}", "translate-address enabled",
                "translate-port disabled", "vlans {", "    tango-vlan", "}", "vlans-enabled", "vs-index 2");
        assertEquals(new VirtualServer(new NitroName("tango-vs"), Kind.UNKNOWN, NitroValue.of(true),
                written("192.0.2.10"), written(443), written("255.255.255.255"),
                NitroValue.of(Protocol.TCP), written("0.0.0.0/0"), NitroValue.of(0), NitroValue.of(VlanMode.ENABLED),
                NitroValue.of(List.of(new NitroName("tango-vlan"))), pool("tango-pool"), NitroValue.of(true),
                NitroValue.of(true), NitroValue.of(true), NitroValue.of(false), NitroValue.of(SourceTranslation.AUTOMAP),
                unknown(Unknown.NOT_LISTED), false, Set.of()), server);
    }

    @Test
    void onlyTheStatedDefaultsStandForAnAbsentProperty() {
        VirtualServer bare = one("description synthetic");
        assertEquals(NitroValue.of(true), bare.enabled());
        assertEquals(NitroValue.of(VlanMode.DISABLED), bare.vlanMode());
        assertEquals(pool(null), bare.pool());
        assertEquals(NitroValue.of(false), bare.rules());

        assertEquals(Kind.UNKNOWN, bare.kind());
        for (NitroValue<?> value : List.of(bare.address(), bare.port(), bare.mask(), bare.protocol(), bare.vlans(),
                bare.translateAddress(), bare.translatePort())) {
            assertEquals(unknown(Unknown.MISSING), value);
        }
        assertEquals(EnumSet.allOf(Setting.class), bare.absent());
    }

    @Test
    void noSourceIsEverySender() {
        assertEquals(any(), one("description synthetic").source());
        assertEquals(any(), one("source any").source());
        assertEquals(written("0.0.0.0/0"), one("source 0.0.0.0/0").source());
        assertEquals(unknown(Unknown.BAD_VALUE), one("source tango-list").source(), "written, not read: not any");
        assertEquals(unknown(Unknown.MISSING), one("source").source());
    }

    @Test
    void noSourceAddressTranslationIsNone() {
        VirtualServer bare = one("description synthetic");
        assertEquals(NitroValue.of(SourceTranslation.NONE), bare.sourceTranslation());
        assertEquals(unknown(Unknown.NOT_LISTED), bare.snatPool());
        assertEquals(true, bare.absent().contains(Setting.SOURCE_ADDRESS_TRANSLATION));
        // The older forms are another way to say a translation: with one of them it is not "none".
        for (String old : List.of("snat automap", "snatpool tango-snat")) {
            VirtualServer server = one(old);
            assertEquals(unknown(Unknown.UNKNOWN_WORD), server.sourceTranslation(), old);
            assertEquals(true, server.unmodelled(), old);
        }
    }

    @Test
    void noPoliciesIsNoPolicyAttached() {
        VirtualServer bare = one("description synthetic");
        assertEquals(NitroValue.of(false), bare.policies());
        assertEquals(true, bare.absent().contains(Setting.POLICIES));
        assertEquals(NitroValue.of(true), one("policies {", "    tango-policy { }", "}").policies());
        assertEquals(unknown(Unknown.WRONG_TYPE), one("policies tango-policy").policies());
    }

    @Test
    void theWordAnyIsAValueAndNotUnknown() {
        VirtualServer server = one("destination any:any", "mask any", "ip-protocol any", "source any");
        assertEquals(any(), server.address());
        assertEquals(any(), server.port());
        assertEquals(any(), server.mask());
        assertEquals(NitroValue.of(Protocol.ANY), server.protocol());
        assertEquals(any(), server.source());
        assertEquals(written(80), one("destination any:http").port());
        assertEquals(written("2001:db8::10"), one("destination 2001:db8::10.any").address());
        assertEquals(any(), one("destination 2001:db8::10.any").port());

        VirtualServer other = one("destination 192.0.2.10:tango-service", "mask tango", "ip-protocol gre");
        assertEquals(unknown(Unknown.UNKNOWN_WORD), other.port());
        assertEquals(unknown(Unknown.BAD_VALUE), other.mask());
        assertEquals(unknown(Unknown.UNKNOWN_WORD), other.protocol());
    }

    @Test
    void aPropertyOutsideTheClosedListIsAnUnmodelledSetting() {
        for (String harmless : List.of("description synthetic", "creation-time 2026-01-01:00:00:00", "vs-index 2",
                "serverssl-use-sni enabled", "source-port preserve", "connection-limit 10", "mirror enabled")) {
            assertFalse(one("ip-forward", harmless).unmodelled(), harmless);
        }
        for (String property : List.of("fw-enforced-policy tango-policy", "security-nat-policy {",
                "last-hop-pool tango-pool", "transparent-nexthop tango-vlan", "nat64 enabled", "auto-lasthop disabled",
                "tango-new-setting")) {
            String[] lines = property.endsWith("{") ? new String[] {property, "}"} : new String[] {property};
            assertEquals(true, one(lines).unmodelled(), property);
        }
    }

    @Test
    void aKindIsAsFarAsTheAnswerNamesIt() {
        assertEquals(Kind.FORWARDING, one("ip-forward").kind());
        for (String type : List.of("l2-forward", "reject", "internal", "dhcp-relay")) {
            VirtualServer server = one(type);
            assertEquals(Kind.OTHER, server.kind(), type);
            assertFalse(server.unmodelled(), type);
        }
        assertEquals(Kind.UNKNOWN, one("ip-forward", "reject").kind());
        assertEquals(Kind.UNKNOWN, one("reject synthetic").kind());
        assertEquals(Kind.UNKNOWN, one("pool tango-pool").kind(), "an ordinary server is not named");
    }

    @Test
    void anAnswerOfTheMeasuredShapeReadsAsAForwardingServerWithoutAnUnmodelledSetting() {
        // The property names the measurement unit printed (F5 contract section 1), synthetic values.
        VirtualServer server = one("creation-time 2026-01-01:00:00:00", "destination 0.0.0.0:any", "ip-forward",
                "last-modified-time 2026-01-01:00:00:00", "mask any", "profiles {", "    fastL4 { }", "}",
                "serverssl-use-sni disabled", "source 0.0.0.0/0", "translate-address disabled",
                "translate-port disabled", "vlans {", "    tango-vlan", "}", "vlans-enabled", "vs-index 2");
        assertEquals(Kind.FORWARDING, server.kind());
        assertFalse(server.unmodelled());
        assertEquals(NitroValue.of(SourceTranslation.NONE), server.sourceTranslation());
        assertEquals(NitroValue.of(false), server.policies());
        assertEquals(unknown(Unknown.MISSING), server.protocol(), "no default is applied to it");
        assertEquals(Set.of(Setting.IP_PROTOCOL, Setting.SOURCE_ADDRESS_TRANSLATION, Setting.POLICIES), server.absent());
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
        // A block that is listed and names no type is not an absent one.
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
        assertEquals(written("2001:db8::10"), six.address());
        assertEquals(written(443), six.port());
        assertEquals(written("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), six.mask());
        assertEquals(written("::/0"), six.source());
        assertEquals(written(8080), one("destination 192.0.2.10:8080").port());
        assertEquals(written(0), one("destination 192.0.2.10:0").port());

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
        for (String word : List.of("tango-service", "ANY", "HTTPS", "http-alt")) {
            VirtualServer server = one("destination 192.0.2.10:" + word, "ip-protocol ANY");
            assertEquals(written("192.0.2.10"), server.address());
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
        assertEquals(written("0.0.0.0"), server.address());
        assertEquals(any(), server.port());
        assertEquals(any(), server.mask());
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
            assertEquals(written(80), server.port());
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
