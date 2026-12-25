package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Key;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.Route;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers.SelfAddress;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5SystemParsers.RouteDomain;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.SourceTranslation;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers.VirtualServer;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * The parsed tmsh answers of one run as V451 rows (F5_REGULAR_READ_CONTRACT_2026_12_25.md section 6). A name enters a row only
 * through the {@link TopologyNameSealer}. An unknown value is null or {@code unknown}, never a default. A value the database
 * address types would refuse (host bits in a network, a malformed IPv6 text) is null: not proven, and nothing else of the
 * run is lost to it.
 */
final class F5TopologyRows {

    private final TopologyNameSealer sealer;

    F5TopologyRows(TopologyNameSealer sealer) {
        this.sealer = sealer;
    }

    /** S1. */
    List<TopologyRow> version(String majorMinor) {
        return List.of(new TopologyRow.SoftwareVersion(majorMinor));
    }

    /** S3. A parent is the id of the domain of that name in the same answer. */
    List<TopologyRow> routeDomains(List<RouteDomain> domains) {
        Map<NitroName, Integer> ids = new HashMap<>();
        domains.forEach(domain -> ids.put(domain.name(), valueOf(domain.id())));
        List<TopologyRow> rows = new ArrayList<>();
        for (RouteDomain domain : domains) {
            rows.add(new TopologyRow.RouteDomain(valueOf(domain.id()),
                    domain.parent().known() ? ids.get(domain.parent().value()) : null, yesNo(domain.strict()),
                    keys(Namespace.VLAN, domain.vlans())));
        }
        return rows;
    }

    /** S4. An address is stored only with its proven prefix length. */
    List<TopologyRow> selfAddresses(List<SelfAddress> addresses) {
        List<TopologyRow> rows = new ArrayList<>();
        for (SelfAddress self : addresses) {
            String host = host(valueOf(self.address()));
            String address = host != null && self.prefixLength().known() ? host + "/" + self.prefixLength().value() : null;
            rows.add(new TopologyRow.SelfAddress(address, valueOf(self.routeDomain()), yesNo(self.floating()),
                    key(Namespace.VLAN, self.vlan()), key(Namespace.TRAFFIC_GROUP, self.trafficGroup())));
        }
        return rows;
    }

    /** S5: configured routes. */
    List<TopologyRow> configuredRoutes(List<Route> routes) {
        return routes.stream().<TopologyRow>map(route -> new TopologyRow.Route(null, valueOf(route.routeDomain()),
                network(valueOf(route.destination())), route.nextHopKind().name(), host(valueOf(route.nextHop())), null))
                .toList();
    }

    /** S6: the device's own table, kept beside S5. */
    List<TopologyRow> deviceRoutes(List<Route> routes) {
        return routes.stream().<TopologyRow>map(route -> new TopologyRow.DeviceTableRoute(valueOf(route.routeDomain()),
                network(valueOf(route.destination())), route.nextHopKind().name(), host(valueOf(route.nextHop()))))
                .toList();
    }

    /** S7: one row per virtual server and, where it names a pool, its binding. */
    List<TopologyRow> virtualServers(List<VirtualServer> servers) {
        List<TopologyRow> rows = new ArrayList<>();
        for (VirtualServer server : servers) {
            Sealed sealed = sealer.seal(Namespace.VIRTUAL_SERVER, server.name().identity());
            Optional<NitroName> pool = server.pool().known() ? server.pool().value() : Optional.empty();
            String poolPresent = !server.pool().known() ? "unknown" : pool.isPresent() ? "yes" : "no";
            SourceTranslation translation = valueOf(server.sourceTranslation());
            rows.add(new TopologyRow.F5VirtualServer(sealed, server.kind().name(), valueOf(server.routeDomain()),
                    host(valueOf(server.address())), host(valueOf(server.mask())), valueOf(server.port()),
                    server.protocol().known() ? server.protocol().value().name() : null,
                    network(valueOf(server.source())), yesNo(server.enabled()), yesNo(server.translateAddress()),
                    yesNo(server.translatePort()),
                    server.vlanMode().known() ? server.vlanMode().value().name().toLowerCase(Locale.ROOT) : "UNKNOWN",
                    keys(Namespace.VLAN, server.vlans()), poolPresent,
                    translation == null ? "UNKNOWN" : translation.name().toLowerCase(Locale.ROOT),
                    key(Namespace.SNAT_POOL, server.snatPool()), yesNo(server.rules()), yesNo(server.policies())));
            pool.ifPresent(name -> rows.add(new TopologyRow.Binding(sealed.key(), "SERVICE_GROUP",
                    sealer.seal(Namespace.SERVICE_GROUP, name.identity()).key())));
        }
        return rows;
    }

    private Key key(Namespace namespace, NitroValue<NitroName> name) {
        return name.known() ? sealer.seal(namespace, name.value().identity()).key() : null;
    }

    /** Null: unknown; empty: none listed. */
    private List<Key> keys(Namespace namespace, NitroValue<List<NitroName>> names) {
        return !names.known() ? null
                : names.value().stream().map(name -> sealer.seal(namespace, name.identity()).key()).toList();
    }

    private static <T> T valueOf(NitroValue<T> value) {
        return value.known() ? value.value() : null;
    }

    private static String yesNo(NitroValue<Boolean> value) {
        return !value.known() ? "unknown" : value.value() ? "yes" : "no";
    }

    /** An address the database accepts, as written; else null. */
    private static String host(String written) {
        return bytes(written) == null ? null : written;
    }

    /** {@code network/length} without host bits, as written; else null. */
    private static String network(String written) {
        if (written == null) return null;
        int slash = written.indexOf('/');
        if (slash < 0) return null;
        byte[] address = bytes(written.substring(0, slash));
        if (address == null) return null;
        int length = Integer.parseInt(written.substring(slash + 1));
        for (int bit = length; bit < address.length * 8; bit++) {
            if ((address[bit / 8] & 0x80 >> bit % 8) != 0) return null;
        }
        return written;
    }

    /** Literals only: a text without a colon that is not IPv4 never reaches a name lookup. */
    private static byte[] bytes(String written) {
        if (written == null || !NxosAddresses.ipv4(written) && !NxosAddresses.ipv6(written)) return null;
        try {
            byte[] address = InetAddress.getByName(written).getAddress();
            // An IPv4-mapped text comes back as four bytes: keep the sixteen the written form has.
            if (written.indexOf(':') >= 0 && address.length == 4) {
                byte[] mapped = new byte[16];
                mapped[10] = mapped[11] = (byte) 0xff;
                System.arraycopy(address, 0, mapped, 12, 4);
                return mapped;
            }
            return address;
        } catch (UnknownHostException malformed) {
            return null;
        }
    }
}
