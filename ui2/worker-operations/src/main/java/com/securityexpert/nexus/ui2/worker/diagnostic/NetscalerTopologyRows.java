package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Key;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.Named;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Member;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Server;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Service;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.ServiceGroup;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.Modes;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.OwnAddress;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.OwnAddresses;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.Role;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.Route;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers.VlanBinding;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroRead;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.Binding;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.ContentBinding;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.Kind;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.VirtualServer;

/**
 * The parsed NITRO answers of one run as V439 rows (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md sections 5 and 6). A name
 * enters a row only through the {@link TopologyNameSealer}: a keyed hash for joins and, where the contract names a kind, a
 * pseudonym label. An absent value is null or {@code unknown}, never a default.
 *
 * <p>Where a row cannot be written without a value the answer does not give (a route's prefix, the two ends of a binding, an
 * object's name), the whole class is {@link Unreadable}: a class is never stored in part.</p>
 */
final class NetscalerTopologyRows {

    /** A required value of an object is unknown. Carries no answer text. */
    static final class Unreadable extends RuntimeException {
        Unreadable() { super("NETSCALER_OBJECT_UNREADABLE", null, false, false); }
    }

    private final TopologyNameSealer sealer;

    NetscalerTopologyRows(TopologyNameSealer sealer) {
        this.sealer = sealer;
    }

    /** N15. */
    List<TopologyRow> modes(Modes modes) {
        return List.of(new TopologyRow.LbSetting(yesNo(modes.useSourceIp()), yesNo(modes.useSubnetIp()),
                yesNo(modes.layer3()), null, yesNo(modes.layer2()), yesNo(modes.macBasedForwarding())));
    }

    /** N5: the addresses that attach (enabled SNIP and VIP) and whether a cluster address exists. */
    List<TopologyRow> ownAddresses(OwnAddresses own) {
        Set<TopologyRow> rows = new LinkedHashSet<>();
        for (OwnAddress address : own.attached()) {
            String value = address.prefixLength().known() ? address.address() + "/" + address.prefixLength().value()
                    : address.address();
            rows.add(new TopologyRow.Address(address.role() == Role.SNIP ? "LB_SNIP" : "LB_VIP", null, value,
                    valueOf(address.td()), valueOf(address.vlanId())));
        }
        rows.add(new TopologyRow.LbSetting(null, null, null, yesNo(own.clusterAddress())));
        return List.copyOf(rows);
    }

    /**
     * N6: only the bindings of an attached own address. A binding of any other address may be a management address, which is
     * not stored.
     */
    List<TopologyRow> vlanBindings(List<VlanBinding> bindings, OwnAddresses own) {
        Set<String> attached = own.attached().stream().filter(a -> a.prefixLength().known())
                .map(a -> a.address() + "/" + a.prefixLength().value()).collect(Collectors.toSet());
        Set<TopologyRow> rows = new LinkedHashSet<>();
        for (VlanBinding binding : bindings) {
            if (!binding.address().known() || !binding.prefixLength().known()) continue;
            String value = binding.address().value() + "/" + binding.prefixLength().value();
            if (!attached.contains(value)) continue;
            rows.add(new TopologyRow.Address("LB_VLAN_BINDING", null, value, valueOf(binding.td()), valueOf(binding.vlanId())));
        }
        return List.copyOf(rows);
    }

    /** N7: configuration-derived routes. */
    List<TopologyRow> routes(List<Route> routes) {
        List<TopologyRow> rows = new ArrayList<>();
        for (Route route : routes) {
            Integer vlan = valueOf(route.vlanId());
            rows.add(new TopologyRow.Route(null, valueOf(route.td()), network(required(route.destination())),
                    route.nextHopKind().name(), valueOf(route.nextHop()), vlan == null || vlan == 0 ? null : vlan,
                    valueOf(route.distance()), word(route.state())));
        }
        return rows;
    }

    /**
     * N9 and N13a. {@code contentBindings}: N13b of the same run, which alone says whether a load balancing server is
     * reached through content switching.
     */
    List<TopologyRow> virtualServers(Named<VirtualServer> servers, NitroRead<List<ContentBinding>> contentBindings) {
        complete(servers);
        Set<NitroName> targeted = new LinkedHashSet<>();
        // "no" only when every binding was read and none leaves its target to a policy.
        boolean allTargetsSeen = contentBindings.read();
        if (contentBindings.read()) {
            for (ContentBinding binding : contentBindings.value()) {
                if (binding.defaultTarget().known()) targeted.add(binding.defaultTarget().value());
                else allTargetsSeen = false;
                if (binding.policyTarget().known() && binding.policyTarget().value()) allTargetsSeen = false;
            }
        }
        List<TopologyRow> rows = new ArrayList<>();
        for (VirtualServer server : servers.rows()) {
            String contentSwitching = server.kind() == Kind.CS || targeted.contains(server.name()) ? "yes"
                    : allTargetsSeen ? "no" : "unknown";
            rows.add(new TopologyRow.VirtualServer(seal(Namespace.VIRTUAL_SERVER, server.name()), server.kind().name(),
                    valueOf(server.td()), valueOf(server.address()), valueOf(server.ipPattern()), valueOf(server.ipMask()),
                    valueOf(server.addressRange()), valueOf(server.port()), word(server.serviceType()),
                    word(server.redirectionMode()), yesNo(server.enabled()), yesNo(server.listenPolicy()),
                    yesNo(server.backupServer()), contentSwitching, yesNo(server.netProfile())));
        }
        return rows;
    }

    /** N11a and N11b. */
    List<TopologyRow> bindings(List<Binding> bindings, String targetKind, Namespace target) {
        Set<TopologyRow> rows = new LinkedHashSet<>();
        for (Binding binding : bindings) {
            rows.add(new TopologyRow.Binding(key(Namespace.VIRTUAL_SERVER, required(binding.server())), targetKind,
                    key(target, required(binding.target()))));
        }
        return List.copyOf(rows);
    }

    /** N13b: the default load balancing server. A binding that only a policy targets has no storable target. */
    List<TopologyRow> contentBindings(List<ContentBinding> bindings) {
        Set<TopologyRow> rows = new LinkedHashSet<>();
        for (ContentBinding binding : bindings) {
            Key server = key(Namespace.VIRTUAL_SERVER, required(binding.server()));
            if (binding.defaultTarget().known()) {
                rows.add(new TopologyRow.Binding(server, "LB_SERVER",
                        key(Namespace.VIRTUAL_SERVER, binding.defaultTarget().value())));
            } else if (!(binding.policyTarget().known() && binding.policyTarget().value())) {
                throw new Unreadable();
            }
        }
        return List.copyOf(rows);
    }

    /** N12a. */
    List<TopologyRow> serviceGroups(Named<ServiceGroup> groups) {
        complete(groups);
        List<TopologyRow> rows = new ArrayList<>();
        for (ServiceGroup group : groups.rows()) {
            rows.add(new TopologyRow.BackendGroup("SERVICE_GROUP", seal(Namespace.SERVICE_GROUP, group.name()),
                    valueOf(group.td()), word(group.serviceType()), yesNo(group.useSourceIp())));
        }
        return rows;
    }

    /** N12b: member health is not read. */
    List<TopologyRow> members(List<Member> members) {
        Set<TopologyRow> rows = new LinkedHashSet<>();
        for (Member member : members) {
            rows.add(new TopologyRow.Backend("MEMBER", key(Namespace.SERVICE_GROUP, required(member.group())),
                    realServer(member.server()), valueOf(member.address()), valueOf(member.port()), null, null));
        }
        return List.copyOf(rows);
    }

    /** N12c: a service is its own group of one. A service without {@code usip} inherits the global mode (null). */
    List<TopologyRow> services(Named<Service> services) {
        complete(services);
        List<TopologyRow> rows = new ArrayList<>();
        for (Service service : services.rows()) {
            Sealed group = seal(Namespace.SERVICE, service.name());
            String useSourceIp = service.useSourceIp().reason() == Unknown.MISSING ? null : yesNo(service.useSourceIp());
            rows.add(new TopologyRow.BackendGroup("SERVICE", group, valueOf(service.td()), word(service.serviceType()),
                    useSourceIp));
            rows.add(new TopologyRow.Backend("MEMBER", group.key(), realServer(service.server()), valueOf(service.address()),
                    valueOf(service.port()), valueOf(service.td()), null));
        }
        return rows;
    }

    /** N12d: the server objects members and services name. A domain name is never stored. */
    List<TopologyRow> servers(Named<Server> servers) {
        complete(servers);
        List<TopologyRow> rows = new ArrayList<>();
        for (Server server : servers.rows()) {
            rows.add(new TopologyRow.Backend("SERVER", null, key(Namespace.REAL_SERVER, server.name()),
                    valueOf(server.address()), null, valueOf(server.td()), yesNo(server.dnsNamed())));
        }
        return rows;
    }

    private static void complete(Named<?> named) {
        if (named.unnamed() > 0) throw new Unreadable();
    }

    private Sealed seal(Namespace namespace, NitroName name) {
        return sealer.seal(namespace, name.identity());
    }

    private Key key(Namespace namespace, NitroName name) {
        return seal(namespace, name).key();
    }

    private Key realServer(NitroValue<NitroName> name) {
        return name.known() ? key(Namespace.REAL_SERVER, name.value()) : null;
    }

    private static <T> T required(NitroValue<T> value) {
        if (!value.known()) throw new Unreadable();
        return value.value();
    }

    private static <T> T valueOf(NitroValue<T> value) {
        return value.value();
    }

    /** A word of a closed list; a word outside it is UNKNOWN, an absent one null. */
    private static String word(NitroValue<?> value) {
        if (value.known()) return value.value().toString();
        return value.reason() == Unknown.MISSING || value.reason() == Unknown.NOT_READ ? null : "UNKNOWN";
    }

    private static String yesNo(NitroValue<Boolean> value) {
        return !value.known() ? "unknown" : value.value() ? "yes" : "no";
    }

    /** {@code a.b.c.d/length} with the host bits cleared, which the network column requires. */
    private static String network(String prefix) {
        int slash = prefix.indexOf('/');
        int length = Integer.parseInt(prefix.substring(slash + 1));
        long bits = 0;
        for (String octet : prefix.substring(0, slash).split("\\.")) bits = bits << 8 | Integer.parseInt(octet);
        bits &= 0xFFFF_FFFFL << (32 - length) & 0xFFFF_FFFFL;
        return (bits >>> 24 & 255) + "." + (bits >>> 16 & 255) + "." + (bits >>> 8 & 255) + "." + (bits & 255) + "/" + length;
    }
}
