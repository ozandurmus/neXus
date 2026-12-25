package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Member;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Server;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers.Service;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.Binding;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers.VirtualServer;

/**
 * The join of each load-balancing virtual server to its real servers: through its service groups and their members, and through
 * its services. Names are matched as exact strings. A list that may be short carries the reason; an empty list never means
 * "none".
 */
public final class NitroJoin {
    private NitroJoin() {}

    /** The bound on joined rows over all virtual servers. */
    static final int MAX_REAL_SERVERS = 200_000;

    public enum Gap {
        GROUP_BINDINGS_NOT_READ,
        SERVICE_BINDINGS_NOT_READ,
        MEMBERS_NOT_READ,
        SERVICES_NOT_READ,
        SERVERS_NOT_READ,
        /** A binding row of this server, or of no nameable server, has no usable name. */
        BINDING_UNREADABLE,
        /** A bound service or a named server object is not listed. */
        TARGET_NOT_LISTED,
        /** A bound group has no listed member. */
        GROUP_WITHOUT_MEMBERS,
        /** No binding and no member was seen; this does not prove there is none. */
        NO_MEMBERS_SEEN,
        OVER_LIMIT
    }

    public enum Via { SERVICE_GROUP, SERVICE }

    public record RealServer(Via via, NitroName target, NitroValue<NitroName> server, NitroValue<String> address,
            NitroValue<Integer> port, NitroValue<Boolean> dnsNamed) {}

    public record Backends(NitroName virtualServer, List<RealServer> realServers, Set<Gap> gaps) {}

    /** Not read when the virtual servers are not; every other class that is missing is a gap. */
    public static NitroRead<List<Backends>> join(NitroRead<Named<VirtualServer>> virtualServers,
            NitroRead<List<Binding>> groupBindings, NitroRead<List<Binding>> serviceBindings,
            NitroRead<List<Member>> members, NitroRead<Named<Service>> services, NitroRead<Named<Server>> servers) {
        if (!virtualServers.read()) return NitroRead.notRead(virtualServers.state());
        Map<NitroName, List<Member>> membersOf = members.read()
                ? members.value().stream().filter(m -> m.group().known())
                        .collect(Collectors.groupingBy(m -> m.group().value()))
                : Map.of();
        boolean memberWithoutGroup = members.read() && members.value().stream().anyMatch(m -> !m.group().known());
        Map<NitroName, Service> serviceOf = byName(services, Service::name);
        Map<NitroName, Server> serverOf = byName(servers, Server::name);
        Bound groups = Bound.of(groupBindings);
        Bound singles = Bound.of(serviceBindings);

        List<Backends> result = new ArrayList<>();
        int total = 0;
        for (VirtualServer server : virtualServers.value().rows()) {
            Set<Gap> gaps = EnumSet.noneOf(Gap.class);
            if (!groupBindings.read()) gaps.add(Gap.GROUP_BINDINGS_NOT_READ);
            if (!serviceBindings.read()) gaps.add(Gap.SERVICE_BINDINGS_NOT_READ);
            if (groups.unreadable(server.name()) || singles.unreadable(server.name())) gaps.add(Gap.BINDING_UNREADABLE);
            List<RealServer> real = new ArrayList<>();
            for (NitroName group : groups.targets(server.name())) {
                if (!members.read()) {
                    gaps.add(Gap.MEMBERS_NOT_READ);
                    continue;
                }
                List<Member> found = membersOf.getOrDefault(group, List.of());
                if (found.isEmpty()) gaps.add(Gap.GROUP_WITHOUT_MEMBERS);
                if (memberWithoutGroup) gaps.add(Gap.BINDING_UNREADABLE);
                for (Member member : found) {
                    if (total + real.size() >= MAX_REAL_SERVERS) {
                        gaps.add(Gap.OVER_LIMIT);
                        break;
                    }
                    real.add(realServer(Via.SERVICE_GROUP, group, member.server(), member.address(), member.port(),
                            servers, serverOf, gaps));
                }
            }
            for (NitroName name : singles.targets(server.name())) {
                Service service = serviceOf.get(name);
                if (service == null) {
                    gaps.add(services.read() ? Gap.TARGET_NOT_LISTED : Gap.SERVICES_NOT_READ);
                } else if (total + real.size() >= MAX_REAL_SERVERS) {
                    gaps.add(Gap.OVER_LIMIT);
                } else {
                    real.add(realServer(Via.SERVICE, name, service.server(), service.address(), service.port(), servers,
                            serverOf, gaps));
                }
            }
            if (real.isEmpty()) gaps.add(Gap.NO_MEMBERS_SEEN);
            total += real.size();
            result.add(new Backends(server.name(), List.copyOf(real), Set.copyOf(gaps)));
        }
        return NitroRead.of(List.copyOf(result));
    }

    private static RealServer realServer(Via via, NitroName target, NitroValue<NitroName> serverName,
            NitroValue<String> address, NitroValue<Integer> port, NitroRead<Named<Server>> servers,
            Map<NitroName, Server> serverOf, Set<Gap> gaps) {
        Server object = serverName.known() ? serverOf.get(serverName.value()) : null;
        if (object == null) {
            if (serverName.known()) gaps.add(servers.read() ? Gap.TARGET_NOT_LISTED : Gap.SERVERS_NOT_READ);
            Unknown reason = !servers.read() ? Unknown.NOT_READ : Unknown.NOT_LISTED;
            return new RealServer(via, target, serverName, address, port, NitroValue.unknown(reason));
        }
        NitroValue<String> joined = address;
        if (object.dnsNamed().known() && object.dnsNamed().value()) {
            joined = NitroValue.unknown(Unknown.DNS_NAMED);
        } else if (address.known() && object.address().known() && !address.value().equals(object.address().value())) {
            joined = NitroValue.unknown(Unknown.CONFLICT);
        }
        return new RealServer(via, target, serverName, joined, port, object.dnsNamed());
    }

    private static <T> Map<NitroName, T> byName(NitroRead<Named<T>> read, Function<T, NitroName> name) {
        return read.read() ? read.value().rows().stream().collect(Collectors.toMap(name, Function.identity())) : Map.of();
    }

    /** The targets of each virtual server, once each, and which servers have a row that cannot be followed. */
    private record Bound(Map<NitroName, Set<NitroName>> targets, Set<NitroName> broken, boolean orphan) {

        static Bound of(NitroRead<List<Binding>> read) {
            Map<NitroName, Set<NitroName>> targets = new HashMap<>();
            Set<NitroName> broken = new LinkedHashSet<>();
            boolean orphan = false;
            for (Binding binding : read.read() ? read.value() : List.<Binding>of()) {
                if (!binding.server().known()) orphan = true;
                else if (!binding.target().known()) broken.add(binding.server().value());
                else targets.computeIfAbsent(binding.server().value(), n -> new LinkedHashSet<>()).add(binding.target().value());
            }
            return new Bound(targets, broken, orphan);
        }

        Set<NitroName> targets(NitroName server) {
            return targets.getOrDefault(server, Set.of());
        }

        boolean unreadable(NitroName server) {
            return orphan || broken.contains(server);
        }
    }
}
