package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerRows;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerRows.SelfAddress;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerRows.Service;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerRows.Setting;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerRows.VirtualServer;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/**
 * What one load balancer does with one packet that is not for one of its virtual addresses (load balancer path hop
 * contract section 2, FROZEN): rules F1 to F3 for a BIG-IP, C1 and C2 for a NetScaler. A pure function of the stored rows.
 * A hop never allows and never denies: it passes the packet on unchanged, or says why that is not proven. Stage 2 (the
 * destination is a virtual server) is not built.
 *
 * <p>Every condition has three answers: it holds, it does not, or the stored rows do not say. A row that may take the
 * packet is treated like one that does wherever that keeps the answer unknown.</p>
 */
final class LoadBalancerForwarding {
    private LoadBalancerForwarding() {
    }

    /** Where the unit's route takes the packet: onto a network of its own, to another device, or nowhere. */
    enum Next {
        OWN_NETWORK, ANOTHER_DEVICE, NOWHERE
    }

    /**
     * @param virtualAddress the destination is a virtual address of the unit: the walk ends here
     * @param reasons        why the hop is unknown; empty: passed on
     */
    record Outcome(boolean virtualAddress, List<String> reasons, List<String> caveats) {
        Outcome {
            reasons = List.copyOf(reasons);
            caveats = List.copyOf(caveats);
        }
    }

    private enum Match {
        NO, MAY, YES
    }

    private static final String YES = "yes";
    private static final String NO = "no";
    private static final String FORWARDING = "FORWARDING";
    /** NetScaler writes the port word {@code *} as this number. */
    private static final int NETSCALER_ANY_PORT = 65535;
    private static final long HOST_MASK = 0xFFFF_FFFFL;

    /**
     * @param arrivalVlan the VLAN of the self address the packet arrived at; empty: not known. Only a BIG-IP asks for it
     */
    static Outcome evaluate(LoadBalancerRows rows, Tuple packet, Optional<String> arrivalVlan, Next next) {
        long destination = address(packet.destination()).orElseThrow();
        List<String> always = rows.f5() ? List.of(LB_FILTERS_NOT_READ) : List.of();
        if (virtualAddress(rows, destination)) {
            return new Outcome(true, List.of(LB_VIRTUAL_SERVER_NOT_EVALUATED), always);
        }
        return rows.f5() ? f5(rows, packet, destination, arrivalVlan, next) : netscaler(rows, packet, destination);
    }

    /** The VLAN of the self addresses on the network the packet arrived from; empty unless they all name one. */
    static Optional<String> arrivalVlan(LoadBalancerRows rows, Optional<String> ingressAddress) {
        Optional<Long> at = ingressAddress.flatMap(LoadBalancerForwarding::address);
        if (at.isEmpty()) {
            return Optional.empty();
        }
        Set<String> vlans = new HashSet<>();
        for (SelfAddress self : rows.selfAddresses()) {
            Optional<Long> host = self.host() == null ? Optional.empty() : address(self.host());
            if (host.isPresent() && self.prefixLength() != null) {
                long mask = self.prefixLength() == 0 ? 0 : HOST_MASK << 32 - self.prefixLength() & HOST_MASK;
                if ((host.get() & mask) == (at.get() & mask)) {
                    vlans.add(self.vlanKey());
                }
            }
        }
        return vlans.size() == 1 ? Optional.ofNullable(vlans.iterator().next()) : Optional.empty();
    }

    // ---- BIG-IP (2.2) ----------------------------------------------------------------------------------------------

    private static Outcome f5(LoadBalancerRows rows, Tuple packet, long destination, Optional<String> arrivalVlan,
            Next next) {
        List<VirtualServer> takers = new ArrayList<>();
        boolean covered = false;
        for (VirtualServer server : rows.virtualServers()) {
            Match match = f5Match(server, packet, destination, arrivalVlan);
            covered |= match == Match.YES;
            if (match != Match.NO) {
                takers.add(server);
            }
        }
        List<String> reasons = new ArrayList<>();
        if (takers.stream().anyMatch(s -> !FORWARDING.equals(s.kind()))) {
            reasons.add(LB_VS_MATCH_AMBIGUOUS);
        }
        if (takers.stream().anyMatch(s -> !YES.equals(s.enabled()))) {
            reasons.add(LB_DISABLED_VS_PRECEDENCE);
        }
        if (takers.stream().anyMatch(s -> !NO.equals(s.rulesPresent()) || !NO.equals(s.policiesPresent())
                || !NO.equals(s.unmodelledSetting()))) {
            reasons.add(LB_PROGRAMMABLE_LOGIC);
        }
        if (!covered) {
            reasons.add(LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        }
        List<String> caveats = new ArrayList<>(List.of(LB_FILTERS_NOT_READ));
        if (reasons.isEmpty()) {
            // Rule F2. A separate SNAT object can translate although the server says none, and it is not read.
            if (takers.stream().anyMatch(s -> !"none".equals(s.sourceTranslation())) || next == Next.ANOTHER_DEVICE) {
                reasons.add(LB_SOURCE_TRANSLATION_UNKNOWN);
            } else if (next == Next.OWN_NETWORK) {
                caveats.add(LB_STANDALONE_SNAT_NOT_READ);
            }
        }
        return new Outcome(false, reasons, caveats);
    }

    private static Match f5Match(VirtualServer server, Tuple packet, long destination, Optional<String> arrivalVlan) {
        return all(f5Destination(server, destination), f5Port(server, packet.destinationPort()),
                f5Protocol(server.serviceType(), packet.protocol()), f5Sender(server, packet.source()),
                f5Vlan(server, arrivalVlan));
    }

    private static Match f5Destination(VirtualServer server, long destination) {
        if (YES.equals(server.addressAny())) {
            return Match.YES;
        }
        if (server.address() == null) {
            return Match.MAY;
        }
        if (server.address().indexOf(':') >= 0) {
            return Match.NO;
        }
        Optional<Long> own = address(server.address());
        if (own.isEmpty()) {
            return Match.MAY;
        }
        if (own.get() == 0 || own.get() == destination) {
            return Match.YES;
        }
        Optional<Long> mask = Optional.ofNullable(server.ipMask()).flatMap(LoadBalancerForwarding::address);
        return mask.isEmpty() ? Match.MAY : of((own.get() & mask.get()) == (destination & mask.get()));
    }

    /** Whether the number 0 means any is not known. */
    private static Match f5Port(VirtualServer server, int port) {
        if (YES.equals(server.portAny())) {
            return Match.YES;
        }
        return server.port() == null || server.port() == 0 ? Match.MAY : of(server.port() == port);
    }

    private static Match f5Protocol(String stored, String protocol) {
        if (stored == null) {
            return Match.MAY;
        }
        if ("ANY".equals(stored) || stored.equalsIgnoreCase(protocol)) {
            return Match.YES;
        }
        return Set.of("TCP", "UDP", "SCTP").contains(stored) ? Match.NO : Match.MAY;
    }

    private static Match f5Sender(VirtualServer server, String source) {
        if (YES.equals(server.sourceAny())) {
            return Match.YES;
        }
        if (server.sourceNetwork() == null) {
            return Match.MAY;
        }
        if (server.sourceNetwork().indexOf(':') >= 0) {
            return Match.NO;
        }
        Optional<Ipv4Prefix> network = Ipv4Prefix.parse(server.sourceNetwork());
        return network.isEmpty() ? Match.MAY : of(network.get().contains(address(source).orElseThrow()));
    }

    /** An empty list is "disabled on none" (every VLAN) or "enabled on none" (no VLAN). */
    private static Match f5Vlan(VirtualServer server, Optional<String> arrival) {
        boolean enabled = "enabled".equals(server.vlanMode());
        if (!enabled && !"disabled".equals(server.vlanMode()) || server.vlanKeys() == null) {
            return Match.MAY;
        }
        if (server.vlanKeys().isEmpty()) {
            return of(!enabled);
        }
        return arrival.isEmpty() ? Match.MAY : of(server.vlanKeys().contains(arrival.get()) == enabled);
    }

    // ---- NetScaler (2.3) -------------------------------------------------------------------------------------------

    private static Outcome netscaler(LoadBalancerRows rows, Tuple packet, long destination) {
        boolean taken = !rows.backendsComplete()
                || rows.virtualServers().stream().anyMatch(s -> mayTake(s, packet, destination))
                || rows.services().stream().anyMatch(s -> mayTake(s, packet, destination));
        boolean layer3 = says(rows, Setting::layer3Mode);
        boolean useSourceIp = says(rows, Setting::useSourceIp);
        List<String> reasons = new ArrayList<>();
        if (taken) {
            reasons.add(LB_VS_MATCH_AMBIGUOUS);
        }
        if (!layer3 || !taken && !useSourceIp) {
            reasons.add(LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        }
        // Rule C2 is a reading of the vendor's pages, and what could still change its result is named with it.
        List<String> caveats = reasons.isEmpty()
                ? List.of(LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING, LB_RNAT_PBR_ACL_NOT_READ) : List.of();
        return new Outcome(false, reasons, caveats);
    }

    private static boolean says(LoadBalancerRows rows, java.util.function.Function<Setting, String> setting) {
        return !rows.settings().isEmpty() && rows.settings().stream().map(setting).allMatch(YES::equals);
    }

    private static boolean mayTake(VirtualServer server, Tuple packet, long destination) {
        return netscalerPort(server.port(), packet.destinationPort())
                && netscalerProtocol(server.serviceType(), packet.protocol())
                && netscalerDestination(server, destination);
    }

    private static boolean mayTake(Service service, Tuple packet, long destination) {
        return netscalerPort(service.port(), packet.destinationPort())
                && netscalerProtocol(service.serviceType(), packet.protocol())
                && (service.address() == null || address(service.address()).map(a -> a == destination).orElse(true));
    }

    private static boolean netscalerPort(Integer stored, int port) {
        return stored == null || stored == 0 || stored == NETSCALER_ANY_PORT || stored == port;
    }

    /** Only the two type words that name the other protocol rule a row out. */
    private static boolean netscalerProtocol(String serviceType, String protocol) {
        return !("TCP".equals(serviceType) && "udp".equals(protocol)
                || "UDP".equals(serviceType) && "tcp".equals(protocol));
    }

    private static boolean netscalerDestination(VirtualServer server, long destination) {
        Optional<Long> own = Optional.ofNullable(server.address()).flatMap(LoadBalancerForwarding::address);
        if (own.isPresent()) {
            return own.get() == 0 || server.addressRange() == null && own.get() != destination
                    || inRange(server, own.get(), destination);
        }
        Optional<Long> pattern = Optional.ofNullable(server.ipPattern()).flatMap(LoadBalancerForwarding::address);
        Optional<Long> mask = Optional.ofNullable(server.ipMask()).flatMap(LoadBalancerForwarding::address);
        return pattern.isEmpty() || mask.isEmpty() || (pattern.get() & mask.get()) == (destination & mask.get());
    }

    private static boolean inRange(VirtualServer server, long own, long destination) {
        int range = server.addressRange() == null ? 1 : Math.max(1, server.addressRange());
        return destination >= own && destination < own + range;
    }

    // ---- shared ----------------------------------------------------------------------------------------------------

    /**
     * A virtual address of the unit: one of {@code N5}, the address of a NetScaler virtual server, or the host address of
     * a BIG-IP virtual server that does not forward.
     */
    private static boolean virtualAddress(LoadBalancerRows rows, long destination) {
        Stream<VirtualServer> named = rows.virtualServers().stream();
        if (rows.f5()) {
            return named.filter(s -> !FORWARDING.equals(s.kind()))
                    .filter(s -> s.ipMask() == null || address(s.ipMask()).map(m -> m == HOST_MASK).orElse(false))
                    .anyMatch(s -> is(s.address(), destination));
        }
        return rows.virtualAddresses().stream().anyMatch(host -> is(host, destination))
                || named.anyMatch(s -> Optional.ofNullable(s.address()).flatMap(LoadBalancerForwarding::address)
                        .filter(own -> own != 0 && inRange(s, own, destination)).isPresent());
    }

    private static boolean is(String written, long destination) {
        return destination != 0 && written != null && address(written).map(a -> a == destination).orElse(false);
    }

    /** An IPv4 host address; empty for anything else. */
    private static Optional<Long> address(String written) {
        return Ipv4Prefix.parseHost(written).map(Ipv4Prefix.HostAddress::host);
    }

    private static Match of(boolean holds) {
        return holds ? Match.YES : Match.NO;
    }

    /** One condition known not to hold rules the row out; one unknown leaves it "may". */
    private static Match all(Match... conditions) {
        Match out = Match.YES;
        for (Match condition : conditions) {
            if (condition == Match.NO) {
                return Match.NO;
            }
            if (condition == Match.MAY) {
                out = Match.MAY;
            }
        }
        return out;
    }
}
