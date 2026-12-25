package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The network of an interface address that was collected without a mask (a virtual firewall's cluster address), taken
 * from the routes the device reports for it in the same context on the same interface (exact name): the single containing
 * connected route; when there is none, the single containing route without a next hop. More than one or none is unknown.
 * A route through a gateway, a {@code /0} and a {@code /32} never count; no mask is guessed. IPv4 only.
 */
public final class RouteNetworks {

    private static final Pattern FORM = Pattern.compile(
            "(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})(?:/([0-9]{1,2}))?");

    /** {@code cidr} is canonical {@code a.b.c.d/len}; {@code withoutNextHop}: no connected route holds the address. */
    public record Found(String cidr, boolean withoutNextHop) {
    }

    private RouteNetworks() {
    }

    /** {@code address} is a dotted quad without a mask; anything else finds nothing. */
    public static Optional<Found> find(InventoryContext context, String interfaceName, String address) {
        Matcher m = FORM.matcher(address.strip());
        long host = m.matches() && m.group(5) == null ? value(m) : -1;
        if (host < 0) {
            return Optional.empty();
        }
        Set<String> connected = containing(context, interfaceName, host, RouteNetworks::connected);
        if (!connected.isEmpty()) {
            return single(connected, false);
        }
        return single(containing(context, interfaceName, host, RouteNetworks::withoutNextHop), true);
    }

    private static Optional<Found> single(Set<String> networks, boolean withoutNextHop) {
        return networks.size() == 1 ? Optional.of(new Found(networks.iterator().next(), withoutNextHop)) : Optional.empty();
    }

    private static boolean connected(InventoryRoute r) {
        // Palo Alto writes the interface's own address as the next hop of a connected route: the kind decides.
        if (r.nextHopKind().isPresent()) {
            return InventoryRoute.NEXT_HOP_CONNECTED.equals(r.nextHopKind().get());
        }
        return InventoryRoute.PROTOCOL_CONNECTED.equals(r.protocol());
    }

    private static boolean withoutNextHop(InventoryRoute r) {
        return r.nextHopKind().isEmpty() && r.nextHop().filter(h -> !h.isBlank()).isEmpty()
                && r.active().orElse(true);
    }

    private static Set<String> containing(InventoryContext context, String interfaceName, long host,
            Predicate<InventoryRoute> kind) {
        Set<String> out = new LinkedHashSet<>();
        for (InventoryRoute route : context.routes()) {
            if (!kind.test(route) || route.interfaceName().filter(interfaceName::equals).isEmpty()) {
                continue;
            }
            Matcher m = FORM.matcher(route.destination().strip());
            if (!m.matches() || m.group(5) == null) {
                continue;
            }
            int length = Integer.parseInt(m.group(5));
            long network = value(m);
            if (network < 0 || length < 1 || length > 31) {
                continue;
            }
            long size = 1L << (32 - length);
            long first = network - network % size;
            if (host - host % size == first) {
                out.add((first >> 24 & 255) + "." + (first >> 16 & 255) + "." + (first >> 8 & 255) + "." + (first & 255)
                        + "/" + length);
            }
        }
        return out;
    }

    /** {@code -1}: an octet above 255. */
    private static long value(Matcher m) {
        long value = 0;
        for (int i = 1; i <= 4; i++) {
            int octet = Integer.parseInt(m.group(i));
            if (octet > 255) {
                return -1;
            }
            value = value * 256 + octet;
        }
        return value;
    }
}
