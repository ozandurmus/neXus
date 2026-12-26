package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a ready-made rule query asks (PO 2026-12-23). Only an entry that cannot be read is refused; a choice that merely looks
 * odd is kept and named in {@link #warnings()} (PO 2026-11-18).
 *
 * @param targets firewall or policy names from the Tufin device list
 * @param leaveOutInterfaceNetworks internet queries: count only the given public networks as own, not the networks on each
 *                                  firewall's own interfaces
 * @param ports   {@code 443} (TCP or UDP), {@code tcp:443}, {@code udp:53}, {@code tcp:8000-8100}; empty: every port
 */
public record RuleQueryInput(Type type, List<String> targets, List<String> ports, List<String> publicNetworks,
        List<String> sourceAddresses, List<String> destinationAddresses, boolean sourceAnyOnly, boolean destinationAnyOnly,
        boolean serviceAnyOnly, boolean leaveOutUserRules, boolean leaveOutInterfaceNetworks) {

    public enum Type {
        OPEN_FROM_INTERNET, OPEN_TO_INTERNET, ANY_ANY, BY_ADDRESS,
        /** No judgement: every rule of the policy in its order, denying and disabled ones included (PO 2026-12-26). */
        ALL_RULES,
        /** No query: read the Tufin device list, for choosing targets. */
        DEVICES
    }

    public static final int MAX_TARGETS = 100;
    public static final int MAX_PORTS = 50;
    public static final int MAX_NETWORKS = 200;
    public static final int MAX_ADDRESSES = 100;
    public static final int MAX_NAME = 255;

    private static final Pattern PORT = Pattern.compile("(?:(tcp|udp)\\s*[:/ ]\\s*)?([0-9]{1,5})(?:\\s*-\\s*([0-9]{1,5}))?");

    /** A refused input; the message names the field and the entry number, never the entry. */
    public static final class Invalid extends RuntimeException {
        private final String code;

        Invalid(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    public static RuleQueryInput of(String type, List<String> targets, List<String> ports, List<String> publicNetworks,
            List<String> sourceAddresses, List<String> destinationAddresses, boolean sourceAnyOnly, boolean destinationAnyOnly,
            boolean serviceAnyOnly, Boolean leaveOutUserRules) {
        Type kind;
        try {
            kind = Type.valueOf(type == null ? "" : type.strip().toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException unknown) {
            throw new Invalid("TYPE_INVALID", "The query type is OPEN_FROM_INTERNET, OPEN_TO_INTERNET, ANY_ANY, BY_ADDRESS, "
                    + "ALL_RULES or DEVICES.");
        }
        List<String> names = entries(targets, MAX_TARGETS, "TARGETS_INVALID", "firewalls or policies");
        if (names.stream().anyMatch(n -> n.length() > MAX_NAME)) {
            throw new Invalid("TARGETS_INVALID", "A firewall or policy name is at most " + MAX_NAME + " characters.");
        }
        if (names.isEmpty() && kind != Type.DEVICES) {
            throw new Invalid("TARGETS_INVALID", "Choose at least one firewall or policy.");
        }
        List<String> portTexts = entries(ports, MAX_PORTS, "PORTS_INVALID", "ports");
        for (int i = 0; i < portTexts.size(); i++) {
            if (port(portTexts.get(i)) == null) {
                throw new Invalid("PORTS_INVALID", "Port " + (i + 1) + " cannot be read; write 443, tcp:443, udp:53 or "
                        + "tcp:8000-8100.");
            }
        }
        return new RuleQueryInput(kind, names, portTexts,
                networks(publicNetworks, MAX_NETWORKS, "PUBLIC_NETWORKS_INVALID", "public network"),
                networks(sourceAddresses, MAX_ADDRESSES, "SOURCES_INVALID", "source address"),
                networks(destinationAddresses, MAX_ADDRESSES, "DESTINATIONS_INVALID", "destination address"),
                sourceAnyOnly, destinationAnyOnly, serviceAnyOnly, leaveOutUserRules == null || leaveOutUserRules, false);
    }

    /** The same query with only the given public networks counted as own (PO 2026-12-23: the interface networks are on unless switched off). */
    public RuleQueryInput withoutInterfaceNetworks() {
        return new RuleQueryInput(type, targets, ports, publicNetworks, sourceAddresses, destinationAddresses, sourceAnyOnly,
                destinationAnyOnly, serviceAnyOnly, leaveOutUserRules, true);
    }

    private static List<String> entries(List<String> values, int max, String code, String what) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (values != null) {
            for (String value : values) {
                if (value != null && !value.isBlank()) out.add(value.strip());
            }
        }
        if (out.size() > max) throw new Invalid(code, "At most " + max + " " + what + " in one query.");
        return new ArrayList<>(out);
    }

    private static List<String> networks(List<String> values, int max, String code, String what) {
        List<String> out = entries(values, max, code, what + " entries");
        for (int i = 0; i < out.size(); i++) {
            if (Intervals.network(out.get(i)).isEmpty()) {
                throw new Invalid(code, "The " + what + " number " + (i + 1) + " is not an IPv4 address or network.");
            }
        }
        return out;
    }

    private static PortSet port(String text) {
        Matcher m = PORT.matcher(text.strip().toLowerCase(Locale.ROOT));
        if (!m.matches()) return null;
        int first = Integer.parseInt(m.group(2));
        int last = m.group(3) == null ? first : Integer.parseInt(m.group(3));
        if (last > Intervals.PORT_MAX || first > last) return null;
        PortSet tcp = PortSet.tcp(first, last);
        PortSet udp = PortSet.udp(first, last);
        return "tcp".equals(m.group(1)) ? tcp : "udp".equals(m.group(1)) ? udp : tcp.union(udp);
    }

    /** {@code null}: no port asked. */
    PortSet portSet() {
        return ports.stream().map(RuleQueryInput::port).reduce(PortSet::union).orElse(null);
    }

    Intervals publicSet() {
        return Intervals.union(Intervals.ADDRESS_MAX,
                publicNetworks.stream().map(n -> Intervals.network(n).orElseThrow()).toList());
    }

    /** Choices worth a second look; none of them stops the query. */
    public List<String> warnings() {
        List<String> out = new ArrayList<>();
        boolean internet = type == Type.OPEN_FROM_INTERNET || type == Type.OPEN_TO_INTERNET;
        if (internet && publicNetworks.isEmpty()) out.add("NO_PUBLIC_NETWORKS_GIVEN");
        if (internet && !publicSet().intersect(Networks.NOT_ROUTABLE).isEmpty()) out.add("PUBLIC_NETWORKS_HOLD_PRIVATE_SPACE");
        if (type == Type.BY_ADDRESS && sourceAddresses.isEmpty() && destinationAddresses.isEmpty() && !sourceAnyOnly
                && !destinationAnyOnly) {
            out.add("NO_ADDRESS_GIVEN_EVERY_PERMIT_MATCHES");
        }
        if (sourceAnyOnly && !sourceAddresses.isEmpty()) out.add("SOURCE_ADDRESSES_IGNORED_ANY_ONLY");
        if (destinationAnyOnly && !destinationAddresses.isEmpty()) out.add("DESTINATION_ADDRESSES_IGNORED_ANY_ONLY");
        return out;
    }
}
