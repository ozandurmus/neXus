package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.aci.AciAnswer.Node;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciValue.Unknown;

/** The typing of one property: closed vocabulary, flag, number, address. Anything else is UNKNOWN with its reason. */
final class AciFields {
    private AciFields() {}

    private static final Pattern IPV4 = Pattern.compile(
            "((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])");
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]{0,40}(:(([0-9]{1,3}\\.){3}[0-9]{1,3}))?");
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,6}");

    static <T> AciValue<T> map(AciValue<String> text, Function<String, T> convert, Unknown otherwise) {
        if (!text.known()) return AciValue.unknown(text.reason());
        T value = convert.apply(text.value());
        return value == null ? AciValue.unknown(otherwise) : AciValue.of(value);
    }

    /** A documented word; {@code words} maps the wire form to the constant, exact case. */
    static <E> AciValue<E> word(Node n, String name, Map<String, E> words) {
        return map(n.text(name), words::get, Unknown.UNKNOWN_WORD);
    }

    static <E extends Enum<E>> Map<String, E> words(Class<E> type) {
        Map<String, E> map = new java.util.HashMap<>();
        for (E e : type.getEnumConstants()) map.put(e.name().toLowerCase(Locale.ROOT).replace('_', '-'), e);
        return Map.copyOf(map);
    }

    static AciValue<Boolean> flag(Node n, String name) {
        return word(n, name, Map.of("yes", Boolean.TRUE, "true", Boolean.TRUE, "no", Boolean.FALSE, "false", Boolean.FALSE));
    }

    /** A comma-separated bitmask: every member must be a documented word. */
    static <E extends Enum<E>> AciValue<Set<E>> bits(Node n, String name, Class<E> type) {
        Map<String, E> words = words(type);
        return map(n.text(name), text -> {
            Set<E> set = EnumSet.noneOf(type);
            for (String member : text.split(",", -1)) {
                E e = words.get(member);
                if (e == null) return null;
                set.add(e);
            }
            return Set.copyOf(set);
        }, Unknown.UNKNOWN_WORD);
    }

    static AciValue<Integer> number(Node n, String name, int min, int max) {
        return map(n.text(name), text -> inRange(text, min, max), Unknown.MALFORMED);
    }

    static Integer inRange(String text, int min, int max) {
        if (!NUMBER.matcher(text).matches()) return null;
        int value = Integer.parseInt(text);
        return value >= min && value <= max ? value : null;
    }

    static AciValue<AciOpaque> opaque(Node n, String name) {
        return map(n.text(name), AciOpaque::new, Unknown.MALFORMED);
    }

    /** A host address without a prefix. */
    static AciValue<AciOpaque> address(Node n, String name) {
        return map(n.text(name), text -> bits(text) > 0 ? new AciOpaque(text) : null, Unknown.MALFORMED);
    }

    /**
     * A redirect destination address. The APIC answers the unspecified address for one that is not configured, so it is
     * {@code UNSPECIFIED} and never an address.
     */
    static AciValue<AciOpaque> destinationAddress(Node n, String name) {
        AciValue<AciOpaque> address = address(n, name);
        return address.known() && address.value().raw().matches("[0.:]+") ? AciValue.unknown(Unknown.UNSPECIFIED) : address;
    }

    /** {@code address/length}, the form of subnets, routes and interface addresses. */
    static AciValue<AciOpaque> prefix(Node n, String name) {
        return map(n.text(name), text -> {
            int slash = text.indexOf('/');
            if (slash < 0) return null;
            int width = bits(text.substring(0, slash));
            return width > 0 && inRange(text.substring(slash + 1), 0, width) != null ? new AciOpaque(text) : null;
        }, Unknown.MALFORMED);
    }

    /** 32, 128, or 0 when the text is not an address literal. No name is ever resolved. */
    private static int bits(String text) {
        if (IPV4.matcher(text).matches()) return 32;
        if (!IPV6.matcher(text).matches()) return 0;
        try {
            InetAddress.getByName(text);
            return 128;
        } catch (UnknownHostException notAnAddress) {
            return 0;
        }
    }

    /** The one value the {@code childClass} children give; none or several is UNKNOWN. */
    static <T> AciValue<T> single(Node n, String childClass, Function<Node, AciValue<T>> read) {
        List<Node> children = n.children(childClass);
        if (children.isEmpty()) return AciValue.unknown(Unknown.NOT_SEEN);
        return children.size() > 1 ? AciValue.unknown(Unknown.AMBIGUOUS) : read.apply(children.get(0));
    }

    /** The {@code tDn} of the one relation child. */
    static AciValue<AciOpaque> relation(Node n, String childClass) {
        return single(n, childClass, c -> opaque(c, "tDn"));
    }
}
