package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

import org.w3c.dom.Element;

/**
 * One object of a container as the manager gave it: its exact name and what is inside its entry, written one way only and
 * without the change marks. Also the one form of the element of each object the job creates (lines A1-A3), so what is sent
 * and what is proven are the same text.
 */
public record PanObject(String name, String content) {

    /** Letters, digits, space, hyphen, underscore and period, 63 at most; a period is still to be proven (T4). */
    static final Pattern NAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9 _.\\-]{0,62}");
    private static final String OCTET = "(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])";
    private static final String ADDRESS = OCTET + "(?:\\." + OCTET + "){3}";
    private static final Pattern NETMASK = Pattern.compile(ADDRESS + "/(?:3[0-2]|[12]?[0-9])");
    private static final Pattern RANGE = Pattern.compile(ADDRESS + "-" + ADDRESS);
    private static final Pattern PORT = Pattern.compile("[0-9]{1,5}(?:-[0-9]{1,5})?");

    public PanObject {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(content, "content");
    }

    Element entry() {
        return PanXml.parse("<entry>" + content + "</entry>");
    }

    /** The names of the fields inside the entry, in the manager's order. */
    List<String> fields() {
        return PanXml.children(entry()).stream().map(Element::getTagName).toList();
    }

    static String netmaskElement(String netmask) {
        return "<ip-netmask>" + checked(NETMASK, netmask) + "</ip-netmask>";
    }

    static String rangeElement(String range) {
        return "<ip-range>" + checked(RANGE, range) + "</ip-range>";
    }

    static String serviceElement(boolean udp, String port) {
        String protocol = udp ? "udp" : "tcp";
        return "<protocol><" + protocol + "><port>" + checked(PORT, port) + "</port></" + protocol + "></protocol>";
    }

    private static String checked(Pattern form, String value) {
        if (value == null || !form.matcher(value).matches()) {
            throw new IllegalArgumentException("not a value of this kind");
        }
        return value;
    }

    @Override
    public String toString() {
        return "PanObject";
    }
}
