package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.regex.Pattern;

/** Address shapes, checked as text; no lookup and no reformatting. The F5 parsers use them too. */
public final class NxosAddresses {
    private NxosAddresses() {}

    private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile(OCTET + "(\\." + OCTET + "){3}");
    private static final Pattern IPV6 = Pattern.compile("(?=.*:.*:)[0-9A-Fa-f:.]{2,45}");
    private static final Pattern IPV4_PREFIX = Pattern.compile(IPV4.pattern() + "/(3[0-2]|[12]?[0-9])");

    public static boolean ipv4(String value) {
        return IPV4.matcher(value).matches();
    }

    public static boolean ipv6(String value) {
        return IPV6.matcher(value).matches();
    }

    static boolean ipv4Prefix(String value) {
        return IPV4_PREFIX.matcher(value).matches();
    }
}
