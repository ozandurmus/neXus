package com.securityexpert.nexus.ui2.service.apiaccount;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/** One allowed source of an API account: an IPv4 or IPv6 network. An address alone is a network of one. */
record AllowedNetwork(String address, int length, boolean ipv6) {

    private static final Pattern IPV4 = Pattern.compile("(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?!$)|$)){4}");
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:][0-9A-Fa-f:.]*");

    /** Wider than this is worth a warning, never a refusal (contract section 4). */
    private static final int WIDE_IPV4 = 16;
    private static final int WIDE_IPV6 = 48;

    /** Host bits are cleared; null for a text that is no address or network. A name is never looked up. */
    static AllowedNetwork read(String text) {
        String[] parts = text.split("/", -1);
        boolean ipv6 = parts[0].contains(":");
        if (parts.length > 2 || !(ipv6 ? IPV6 : IPV4).matcher(parts[0]).matches()) return null;
        try {
            // Only a literal gets here: Java never resolves a text with a colon, and the IPv4 form is checked above.
            byte[] bytes = InetAddress.getByName(parts[0]).getAddress();
            int bits = ipv6 ? 128 : 32;
            if (bytes.length * 8 != bits) return null;
            if (parts.length == 2 && !parts[1].matches("\\d{1,3}")) return null;
            int length = parts.length == 2 ? Integer.parseInt(parts[1]) : bits;
            if (length > bits) return null;
            for (int bit = length; bit < bits; bit++) bytes[bit / 8] &= (byte) ~(0x80 >> (bit % 8));
            return new AllowedNetwork(InetAddress.getByAddress(bytes).getHostAddress(), length, ipv6);
        } catch (UnknownHostException noAddress) {
            return null;
        }
    }

    boolean contains(AllowedNetwork single) {
        if (single.ipv6 != ipv6 || single.length < length) return false;
        AllowedNetwork cut = read(single.address + "/" + length);
        return cut != null && cut.address.equals(address);
    }

    boolean wide() {
        return length < (ipv6 ? WIDE_IPV6 : WIDE_IPV4);
    }

    String text() {
        return address + "/" + length;
    }
}
