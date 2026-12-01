package com.securityexpert.nexus.ui2.service.eventintake.liveness;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Objects;

/**
 * Closed address-class enum for bucketing unenrolled sender traffic without ever retaining,
 * persisting, or logging the source IP address.
 *
 * <p>Implements {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.6 and
 * {@code AGENTS.md} raw-evidence law.
 */
public enum UnenrolledAddressClass {
    /** IPv4 private address space: {@code 10.0.0.0/8}, {@code 172.16.0.0/12}, {@code 192.168.0.0/16}. */
    RFC1918,
    /** Any non-RFC1918 IPv4 address. */
    OTHER_IPV4,
    /** Any IPv6 address ({@link Inet6Address}). */
    IPV6;

    /**
     * Classifies an {@link InetAddress} into the closed enum and discards the address reference.
     */
    public static UnenrolledAddressClass classify(InetAddress address) {
        Objects.requireNonNull(address, "address must not be null");
        if (address instanceof Inet6Address) {
            return IPV6;
        }
        if (address instanceof Inet4Address) {
            byte[] octets = address.getAddress();
            int first = Byte.toUnsignedInt(octets[0]);
            int second = Byte.toUnsignedInt(octets[1]);
            if (first == 10) {
                return RFC1918;
            }
            if (first == 172 && second >= 16 && second <= 31) {
                return RFC1918;
            }
            if (first == 192 && second == 168) {
                return RFC1918;
            }
            return OTHER_IPV4;
        }
        throw new IllegalArgumentException("Unsupported InetAddress type: " + address.getClass().getName());
    }
}
