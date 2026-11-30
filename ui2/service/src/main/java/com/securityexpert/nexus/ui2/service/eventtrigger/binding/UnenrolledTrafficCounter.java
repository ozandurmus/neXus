package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * Privacy-safe drop counter for traffic from unenrolled senders
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §§4.6, 4.7;
 * {@code AGENTS.md} Sensitive identity reporting law &amp; Raw-evidence law).
 *
 * <p>Every {@link InetAddress} is immediately collapsed into the closed enum {@link AddressClass}
 * ({@code RFC1918}, {@code OTHER_IPV4}, {@code IPV6}) and discarded. No source IP address is
 * ever stored, retained in memory, logged, or exposed in snapshots or {@link #toString()}.</p>
 */
public final class UnenrolledTrafficCounter {

    /**
     * Closed address classification vocabulary matching {@code event_listener_counter.address_class}.
     */
    public enum AddressClass {
        /** Private IPv4 ranges defined by RFC 1918 ({@code 10.0.0.0/8}, {@code 172.16.0.0/12}, {@code 192.168.0.0/16}). */
        RFC1918,
        /** Any non-RFC1918 IPv4 address. */
        OTHER_IPV4,
        /** Any IPv6 address. */
        IPV6
    }

    /**
     * Hourly aggregation key containing only the UTC hour bucket and closed {@link AddressClass}.
     */
    public record BucketKey(Instant hourBucket, AddressClass addressClass) implements Comparable<BucketKey> {
        public BucketKey {
            Objects.requireNonNull(hourBucket, "hourBucket");
            Objects.requireNonNull(addressClass, "addressClass");
            hourBucket = hourBucket.truncatedTo(ChronoUnit.HOURS);
        }

        @Override
        public int compareTo(BucketKey other) {
            int cmp = this.hourBucket.compareTo(other.hourBucket);
            if (cmp != 0) {
                return cmp;
            }
            return this.addressClass.compareTo(other.addressClass);
        }
    }

    private final Clock clock;
    private final ConcurrentHashMap<BucketKey, LongAdder> counts = new ConcurrentHashMap<>();

    public UnenrolledTrafficCounter() {
        this(Clock.systemUTC());
    }

    public UnenrolledTrafficCounter(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Classifies an {@link InetAddress} into {@link AddressClass} without retaining the address.
     */
    public static AddressClass classify(InetAddress address) {
        Objects.requireNonNull(address, "address");
        if (address instanceof Inet6Address) {
            return AddressClass.IPV6;
        }
        if (address instanceof Inet4Address) {
            byte[] raw = address.getAddress();
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            if (b0 == 10) {
                return AddressClass.RFC1918;
            }
            if (b0 == 172 && b1 >= 16 && b1 <= 31) {
                return AddressClass.RFC1918;
            }
            if (b0 == 192 && b1 == 168) {
                return AddressClass.RFC1918;
            }
            return AddressClass.OTHER_IPV4;
        }
        // Defensive fallback for unexpected InetAddress subclasses based on byte length.
        byte[] raw = address.getAddress();
        return raw.length == 16 ? AddressClass.IPV6 : AddressClass.OTHER_IPV4;
    }

    /**
     * Records a dropped unenrolled packet/connection at the current {@link Clock} instant.
     * The {@code address} reference is classified immediately and never stored.
     */
    public AddressClass recordDrop(InetAddress address) {
        return recordDrop(address, clock.instant());
    }

    /**
     * Records a dropped unenrolled packet/connection at an explicit instant.
     * The {@code address} reference is classified immediately and never stored.
     */
    public AddressClass recordDrop(InetAddress address, Instant at) {
        Objects.requireNonNull(address, "address");
        Objects.requireNonNull(at, "at");
        AddressClass addressClass = classify(address);
        BucketKey key = new BucketKey(at.truncatedTo(ChronoUnit.HOURS), addressClass);
        counts.computeIfAbsent(key, k -> new LongAdder()).increment();
        return addressClass;
    }

    /**
     * Returns the count recorded for the given hour bucket and {@link AddressClass}.
     */
    public long count(Instant hourBucket, AddressClass addressClass) {
        Objects.requireNonNull(hourBucket, "hourBucket");
        Objects.requireNonNull(addressClass, "addressClass");
        LongAdder adder = counts.get(new BucketKey(hourBucket.truncatedTo(ChronoUnit.HOURS), addressClass));
        return adder == null ? 0L : adder.sum();
    }

    /**
     * Returns the cumulative count across all hour buckets for {@code addressClass}.
     */
    public long totalForClass(AddressClass addressClass) {
        Objects.requireNonNull(addressClass, "addressClass");
        long total = 0L;
        for (Map.Entry<BucketKey, LongAdder> entry : counts.entrySet()) {
            if (entry.getKey().addressClass() == addressClass) {
                total += entry.getValue().sum();
            }
        }
        return total;
    }

    /**
     * Returns an immutable sorted snapshot of all non-zero hourly counts by {@link AddressClass}.
     */
    public Map<BucketKey, Long> snapshot() {
        TreeMap<BucketKey, Long> out = new TreeMap<>();
        for (Map.Entry<BucketKey, LongAdder> entry : counts.entrySet()) {
            long value = entry.getValue().sum();
            if (value > 0L) {
                out.put(entry.getKey(), value);
            }
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * Atomically drains accumulated hourly counts for periodic persistence flush and returns them.
     */
    public Map<BucketKey, Long> drainSnapshot() {
        TreeMap<BucketKey, Long> out = new TreeMap<>();
        for (BucketKey key : counts.keySet()) {
            LongAdder adder = counts.get(key);
            if (adder != null) {
                long value = adder.sumThenReset();
                if (value > 0L) {
                    out.put(key, value);
                }
            }
        }
        return Collections.unmodifiableMap(out);
    }

    @Override
    public String toString() {
        return "UnenrolledTrafficCounter{buckets=" + snapshot() + "}";
    }
}
