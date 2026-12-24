package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An immutable set of whole numbers in {@code [0, max]}, kept as sorted ranges that neither overlap nor touch: the IPv4
 * address space ({@link #ADDRESS_MAX}) and the port space ({@link #PORT_MAX}). Union, intersection and complement are exact,
 * which is what lets a negated side and a group with exclusion be evaluated instead of guessed.
 */
public final class Intervals {

    public static final long ADDRESS_MAX = 0xFFFF_FFFFL;
    public static final long PORT_MAX = 65535;

    private static final Pattern IPV4 = Pattern.compile("([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})");

    private final long max;
    /** start, end, start, end, ... */
    private final long[] bounds;

    private Intervals(long max, long[] bounds) {
        this.max = max;
        this.bounds = bounds;
    }

    public static Intervals none(long max) {
        return new Intervals(max, new long[0]);
    }

    public static Intervals all(long max) {
        return new Intervals(max, new long[] {0, max});
    }

    public static Intervals of(long max, long first, long last) {
        if (first < 0 || last > max || first > last) throw new IllegalArgumentException("INTERVAL_INVALID");
        return new Intervals(max, new long[] {first, last});
    }

    public static Intervals union(long max, Iterable<Intervals> sets) {
        List<long[]> ranges = new ArrayList<>();
        for (Intervals set : sets) {
            for (int i = 0; i < set.bounds.length; i += 2) ranges.add(new long[] {set.bounds[i], set.bounds[i + 1]});
        }
        return merged(max, ranges);
    }

    private static Intervals merged(long max, List<long[]> ranges) {
        ranges.sort(Comparator.comparingLong(r -> r[0]));
        long[] out = new long[ranges.size() * 2];
        int size = 0;
        for (long[] range : ranges) {
            if (size > 0 && range[0] <= out[size - 1] + 1) {
                out[size - 1] = Math.max(out[size - 1], range[1]);
            } else {
                out[size++] = range[0];
                out[size++] = range[1];
            }
        }
        return new Intervals(max, Arrays.copyOf(out, size));
    }

    public Intervals union(Intervals other) {
        if (isEmpty()) return other;
        if (other.isEmpty()) return this;
        return union(max, List.of(this, other));
    }

    public Intervals complement() {
        List<long[]> ranges = new ArrayList<>();
        long next = 0;
        for (int i = 0; i < bounds.length; i += 2) {
            if (bounds[i] > next) ranges.add(new long[] {next, bounds[i] - 1});
            next = bounds[i + 1] + 1;
        }
        if (next <= max) ranges.add(new long[] {next, max});
        return merged(max, ranges);
    }

    public Intervals intersect(Intervals other) {
        List<long[]> ranges = new ArrayList<>();
        int i = 0;
        int j = 0;
        while (i < bounds.length && j < other.bounds.length) {
            long from = Math.max(bounds[i], other.bounds[j]);
            long to = Math.min(bounds[i + 1], other.bounds[j + 1]);
            if (from <= to) ranges.add(new long[] {from, to});
            if (bounds[i + 1] < other.bounds[j + 1]) i += 2;
            else j += 2;
        }
        return merged(max, ranges);
    }

    public Intervals minus(Intervals other) {
        return intersect(other.complement());
    }

    public boolean intersects(Intervals other) {
        return !intersect(other).isEmpty();
    }

    public boolean covers(Intervals other) {
        return other.minus(this).isEmpty();
    }

    public boolean isEmpty() {
        return bounds.length == 0;
    }

    public boolean isFull() {
        return bounds.length == 2 && bounds[0] == 0 && bounds[1] == max;
    }

    /** The ranges as {@code {first, last}} pairs. */
    public List<long[]> ranges() {
        List<long[]> out = new ArrayList<>();
        for (int i = 0; i < bounds.length; i += 2) out.add(new long[] {bounds[i], bounds[i + 1]});
        return out;
    }

    /** {@code a.b.c.d}, {@code a.b.c.d/len} for a whole network, else {@code first - last}; ranges joined by a comma. */
    public String text() {
        List<String> out = new ArrayList<>();
        for (long[] r : ranges()) {
            long size = r[1] - r[0] + 1;
            if (size == 1) {
                out.add(addressText(r[0]));
            } else if (Long.bitCount(size) == 1 && r[0] % size == 0) {
                out.add(addressText(r[0]) + "/" + (32 - Long.numberOfTrailingZeros(size)));
            } else {
                out.add(addressText(r[0]) + " - " + addressText(r[1]));
            }
        }
        return String.join(", ", out);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Intervals set && set.max == max && Arrays.equals(set.bounds, bounds);
    }

    @Override
    public int hashCode() {
        return 31 * Long.hashCode(max) + Arrays.hashCode(bounds);
    }

    // ------------------------------------------------------------------ IPv4 text

    public static Optional<Long> address(String text) {
        if (text == null) return Optional.empty();
        Matcher m = IPV4.matcher(text.strip());
        if (!m.matches()) return Optional.empty();
        long out = 0;
        for (int i = 1; i <= 4; i++) {
            int part = Integer.parseInt(m.group(i));
            if (part > 255) return Optional.empty();
            out = out * 256 + part;
        }
        return Optional.of(out);
    }

    /** {@code a.b.c.d} or {@code a.b.c.d/len}; empty for anything else. */
    public static Optional<Intervals> network(String text) {
        if (text == null) return Optional.empty();
        String value = text.strip();
        int slash = value.indexOf('/');
        if (slash < 0) return address(value).map(a -> of(ADDRESS_MAX, a, a));
        String length = value.substring(slash + 1);
        if (!length.matches("[0-9]{1,2}") || Integer.parseInt(length) > 32) return Optional.empty();
        return address(value.substring(0, slash)).map(a -> prefix(a, Integer.parseInt(length)));
    }

    public static Intervals prefix(long address, int length) {
        long size = 1L << (32 - length);
        long first = address - (address % size);
        return of(ADDRESS_MAX, first, first + size - 1);
    }

    public static String addressText(long value) {
        return (value >> 24 & 255) + "." + (value >> 16 & 255) + "." + (value >> 8 & 255) + "." + (value & 255);
    }
}
