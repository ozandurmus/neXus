package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;

/**
 * Builds the observed value sets of one uploaded day (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN,
 * sections 3 and 10; D15): per rule and per cell (source, destination, service; the application column is not mapped yet) the
 * observed values as compressed ranges, sealed with the artefact cipher before they leave this class.
 *
 * <p>The plain value set exists only in memory, while this class builds and seals it: it is never returned, logged or put into an
 * error text. A set larger than {@link #VALUE_SET_MAX_ENTRIES} ranges is "too diverse": its row has no ciphertext and entry count 0
 * (the storage check of {@code rou_ledger_value_set}; UNKNOWN, never a truncated list). A rule whose day held flows the ledger cannot
 * match to an object (IPv6, a protocol other than TCP or UDP) is incomplete for that day and gets the same "too diverse" rows: an
 * observed set that misses real flows must never read as the whole set. A rule with no observed value in a cell gets no row.
 *
 * <p>Format of the sealed bytes: UTF-8 lines, the line {@value #FORMAT} first, then one entry per line in ascending order.
 * An address entry is a CIDR block ({@code 192.0.2.8/32}); a service entry is {@code tcp/80} or a merged range
 * {@code tcp/80-90}, {@code udp/53}. The address cover is exact: a block covers only addresses that were observed.
 */
final class RouObservedValueSets {
    private RouObservedValueSets() {}

    /**
     * The default of the most ranges one rule x cell x day keeps; over it the cell is "too diverse". The operator setting
     * {@code value_set_max_entries} ({@link LedgerEvidenceThresholds}, ROU-L9) replaces it at each upload; this is its default.
     */
    static final int VALUE_SET_MAX_ENTRIES = LedgerEvidenceThresholds.DEFAULT_VALUE_SET_MAX_ENTRIES;
    /** The first line of every sealed value set. */
    static final String FORMAT = "v1";
    /** A udp service key is the port plus this offset (the key of {@link OfflineAnalysis.Traffic#service}). */
    private static final long UDP_OFFSET = 65536L;

    /**
     * The rows of one upload: {@code perRule} maps the ledger rule key to what the rule was observed with; {@code incomplete} holds the
     * keys of rules that also carried flows no value set can hold. Returns empty rows when a set could not be sealed (the caller then
     * stores no value set at all, never a plain one).
     */
    static Optional<List<ValueSetRow>> build(Map<String, OfflineAnalysis.Traffic> perRule, Set<String> incomplete, ObservedValueSetSealer sealer) {
        return build(perRule, incomplete, sealer, VALUE_SET_MAX_ENTRIES);
    }

    /** {@link #build(Map, Set, ObservedValueSetSealer)} with the cell cap of the operator setting. */
    static Optional<List<ValueSetRow>> build(Map<String, OfflineAnalysis.Traffic> perRule, Set<String> incomplete, ObservedValueSetSealer sealer,
            int maxEntries) {
        List<ValueSetRow> rows = new ArrayList<>();
        try {
            for (var entry : perRule.entrySet()) {
                OfflineAnalysis.Traffic traffic = entry.getValue();
                if (incomplete.contains(entry.getKey())) {
                    for (Cell cell : List.of(Cell.SOURCE, Cell.DESTINATION, Cell.SERVICE)) rows.add(new ValueSetRow(entry.getKey(), cell, 0, true, null));
                    continue;
                }
                add(rows, entry.getKey(), Cell.SOURCE, addressEntries(traffic.source), sealer, maxEntries);
                add(rows, entry.getKey(), Cell.DESTINATION, addressEntries(traffic.destination), sealer, maxEntries);
                add(rows, entry.getKey(), Cell.SERVICE, serviceEntries(traffic.service), sealer, maxEntries);
            }
        } catch (RuntimeException unsealable) {
            return Optional.empty();
        }
        return Optional.of(rows);
    }

    private static void add(List<ValueSetRow> rows, String ruleKey, Cell cell, List<String> entries, ObservedValueSetSealer sealer,
            int maxEntries) {
        if (entries.isEmpty()) return;
        if (entries.size() > maxEntries) {
            rows.add(new ValueSetRow(ruleKey, cell, 0, true, null));
            return;
        }
        rows.add(new ValueSetRow(ruleKey, cell, entries.size(), false, sealer.seal(serialise(entries))));
    }

    /** {@code v1} then one entry per line; the entries are already in ascending order. */
    static byte[] serialise(List<String> entries) {
        StringBuilder text = new StringBuilder(FORMAT);
        for (String entry : entries) text.append('\n').append(entry);
        return text.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** The entries of sealed bytes; a payload that is not format {@value #FORMAT} is an {@link IllegalArgumentException}. */
    static List<String> parse(byte[] plain) {
        String[] lines = new String(plain, StandardCharsets.UTF_8).split("\n", -1);
        if (lines.length == 0 || !FORMAT.equals(lines[0])) throw new IllegalArgumentException("value set format is not " + FORMAT);
        List<String> entries = new ArrayList<>(lines.length - 1);
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].isEmpty()) throw new IllegalArgumentException("value set holds an empty entry");
            entries.add(lines[i]);
        }
        return entries;
    }

    /**
     * The observed IPv4 addresses (keys, unsigned 32-bit as long) as the minimal list of CIDR blocks that covers exactly them: each
     * run of consecutive addresses is split into the largest aligned blocks, so no address that was not observed is covered.
     */
    static List<String> addressEntries(NavigableMap<Long, Long> observed) {
        List<String> out = new ArrayList<>();
        Long start = null, previous = null;
        for (long address : observed.keySet()) {
            if (start != null && address == previous + 1) { previous = address; continue; }
            if (start != null) blocks(start, previous, out);
            start = address; previous = address;
        }
        if (start != null) blocks(start, previous, out);
        return out;
    }

    /** The largest aligned blocks of the run {@code from..to}, in ascending order. */
    static void blocks(long from, long to, List<String> out) {
        long next = from;
        while (next <= to) {
            long size = next == 0 ? 1L << 32 : Long.lowestOneBit(next);
            while (next + size - 1 > to) size >>= 1;
            out.add(dotted(next) + "/" + (32 - Long.numberOfTrailingZeros(size)));
            next += size;
        }
    }

    static String dotted(long address) {
        return ((address >> 24) & 255) + "." + ((address >> 16) & 255) + "." + ((address >> 8) & 255) + "." + (address & 255);
    }

    /** The observed services as merged port ranges per protocol: tcp first, then udp, ascending. */
    static List<String> serviceEntries(NavigableMap<Long, Long> observed) {
        List<String> out = new ArrayList<>();
        ranges(observed, "tcp", 0, out);
        ranges(observed, "udp", UDP_OFFSET, out);
        return out;
    }

    private static void ranges(NavigableMap<Long, Long> observed, String protocol, long offset, List<String> out) {
        Long start = null, previous = null;
        for (long key : observed.subMap(offset, true, offset + UDP_OFFSET - 1, true).keySet()) {
            long port = key - offset;
            if (start != null && port == previous + 1) { previous = port; continue; }
            if (start != null) out.add(range(protocol, start, previous));
            start = port; previous = port;
        }
        if (start != null) out.add(range(protocol, start, previous));
    }

    private static String range(String protocol, long from, long to) {
        return from == to ? protocol + "/" + from : protocol + "/" + from + "-" + to;
    }
}
