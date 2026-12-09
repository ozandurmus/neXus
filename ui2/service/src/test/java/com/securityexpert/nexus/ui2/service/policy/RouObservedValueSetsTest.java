package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The compression, the cap and the sealing of the observed value sets (amendment sections 3 and 10) over synthetic addresses
 * (192.0.2.0/24, 198.51.100.0/24). The master key is built here at run time.
 */
class RouObservedValueSetsTest {
    static ObservedValueSetSealer sealer() {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        return new ObservedValueSetSealer(ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
    }

    static long ip(String a) {
        long out = 0;
        for (String p : a.split("\\.")) out = (out << 8) | Integer.parseInt(p);
        return out;
    }

    static NavigableMap<Long, Long> addresses(String... values) {
        NavigableMap<Long, Long> map = new TreeMap<>();
        for (String v : values) map.put(ip(v), 1L);
        return map;
    }

    static OfflineAnalysis.Traffic traffic() {
        var rule = new Rule("r1", "u", 1, "RULE-SYNTH-1", true, null, null, null, null, "allow", "Log", "", Map.of());
        return new OfflineAnalysis.Traffic(new Section("sec", "S", "Shared", null, List.of(rule)), rule);
    }

    // ---- compression golden cases

    @Test void aSingleHostIsAHostBlock() {
        assertEquals(List.of("192.0.2.8/32"), RouObservedValueSets.addressEntries(addresses("192.0.2.8")));
    }

    @Test void contiguousAddressesMergeIntoTheLargestAlignedBlocks() {
        assertEquals(List.of("192.0.2.8/29"), RouObservedValueSets.addressEntries(
            addresses("192.0.2.8", "192.0.2.9", "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15")));
        // A run that starts off the block boundary splits at the boundary, never covers an address that was not observed.
        assertEquals(List.of("192.0.2.9/32", "192.0.2.10/31", "192.0.2.12/32"),
            RouObservedValueSets.addressEntries(addresses("192.0.2.9", "192.0.2.10", "192.0.2.11", "192.0.2.12")));
    }

    @Test void aGapKeepsTwoSeparateEntries() {
        assertEquals(List.of("192.0.2.8/32", "192.0.2.10/32"), RouObservedValueSets.addressEntries(addresses("192.0.2.10", "192.0.2.8")));
        assertEquals(List.of("192.0.2.0/30", "192.0.2.5/32"), RouObservedValueSets.addressEntries(
            addresses("192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.5")));
    }

    @Test void theWholeAddressSpaceEndsAreHandled() {
        assertEquals(List.of("0.0.0.0/32"), RouObservedValueSets.addressEntries(addresses("0.0.0.0")));
        assertEquals(List.of("255.255.255.255/32"), RouObservedValueSets.addressEntries(addresses("255.255.255.255")));
    }

    @Test void servicesMergeToPortRangesPerProtocolTcpFirst() {
        NavigableMap<Long, Long> services = new TreeMap<>();
        for (long port : new long[]{80, 81, 82, 443}) services.put(port, 1L);
        services.put(65536L + 53, 1L);
        services.put(65536L + 5353, 1L); services.put(65536L + 5354, 1L);
        assertEquals(List.of("tcp/80-82", "tcp/443", "udp/53", "udp/5353-5354"), RouObservedValueSets.serviceEntries(services));
        // The same port number on both protocols stays two entries.
        NavigableMap<Long, Long> both = new TreeMap<>(Map.of(53L, 1L, 65536L + 53, 1L));
        assertEquals(List.of("tcp/53", "udp/53"), RouObservedValueSets.serviceEntries(both));
    }

    @Test void serialiseAndParseRoundTripWithTheFormatLineFirst() {
        List<String> entries = List.of("192.0.2.8/32", "192.0.2.10/32");
        byte[] bytes = RouObservedValueSets.serialise(entries);
        assertEquals("v1\n192.0.2.8/32\n192.0.2.10/32", new String(bytes, StandardCharsets.UTF_8));
        assertEquals(entries, RouObservedValueSets.parse(bytes));
        assertThrows(IllegalArgumentException.class, () -> RouObservedValueSets.parse("v2\nx".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> RouObservedValueSets.parse("v1\n\n".getBytes(StandardCharsets.UTF_8)));
    }

    // ---- rows, cap and seal

    @Test void anEmptyCellGetsNoRowAndTheOrderIsDeterministic() {
        var traffic = traffic();
        traffic.source.put(ip("192.0.2.10"), 1L); traffic.source.put(ip("192.0.2.8"), 1L);
        traffic.destination.put(ip("198.51.100.8"), 1L);
        // no service observed
        Map<String, OfflineAnalysis.Traffic> perRule = new LinkedHashMap<>();
        perRule.put("rule-key-1", traffic);
        var rows = RouObservedValueSets.build(perRule, Set.of(), sealer()).orElseThrow();
        assertEquals(List.of(Cell.SOURCE, Cell.DESTINATION), rows.stream().map(ValueSetRow::cell).toList());
        assertEquals(2, rows.get(0).entryCount()); assertEquals(1, rows.get(1).entryCount());
        assertFalse(rows.get(0).tooDiverse());
        assertEquals(List.of("192.0.2.8/32", "192.0.2.10/32"), RouObservedValueSets.parse(sealer().open(rows.get(0).sealed())));
    }

    @Test void theCapFlipsTooDiverseAndDropsTheSeal() {
        var traffic = traffic();
        // Every second address: one block each, so the range count is the address count.
        for (int i = 0; i < RouObservedValueSets.VALUE_SET_MAX_ENTRIES; i++) traffic.source.put(ip("198.51.100.0") + 2L * i, 1L);
        var atCap = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer()).orElseThrow();
        assertEquals(1, atCap.size()); assertFalse(atCap.get(0).tooDiverse()); assertNotNull(atCap.get(0).sealed());
        traffic.source.put(ip("198.51.100.0") + 2L * RouObservedValueSets.VALUE_SET_MAX_ENTRIES, 1L);
        var over = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer()).orElseThrow();
        assertEquals(1, over.size());
        assertTrue(over.get(0).tooDiverse()); assertNull(over.get(0).sealed());
        // The storage check wants entry count 0 on a set that is not kept.
        assertEquals(0, over.get(0).entryCount());
    }

    @Test void theCellCapIsTheOperatorSettingLoweredMakesTheSameFixtureTooDiverseRaisedKeepsIt() {
        var traffic = traffic();
        for (int i = 0; i < 12; i++) traffic.source.put(ip("198.51.100.0") + 2L * i, 1L);
        var kept = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer(), 12).orElseThrow();
        assertFalse(kept.get(0).tooDiverse(), "12 ranges at a cap of 12 are kept");
        assertEquals(12, kept.get(0).entryCount());
        var lowered = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer(), 11).orElseThrow();
        assertTrue(lowered.get(0).tooDiverse(), "12 ranges over a cap of 11 are too diverse");
        assertNull(lowered.get(0).sealed());
        assertEquals(0, lowered.get(0).entryCount());
        var raised = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer(), 1000).orElseThrow();
        assertFalse(raised.get(0).tooDiverse());
    }

    @Test void theSealedBytesNeverHoldAPlainEntry() {
        var traffic = traffic();
        traffic.source.put(ip("192.0.2.8"), 1L);
        traffic.service.put(443L, 1L);
        var rows = RouObservedValueSets.build(Map.of("k", traffic), Set.of(), sealer()).orElseThrow();
        for (ValueSetRow row : rows) {
            assertTrue(ArtefactStoreCipher.isStreamable(row.sealed().payload()));
            String payload = new String(row.sealed().payload(), StandardCharsets.ISO_8859_1);
            String wrapped = new String(row.sealed().wrappedDataKey(), StandardCharsets.ISO_8859_1);
            // Check multi-byte plaintext sequences rather than the 2-byte "v1" alone, which collides with
            // ~190 bytes of random AES-GCM ciphertext/nonce/tag about 1 in 345 runs.
            for (String plain : List.of("192.0.2.8", "192.0.2", "tcp/443", "v1\n192.0.2.8/32", "v1\ntcp/443")) {
                assertFalse(payload.contains(plain), plain);
                assertFalse(wrapped.contains(plain), plain);
            }
            assertFalse(row.toString().contains("192.0.2.8"));
        }
    }

    @Test void aRuleWithFlowsTheSetCannotHoldIsTooDiverseInEveryCell() {
        var traffic = traffic();
        traffic.source.put(ip("192.0.2.8"), 1L);
        var rows = RouObservedValueSets.build(Map.of("k", traffic), Set.of("k"), sealer()).orElseThrow();
        assertEquals(List.of(Cell.SOURCE, Cell.DESTINATION, Cell.SERVICE), rows.stream().map(ValueSetRow::cell).toList());
        for (ValueSetRow row : rows) { assertTrue(row.tooDiverse()); assertNull(row.sealed()); assertEquals(0, row.entryCount()); }
    }

    @Test void anUnsealableSetGivesNoRowsAtAll() {
        var traffic = traffic();
        traffic.source.put(ip("192.0.2.8"), 1L);
        ObservedValueSetSealer broken = org.mockito.Mockito.mock(ObservedValueSetSealer.class);
        org.mockito.Mockito.when(broken.seal(org.mockito.ArgumentMatchers.any())).thenThrow(new IllegalStateException("synthetic"));
        assertTrue(RouObservedValueSets.build(Map.of("k", traffic), Set.of(), broken).isEmpty());
    }
}
