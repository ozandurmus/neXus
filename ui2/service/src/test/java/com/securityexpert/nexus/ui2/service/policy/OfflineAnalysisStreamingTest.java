package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/**
 * ROU contract section 3 (docs/design/ROU_MEMORY_MEASUREMENT_2026_11_30.md): the upload is read once, as a stream, and a count column
 * (one row standing for N identical flows) is the same as N rows. The memory figures themselves come from {@link OfflineAnalysisMeasure}.
 */
class OfflineAnalysisStreamingTest {
    static final String ROW = "192.0.2.8,198.51.100.8,443,tcp\n";
    static final Map<String, String> MAPPING = OfflineAnalysisTest.MAPPING;

    /** A log that never ends: rows are made on demand and the number of bytes handed out is counted. */
    static final class Endless extends InputStream {
        final byte[] head = OfflineAnalysisTest.HEADER.getBytes(StandardCharsets.UTF_8), row = ROW.getBytes(StandardCharsets.UTF_8); long served;
        @Override public int read() { byte[] one = new byte[1]; read(one, 0, 1); return one[0] & 0xff; }
        @Override public int read(byte[] out, int off, int len) {
            for (int i = 0; i < len; i++) { long at = served + i; out[off + i] = at < head.length ? head[(int) at] : row[(int) ((at - head.length) % row.length)]; }
            served += len; return len;
        }
    }
    /** Counts the bytes that were actually pulled from the underlying stream. */
    static final class Counting extends FilterInputStream {
        long bytes; Counting(InputStream in) { super(in); }
        @Override public int read() throws IOException { int b = super.read(); if (b >= 0) bytes++; return b; }
        @Override public int read(byte[] b, int o, int l) throws IOException { int n = super.read(b, o, l); if (n > 0) bytes += n; return n; }
    }

    @Test void theRowLimitStopsAnEndlessLogAfterOnePass() {
        var snapshot = pan(rule("r1", "any", "any", "allow", true)); var endless = new Endless();
        var refused = assertThrows(IllegalArgumentException.class, () -> OfflineAnalysis.analyze(snapshot, endless, MAPPING, Long.MAX_VALUE, 1000));
        assertTrue(refused.getMessage().startsWith("CSV_ROW_LIMIT"));
        // 1001 rows plus the reader's own read-ahead; a reader that held or pre-read the file would never come back from an endless one.
        assertTrue(endless.served < 1001L * ROW.length() + 64 * 1024, "bytes pulled: " + endless.served);
    }
    @Test void theSizeLimitStopsAnEndlessLogAtTheLimit() {
        var snapshot = pan(rule("r1", "any", "any", "allow", true)); var endless = new Endless();
        var refused = assertThrows(IllegalArgumentException.class, () -> OfflineAnalysis.analyze(snapshot, endless, MAPPING, 1_000_000, Integer.MAX_VALUE));
        assertTrue(refused.getMessage().startsWith("CSV_SIZE_LIMIT"));
        assertTrue(endless.served <= 1_000_000 + 64 * 1024, "bytes pulled: " + endless.served);
    }
    @Test void aGzipLogIsInflatedWhileItIsReadAndTheLimitCountsDecompressedBytes() throws Exception {
        // About 60 MB of rows that deflate to well under 1 MB: the decompressed-size limit must trip long before the end of the compressed body.
        var packed = new ByteArrayOutputStream(); byte[] chunk = (ROW.repeat(2000)).getBytes(StandardCharsets.UTF_8);
        try (var gz = new GZIPOutputStream(packed)) { gz.write(OfflineAnalysisTest.HEADER.getBytes(StandardCharsets.UTF_8)); for (int i = 0; i < 1000; i++) gz.write(chunk); }
        long total = packed.size(); assertTrue(total < 1_000_000, "compressed size " + total);
        var counted = new Counting(new ByteArrayInputStream(packed.toByteArray()));
        var snapshot = pan(rule("r1", "any", "any", "allow", true));
        var refused = assertThrows(IllegalArgumentException.class, () -> OfflineAnalysis.analyze(snapshot, OfflineCsv.gzip(counted), MAPPING, 1_000_000, Integer.MAX_VALUE));
        assertTrue(refused.getMessage().startsWith("CSV_SIZE_LIMIT"));
        assertTrue(counted.bytes < total / 2, "compressed bytes pulled " + counted.bytes + " of " + total);
        // And the whole body, within the limit, gives the same answer as the plain text.
        String text = OfflineAnalysisTest.HEADER + ROW.repeat(5000); var both = new ByteArrayOutputStream();
        try (var gz = new GZIPOutputStream(both)) { gz.write(text.getBytes(StandardCharsets.UTF_8)); }
        var plain = OfflineAnalysis.analyze(snapshot, OfflineAnalysisTest.csv(text), MAPPING);
        var zipped = OfflineAnalysis.analyze(snapshot, OfflineCsv.gzip(new ByteArrayInputStream(both.toByteArray())), MAPPING);
        assertEquals(plain, zipped); assertEquals(5000L, zipped.get("rowCount"));
    }

    // ---------------------------------------------------------------- the count column
    record Tuple(String source, String destination, String port, String protocol, String rule, String time, int count) {
        String row(boolean counted, int copy) { return String.join(",", source, destination, port, protocol, rule, time) + (counted ? "," + count : "") + "\n"; }
    }
    static List<Tuple> tuples(long seed) {
        var random = new Random(seed); var out = new ArrayList<Tuple>();
        String[] sources = {"192.0.2.8", "192.0.2.9", "192.0.2.77", "203.0.113.8", "2001:db8::1"}, destinations = {"198.51.100.8", "198.51.100.9"};
        String[] ports = {"443", "53", "80"}, protocols = {"tcp", "udp", "6", "icmp"}, rules = {"r1", "r2", "", "other", "OBJ-RULE-r1"};
        String[] times = {"2026-10-09T10:00:00Z", "2026-10-09T11:30:00Z", "1791540000", "2026-10-10T01:00:00Z"};
        for (int i = 0; i < 60; i++) out.add(new Tuple(sources[random.nextInt(sources.length)], destinations[random.nextInt(destinations.length)],
            ports[random.nextInt(ports.length)], protocols[random.nextInt(protocols.length)], rules[random.nextInt(rules.length)], times[random.nextInt(times.length)], 1 + random.nextInt(9)));
        return out;
    }
    static PolicySnapshot snapshot() {
        var objects = objects(); objects.put("other", object("other", "address", "ipv4-address: 192.0.2.9"));
        objects.put("group", new PolicyObject("group", "GROUP-SYNTHETIC", "group", List.of("net", "other", "host"), List.of(), "RESOLVED"));
        var original = pan(rule("r1", "group", "port", "allow", true), rule("r2", "any", "any", "deny", true));
        return new PolicySnapshot(original.metadata(), original.sections(), objects);
    }
    static InputStream log(List<Tuple> tuples, boolean counted) {
        var text = new StringBuilder("src,dst,port,proto,rule,time" + (counted ? ",count" : "") + "\n");
        // Raw form: a tuple that stands for N flows is written N times, in an interleaved order (the result must not depend on the order).
        if (counted) for (var t : tuples) text.append(t.row(true, 0));
        else for (int copy = 0; copy < 9; copy++) for (var t : tuples) if (copy < t.count()) text.append(t.row(false, copy));
        return OfflineAnalysisTest.csv(text.toString());
    }
    static Map<String, String> mapping(boolean counted) {
        var mapping = new HashMap<>(MAPPING); mapping.put("rule", "rule"); mapping.put("time", "time"); if (counted) mapping.put("count", "count"); return mapping;
    }
    @Test void aCountColumnIsExactlyThatManyIdenticalRows() throws Exception {
        for (long seed = 1; seed <= 12; seed++) for (String rule : new String[]{null, "r1", "r2"}) {
            var tuples = tuples(seed);
            var raw = new LinkedHashMap<>(OfflineAnalysis.analyze(snapshot(), log(tuples, false), mapping(false), rule));
            var counted = new LinkedHashMap<>(OfflineAnalysis.analyze(snapshot(), log(tuples, true), mapping(true), rule));
            long flows = tuples.stream().mapToLong(Tuple::count).sum();
            assertEquals(flows, (Long) raw.get("rowCount"), "raw rows are flows"); assertEquals((long) tuples.size(), (Long) counted.get("rowCount"));
            assertEquals(flows, (Long) counted.get("flowCount"), "flows are the sum of the count column");
            raw.remove("rowCount"); counted.remove("rowCount");
            assertEquals(raw, counted, "seed " + seed + " rule " + rule);
        }
    }
    @Test void aCountOfOneBillionIsSummedWithoutOverflowAndOneBillionAndOneIsRefused() throws Exception {
        var snapshot = pan(rule("r1", "any", "any", "allow", true)); var mapping = new HashMap<>(MAPPING); mapping.put("count", "n");
        String text = "src,dst,port,proto,n\n" + "192.0.2.8,198.51.100.8,443,tcp,1000000000\n".repeat(5) + "192.0.2.8,198.51.100.8,443,tcp,1000000001\n";
        var result = OfflineAnalysis.analyze(snapshot, OfflineAnalysisTest.csv(text), mapping);
        assertEquals(5_000_000_000L, result.get("flowCount")); assertEquals(5_000_000_000L, OfflineAnalysisTest.rules(result).get(0).get("flowCount")); assertEquals(1L, result.get("invalidRows"));
    }
}
