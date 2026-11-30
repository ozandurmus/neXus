package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/**
 * Memory and speed measurement of the Rule object usage log reader (docs/design/ROU_MEMORY_MEASUREMENT_2026_11_30.md).
 * A standalone program, not a test: it is run in its own JVM with the service's production heap flags, so the numbers are not
 * those of the 768 MB unit-test JVM. The log is generated while it is read (never a file, never a big array), the row limits
 * of today's upload route are lifted for the run, and nothing is printed except aggregate counters and heap figures.
 *
 * <pre>
 * mode=gen|parse|whole|one   gen = generator only, parse = generator + CSV reader, whole / one = the real analysis
 * shape=raw|tuples           raw = one row per flow; tuples = distinct tuples, each with a count column
 * rows=N                     rows in the file
 * population=N               raw only: number of distinct tuples the rows are drawn from
 * sources=N destinations=N ports=N   distinct values per dimension (the tuple space is their product)
 * fillers=N                  N further rules in front of the allow rules that no row matches (a larger policy; default 0)
 * gzip=true                  the file is gzip-compressed on the fly and read through OfflineCsv.gzip
 * checkpoint=N               every N rows, force a full GC from the reading thread and record the retained heap (0 = off)
 * </pre>
 */
public final class OfflineAnalysisMeasure {
    private OfflineAnalysisMeasure() {}
    static final int RULES = 100;
    static final String HEADER_RAW = "src,dst,port,proto,time\n", HEADER_TUPLES = "src,dst,port,proto,time,count\n";
    static final long BASE_TIME = 1_795_000_000L; // 2026-11-17, epoch seconds; rows spread over one day from here

    /** One address net 10.k.0.0/16 per allow rule r0..r99, then a catch-all deny; every tcp row from 10.0.0.0/8 reaches an allow rule. */
    static PolicySnapshot policy(int fillers) {
        var objects = new HashMap<String, PolicyObject>(objects());
        var rules = new ArrayList<Rule>();
        objects.put("tcpall", object("tcpall", "service", "protocol/tcp/port: 1-65535"));
        for (int k = 0; k < fillers; k++) { // 192.168.x.y/32 never occurs in the generated log
            objects.put("fill" + k, object("fill" + k, "address", "ipv4-address: 192.168." + (k / 250 % 250) + "." + (k % 250 + 1)));
            rules.add(rule("f" + k, "fill" + k, "tcpall", "allow", true));
        }
        for (int k = 0; k < RULES; k++) {
            objects.put("net" + k, object("net" + k, "address", "ip-netmask: 10." + k + ".0.0/16"));
            rules.add(rule("r" + k, "net" + k, "tcpall", "allow", true));
        }
        rules.add(rule("rdeny", "any", "any", "deny", true));
        var base = PolicyLookupTest.pan(rules.toArray(Rule[]::new));
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }

    /** Deterministic log source: bytes are written into a small buffer on demand; the whole log never exists in memory. */
    static final class Log extends InputStream {
        final boolean tuples; final long rows, population; final int sources, destinations, ports; final long checkpoint;
        final byte[] header; long row; byte[] buf = new byte[1 << 16]; int pos, lim; boolean headerSent;
        final List<long[]> retained = new ArrayList<>(); // {rows read, retained heap bytes after a forced GC}
        long generated, bytesMade;
        Log(boolean tuples, long rows, long population, int sources, int destinations, int ports, long checkpoint) {
            this.tuples = tuples; this.rows = rows; this.population = population; this.sources = sources; this.destinations = destinations;
            this.ports = ports; this.checkpoint = checkpoint;
            header = (tuples ? HEADER_TUPLES : HEADER_RAW).getBytes(StandardCharsets.UTF_8);
        }
        static long mix(long x) { x += 0x9E3779B97F4A7C15L; x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L; x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL; return x ^ (x >>> 31); }
        @Override public int read() { byte[] one = new byte[1]; return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff; }
        @Override public int read(byte[] out, int off, int len) {
            if (len == 0) return 0;
            if (pos >= lim) { if (!fill()) return -1; }
            int n = Math.min(len, lim - pos); System.arraycopy(buf, pos, out, off, n); pos += n; return n;
        }
        private boolean fill() {
            pos = 0; lim = 0;
            if (!headerSent) { headerSent = true; System.arraycopy(header, 0, buf, 0, header.length); lim = header.length; }
            while (row < rows && lim < buf.length - 128) { line(); row++; if (checkpoint > 0 && row % checkpoint == 0) checkpoint(); }
            generated = row; bytesMade += lim;
            return lim > 0;
        }
        private void checkpoint() {
            System.gc(); var heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
            retained.add(new long[]{row, heap.getUsed()});
        }
        private void line() {
            long h = mix(row);
            long t = tuples ? row : Long.remainderUnsigned(h, population);
            long s = t % sources, d = (t / sources) % destinations, p = (t / ((long) sources * destinations)) % ports;
            long ip = 0x0A000000L + (s * 5003L) % (65536L * RULES);
            ip(ip); buf[lim++] = ',';
            ip(0xAC100000L + d); buf[lim++] = ',';
            num(1024 + p); buf[lim++] = ',';
            if (t % 7 == 0) { buf[lim++] = 'u'; buf[lim++] = 'd'; buf[lim++] = 'p'; } else { buf[lim++] = 't'; buf[lim++] = 'c'; buf[lim++] = 'p'; }
            buf[lim++] = ',';
            num(BASE_TIME + Long.remainderUnsigned(mix(h), 86_400));
            if (tuples) { buf[lim++] = ','; num(1 + Long.remainderUnsigned(mix(h + 1), 1000)); }
            buf[lim++] = '\n';
        }
        private void ip(long v) { num(v >>> 24); buf[lim++] = '.'; num((v >>> 16) & 255); buf[lim++] = '.'; num((v >>> 8) & 255); buf[lim++] = '.'; num(v & 255); }
        private void num(long v) {
            int start = lim; do { buf[lim++] = (byte) ('0' + v % 10); v /= 10; } while (v > 0);
            for (int a = start, b = lim - 1; a < b; a++, b--) { byte x = buf[a]; buf[a] = buf[b]; buf[b] = x; }
        }
    }

    /** Peak of heap use over the run (sampled every 20 ms, garbage included) and the highest use directly after any collection. */
    static final class HeapWatch implements Runnable {
        volatile boolean stop; volatile long peakUsed; volatile long maxAfterGc; Thread thread;
        long gcCount;
        void start() {
            for (var bean : ManagementFactory.getGarbageCollectorMXBeans()) if (bean instanceof javax.management.NotificationEmitter emitter)
                emitter.addNotificationListener((n, h) -> {
                    var data = (javax.management.openmbean.CompositeData) n.getUserData();
                    var info = com.sun.management.GarbageCollectionNotificationInfo.from(data);
                    long used = 0; for (var e : info.getGcInfo().getMemoryUsageAfterGc().entrySet()) if (isHeap(e.getKey())) used += e.getValue().getUsed();
                    synchronized (this) { gcCount++; if (used > maxAfterGc) maxAfterGc = used; }
                }, null, null);
            thread = new Thread(this, "heap-watch"); thread.setDaemon(true); thread.start();
        }
        static boolean isHeap(String pool) { return pool.contains("Eden") || pool.contains("Survivor") || pool.contains("Old") || pool.contains("Tenured") || pool.contains("Gen"); }
        @Override public void run() {
            var bean = ManagementFactory.getMemoryMXBean();
            while (!stop) { long used = bean.getHeapMemoryUsage().getUsed(); if (used > peakUsed) peakUsed = used;
                try { Thread.sleep(20); } catch (InterruptedException e) { return; } }
        }
    }

    /** SHA-256 (first 12 hex digits) of the whole result with every map in key order: the same input must give the same value before and after a change. */
    static String fingerprint(Map<String, Object> result) throws Exception {
        var json = new com.fasterxml.jackson.databind.ObjectMapper().configure(com.fasterxml.jackson.databind.SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
        var digest = java.security.MessageDigest.getInstance("SHA-256").digest(json.writeValueAsBytes(result));
        return HexFormat.of().formatHex(digest, 0, 6);
    }

    public static void main(String[] args) throws Exception {
        var o = new HashMap<String, String>();
        for (String a : args) { int i = a.indexOf('='); o.put(a.substring(0, i), a.substring(i + 1)); }
        String mode = o.getOrDefault("mode", "whole"), shape = o.getOrDefault("shape", "raw"); boolean tuples = shape.equals("tuples"), gzip = o.getOrDefault("gzip", "false").equals("true");
        long rows = Long.parseLong(o.getOrDefault("rows", "2000000")), population = Long.parseLong(o.getOrDefault("population", "100000")), checkpoint = Long.parseLong(o.getOrDefault("checkpoint", "0"));
        int sources = Integer.parseInt(o.getOrDefault("sources", "5000")), destinations = Integer.parseInt(o.getOrDefault("destinations", "1000")), ports = Integer.parseInt(o.getOrDefault("ports", "50"));
        var snapshot = policy(Integer.parseInt(o.getOrDefault("fillers", "0")));
        var log = new Log(tuples, rows, population, sources, destinations, ports, checkpoint);
        InputStream source = log;
        if (gzip) {
            var pipe = new PipedInputStream(1 << 16); var sink = new PipedOutputStream(pipe);
            var pump = new Thread(() -> { try (var z = new GZIPOutputStream(sink, 1 << 16)) { log.transferTo(z); } catch (IOException e) { throw new UncheckedIOException(e); } }, "gzip-pump");
            pump.setDaemon(true); pump.start(); source = OfflineCsv.gzip(pipe);
        }
        final InputStream in = source;
        var mapping = new HashMap<>(Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "time", "time"));
        if (tuples) mapping.put("count", "count");
        System.gc(); var watch = new HeapWatch(); watch.start();
        long baseline = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
        var os = (com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean(); long cpuStarted = os.getProcessCpuTime();
        long started = System.nanoTime(); String outcome = "OK"; long rowCount = -1, flows = -1, attributed = -1, aggregates = -1; String sha = "-";
        try (in) {
            if (mode.equals("gen")) { byte[] drain = new byte[1 << 16]; while (in.read(drain) >= 0) { } rowCount = rows; }
            else if (mode.equals("parse")) {
                var csv = new OfflineCsv(in, Long.MAX_VALUE); csv.next(); long n = 0; while (csv.next() != null) n++; rowCount = n;
            } else {
                var result = OfflineAnalysis.analyze(snapshot, in, mapping, Long.MAX_VALUE, Integer.MAX_VALUE, mode.equals("one") ? "r" + o.getOrDefault("rule", "7") : null);
                sha = fingerprint(result); aggregates = 0;
                for (var rule : OfflineAnalysisTest.rules(result)) aggregates += (Integer) rule.get("distinctSources") + (Integer) rule.get("distinctDestinations") + (Integer) rule.get("distinctServices"); rowCount = (Long) result.get("rowCount"); flows = (Long) result.get("flowCount"); attributed = (Long) result.get("attributedFlows");
            }
        } catch (IllegalArgumentException refused) { outcome = refused.getMessage().split(":")[0]; }
        catch (OutOfMemoryError oom) { outcome = "OUT_OF_MEMORY"; }
        double seconds = (System.nanoTime() - started) / 1e9, cpu = (os.getProcessCpuTime() - cpuStarted) / 1e9; watch.stop = true;
        var heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        System.gc(); long after = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
        long mb = 1 << 20; var line = new StringBuilder();
        line.append(String.join(" ", args)).append(String.format(Locale.ROOT, " | outcome=%s rows=%d flows=%d attributed=%d aggregates=%d resultSha=%s bytes=%d seconds=%.1f rowsPerSecond=%.0f secondsPerMillionRows=%.2f cpuSecondsPerMillionRows=%.2f"
                + " heapMaxMiB=%d peakUsedMiB=%d maxAfterGcMiB=%d gcCount=%d startMiB=%d",
            outcome, rowCount, flows, attributed, aggregates, sha, log.bytesMade, seconds, rows / seconds, seconds / (rows / 1e6), cpu / (rows / 1e6), heap.getMax() / mb, watch.peakUsed / mb, watch.maxAfterGc / mb, watch.gcCount, baseline / mb));
        if (!log.retained.isEmpty()) {
            line.append(" retainedMiBAtRows=");
            for (var r : log.retained) line.append(r[0]).append(':').append(Math.max(0, (r[1] - baseline) / mb)).append(' ');
        }
        System.out.println(line.toString().trim());
    }
}
