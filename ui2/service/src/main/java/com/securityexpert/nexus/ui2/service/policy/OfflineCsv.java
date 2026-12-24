package com.securityexpert.nexus.ui2.service.policy;

import java.io.*;
import java.nio.charset.*;
import java.util.*;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/** UTF-8 comma-separated (or, when asked, semicolon-separated) records, including escaped quotes and embedded newlines; never spools to disk. */
public final class OfflineCsv {
    public static final long MAX_BYTES = 100_000_000;
    public static final int MAX_ROWS = 2_000_000;
    public static final int MAX_RECORD = 65_536;
    public static final int MAX_COLUMNS = 256;
    public static final Set<String> REQUIRED = Set.of("source", "destination", "port", "protocol");
    public static final Set<String> FIELDS = Set.of("source", "destination", "port", "protocol", "time", "action",
        "sourceZone", "destinationZone", "rule", "count",
        // Binding columns (ROU ledger amendment D17): read only by OfflineRuleBinder, never by the analysis itself.
        "layer", "device",
        // Day-intake column (ROU ledger L5): the last time of an S1 row; the "time" column is its first time. Read only by RouLedgerDayIntake.
        "lastTime");
    public static final String GZIP_INVALID = "CSV_GZIP_INVALID: the file is not a valid gzip stream";
    /**
     * Streaming gzip reader for a ".csv.gz" upload. Hand its result to the constructor so the limit counts DECOMPRESSED bytes.
     * Members are read back to back as one stream; a bad header, a corrupt or cut member, a checksum or length mismatch and
     * any byte after the last member are refused with the fixed {@link #GZIP_INVALID} text (never a JDK message). Failures of
     * the underlying stream stay IOExceptions. Nothing is buffered beyond one 8 KB block.
     */
    public static InputStream gzip(InputStream raw) { return new StrictGzip(raw); }
    private static final class StrictGzip extends InputStream {
        private final InputStream raw; private final Inflater inflater = new Inflater(true); private final CRC32 crc = new CRC32();
        private final byte[] buffer = new byte[8192]; private int pos, lim; private boolean first = true, inMember, done; private long size;
        StrictGzip(InputStream raw) { this.raw = raw; }
        private static IllegalArgumentException invalid() { return new IllegalArgumentException(GZIP_INVALID); }
        private int next() throws IOException {
            if (pos >= lim) { int n = raw.read(buffer, 0, buffer.length); if (n <= 0) { if (n == 0) throw invalid(); return -1; } pos = 0; lim = n; }
            return buffer[pos++] & 0xff;
        }
        private int need() throws IOException { int b = next(); if (b < 0) throw invalid(); return b; }
        private long le(int bytes) throws IOException { long v = 0; for (int i = 0; i < bytes; i++) v |= (long) need() << (8 * i); return v; }
        /** @return false at a clean end of the stream (after at least one member) */
        private boolean header() throws IOException {
            int b = next();
            if (b < 0) { if (first) throw invalid(); return false; }
            if (b != 0x1f || need() != 0x8b || need() != 8) throw invalid();
            int flags = need(); if ((flags & 0xe0) != 0) throw invalid();
            le(6);
            if ((flags & 4) != 0) for (long n = le(2); n > 0; n--) need();
            if ((flags & 8) != 0) while (need() != 0) { }
            if ((flags & 16) != 0) while (need() != 0) { }
            if ((flags & 2) != 0) le(2);
            first = false; inMember = true; crc.reset(); size = 0; inflater.reset(); return true;
        }
        @Override public int read() throws IOException { byte[] one = new byte[1]; int n = read(one, 0, 1); return n < 0 ? -1 : one[0] & 0xff; }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            Objects.checkFromIndexSize(off, len, b.length); if (len == 0) return 0;
            while (!done) {
                if (!inMember && !header()) { done = true; break; }
                if (inflater.needsInput()) {
                    if (pos >= lim && next() >= 0) pos--;
                    if (pos >= lim) throw invalid();
                    inflater.setInput(buffer, pos, lim - pos); pos = lim;
                }
                int n;
                try { n = inflater.inflate(b, off, len); } catch (DataFormatException corrupt) { throw invalid(); }
                if (inflater.needsDictionary()) throw invalid();
                if (n > 0) { crc.update(b, off, n); size += n; }
                if (inflater.finished()) {
                    pos = lim - inflater.getRemaining();
                    if (le(4) != crc.getValue() || le(4) != (size & 0xffffffffL)) throw invalid();
                    inMember = false;
                }
                if (n > 0) return n;
            }
            return -1;
        }
        @Override public void close() throws IOException { inflater.end(); raw.close(); }
    }
    private final PushbackReader reader;
    private final char separator;
    public OfflineCsv(InputStream input, long limit) { this(input, limit, ','); }
    /** {@code separator}: ',' or, as spreadsheets of some locales write it, ';'. */
    public OfflineCsv(InputStream input, long limit, char separator) {
        this.separator = separator;
        reader = new PushbackReader(new BufferedReader(new InputStreamReader(limited(input, limit),
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT))), 1);
    }
    public static InputStream limited(InputStream input, long limit) {
        return new FilterInputStream(input) {
            long bytes;
            private void count(long n) { if (n > 0 && (bytes += n) > limit) throw new IllegalArgumentException("CSV_SIZE_LIMIT: maximum 100 MB"); }
            @Override public int read() throws IOException { int b = in.read(); if (b >= 0) count(1); return b; }
            @Override public int read(byte[] b, int off, int len) throws IOException { int n = in.read(b, off, len); count(n); return n; }
        };
    }
    public List<String> next() throws IOException {
        var row = new ArrayList<String>(); var field = new StringBuilder();
        boolean quoted = false, closed = false, touched = false; int size = 0;
        while (true) {
            int ch = reader.read();
            if (ch < 0) {
                if (quoted) throw new IllegalArgumentException("CSV_SYNTAX: unterminated quoted field");
                if (!touched) return null;
                row.add(field.toString());
                if (row.size() > MAX_COLUMNS) throw new IllegalArgumentException("CSV_COLUMN_LIMIT: maximum 256 columns");
                return row;
            }
            touched = true;
            if (++size > MAX_RECORD) throw new IllegalArgumentException("CSV_RECORD_LIMIT: maximum 65536 characters per record");
            if (ch == 0) throw new IllegalArgumentException("CSV_SYNTAX: binary input is not supported");
            if (quoted) {
                if (ch == '"') { quoted = false; closed = true; } else field.append((char) ch);
                continue;
            }
            if (closed && ch == '"') { field.append('"'); quoted = true; closed = false; continue; }
            if (ch == separator || ch == '\r' || ch == '\n') {
                row.add(field.toString()); field.setLength(0); closed = false;
                if (row.size() > MAX_COLUMNS) throw new IllegalArgumentException("CSV_COLUMN_LIMIT: maximum 256 columns");
                if (ch != separator) {
                    if (ch == '\r') { int next = reader.read(); if (next >= 0 && next != '\n') reader.unread(next); }
                    return row;
                }
                continue;
            }
            if (closed) throw new IllegalArgumentException("CSV_SYNTAX: unexpected character after quote");
            if (ch == '"') {
                if (!field.isEmpty()) throw new IllegalArgumentException("CSV_SYNTAX: unexpected quote");
                quoted = true;
            } else field.append((char) ch);
        }
    }
    public static Map<String, Integer> mapping(List<String> headers, Map<String, String> requested) {
        if (headers == null || headers.isEmpty()) throw new IllegalArgumentException("CSV_HEADER: header is required");
        if (headers.get(0).startsWith("\uFEFF")) headers.set(0, headers.get(0).substring(1));
        if (headers.size() > MAX_COLUMNS || headers.stream().anyMatch(String::isBlank) || new HashSet<>(headers).size() != headers.size())
            throw new IllegalArgumentException("CSV_HEADER: headers must be unique and nonempty");
        if (requested == null || !FIELDS.containsAll(requested.keySet()) || !requested.keySet().containsAll(REQUIRED))
            throw new IllegalArgumentException("CSV_MAPPING: source, destination, port and protocol are required");
        var result = new LinkedHashMap<String, Integer>(); var selected = new HashSet<String>();
        requested.forEach((field, header) -> {
            if (header == null || !headers.contains(header) || !selected.add(header))
                throw new IllegalArgumentException("CSV_MAPPING: select a different existing column for each field");
            result.put(field, headers.indexOf(header));
        });
        return result;
    }
}
