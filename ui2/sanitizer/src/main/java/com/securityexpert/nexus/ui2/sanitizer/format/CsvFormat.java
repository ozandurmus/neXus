package com.securityexpert.nexus.ui2.sanitizer.format;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

import com.securityexpert.nexus.ui2.sanitizer.core.HostHeaders;
import com.securityexpert.nexus.ui2.sanitizer.core.SerialRule;

/**
 * CSV, record by record in bounded memory (DATA_SANITIZER_CONTRACT.md §1 "CSV / XLSX: cell by cell"). Quoted fields
 * may hold delimiters, doubled quotes and line breaks. A field whose value the rules leave unchanged is written back
 * byte for byte; a changed one is written with the quoting it had (quoted fields stay quoted, an unquoted field is
 * quoted only if its new value needs it). Delimiters and record terminators are copied exactly. A header cell such
 * as {@code hostname} or {@code device} makes the bare values of its column host names; one such as {@code serial}
 * or {@code S/N} makes every value of its column a serial ({@code SerialRule}); one such as {@code layer_name} or
 * {@code originsicname} makes every value of its column an organisation name ({@link HostHeaders#isNameHeader}).
 */
public final class CsvFormat {

    static final int MAX_FIELD = 16 * 1024 * 1024;

    private record Field(String raw, String value, boolean quoted) {
    }

    private CsvFormat() {
    }

    /**
     * Picks the delimiter whose field count is the same (and above one) on the first records of {@code head}, or
     * {@code 0}. Quoted fields may span lines; the last, possibly cut, record is not used.
     */
    public static char sniffDelimiter(String head) {
        char best = 0;
        int bestCount = 1;
        for (char d : new char[] {',', ';', '\t', '|'}) {
            List<Integer> counts = recordFieldCounts(head, d, 50);
            if (counts.size() < 2) continue;
            int expected = counts.get(0);
            boolean consistent = counts.stream().allMatch(c -> c == expected);
            if (consistent && expected > bestCount) {
                best = d;
                bestCount = expected;
            }
        }
        return best;
    }

    /** Field counts of the complete, non-empty records at the start of {@code head}. */
    private static List<Integer> recordFieldCounts(String head, char d, int max) {
        List<Integer> out = new ArrayList<>();
        int fields = 1;
        boolean quoted = false;
        boolean empty = true;
        for (int i = 0; i < head.length() && out.size() < max; i++) {
            char c = head.charAt(i);
            if (c == '"') {
                quoted = !quoted;
                empty = false;
            } else if (!quoted && c == d) {
                fields++;
                empty = false;
            } else if (!quoted && (c == '\n' || c == '\r')) {
                if (!empty) out.add(fields);
                fields = 1;
                empty = true;
            } else {
                empty = false;
            }
        }
        return out;
    }

    /** @return the number of records processed */
    public static long process(InputStream in, OutputStream out, TextEncoding encoding, char delimiter,
            ValueRewriter rewriter) throws IOException {
        if (encoding.bomBytes() > 0) out.write(in.readNBytes(encoding.bomBytes()));
        Reader reader = new BufferedReader(new InputStreamReader(in, encoding.charset().newDecoder()), 1 << 16);
        Writer writer = new BufferedWriter(new OutputStreamWriter(out, encoding.charset().newEncoder()), 1 << 16);
        List<List<Field>> records = new ArrayList<>();
        List<String> terminators = new ArrayList<>();
        BitSet hostColumns = null;
        BitSet serialColumns = new BitSet();
        BitSet nameColumns = new BitSet();
        long chars = 0;
        long count = 0;
        Parser parser = new Parser(reader, delimiter);
        List<Field> record;
        while ((record = parser.next()) != null) {
            records.add(record);
            terminators.add(parser.terminator);
            for (Field f : record) chars += f.raw().length();
            count++;
            if (hostColumns == null) {
                hostColumns = new BitSet();
                for (int i = 0; i < record.size(); i++) {
                    if (HostHeaders.isHostHeader(record.get(i).value())) hostColumns.set(i);
                    if (SerialRule.isSerialKey(record.get(i).value())) serialColumns.set(i);
                    else if (HostHeaders.isNameHeader(record.get(i).value())) nameColumns.set(i);
                }
                flush(records, terminators, rewriter, writer, delimiter, new BitSet(), new BitSet(), new BitSet());
                chars = 0;
                continue;
            }
            if (records.size() >= ValueRewriter.BATCH_VALUES / 4 || chars >= ValueRewriter.BATCH_CHARS) {
                flush(records, terminators, rewriter, writer, delimiter, hostColumns, serialColumns, nameColumns);
                chars = 0;
            }
        }
        flush(records, terminators, rewriter, writer, delimiter, hostColumns == null ? new BitSet() : hostColumns, serialColumns, nameColumns);
        writer.flush();
        return count;
    }

    private static void flush(List<List<Field>> records, List<String> terminators, ValueRewriter rewriter, Writer writer,
            char delimiter, BitSet hostColumns, BitSet serialColumns, BitSet nameColumns) throws IOException {
        if (records.isEmpty()) return;
        List<Value> values = new ArrayList<>();
        for (List<Field> record : records) {
            for (int i = 0; i < record.size(); i++) {
                values.add(new Value(record.get(i).value(), hostColumns.get(i), serialColumns.get(i), nameColumns.get(i)));
            }
        }
        List<String> rewritten = rewriter.rewrite(values);
        int k = 0;
        for (int r = 0; r < records.size(); r++) {
            List<Field> record = records.get(r);
            for (int i = 0; i < record.size(); i++) {
                if (i > 0) writer.write(delimiter);
                Field field = record.get(i);
                String value = rewritten.get(k++);
                writer.write(value.equals(field.value()) ? field.raw() : encode(value, field.quoted(), delimiter));
            }
            writer.write(terminators.get(r));
        }
        records.clear();
        terminators.clear();
    }

    static String encode(String value, boolean quoted, char delimiter) {
        boolean needs = quoted || value.indexOf(delimiter) >= 0 || value.indexOf('"') >= 0 || value.indexOf('\n') >= 0
                || value.indexOf('\r') >= 0;
        return needs ? "\"" + value.replace("\"", "\"\"") + "\"" : value;
    }

    /** A character-level CSV reader that keeps each field's raw text next to its value. */
    private static final class Parser {
        private final Reader reader;
        private final char delimiter;
        private int pending = -2;
        String terminator = "";

        Parser(Reader reader, char delimiter) {
            this.reader = reader;
            this.delimiter = delimiter;
        }

        private int read() throws IOException {
            if (pending != -2) {
                int c = pending;
                pending = -2;
                return c;
            }
            return reader.read();
        }

        List<Field> next() throws IOException {
            int c = read();
            if (c < 0) return null;
            List<Field> fields = new ArrayList<>();
            StringBuilder raw = new StringBuilder();
            StringBuilder value = new StringBuilder();
            boolean quoted = false;
            boolean inQuotes = false;
            boolean fieldStart = true;
            while (true) {
                if (c < 0) {
                    fields.add(new Field(raw.toString(), value.toString(), quoted));
                    terminator = "";
                    return fields;
                }
                char ch = (char) c;
                if (inQuotes) {
                    raw.append(ch);
                    if (ch == '"') {
                        int next = read();
                        if (next == '"') {
                            raw.append('"');
                            value.append('"');
                        } else {
                            inQuotes = false;
                            pending = next;
                        }
                    } else {
                        value.append(ch);
                    }
                } else if (ch == '"' && fieldStart) {
                    raw.append(ch);
                    quoted = true;
                    inQuotes = true;
                } else if (ch == delimiter) {
                    fields.add(new Field(raw.toString(), value.toString(), quoted));
                    raw.setLength(0);
                    value.setLength(0);
                    quoted = false;
                    fieldStart = true;
                    c = read();
                    continue;
                } else if (ch == '\n' || ch == '\r') {
                    fields.add(new Field(raw.toString(), value.toString(), quoted));
                    if (ch == '\r') {
                        int next = read();
                        if (next == '\n') terminator = "\r\n";
                        else {
                            terminator = "\r";
                            pending = next;
                        }
                    } else {
                        terminator = "\n";
                    }
                    return fields;
                } else {
                    raw.append(ch);
                    // Text after a closing quote (malformed) belongs to the raw field; the value keeps it too.
                    value.append(ch);
                }
                fieldStart = false;
                if (raw.length() > MAX_FIELD) {
                    throw new UnsupportedInputException("CSV_FIELD_TOO_LARGE", "a CSV field exceeds 16 M characters");
                }
                c = read();
            }
        }
    }
}
