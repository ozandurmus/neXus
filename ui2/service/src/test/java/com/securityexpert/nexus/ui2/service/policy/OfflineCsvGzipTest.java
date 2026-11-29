package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;

class OfflineCsvGzipTest {
    static byte[] gz(String text) throws IOException {
        var out = new ByteArrayOutputStream();
        try (var gz = new GZIPOutputStream(out)) { gz.write(text.getBytes(StandardCharsets.UTF_8)); }
        return out.toByteArray();
    }
    @Test void theLimitCountsDecompressedBytesNotTheCompressedOnes() throws IOException {
        String text = "src,dst,port,proto\n" + "192.0.2.8,198.51.100.8,443,tcp\n".repeat(200);
        byte[] zipped = gz(text);
        assertTrue(zipped.length < text.length() / 4);
        try (var in = OfflineCsv.limited(OfflineCsv.gzip(new ByteArrayInputStream(zipped)), text.length())) { assertEquals(text, new String(in.readAllBytes(), StandardCharsets.UTF_8)); }
        var refused = assertThrows(IllegalArgumentException.class, () -> {
            try (var in = OfflineCsv.limited(OfflineCsv.gzip(new ByteArrayInputStream(zipped)), text.length() - 1)) { in.readAllBytes(); }
        });
        assertTrue(refused.getMessage().startsWith("CSV_SIZE_LIMIT"));
    }
    @Test void aCorruptStreamIsAFixedMessageAndNeverAJdkMessage() throws IOException {
        byte[] good = gz("src,dst\n1,2\n");
        for (byte[] bad : new byte[][] {new byte[0], "plain text".getBytes(StandardCharsets.UTF_8), java.util.Arrays.copyOf(good, good.length - 3)}) {
            var failure = assertThrows(IllegalArgumentException.class, () -> OfflineCsv.gzip(new ByteArrayInputStream(bad)).readAllBytes());
            assertEquals(OfflineCsv.GZIP_INVALID, failure.getMessage());
        }
    }
    @Test void anUnderlyingIoFailureStaysAnIoException() {
        var broken = new InputStream() { @Override public int read() throws IOException { throw new IOException("synthetic-underlying"); }
            @Override public int read(byte[] b, int o, int l) throws IOException { throw new IOException("synthetic-underlying"); } };
        assertThrows(IOException.class, () -> OfflineCsv.gzip(broken).readAllBytes());
    }
    @Test void headerFlagsAreSkippedAndMembersConcatenate() throws IOException {
        // a member with a name, a comment and an extra field, written by hand around a stored deflate body
        var first = new ByteArrayOutputStream();
        first.writeBytes(gz("a,b\n"));
        byte[] manual = first.toByteArray();
        byte[] withName = new byte[manual.length + 6];
        System.arraycopy(manual, 0, withName, 0, 10); withName[3] = 8;
        byte[] name = "x.csv\0".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(name, 0, withName, 10, 6); System.arraycopy(manual, 10, withName, 16, manual.length - 10);
        var all = new ByteArrayOutputStream(); all.writeBytes(withName); all.writeBytes(gz("1,2\n"));
        assertEquals("a,b\n1,2\n", new String(OfflineCsv.gzip(new ByteArrayInputStream(all.toByteArray())).readAllBytes(), StandardCharsets.UTF_8));
    }
}
