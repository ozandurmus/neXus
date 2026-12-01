package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Immutable generations of one Panorama scope's inventory in {@code pan_policy_json_chunk} (contract 3.1, 3.4): the same
 * chunk-by-chunk write and bounded read as {@link PolicyChunkStore}, over a table of its own so that the Check Point
 * garbage collector of an older image can never delete a Palo Alto generation. The manifest row is published by the
 * caller only after every chunk transaction succeeded.
 */
final class PanPolicyChunkStore {
    private static final int CHARS = 131_072; // Worst-case UTF-8 and gzip overhead both fit below the chunk bound.
    record Manifest(String generation, int count) {}
    private final TransactionBoundary tx;
    PanPolicyChunkStore(TransactionBoundary tx) { this.tx = tx; }

    Manifest write(String source, String scopeRef, String value, String actor) {
        for (String parameter : new String[]{source, scopeRef, actor}) PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(parameter));
        String generation = UUID.randomUUID().toString();
        int ordinal = 0;
        // An empty scope still writes one chunk, so a generation always names at least one row.
        for (int start = 0; start < value.length() || ordinal == 0;) {
            int end = Math.min(value.length(), start + CHARS);
            if (end < value.length() && Character.isHighSurrogate(value.charAt(end - 1))) end--;
            byte[] plain = value.substring(start, end).getBytes(StandardCharsets.UTF_8);
            byte[] payload = compress(plain);
            PolicyChunkStore.requireBounded(plain.length); PolicyChunkStore.requireBounded(payload.length);
            int page = ordinal++;
            PolicyJsonWrite.guarded("PanPolicyChunkStore.write", "CHUNK_INSERT", payload.length,
                () -> new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect_pan_inventory", db -> {
                    db.execute("insert into pan_policy_json_chunk(generation, source_id, scope_ref, ordinal, payload, plain_bytes) "
                        + "values ({0},{1},{2},{3},{4},{5})", generation, source, scopeRef, page, payload, plain.length);
                    return null;
                }));
            start = end;
        }
        return new Manifest(generation, ordinal);
    }

    /** The whole generation, concatenated; every chunk is read in its own short transaction. */
    String read(String generation, int count) {
        StringBuilder out = new StringBuilder();
        for (int ordinal = 0; ordinal < count; ordinal++) {
            int page = ordinal;
            var chunk = tx.inTransaction(db -> db.fetch("select payload, plain_bytes from pan_policy_json_chunk "
                + "where generation = {0} and ordinal = {1}", generation, page).stream().findFirst()
                .orElseThrow(() -> new IllegalStateException("POLICY_CHUNK_MISSING")));
            try { out.append(new String(decompress(chunk.get("payload", byte[].class), chunk.get("plain_bytes", Integer.class)), StandardCharsets.UTF_8)); }
            catch (IOException invalid) { throw new IllegalStateException("POLICY_CHUNK_INVALID"); }
        }
        return out.toString();
    }

    private static byte[] compress(byte[] plain) {
        try {
            var bytes = new ByteArrayOutputStream();
            try (var gzip = new GZIPOutputStream(bytes)) { gzip.write(plain); }
            return bytes.toByteArray();
        } catch (IOException invalid) { throw new IllegalStateException("POLICY_CHUNK_INVALID"); }
    }
    private static byte[] decompress(byte[] payload, int expected) throws IOException {
        PolicyChunkStore.requireBounded(payload.length); PolicyChunkStore.requireBounded(expected);
        try (var gzip = new GZIPInputStream(new ByteArrayInputStream(payload))) {
            byte[] plain = gzip.readNBytes(PolicyChunkStore.MAX_BYTES + 1);
            if (plain.length != expected || plain.length > PolicyChunkStore.MAX_BYTES) throw new IOException("POLICY_CHUNK_INVALID");
            return plain;
        }
    }
}
