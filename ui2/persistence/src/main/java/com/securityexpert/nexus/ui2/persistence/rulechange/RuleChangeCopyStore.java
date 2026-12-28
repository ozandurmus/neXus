package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import javax.crypto.spec.SecretKeySpec;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;

/**
 * The rule copies of contract section 6: per batch one encrypted set (the artefact store's envelope encryption), written
 * once, kept one year. The plain text exists only in memory; nothing here logs it.
 */
public final class RuleChangeCopyStore {

    public record Copy(String ruleUid, String ruleName, String rulebase, int order, String content, String oldText,
            String staysAbove, String staysBelow) {
        @Override
        public String toString() {
            return "Copy[" + rulebase + " " + order + "]";
        }
    }

    public record Seen(String uid, String name, String digest) {
        @Override
        public String toString() {
            return "Seen";
        }
    }

    public record Baseline(String rulebase, List<Seen> candidate, List<Seen> running) {
    }

    public record Stored(List<Copy> copies, List<Baseline> baselines) {
        @Override
        public String toString() {
            return "Stored[" + copies.size() + "]";
        }
    }

    public record BatchSet(int batch, Stored stored, Instant storedAt) {
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;
    private final ArtefactStoreCipher cipher;

    public RuleChangeCopyStore(TransactionBoundary transactions, ArtefactStoreCipher cipher) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
        this.cipher = Objects.requireNonNull(cipher, "cipher");
    }

    /** All or nothing, once per batch: the primary key refuses a second set. */
    public void store(String jobId, int batch, Stored stored) {
        SecretKeySpec key = cipher.generateDataKey();
        ByteArrayOutputStream sealed = new ByteArrayOutputStream();
        try (OutputStream out = cipher.encryptingStream(sealed, key)) {
            out.write(encode(stored));
        } catch (IOException e) {
            throw new UncheckedIOException("could not encrypt the rule copies", e);
        }
        transactions.inTransaction(db -> db.execute("insert into rule_change_copy(job_id, batch_no, ciphertext, "
                + "wrapped_key, key_id) values ({0}, {1}, {2}, {3}, {4})", jobId, batch, sealed.toByteArray(),
                cipher.wrapKey(key), cipher.keyId()));
    }

    /** One batch; the sets of the other batches are neither read nor decrypted. */
    public Optional<Stored> read(String jobId, int batch) {
        return transactions.inTransaction(db -> db.fetch("select ciphertext, wrapped_key from rule_change_copy "
                + "where job_id = {0} and batch_no = {1}", jobId, batch).stream().findFirst()
                .map(row -> open(row.get("ciphertext", byte[].class), row.get("wrapped_key", byte[].class))));
    }

    /** The batches that have a stored set, in order, without reading a set. */
    public List<Integer> batchNumbers(String jobId) {
        return transactions.inTransaction(db -> db.fetch(
                "select batch_no from rule_change_copy where job_id = {0} order by batch_no", jobId)
                .map(row -> row.get("batch_no", Integer.class)));
    }

    public List<BatchSet> batches(String jobId) {
        return transactions.inTransaction(db -> db.fetch("select batch_no, ciphertext, wrapped_key, stored_at "
                + "from rule_change_copy where job_id = {0} order by batch_no", jobId)
                .map(row -> new BatchSet(row.get("batch_no", Integer.class),
                        open(row.get("ciphertext", byte[].class), row.get("wrapped_key", byte[].class)),
                        row.get("stored_at", OffsetDateTime.class).toInstant())));
    }

    /** The audit record of a person reading a copy; committed before the copy is answered. */
    public void recordRead(String jobId, int batch, String ruleUid, String actor) {
        audited.inTransaction(actor, "rule_change_copy_read", db -> db.execute(
                "insert into rule_change_copy_read(read_id, job_id, batch_no, rule_uid, read_by) "
                        + "values ({0}, {1}, {2}, {3}, {4})", UUID.randomUUID().toString(), jobId, batch, ruleUid, actor));
    }

    private Stored open(byte[] ciphertext, byte[] wrappedKey) {
        try (var in = cipher.decryptingStream(new ByteArrayInputStream(ciphertext), cipher.unwrapKey(wrappedKey))) {
            return decode(in.readAllBytes());
        } catch (IOException e) {
            throw new UncheckedIOException("could not decrypt the rule copies", e);
        }
    }

    static byte[] encode(Stored stored) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeInt(stored.copies().size());
            for (Copy copy : stored.copies()) {
                text(out, copy.ruleUid());
                text(out, copy.ruleName());
                text(out, copy.rulebase());
                out.writeInt(copy.order());
                text(out, copy.content());
                text(out, copy.oldText());
                text(out, copy.staysAbove());
                text(out, copy.staysBelow());
            }
            out.writeInt(stored.baselines().size());
            for (Baseline baseline : stored.baselines()) {
                text(out, baseline.rulebase());
                seen(out, baseline.candidate());
                seen(out, baseline.running());
            }
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static Stored decode(byte[] bytes) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
            List<Copy> copies = new ArrayList<>();
            for (int i = in.readInt(); i > 0; i--) {
                copies.add(new Copy(text(in), text(in), text(in), in.readInt(), text(in), text(in), text(in), text(in)));
            }
            List<Baseline> baselines = new ArrayList<>();
            for (int i = in.readInt(); i > 0; i--) {
                baselines.add(new Baseline(text(in), seen(in), seen(in)));
            }
            return new Stored(copies, baselines);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void seen(DataOutputStream out, List<Seen> list) throws IOException {
        out.writeInt(list.size());
        for (Seen seen : list) {
            text(out, seen.uid());
            text(out, seen.name());
            text(out, seen.digest());
        }
    }

    private static List<Seen> seen(DataInputStream in) throws IOException {
        List<Seen> list = new ArrayList<>();
        for (int i = in.readInt(); i > 0; i--) {
            list.add(new Seen(text(in), text(in), text(in)));
        }
        return list;
    }

    private static void text(DataOutputStream out, String value) throws IOException {
        if (value == null) {
            out.writeInt(-1);
            return;
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String text(DataInputStream in) throws IOException {
        int length = in.readInt();
        return length < 0 ? null : new String(in.readNBytes(length), StandardCharsets.UTF_8);
    }
}
