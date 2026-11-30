package com.securityexpert.nexus.ui2.persistence.rouledger;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.util.Objects;

import javax.crypto.spec.SecretKeySpec;

import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;

/**
 * Seals an observed value set with the existing artefact cipher (D15): a fresh data key per set, AES-GCM framed bytes,
 * the data key wrapped under the master key. The database holds only the sealed bytes, the wrapped key and the key id; the
 * plain value set never reaches a column, a log line or an audit row.
 */
public final class ObservedValueSetSealer {
    /** What the database stores for one value set. The arrays are not copied: treat them as read-only. */
    public record Sealed(byte[] payload, byte[] wrappedDataKey, String keyId) {}

    private final ArtefactStoreCipher cipher;

    public ObservedValueSetSealer(ArtefactStoreCipher cipher) {
        this.cipher = Objects.requireNonNull(cipher, "cipher");
    }

    public Sealed seal(byte[] plain) {
        SecretKeySpec dataKey = cipher.generateDataKey();
        ByteArrayOutputStream sink = new ByteArrayOutputStream(plain.length + 64);
        try (OutputStream out = cipher.encryptingStream(sink, dataKey)) {
            out.write(plain);
        } catch (IOException e) {
            throw new UncheckedIOException("value set could not be sealed", e);
        }
        return new Sealed(sink.toByteArray(), cipher.wrapKey(dataKey), cipher.keyId());
    }

    public byte[] open(Sealed sealed) {
        SecretKeySpec dataKey = cipher.unwrapKey(sealed.wrappedDataKey());
        try (var in = cipher.decryptingStream(new ByteArrayInputStream(sealed.payload()), dataKey)) {
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException("value set could not be opened", e);
        }
    }
}
