package com.securityexpert.nexus.ui2.testsupport;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;

/**
 * A self-signed certificate made at run time by the JDK's keytool (nothing secret-shaped is in the source).
 *
 * <p>keytool is a process of its own and costs more than everything else a test server needs to start, so each certificate
 * is made once per test JVM, when first asked for, and kept in memory only. Callers build an SSL context of their own from
 * it, so no TLS session is shared between servers.</p>
 */
public record TestCertificate(X509Certificate leaf, KeyManager[] keyManagers) {

    private record Name(String dname, String san, int number) {
    }

    /** The certificates this JVM has made so far; guarded by itself. */
    private static final Map<Name, TestCertificate> MADE = new HashMap<>();

    /**
     * The certificate with this subject, subject alternative names ({@code null}: none, else keytool's {@code SAN=} list) and
     * number: the same three give the same certificate, another number is another key and another certificate.
     */
    public static TestCertificate of(String dname, String san, int number) {
        synchronized (MADE) {
            return MADE.computeIfAbsent(new Name(dname, san, number), TestCertificate::generate);
        }
    }

    /** A trust store that holds exactly this certificate. */
    public KeyStore trustStore() {
        try {
            KeyStore trust = KeyStore.getInstance("PKCS12");
            trust.load(null, null);
            trust.setCertificateEntry("server", leaf);
            return trust;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static TestCertificate generate(Name name) {
        try {
            Path directory = Files.createTempDirectory("test-certificate");
            try {
                return generateIn(directory, name);
            } finally {
                try (Stream<Path> files = Files.walk(directory)) {
                    files.sorted(Comparator.reverseOrder()).forEach(file -> file.toFile().delete());
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("test certificate could not be made", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while making the test certificate", e);
        }
    }

    private static TestCertificate generateIn(Path directory, Name name)
            throws IOException, GeneralSecurityException, InterruptedException {
        Path pin = Files.writeString(directory.resolve("store.pin"), UUID.randomUUID().toString());
        Path store = directory.resolve("store.p12");
        List<String> command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-dname", name.dname(), "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass:file", pin.toString()));
        if (name.san() != null) {
            command.addAll(List.of("-ext", "SAN=" + name.san()));
        }
        Process keytool = new ProcessBuilder(command)
                .redirectErrorStream(true).redirectOutput(directory.resolve("keytool.log").toFile()).start();
        if (!keytool.waitFor(60, TimeUnit.SECONDS) || keytool.exitValue() != 0) {
            keytool.destroyForcibly();
            throw new IllegalStateException("keytool failed");
        }
        char[] password = Files.readString(pin).toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, password);
        }
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        return new TestCertificate((X509Certificate) keys.getCertificate("server"), managers.getKeyManagers());
    }
}
