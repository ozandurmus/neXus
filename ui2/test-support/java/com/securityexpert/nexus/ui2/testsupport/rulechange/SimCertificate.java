package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * A self-signed certificate made at run time by the JDK's keytool (nothing secret-shaped is in the source), valid for
 * {@code 127.0.0.1} and {@code localhost}.
 *
 * <p>keytool is a process of its own and by far the slowest part of starting a simulator, so each key is made once per test
 * JVM, when first asked for, and kept in memory only. Every simulator still gets a server context of its own, so no TLS
 * session is shared between simulators.</p>
 */
public final class SimCertificate {

    private record Key(KeyManager[] managers, X509Certificate leaf) {
    }

    /** The keys this JVM has made so far, by number; guarded by itself. */
    private static final List<Key> MADE = new ArrayList<>();

    private final SSLContext server;
    private final X509Certificate leaf;

    private SimCertificate(SSLContext server, X509Certificate leaf) {
        this.server = server;
        this.leaf = leaf;
    }

    /** The certificate with this number (from 0): another number is another key and another certificate. */
    static SimCertificate of(int number) {
        Key key;
        synchronized (MADE) {
            while (MADE.size() <= number) {
                MADE.add(generate());
            }
            key = MADE.get(number);
        }
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(key.managers(), null, null);
            return new SimCertificate(context, key.leaf());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("simulator certificate could not be used", e);
        }
    }

    private static Key generate() {
        try {
            Path directory = Files.createTempDirectory("rule-change-sim");
            try {
                return generateIn(directory);
            } finally {
                try (Stream<Path> files = Files.walk(directory)) {
                    files.sorted(Comparator.reverseOrder()).forEach(file -> file.toFile().delete());
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("simulator certificate could not be made", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while making the simulator certificate", e);
        }
    }

    private static Key generateIn(Path directory)
            throws IOException, GeneralSecurityException, InterruptedException {
        Path pin = Files.writeString(directory.resolve("store.pin"), UUID.randomUUID().toString());
        Path store = directory.resolve("store.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-dname", "CN=MGR-TANGO-01", "-keyalg", "RSA", "-keysize", "2048",
                "-ext", "SAN=IP:127.0.0.1,DNS:localhost", "-validity", "2", "-storetype", "PKCS12",
                "-keystore", store.toString(), "-storepass:file", pin.toString())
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
        return new Key(managers.getKeyManagers(), (X509Certificate) keys.getCertificate("server"));
    }

    SSLContext serverContext() {
        return server;
    }

    public X509Certificate leaf() {
        return leaf;
    }

    /** Lower-case hex SHA-256 of the DER leaf: the form the product's certificate pin stores. */
    public String fingerprintSha256() {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A client context that trusts exactly this certificate. */
    public SSLContext clientContext() {
        try {
            KeyStore trust = KeyStore.getInstance("PKCS12");
            trust.load(null, null);
            trust.setCertificateEntry("manager", leaf);
            TrustManagerFactory managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            managers.init(trust);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, managers.getTrustManagers(), null);
            return context;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
