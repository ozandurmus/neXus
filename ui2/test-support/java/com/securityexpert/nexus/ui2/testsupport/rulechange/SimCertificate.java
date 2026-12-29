package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.securityexpert.nexus.ui2.testsupport.TestCertificate;

/**
 * The certificate of a simulated manager, valid for {@code 127.0.0.1} and {@code localhost}. The key comes from
 * {@link TestCertificate}, made once per test JVM; every simulator still gets a server context of its own, so no TLS
 * session is shared between simulators.
 */
public final class SimCertificate {

    private final SSLContext server;
    private final X509Certificate leaf;

    private SimCertificate(SSLContext server, X509Certificate leaf) {
        this.server = server;
        this.leaf = leaf;
    }

    /** The certificate with this number (from 0): another number is another key and another certificate. */
    static SimCertificate of(int number) {
        TestCertificate key = TestCertificate.of("CN=MGR-TANGO-01", "IP:127.0.0.1,DNS:localhost", number);
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(key.keyManagers(), null, null);
            return new SimCertificate(context, key.leaf());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("simulator certificate could not be used", e);
        }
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
