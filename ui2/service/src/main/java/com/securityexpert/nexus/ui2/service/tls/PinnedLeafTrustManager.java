package com.securityexpert.nexus.ui2.service.tls;

import java.net.Socket;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.security.auth.x500.X500Principal;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

/**
 * Trust for an endpoint whose certificate a person accepted: the leaf certificate is asked for in the TLS handshake, before
 * any request byte, and only {@code ACCEPTED} lets the handshake finish. The chain, the dates and the name are not judged.
 */
public final class PinnedLeafTrustManager extends X509ExtendedTrustManager {
    private final Function<HttpsCertificateTrustRepository.Certificate, HttpsCertificateTrustRepository.Acceptance> trust;
    private final AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict;

    /** {@code verdict} takes the answer of {@code trust}, so the caller can tell a refused certificate from another TLS failure. */
    public PinnedLeafTrustManager(
            Function<HttpsCertificateTrustRepository.Certificate, HttpsCertificateTrustRepository.Acceptance> trust,
            AtomicReference<HttpsCertificateTrustRepository.Acceptance> verdict) {
        this.trust = trust;
        this.verdict = verdict;
    }

    @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        if (chain == null || chain.length == 0) throw new CertificateException("missing certificate");
        HttpsCertificateTrustRepository.Acceptance acceptance;
        try {
            X509Certificate leaf = chain[0];
            acceptance = trust.apply(new HttpsCertificateTrustRepository.Certificate(
                    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())),
                    cn(leaf.getSubjectX500Principal()), cn(leaf.getIssuerX500Principal()), leaf.getNotAfter().toInstant()));
        } catch (Exception unavailable) {
            throw new CertificateException("certificate trust unavailable");
        }
        verdict.set(acceptance);
        if (acceptance != HttpsCertificateTrustRepository.Acceptance.ACCEPTED) {
            throw new CertificateException("certificate not accepted");
        }
    }

    private static String cn(X500Principal principal) throws javax.naming.InvalidNameException {
        for (Rdn rdn : new LdapName(principal.getName(X500Principal.RFC2253)).getRdns()) {
            if ("CN".equalsIgnoreCase(rdn.getType())) return String.valueOf(rdn.getValue());
        }
        return "";
    }

    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
            throws CertificateException {
        checkServerTrusted(chain, authType);
    }

    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        checkServerTrusted(chain, authType);
    }

    @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        throw new CertificateException("client certificates unsupported");
    }

    @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
            throws CertificateException {
        checkClientTrusted(chain, authType);
    }

    @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        checkClientTrusted(chain, authType);
    }

    @Override public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }
}
