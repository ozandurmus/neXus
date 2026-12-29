package com.securityexpert.nexus.ui2.worker.rulechange;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.security.auth.x500.X500Principal;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Certificate;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;

/**
 * Manager identity of a rule change ({@code RULE_CHANGE_JOBS_CONTRACT} section 8): the TLS handshake completes only
 * against the leaf certificate a person accepted. With no accepted certificate, or a different one, the handshake ends
 * before any password, key or request is written, and what was shown waits for a person. This does not change how the
 * collections connect.
 */
public final class ManagerCertificateTrust {

    /** Records what a manager showed; {@code RuleChangeSettingsRepository::observe} in production. */
    @FunctionalInterface
    public interface Pins {
        Acceptance observe(String managerDeviceId, Certificate certificate, String actor);
    }

    static final String ACTOR = "system:worker";

    private final Pins pins;

    public ManagerCertificateTrust(Pins pins) {
        this.pins = Objects.requireNonNull(pins, "pins");
    }

    /**
     * One connection's TLS configuration; after an accepted handshake, the certificate it showed; after a refused one,
     * why.
     */
    public record Connection(SSLContext context, AtomicReference<RuleChangeRefusal> refusal,
            AtomicReference<Certificate> shown) {
        @Override
        public String toString() {
            return "Connection[redacted]";
        }
    }

    public Connection forManager(String managerDeviceId) {
        Objects.requireNonNull(managerDeviceId, "managerDeviceId");
        AtomicReference<RuleChangeRefusal> refusal = new AtomicReference<>();
        AtomicReference<Certificate> shown = new AtomicReference<>();
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {new Pinned(managerDeviceId, refusal, shown)}, null);
            return new Connection(context, refusal, shown);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not build the TLS configuration", e);
        }
    }

    /**
     * The stored acceptance asked again for the certificate a kept connection showed at its handshake, before another
     * request goes out on it. Empty: still accepted. What the question throws is left to the caller, who sends nothing.
     */
    public Optional<RuleChangeRefusal> askAgain(String managerDeviceId, Certificate shown) {
        return refusalOf(pins.observe(managerDeviceId, shown, ACTOR));
    }

    private static Optional<RuleChangeRefusal> refusalOf(Acceptance acceptance) {
        if (acceptance == Acceptance.ACCEPTED) {
            return Optional.empty();
        }
        return Optional.of(acceptance == Acceptance.CHANGED ? RuleChangeRefusal.MANAGER_CERTIFICATE_CHANGED
                : RuleChangeRefusal.MANAGER_CERTIFICATE_NOT_ACCEPTED);
    }

    X509ExtendedTrustManager pinnedManager(String managerDeviceId, AtomicReference<RuleChangeRefusal> refusal) {
        return new Pinned(managerDeviceId, refusal, new AtomicReference<>());
    }

    private final class Pinned extends X509ExtendedTrustManager {
        private final String managerDeviceId;
        private final AtomicReference<RuleChangeRefusal> refusal;

        private final AtomicReference<Certificate> shown;

        private Pinned(String managerDeviceId, AtomicReference<RuleChangeRefusal> refusal,
                AtomicReference<Certificate> shown) {
            this.managerDeviceId = managerDeviceId;
            this.refusal = refusal;
            this.shown = shown;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0) {
                throw new CertificateException("missing certificate");
            }
            Acceptance acceptance;
            Certificate certificate;
            try {
                X509Certificate leaf = chain[0];
                certificate = new Certificate(HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())),
                        cn(leaf.getSubjectX500Principal()), cn(leaf.getIssuerX500Principal()),
                        leaf.getNotAfter().toInstant());
                acceptance = pins.observe(managerDeviceId, certificate, ACTOR);
            } catch (CertificateException e) {
                throw e;
            } catch (Exception e) {
                // A database or parsing failure refuses, without certificate or endpoint material in the message.
                throw new CertificateException("certificate trust unavailable");
            }
            Optional<RuleChangeRefusal> refused = refusalOf(acceptance);
            if (refused.isPresent()) {
                refusal.set(refused.get());
                throw new CertificateException("certificate not accepted");
            }
            shown.set(certificate);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client certificates unsupported");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private static String cn(X500Principal principal) throws InvalidNameException {
        for (Rdn rdn : new LdapName(principal.getName(X500Principal.RFC2253)).getRdns()) {
            if ("CN".equalsIgnoreCase(rdn.getType())) {
                return String.valueOf(rdn.getValue());
            }
        }
        return "";
    }
}
