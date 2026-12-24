package com.securityexpert.nexus.ui2.worker.transport.https;

import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;

/**
 * A TLS handshake over an already connected socket, against the pinned leaf certificate, and nothing more: no byte of
 * application data is written. The connection state check of the Generic Devices uses it.
 */
public final class PinnedTlsHandshake {

    /** {@code NO_TLS_ANSWER}: the connection was accepted but no TLS handshake came of it. */
    public enum Outcome { COMPLETED, CERTIFICATE_CHANGED, NO_TLS_ANSWER }

    /** The certificate shown, when it is not the pinned one: the caller records it for a person to accept. */
    public record Handshake(Outcome outcome, Optional<
            com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Certificate> changed) {
    }

    private PinnedTlsHandshake() {
    }

    /**
     * Runs the handshake on {@code connected}, whose read timeout the caller has set. {@code pinned} is the accepted leaf
     * fingerprint of this endpoint; empty when no certificate is pinned yet, in which case nothing is compared and nothing
     * is pinned. The socket is closed with the TLS session.
     */
    public static Handshake run(Socket connected, String host, int port, Optional<String> pinned) {
        Objects.requireNonNull(pinned, "pinned");
        AtomicBoolean changed = new AtomicBoolean();
        var shown = new java.util.concurrent.atomic.AtomicReference<
                com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Certificate>();
        var trust = new CertificatePinningTrustManager(certificate -> {
            if (pinned.isPresent() && !pinned.get().equals(certificate.fingerprintSha256())) {
                shown.set(certificate);
                changed.set(true);
                throw new CertificateException("certificate changed");
            }
        });
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {trust}, null);
            try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(connected, host, port, true)) {
                tls.setUseClientMode(true);
                tls.startHandshake();
            }
            return new Handshake(Outcome.COMPLETED, Optional.empty());
        } catch (IOException failed) {
            return changed.get()
                    ? new Handshake(Outcome.CERTIFICATE_CHANGED, Optional.of(shown.get()))
                    : new Handshake(Outcome.NO_TLS_ANSWER, Optional.empty());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not build the TLS handshake configuration", e);
        }
    }
}
