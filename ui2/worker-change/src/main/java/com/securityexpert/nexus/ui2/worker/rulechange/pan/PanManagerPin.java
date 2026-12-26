package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Certificate;

/**
 * Contract section 8: the manager's leaf certificate is accepted once by a person. Anything but {@code ACCEPTED} ends the
 * handshake before a password, key or request is written.
 */
@FunctionalInterface
public interface PanManagerPin {

    Acceptance observe(Certificate certificate);

    /** The stored pin of one manager address; nothing is pinned on first use. */
    static PanManagerPin of(HttpsCertificateTrustRepository trust, String address, int port) {
        return certificate -> trust.observeForAcceptance(address, port, certificate, "system:worker");
    }
}
