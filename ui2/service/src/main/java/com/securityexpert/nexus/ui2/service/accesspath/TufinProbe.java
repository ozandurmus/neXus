package com.securityexpert.nexus.ui2.service.accesspath;

import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

/** The "Test connection" request: one {@code GET} of the device list, sent once. */
public interface TufinProbe {

    /** {@code devices} is null when the answer does not say how many devices the account reads. */
    record Result(Event event, Integer devices) {
    }

    /** Asked in the TLS handshake, before any request byte: only {@code ACCEPTED} lets the login be sent. */
    interface Trust {
        HttpsCertificateTrustRepository.Acceptance check(HttpsCertificateTrustRepository.Certificate certificate);
    }

    /** The caller zeroes {@code password}. */
    Result devices(String host, int port, String username, char[] password, Trust trust) throws InterruptedException;
}
