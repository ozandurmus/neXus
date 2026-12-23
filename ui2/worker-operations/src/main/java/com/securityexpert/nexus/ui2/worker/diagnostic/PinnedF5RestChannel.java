package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The iControl REST channel over the pinned HTTPS client (PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md); see
 * {@link F5RestChannel} for the contract and {@link PinnedMeasurementHttps} for the trust. It sends what the caller's gate
 * resolved and adds nothing but the two headers of the proposal.
 */
public final class PinnedF5RestChannel implements F5RestChannel {
    private final PinnedMeasurementHttps https;
    private final PanCredentialResolver credentials;

    /** {@code trust} is the shared endpoint pin store; {@code credentials} the credential store by reference. */
    public PinnedF5RestChannel(HttpsDeviceClient.CertificateObserver trust, PanCredentialResolver credentials) {
        this.https = new PinnedMeasurementHttps(trust);
        this.credentials = Objects.requireNonNull(credentials);
    }

    @Override public boolean available() {
        return true;
    }

    @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
        PanCredentialMaterial material = credentials.resolve(credentialReferenceId);
        byte[] body = null;
        try {
            body = PinnedMeasurementHttps.body(F5BigIpCommandMeasurement.LOGIN_BODY_TEMPLATE, material.username(), material.password());
            return exchange(https.send(target.host(), target.port(), "POST", path,
                    Map.of("Content-Type", F5BigIpCommandMeasurement.LOGIN_CONTENT_TYPE), body, timeout, maxBytes));
        } finally {
            if (body != null) Arrays.fill(body, (byte) 0);
            Arrays.fill(material.password(), '\0');
        }
    }

    @Override public Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(F5BigIpCommandMeasurement.TOKEN_HEADER, new String(token));
        return exchange(https.send(target.host(), target.port(), "GET", pathAndQuery, headers, null, timeout, maxBytes));
    }

    private static Exchange exchange(PinnedMeasurementHttps.Result result) {
        if (result.failure() != null) return new Exchange.Failed(Failure.valueOf(result.failure().name()));
        HttpsDeviceClient.OnceReply reply = result.reply();
        return new Exchange.Answered(reply.status(), reply.body(), reply.bytes(), reply.overCap());
    }
}
