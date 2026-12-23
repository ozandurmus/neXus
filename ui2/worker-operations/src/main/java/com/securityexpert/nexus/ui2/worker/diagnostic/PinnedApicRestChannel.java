package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The APIC REST channel over the pinned HTTPS client (PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md); see
 * {@link ApicRestChannel} for the contract and {@link PinnedMeasurementHttps} for the trust. It sends what the caller's gate
 * resolved and adds nothing but the {@code APIC-cookie} of the run's session.
 */
public final class PinnedApicRestChannel implements ApicRestChannel {
    private final PinnedMeasurementHttps https;
    private final PanCredentialResolver credentials;

    /** {@code trust} is the shared endpoint pin store; {@code credentials} the credential store by reference. */
    public PinnedApicRestChannel(HttpsDeviceClient.CertificateObserver trust, PanCredentialResolver credentials) {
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
            body = PinnedMeasurementHttps.body(ApicCommandMeasurement.LOGIN_BODY_TEMPLATE, material.username(), material.password());
            return exchange(https.send(target.host(), target.port(), "POST", path, Map.of(), body, timeout, maxBytes));
        } finally {
            if (body != null) Arrays.fill(body, (byte) 0);
            Arrays.fill(material.password(), '\0');
        }
    }

    @Override public Exchange refresh(Target target, String path, char[] token, Duration timeout, int maxBytes) {
        return exchange(https.send(target.host(), target.port(), "GET", path, cookie(token), null, timeout, maxBytes));
    }

    @Override public Exchange get(Target target, String requestTarget, char[] token, Duration timeout, int maxBytes) {
        return exchange(https.send(target.host(), target.port(), "GET", requestTarget, cookie(token), null, timeout, maxBytes));
    }

    @Override public Exchange logout(Target target, String path, String credentialReferenceId, char[] token, Duration timeout,
            int maxBytes) {
        PanCredentialMaterial material = credentials.resolve(credentialReferenceId);
        // A0b carries the user name only; the password that came with it is wiped at once.
        Arrays.fill(material.password(), '\0');
        byte[] body = PinnedMeasurementHttps.body(ApicCommandMeasurement.LOGOUT_BODY_TEMPLATE, material.username(), null);
        return exchange(https.send(target.host(), target.port(), "POST", path, cookie(token), body, timeout, maxBytes));
    }

    private static Map<String, String> cookie(char[] token) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Cookie", ApicCommandMeasurement.SESSION_COOKIE + "=" + new String(token));
        return headers;
    }

    private static Exchange exchange(PinnedMeasurementHttps.Result result) {
        if (result.failure() != null) return new Exchange.Failed(Failure.valueOf(result.failure().name()));
        HttpsDeviceClient.OnceReply reply = result.reply();
        boolean cookie = reply.setCookies().stream()
                .anyMatch(value -> value.startsWith(ApicCommandMeasurement.SESSION_COOKIE + "="));
        return new Exchange.Answered(reply.status(), reply.body(), reply.bytes(), reply.overCap(), cookie);
    }
}
