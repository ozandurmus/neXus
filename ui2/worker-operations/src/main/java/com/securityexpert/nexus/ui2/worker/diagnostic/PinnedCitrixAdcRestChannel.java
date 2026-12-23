package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The NITRO channel over the pinned HTTPS client (PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md); see
 * {@link CitrixAdcRestChannel} for the contract and {@link PinnedMeasurementHttps} for the trust. It sends what the caller's
 * gate resolved and adds nothing but the headers of the proposal.
 */
public final class PinnedCitrixAdcRestChannel implements CitrixAdcRestChannel {
    private final PinnedMeasurementHttps https;
    private final PanCredentialResolver credentials;

    /** {@code trust} is the shared endpoint pin store; {@code credentials} the credential store by reference. */
    public PinnedCitrixAdcRestChannel(HttpsDeviceClient.CertificateObserver trust, PanCredentialResolver credentials) {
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
            body = PinnedMeasurementHttps.body(CitrixAdcCommandMeasurement.LOGIN_BODY_TEMPLATE, material.username(),
                    material.password());
            return exchange(https.send(target.host(), target.port(), "POST", path,
                    Map.of("Content-Type", CitrixAdcCommandMeasurement.CONTENT_TYPE), body, timeout, maxBytes), true);
        } finally {
            if (body != null) Arrays.fill(body, (byte) 0);
            Arrays.fill(material.password(), '\0');
        }
    }

    @Override public Exchange get(Target target, String pathAndQuery, char[] sessionCookie, Duration timeout, int maxBytes) {
        Map<String, String> headers = cookie(sessionCookie);
        headers.put("Accept", CitrixAdcCommandMeasurement.CONTENT_TYPE);
        return exchange(https.send(target.host(), target.port(), "GET", pathAndQuery, headers, null, timeout, maxBytes), false);
    }

    @Override public Exchange logout(Target target, String path, char[] sessionCookie, Duration timeout, int maxBytes) {
        Map<String, String> headers = cookie(sessionCookie);
        headers.put("Content-Type", CitrixAdcCommandMeasurement.CONTENT_TYPE);
        byte[] body = CitrixAdcCommandMeasurement.LOGOUT_BODY.getBytes(StandardCharsets.UTF_8);
        return exchange(https.send(target.host(), target.port(), "POST", path, headers, body, timeout, maxBytes), false);
    }

    private static Map<String, String> cookie(char[] sessionCookie) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Cookie", CitrixAdcCommandMeasurement.SESSION_COOKIE + "=" + new String(sessionCookie));
        return headers;
    }

    /** The value of the last non-empty session cookie the answer set, without its attributes; {@code null} when none. */
    private static char[] sessionCookie(List<String> setCookies) {
        String prefix = CitrixAdcCommandMeasurement.SESSION_COOKIE + "=";
        char[] found = null;
        for (String header : setCookies) {
            if (!header.startsWith(prefix)) continue;
            int end = header.indexOf(';');
            if (end < 0) end = header.length();
            if (end > prefix.length()) found = header.substring(prefix.length(), end).toCharArray();
        }
        return found;
    }

    private static Exchange exchange(PinnedMeasurementHttps.Result result, boolean login) {
        if (result.failure() != null) return new Exchange.Failed(Failure.valueOf(result.failure().name()));
        HttpsDeviceClient.OnceReply reply = result.reply();
        return new Exchange.Answered(reply.status(), reply.body(), reply.bytes(), reply.overCap(),
                login ? sessionCookie(reply.setCookies()) : null);
    }
}
