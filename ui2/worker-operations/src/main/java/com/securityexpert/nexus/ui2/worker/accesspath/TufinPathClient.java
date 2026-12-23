package com.securityexpert.nexus.ui2.worker.accesspath;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/**
 * The only request the access path report sends to Tufin SecureTrack
 * (PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md): the topology path GET. A timeout, a cut answer, an
 * unreadable answer or a server error is tried once more; a refused credential or an unproven certificate is not, and ends the
 * run. Neither the header, the answer nor an address is logged or put in an exception.
 */
final class TufinPathClient implements AccessPathEngine {

    static final String PATH = "/securetrack/api/topology/path";
    static final Duration TIMEOUT = Duration.ofSeconds(120);
    static final int MAX_BYTES = 20 * 1024 * 1024;

    /** The transport; production is {@link PinnedManagementGet#get}. */
    interface Channel {
        PinnedManagementGet.Reply get(String pathAndQuery, Map<String, String> headers, Duration timeout, int maxBytes)
                throws InterruptedException;
    }

    private final Channel channel;
    private final Supplier<PanCredentialMaterial> credential;

    TufinPathClient(Channel channel, Supplier<PanCredentialMaterial> credential) {
        this.channel = channel;
        this.credential = credential;
    }

    @Override
    public String source() {
        return "TUFIN";
    }

    static String request(String sourceIp, String destinationIp, String service) {
        if (!AccessPathInput.isIpv4(sourceIp) || !AccessPathInput.isIpv4(destinationIp) || !AccessPathInput.ANY.equals(service)) {
            throw new IllegalArgumentException("TUFIN_REQUEST_NOT_ALLOWED");
        }
        return PATH + "?src=" + sourceIp + "&dst=" + destinationIp + "&service=" + service + "&includeIncompletePaths=true";
    }

    @Override
    public PathAnswer path(String sourceIp, String destinationIp, String service) throws Failure, InterruptedException {
        String request = request(sourceIp, destinationIp, service);
        Map<String, String> headers = headers();
        Failure last = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            PinnedManagementGet.Reply reply = channel.get(request, headers, TIMEOUT, MAX_BYTES);
            if (reply.failure() != null) {
                switch (reply.failure()) {
                    case CERTIFICATE_CHANGED -> throw new Failure("CERTIFICATE_CHANGED", true);
                    case TLS_REFUSED -> throw new Failure("TLS_REFUSED", true);
                    case TIMEOUT -> last = new Failure("TIMEOUT", false);
                    case CHANNEL_FAILED -> last = new Failure("UNREACHABLE", false);
                }
                continue;
            }
            try {
                if (reply.status() == 401 || reply.status() == 403) throw new Failure("AUTH_REFUSED", true);
                if (reply.overCap()) throw new Failure("ANSWER_TOO_LARGE", false);
                if (reply.status() >= 500) {
                    last = new Failure("HTTP_" + reply.status(), false);
                    continue;
                }
                if (reply.status() != 200) throw new Failure("HTTP_" + reply.status(), false);
                return TufinPathResponseParser.parse(reply.body());
            } catch (IOException unreadable) {
                last = new Failure("ANSWER_UNREADABLE", false);
            } finally {
                Arrays.fill(reply.body(), (byte) 0);
            }
        }
        throw last;
    }

    private Map<String, String> headers() {
        PanCredentialMaterial material = credential.get();
        byte[] user = (material.username() + ":").getBytes(StandardCharsets.UTF_8);
        var encoded = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(material.password()));
        byte[] pair = Arrays.copyOf(user, user.length + encoded.remaining());
        encoded.get(pair, user.length, encoded.remaining());
        try {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Accept", "application/json");
            headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(pair));
            return headers;
        } finally {
            Arrays.fill(pair, (byte) 0);
            Arrays.fill(encoded.array(), (byte) 0);
            Arrays.fill(material.password(), '\0');
        }
    }
}
