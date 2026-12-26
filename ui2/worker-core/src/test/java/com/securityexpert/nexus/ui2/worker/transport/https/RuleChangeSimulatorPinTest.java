package com.securityexpert.nexus.ui2.worker.transport.https;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;

/** The product's certificate pin talks to the simulator unchanged: it sees the leaf, and another leaf ends the handshake. */
class RuleChangeSimulatorPinTest {

    @Test
    void theProductPinAcceptsTheSimulatorAndRefusesAnotherCertificate() throws Exception {
        try (CheckPointSimulator manager = new CheckPointSimulator(new CpBehaviour(CpBehaviour.Comment.ANY_LENGTH, 0,
                CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY))) {
            String pin = manager.certificate().fingerprintSha256();
            List<String> observed = new ArrayList<>();
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {new CertificatePinningTrustManager(certificate -> {
                observed.add(certificate.fingerprintSha256());
                if (!pin.equals(certificate.fingerprintSha256())) {
                    throw new CertificateException("another certificate");
                }
            })}, null);
            HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).sslContext(context).build();
            HttpRequest logout = HttpRequest.newBuilder(manager.uri().resolve("/web_api/logout"))
                    .timeout(TestTimeouts.scaled(Duration.ofSeconds(10))).header("Content-Type", "application/json")
                    .header("X-chkp-sid", "none").POST(HttpRequest.BodyPublishers.ofString("{}")).build();

            assertEquals(401, client.send(logout, HttpResponse.BodyHandlers.ofString()).statusCode());
            manager.presentOtherCertificate();
            assertThrows(IOException.class, () -> client.send(logout, HttpResponse.BodyHandlers.ofString()));
            assertEquals(1, manager.requests().size());
            assertEquals(2, observed.size());
        }
    }
}
