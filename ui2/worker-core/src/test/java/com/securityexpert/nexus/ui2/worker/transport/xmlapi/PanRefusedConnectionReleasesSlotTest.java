package com.securityexpert.nexus.ui2.worker.transport.xmlapi;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.net.ServerSocket;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * A refused connection must not hold a backup slot: the real transport against a closed loopback port, with the
 * production timeout, ends after the bounded keygen retry and gives the endpoint permit back.
 */
class PanRefusedConnectionReleasesSlotTest {

    @Test
    void aRefusedKeygenEndsPromptlyAndReleasesThePermit() throws Exception {
        int closedPort;
        try (var socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        var repository = mock(EndpointAdmissionRepository.class);
        var permit = new EndpointAdmissionRepository.Permit("request", "token", 1);
        when(repository.acquire(anyString(), anyString(), anyString(), any())).thenReturn(Optional.of(permit));
        when(repository.renew(any(), any())).thenReturn(true);
        when(repository.openingAllowed(any())).thenReturn(true);
        EndpointRuntime.install(repository);
        try {
            var transport = new PanXmlApiTransport("device-trust-ref", ref -> new TrustResolution.AcceptAnyValidCertificate());
            var spec = new XmlApiSpec("POST", "keygen", "", "", Map.of("user", "synthetic", "password", "p".repeat(8)), Map.of());
            var owner = new EndpointAdmissionRepository.Owner("job", 1, null, 0, "backup", "instance", 1, "BACKUP", false);

            XmlApiResult result = assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(60)), () -> {
                try (var scope = EndpointRuntime.open(owner)) {
                    return transport.xmlApiCall(new ApiTarget("ep-1", "127.0.0.1:" + closedPort), spec, Duration.ofMinutes(3));
                }
            });

            assertInstanceOf(XmlApiResult.Failed.class, result);
            assertTrue(((XmlApiResult.Failed) result).reason().contains("CONNECT_REFUSED"),
                    ((XmlApiResult.Failed) result).reason());
            verify(repository).releaseClosed(permit);
        } finally {
            var uninstall = EndpointRuntime.class.getDeclaredMethod("uninstallForTest");
            uninstall.setAccessible(true);
            uninstall.invoke(null);
        }
    }
}
