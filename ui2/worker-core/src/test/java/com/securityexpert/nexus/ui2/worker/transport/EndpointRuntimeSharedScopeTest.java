package com.securityexpert.nexus.ui2.worker.transport;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import java.net.http.HttpClient;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;

/** Several reader threads of one job share its admission scope (rule hit counts of several firewalls at a time). */
class EndpointRuntimeSharedScopeTest {
    @Test void aFinishedCallClosesItsOwnClientAndLeavesTheOtherThreadsOpen() throws Exception {
        var repository = mock(EndpointAdmissionRepository.class);
        when(repository.acquire(anyString(), anyString(), anyString(), any()))
                .thenReturn(Optional.of(new EndpointAdmissionRepository.Permit("request", "token", 1)));
        when(repository.renew(any(), any())).thenReturn(true);
        var owner = new EndpointAdmissionRepository.Owner("job-1", 1, null, 0, "policy", "instance-1", 1, "POLICY", false);
        when(repository.openingAllowed(owner)).thenReturn(true);
        EndpointRuntime.install(repository);
        var other = mock(HttpClient.class);
        var mine = mock(HttpClient.class);
        try (var scope = EndpointRuntime.open(owner);
             var reader = Executors.newSingleThreadExecutor()) {
            reader.submit(() -> {
                try (var attached = EndpointRuntime.attach(scope)) { EndpointRuntime.http("192.0.2.21", 443, other); }
                return null;
            }).get(30, TimeUnit.SECONDS);
            EndpointRuntime.http("192.0.2.21", 443, mine);
            EndpointRuntime.closeHttpClients();
            verify(mine).close();
            verify(other, never()).close();
            // One endpoint, one lease for the whole job.
            verify(repository, times(1)).acquire(anyString(), anyString(), anyString(), any());
            reader.submit(() -> {
                try (var attached = EndpointRuntime.attach(scope)) { EndpointRuntime.closeHttpClients(); }
                return null;
            }).get(30, TimeUnit.SECONDS);
            verify(other).close();
        } finally {
            EndpointRuntime.uninstallForTest();
        }
    }
}
