package com.securityexpert.nexus.ui2.worker.transport;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;

/** An endpoint admission that always admits, for a test that opens a real HTTPS connection to a loopback stub. */
public final class TestEndpointAdmission implements AutoCloseable {
    private final EndpointRuntime scope;

    public TestEndpointAdmission() {
        var repository = mock(EndpointAdmissionRepository.class);
        when(repository.acquire(anyString(), anyString(), anyString(), any()))
                .thenReturn(Optional.of(new EndpointAdmissionRepository.Permit("request", "lease", 1)));
        when(repository.renew(any(), any())).thenReturn(true);
        when(repository.openingAllowed(any())).thenReturn(true);
        EndpointRuntime.install(repository);
        scope = EndpointRuntime.open(new EndpointAdmissionRepository.Owner("job-1", 1, null, 0, "general", "test", 1,
                "DIAGNOSTIC", false));
    }

    @Override public void close() {
        try {
            scope.close();
        } finally {
            EndpointRuntime.uninstallForTest();
        }
    }
}
