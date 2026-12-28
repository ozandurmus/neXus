package com.securityexpert.nexus.ui2.worker.transport;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Owner;

/** A release stops a policy read at its next command: by a module drain, or by the stopping process itself. */
class PolicyReleaseStopTest {
    private final EndpointAdmissionRepository repository = mock(EndpointAdmissionRepository.class);

    private static Owner owner(String purpose) {
        return new Owner("job-1", 3, null, 0, "policy", "policy-pod-a", 1, purpose, false);
    }

    @AfterEach void uninstall() { EndpointRuntime.uninstallForTest(); }

    @Test void onlyADrainCountsAsAReleaseAndAnUnreadableRowDoesNot() {
        EndpointRuntime.install(repository);
        try (var scope = EndpointRuntime.open(owner("POLICY"))) {
            when(repository.drainRequested(any())).thenReturn(false);
            assertFalse(EndpointRuntime.stoppedByRelease());
            when(repository.drainRequested(any())).thenReturn(true);
            assertTrue(EndpointRuntime.stoppedByRelease());
            when(repository.drainRequested(any())).thenThrow(new IllegalStateException("ADMISSION_DB_UNAVAILABLE"));
            assertFalse(EndpointRuntime.stoppedByRelease());
        }
    }

    @Test void aStoppingProcessStopsPolicyCommandsOnly() {
        EndpointRuntime.install(repository);
        when(repository.openingAllowed(any())).thenReturn(true);
        try (var scope = EndpointRuntime.open(owner("POLICY"))) {
            assertDoesNotThrow(EndpointRuntime::checkCommand);
            EndpointRuntime.stopPolicyReadsForRelease();
            assertThrows(EndpointRuntime.AdmissionWait.class, EndpointRuntime::checkCommand);
            assertTrue(EndpointRuntime.stoppedByRelease());
        }
        try (var scope = EndpointRuntime.open(owner("BACKUP"))) {
            assertDoesNotThrow(EndpointRuntime::checkCommand);
        }
    }
}
