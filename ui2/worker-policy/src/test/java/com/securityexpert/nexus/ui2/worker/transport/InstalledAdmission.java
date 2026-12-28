package com.securityexpert.nexus.ui2.worker.transport;

import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;

/** A job's endpoint scope over a test double, removed again so it never reaches another test in the same JVM. */
public final class InstalledAdmission implements AutoCloseable {
    private final EndpointRuntime scope;

    public InstalledAdmission(EndpointAdmissionRepository repository, EndpointAdmissionRepository.Owner owner) {
        EndpointRuntime.install(repository);
        scope = EndpointRuntime.open(owner);
    }

    @Override public void close() {
        try {
            scope.close();
        } finally {
            EndpointRuntime.uninstallForTest();
        }
    }
}
