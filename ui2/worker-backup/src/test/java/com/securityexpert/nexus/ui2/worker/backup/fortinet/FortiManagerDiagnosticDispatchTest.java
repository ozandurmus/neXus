package com.securityexpert.nexus.ui2.worker.backup.fortinet;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;

/** Split out of FortinetParsersTest (module step 3): the dispatch guard lives in worker-backup, the parsers it sat beside in worker-core. */
class FortiManagerDiagnosticDispatchTest {

    @Test
    void diagnosticNeverReplaysARecordedAttempt() {
        var prior = new com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt("attempt-1", "job-1", 0, 0, 1,
                "FMG_INTERFACE_DETAIL", "read", true, Optional.empty(), Optional.empty());
        assertFalse(FortiManagerDiagnosticJobExecutor.mayDispatch(java.util.List.of(prior)));
        assertTrue(FortiManagerDiagnosticJobExecutor.mayDispatch(java.util.List.of()));
    }
}
