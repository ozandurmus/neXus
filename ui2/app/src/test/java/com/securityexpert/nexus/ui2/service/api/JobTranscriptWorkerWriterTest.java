package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscript;

/**
 * The service's transcript endpoint reads what the worker's shared transcript writer produces, for every transcript job
 * type. Lives in the app module because it is the one place that sees both the service and the worker (module step 2:
 * the service module no longer carries the worker at runtime). Same package as the controller for its package access.
 */
class JobTranscriptWorkerWriterTest {
    private static final String JOB_ID = "00000000-0000-4000-8000-000000000001";
    private static final ObjectMapper JSON = new ObjectMapper();

    private static JobTranscriptController stored(Path root, byte[] bytes, boolean gzip) throws Exception {
        var store = new FileArtefactStore(root, ArtefactStoreCipher.fromBase64Key(
                Base64.getEncoder().encodeToString(new byte[32])));
        try (var handle = store.open("synthetic-device", JOB_ID, "transcript", gzip)) {
            handle.sink().write(bytes);
            var ref = handle.finish();
            JobRecordDao jobs = mock(JobRecordDao.class);
            when(jobs.backupTranscript(JOB_ID)).thenReturn(Optional.ofNullable(
                    new JobRecordDao.BackupTranscriptRef(ref.ref().value(), ref.wrappedDataKey())));
            return new JobTranscriptController(jobs, new ArtefactStoreAccess(store), JSON);
        }
    }

    @Test
    void sharedWriterRoundTripsForEveryTranscriptJobType(@TempDir Path root) throws Exception {
        for (String jobType : List.of("cp_gateway_backup", "cp_gaia_snapshot", "cp_mds_export", "cp_spark_sftp_backup",
                "pan_device_state_backup", "asa_config_backup", "fgt_config_backup", "https_vendor_backup",
                "rdw_cc_config_backup", "cp_policy_collect", "pan_policy_collect")) {
            JobTranscript transcript = new JobTranscript();
            transcript.add("job", "note", jobType);
            transcript.add("job", "verdict", "COMPLETED");
            var bytes = new ByteArrayOutputStream();
            transcript.writeTo(bytes);
            var controller = stored(root.resolve(jobType), bytes.toByteArray(), true);
            var response = controller.transcript(JOB_ID, new MockHttpServletRequest());
            assertEquals(HttpStatus.OK, response.getStatusCode(), jobType);
            var entries = JSON.valueToTree(response.getBody());
            assertEquals(2, entries.size(), jobType);
            assertEquals(jobType, entries.get(0).get("text").asText());
            assertEquals("COMPLETED", entries.get(1).get("text").asText());
            assertEquals(new JobTranscriptController.TranscriptHealth(true, true, 2, "JSON_LINES", null),
                    controller.health(JOB_ID, new MockHttpServletRequest()).getBody());
        }
    }
}
