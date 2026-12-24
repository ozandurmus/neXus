package com.securityexpert.nexus.ui2.service.device.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** BK-12 / BW-4: the reason and the requester's authorization are kept with the job where the request is admitted. */
class BackupAdmissionAuthorizationTest {

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final JobAdmissionService jobs = mock(JobAdmissionService.class);

    private void device(String id) {
        when(devices.find(id)).thenReturn(Optional.of(new DeviceRecord(id, "gateway", "palo_alto", "manual", Instant.EPOCH,
                false, DeviceEnrollmentState.ENROLLED, false, "cred-pan", true)));
    }

    private void fleet(String... ids) {
        List<DeviceSummaryRecord> rows = java.util.Arrays.stream(ids).map(id -> {
            device(id);
            Optional<String> none = Optional.empty();
            return new DeviceSummaryRecord(id, "gateway", "palo_alto", DeviceEnrollmentState.ENROLLED, none, none, none,
                    none, none, none, none, none, none, none, none, true);
        }).toList();
        when(devices.listAll()).thenReturn(rows);
    }

    private void admits() {
        when(jobs.submitBackup(anyString(), anyString(), anyString(), anyString(), anyString(), any()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
    }

    private BackupCollectService service(BackupCollectService.RequesterAuthority authority) {
        return new BackupCollectService(devices, jobs, Set.of(), true,
                Clock.fixed(Instant.parse("2026-11-12T23:00:00Z"), JobWindowPolicy.ZONE_ID))
                .withRequesterAuthority(authority);
    }

    private BackupJobAuthorization kept() {
        var captor = ArgumentCaptor.forClass(BackupJobAuthorization.class);
        verify(jobs).submitBackup(anyString(), anyString(), anyString(), anyString(), anyString(), captor.capture());
        return captor.getValue();
    }

    @Test
    void aPersonsReasonAndAuthorityAreKept() {
        device("FW-TANGO-04");
        admits();
        service(actor -> Optional.of(new BackupCollectService.RequesterAuthority.Grant("ui2_local", "bind-1")))
                .requestCollect("FW-TANGO-04", "actor-1", "  change window backup  ", Optional.of("n"));
        assertEquals(BackupJobAuthorization.person("change window backup", "ui2_local", "bind-1"), kept());
    }

    @Test
    void anAuthorityThatCannotBeReadIsKeptAsNotEstablished() {
        device("FW-TANGO-04");
        admits();
        service(actor -> {
            throw new IllegalStateException("synthetic read failure");
        }).requestCollect("FW-TANGO-04", "actor-1", "change window backup", Optional.of("n"));
        assertEquals(BackupJobAuthorization.person("change window backup", null, null), kept());
    }

    @Test
    void aScheduledRunKeepsTheSchedulesAuthorizationAndAsksForNoPerson() {
        fleet("FW-TANGO-04");
        admits();
        var asked = new AtomicInteger();
        service(actor -> {
            asked.incrementAndGet();
            return Optional.empty();
        }).requestCollectAll(ScheduledBackupWindowPolicy.ACTOR, "Scheduled fleet backup");
        assertEquals(BackupJobAuthorization.schedule("Scheduled fleet backup"), kept());
        assertEquals(0, asked.get());
    }

    @Test
    void aFleetRunReadsTheRequestersAuthorityOnce() {
        fleet("FW-TANGO-04", "FW-TANGO-05");
        admits();
        var asked = new AtomicInteger();
        service(actor -> {
            asked.incrementAndGet();
            return Optional.of(new BackupCollectService.RequesterAuthority.Grant("ui2_root", null));
        }).requestCollectAll("actor-1", "fleet backup before change");
        verify(jobs, times(2)).submitBackup(anyString(), anyString(), anyString(), anyString(), anyString(), any());
        assertEquals(1, asked.get());
    }

    @Test
    void theProductionCompositionKeepsTheAuthorityTheRoleCheckFound() {
        device("FW-TANGO-04");
        admits();
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(eq("actor-1"), eq(Optional.of("role:backup_admin")), any())).thenReturn(new RbacEvaluator.Decision(
                AuthzOutcome.PERMITTED, Optional.of("ui2_ldap"), Optional.empty(), Optional.of("bind-7")));
        new DeviceCompositionConfiguration()
                .backupCollectService(devices, jobs, mock(DevicePlatformFactsRepository.class), mock(TransactionBoundary.class),
                        rbac)
                .requestCollect("FW-TANGO-04", "actor-1", "change window backup", Optional.of("n"));
        assertEquals(BackupJobAuthorization.person("change window backup", "ui2_ldap", "bind-7"), kept());
        verify(jobs, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());
    }
}
