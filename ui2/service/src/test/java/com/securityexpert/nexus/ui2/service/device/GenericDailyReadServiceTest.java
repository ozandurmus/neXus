package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/** The one daily read at 06:00 Europe/Istanbul: who is due, and what is submitted. */
class GenericDailyReadServiceTest {

    private static final Instant SIX = Instant.parse("2026-12-25T03:00:00Z"); // 06:00 Istanbul
    private static final DeviceEnrollmentState ENROLLED = DeviceEnrollmentState.ENROLLED;

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final SwitchReadRepository switchReads = mock(SwitchReadRepository.class);
    private final TopologySourceRepository sources = mock(TopologySourceRepository.class);
    private final JobRecordDao jobs = mock(JobRecordDao.class);
    private final JobAdmissionService admission = mock(JobAdmissionService.class);
    private final RouterLoginHold routerHold = mock(RouterLoginHold.class);
    private final F5LoginHistory routerLogins = mock(F5LoginHistory.class);
    private int activeSourceReads;

    private final ApicSourceJobs sourceJobs = new ApicSourceJobs() {
        @Override public Set<String> runningDevices() { return Set.of(); }
        @Override public int activeReads() { return activeSourceReads; }
        @Override public int activeF5Logins() { return 0; }
        @Override public boolean f5LoginRunning(String credentialReferenceId) { return false; }
    };

    private GenericDailyReadService service(Instant now) {
        return new GenericDailyReadService(devices, switchReads, sources, sourceJobs, jobs, admission,
                new JobWindowPolicy(Clock.fixed(now, ZoneOffset.UTC), 60), Clock.fixed(now, ZoneOffset.UTC),
                routerHold, routerLogins);
    }

    private void unit(String id, String vendor, DeviceEnrollmentState state, boolean disabled) {
        when(routerLogins.unit(id)).thenReturn(F5LoginHistory.Unit.NEVER);
        var summary = new DeviceSummaryRecord(id, "gateway", vendor, state, Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty());
        when(devices.listGeneric()).thenReturn(List.of(summary));
        when(devices.find(id)).thenReturn(Optional.of(new DeviceRecord(id, "gateway", vendor, "manual_registration",
                Instant.EPOCH, false, state, disabled, "cred-1")));
    }

    @Test
    void onlyAnEnrolledEnabledScheduledKindNotReadTodayIsDue() {
        Optional<Instant> never = Optional.empty();
        for (String vendor : new String[] {"cisco_nxos", "cisco_apic", "citrix_adc", "cisco_iosxr", "cisco_ios"}) {
            assertTrue(GenericDailyReadSchedule.due(vendor, ENROLLED, false, never, SIX), vendor);
            assertFalse(GenericDailyReadSchedule.due(vendor, DeviceEnrollmentState.DRAFT, false, never, SIX), vendor);
            assertFalse(GenericDailyReadSchedule.due(vendor, ENROLLED, true, never, SIX), vendor);
            assertFalse(GenericDailyReadSchedule.due(vendor, ENROLLED, false, Optional.of(SIX.minusSeconds(3600)), SIX),
                    "read today at 05:00");
            assertTrue(GenericDailyReadSchedule.due(vendor, ENROLLED, false, Optional.of(SIX.minusSeconds(86400)), SIX),
                    "read yesterday");
        }
        assertFalse(GenericDailyReadSchedule.due("f5_bigip", ENROLLED, false, never, SIX), "F5 never");
        assertFalse(GenericDailyReadSchedule.due("cisco_nxos", ENROLLED, false, never, SIX.minusSeconds(60)), "before 06:00");
    }

    @Test
    void staleIsTwentyFourHoursAfterTheFirstMissedScheduledRead() {
        var read = Optional.of(SIX.plusSeconds(60));
        Instant missedUntil = SIX.plusSeconds(2 * 86400);
        assertEquals(Optional.of(false), GenericDailyReadSchedule.stale(read, false, missedUntil.minusSeconds(1)));
        assertEquals(Optional.of(true), GenericDailyReadSchedule.stale(read, false, missedUntil));
        assertEquals(Optional.of(true), GenericDailyReadSchedule.stale(read, true, SIX), "disabled keeps data, stale");
        assertEquals(Optional.empty(), GenericDailyReadSchedule.stale(Optional.empty(), false, SIX));
    }

    @Test
    void aDueUnitIsSubmittedUnderOneKeyForTheDay() {
        unit("dev-1", "cisco_nxos", ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        assertEquals(1, service(SIX).submitDue("system:test"));

        verify(admission).submit("nxos_inventory_read", "dev-1", "daily-read:dev-1:2026-12-25", "system:test",
                ActionRegistry.GENERIC_DEVICE_READ_RUN);
    }

    @Test
    void anF5ARunningUnitAFullSourceLimitAndAClosedWindowSubmitNothing() {
        unit("dev-1", "f5_bigip", ENROLLED, false);
        assertEquals(0, service(SIX).submitDue("system:test"));

        unit("dev-2", "cisco_nxos", ENROLLED, false);
        when(jobs.findMostRecentByTargetDeviceId("dev-2")).thenReturn(Optional.of(new JobRow("job-2", "nxos_inventory_read",
                "dev-2", "read", "REQUESTED", null, 1, null, null, "device", "dev-2")));
        assertEquals(0, service(SIX).submitDue("system:test"));

        unit("dev-3", "cisco_apic", ENROLLED, false);
        activeSourceReads = 2;
        assertEquals(0, service(SIX).submitDue("system:test"));

        activeSourceReads = 0;
        assertEquals(0, service(SIX.plusSeconds(3600)).submitDue("system:test"), "07:00, window closed");
        verifyNoInteractions(admission);
    }

    @Test
    void enrolledRoutersOfBothKindsAreReadTwoAtATimeAndADraftOrHeldOneIsNot() {
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString())).thenAnswer(call -> {
            activeSourceReads++;
            return new AdmissionResult.Admitted("job-" + activeSourceReads);
        });
        fleet(List.of("cisco_iosxr", "cisco_ios", "cisco_iosxr"), ENROLLED);
        assertEquals(2, service(SIX).submitDue("system:test"), "two at a time");
        verify(admission).submit("cisco_router_inventory_read", "rt-0", "daily-read:rt-0:2026-12-25", "system:test",
                ActionRegistry.GENERIC_DEVICE_READ_RUN);
        verify(admission).submit("cisco_router_inventory_read", "rt-1", "daily-read:rt-1:2026-12-25", "system:test",
                ActionRegistry.GENERIC_DEVICE_READ_RUN);

        activeSourceReads = 0;
        fleet(List.of("cisco_iosxr", "cisco_ios"), DeviceEnrollmentState.DRAFT);
        assertEquals(0, service(SIX).submitDue("system:test"), "a DRAFT router is never read by the schedule");

        fleet(List.of("cisco_iosxr", "cisco_ios"), ENROLLED);
        when(routerHold.held("cisco_iosxr")).thenReturn(true);
        when(routerLogins.unit("rt-1")).thenReturn(new F5LoginHistory.Unit(true, Optional.empty()));
        assertEquals(0, service(SIX).submitDue("system:test"), "a held kind and a refused router are left alone");
    }

    private void fleet(List<String> vendors, DeviceEnrollmentState state) {
        java.util.List<DeviceSummaryRecord> all = new java.util.ArrayList<>();
        for (int i = 0; i < vendors.size(); i++) {
            unit("rt-" + i, vendors.get(i), state, false);
            all.add(devices.listGeneric().get(0));
        }
        when(devices.listGeneric()).thenReturn(all);
    }
}
