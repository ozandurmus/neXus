package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.ApicSourceJobs;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** "Read now": a DRAFT switch, APIC or NetScaler is confirmed, an enrolled one is read, nothing else starts a job. */
class GenericDeviceReadControllerTest {

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final JobAdmissionService admission = mock(JobAdmissionService.class);
    private final ApicSourceJobs apicJobs = mock(ApicSourceJobs.class);
    private final GenericDeviceReadController controller = new GenericDeviceReadController(devices, admission, apicJobs);

    private void device(String id, String vendor, DeviceEnrollmentState state, boolean disabled) {
        when(devices.find(id)).thenReturn(Optional.of(new DeviceRecord(id, "gateway", vendor, "manual_registration",
                Instant.EPOCH, false, state, disabled, "cred-1")));
    }

    private static MockHttpServletRequest request() {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        return request;
    }

    @Test
    void aDraftSwitchIsConfirmedAndAnEnrolledOneIsRead() {
        device("sw-draft", "cisco_nxos", DeviceEnrollmentState.DRAFT, false);
        device("sw-ok", "cisco_nxos", DeviceEnrollmentState.ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        assertEquals("CONFIRM_REQUESTED", controller.read("sw-draft", request()).getBody().get("outcome"));
        assertEquals("READ_REQUESTED", controller.read("sw-ok", request()).getBody().get("outcome"));

        verify(admission).submit(eq("device_confirm_cisco_nxos"), eq("sw-draft"), startsWith("device_confirm_cisco_nxos:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
        verify(admission).submit(eq("nxos_inventory_read"), eq("sw-ok"), startsWith("nxos_inventory_read:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void anApicIsConfirmedThenReadWithOneRunPerUnitAndAtMostTwoReadsAtOnce() {
        device("draft", "cisco_apic", DeviceEnrollmentState.DRAFT, false);
        device("ready", "cisco_apic", DeviceEnrollmentState.ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        when(apicJobs.running("ready")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE", controller.read("ready", request()).getBody().get("error"));
        when(apicJobs.running("ready")).thenReturn(false);
        when(apicJobs.activeReads()).thenReturn(2);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("ready", request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());

        // A confirm is no source run.
        assertEquals("CONFIRM_REQUESTED", controller.read("draft", request()).getBody().get("outcome"));
        verify(admission).submit(eq("device_confirm_cisco_apic"), eq("draft"), startsWith("device_confirm_cisco_apic:draft:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
        when(apicJobs.activeReads()).thenReturn(1);
        assertEquals("READ_REQUESTED", controller.read("ready", request()).getBody().get("outcome"));
        verify(admission).submit(eq("apic_topology_read"), eq("ready"), startsWith("apic_topology_read:ready:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void aNetscalerIsConfirmedThenReadUnderTheSameRunLimits() {
        device("draft", "citrix_adc", DeviceEnrollmentState.DRAFT, false);
        device("ready", "citrix_adc", DeviceEnrollmentState.ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        when(apicJobs.running("ready")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE", controller.read("ready", request()).getBody().get("error"));
        when(apicJobs.running("ready")).thenReturn(false);
        when(apicJobs.activeReads()).thenReturn(2);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("ready", request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());

        assertEquals("CONFIRM_REQUESTED", controller.read("draft", request()).getBody().get("outcome"));
        verify(admission).submit(eq("device_confirm_citrix_adc"), eq("draft"), startsWith("device_confirm_citrix_adc:draft:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
        when(apicJobs.activeReads()).thenReturn(1);
        assertEquals("READ_REQUESTED", controller.read("ready", request()).getBody().get("outcome"));
        verify(admission).submit(eq("netscaler_topology_read"), eq("ready"), startsWith("netscaler_topology_read:ready:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void anotherKindADisabledDeviceOrAFirewallStartsNothing() {
        device("lb", "f5_bigip", DeviceEnrollmentState.DRAFT, false);
        device("off", "cisco_nxos", DeviceEnrollmentState.ENROLLED, true);
        device("fw", "check_point", DeviceEnrollmentState.ENROLLED, false);

        assertEquals("NO_REGULAR_READ_FOR_THIS_KIND", controller.read("lb", request()).getBody().get("error"));
        for (String router : new String[] {"cisco_iosxr", "cisco_ios"}) {
            device(router, router, DeviceEnrollmentState.DRAFT, false);
            assertEquals("NO_REGULAR_READ_FOR_THIS_KIND", controller.read(router, request()).getBody().get("error"));
            assertEquals("NO_CONFIGURATION_READ_FOR_THIS_KIND",
                    controller.readConfiguration(router, request()).getBody().get("error"));
        }
        assertEquals("DEVICE_DISABLED", controller.read("off", request()).getBody().get("error"));
        assertEquals("NOT_A_GENERIC_DEVICE", controller.read("fw", request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());
    }

    @Test
    void theConfigurationReadStartsOnlyForTheSwitchTheApprovalNamesAndNotTwiceAtOnce() {
        SwitchConfigRepository configurations = mock(SwitchConfigRepository.class);
        String named = UUID.randomUUID().toString();
        String other = UUID.randomUUID().toString();
        var withConfigurations = new GenericDeviceReadController(devices, admission, apicJobs, configurations, named);
        device(named, "cisco_nxos", DeviceEnrollmentState.ENROLLED, false);
        device(other, "cisco_nxos", DeviceEnrollmentState.ENROLLED, false);
        device("sw-draft", "cisco_nxos", DeviceEnrollmentState.DRAFT, false);
        device("apic", "cisco_apic", DeviceEnrollmentState.ENROLLED, false);
        device("fw", "cisco_asa", DeviceEnrollmentState.ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        assertEquals("NO_CONFIGURATION_READ_FOR_THIS_KIND",
                withConfigurations.readConfiguration("apic", request()).getBody().get("error"));
        assertEquals("NOT_A_GENERIC_DEVICE", withConfigurations.readConfiguration("fw", request()).getBody().get("error"));
        assertEquals("DEVICE_NOT_ENROLLED", withConfigurations.readConfiguration("sw-draft", request()).getBody().get("error"));
        assertEquals("APPROVAL_COVERS_ONE_SWITCH",
                withConfigurations.readConfiguration(other, request()).getBody().get("error"));
        for (String setting : new String[] {null, "", "not-a-device-id", " " + named, named.toUpperCase(Locale.ROOT)}) {
            var unnamed = new GenericDeviceReadController(devices, admission, apicJobs, configurations, setting);
            assertEquals("APPROVAL_COVERS_ONE_SWITCH", unnamed.readConfiguration(named, request()).getBody().get("error"),
                    String.valueOf(setting));
        }
        when(configurations.lastJob(eq(named), eq(List.of("nxos_configuration_read"))))
                .thenReturn(Optional.of(new SwitchConfigRepository.LastJob("nxos_configuration_read", "EXECUTING", Optional.empty())));
        assertEquals("RUN_ALREADY_ACTIVE", withConfigurations.readConfiguration(named, request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());

        when(configurations.lastJob(eq(named), eq(List.of("nxos_configuration_read"))))
                .thenReturn(Optional.of(new SwitchConfigRepository.LastJob("nxos_configuration_read", "COMPLETED", Optional.empty())));
        assertEquals("CONFIGURATION_READ_REQUESTED",
                withConfigurations.readConfiguration(named, request()).getBody().get("outcome"));
        verify(admission).submit(eq("nxos_configuration_read"), eq(named), startsWith("nxos_configuration_read:" + named + ":"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_CONFIGURATION_READ_RUN));
    }
}
