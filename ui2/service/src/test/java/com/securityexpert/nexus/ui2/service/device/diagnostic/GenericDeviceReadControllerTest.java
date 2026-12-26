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
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.ApicSourceJobs;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * "Read now": a DRAFT switch, router, APIC, NetScaler or F5 is confirmed, an enrolled one is read, nothing else starts a job.
 */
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
    void anF5IsConfirmedOneUnitAloneUntilItsAccountHasLoggedInThenAtMostTwo() {
        device("lb-1", "f5_bigip", DeviceEnrollmentState.DRAFT, false);
        device("lb-2", "f5_bigip", DeviceEnrollmentState.DRAFT, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        assertEquals("CONFIRM_REQUESTED", controller.read("lb-1", request()).getBody().get("outcome"));
        verify(admission).submit(eq("device_confirm_f5_bigip"), eq("lb-1"), startsWith("device_confirm_f5_bigip:lb-1:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
        // While that one runs, no other unit of the account starts.
        when(apicJobs.activeF5Logins()).thenReturn(1);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("lb-2", request()).getBody().get("error"));
        when(apicJobs.running("lb-1")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE", controller.read("lb-1", request()).getBody().get("error"));

        // An enrolled unit of the same credential reference: two at once. A unit of another reference does not count.
        device("lb-other", "f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        when(devices.find("lb-other")).thenReturn(Optional.of(new DeviceRecord("lb-other", "gateway", "f5_bigip",
                "manual_registration", Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "cred-2")));
        when(devices.listGeneric()).thenReturn(List.of(summary("lb-other", DeviceEnrollmentState.ENROLLED)));
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("lb-2", request()).getBody().get("error"));
        device("lb-in", "f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        when(devices.listGeneric()).thenReturn(List.of(summary("lb-in", DeviceEnrollmentState.ENROLLED)));
        assertEquals("CONFIRM_REQUESTED", controller.read("lb-2", request()).getBody().get("outcome"));
        when(apicJobs.activeF5Logins()).thenReturn(2);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("lb-2", request()).getBody().get("error"));
    }

    @Test
    void anEnrolledF5IsReadOneUnitPerStartAndAfterARefusedLoginOnlyByAPersonOnOneUnit() {
        device("lb-in", "f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        device("lb-draft", "f5_bigip", DeviceEnrollmentState.DRAFT, false);
        CredentialFailureAlertRepository alerts = mock(CredentialFailureAlertRepository.class);
        var holding = new GenericDeviceReadController(devices, admission, apicJobs, null, null, alerts);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        when(apicJobs.running("lb-in")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE", holding.read("lb-in", request()).getBody().get("error"));
        when(apicJobs.running("lb-in")).thenReturn(false);
        when(apicJobs.f5LoginRunning("cred-1")).thenReturn(true);
        assertEquals("F5_CREDENTIAL_IN_USE", holding.read("lb-in", request()).getBody().get("error"));
        when(apicJobs.f5LoginRunning("cred-1")).thenReturn(false);
        when(alerts.hasOpenAlert("cred-1")).thenReturn(true);
        var masked = request();
        masked.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        assertEquals("F5_CREDENTIAL_HOLD", holding.read("lb-in", masked).getBody().get("error"));
        when(apicJobs.activeF5Logins()).thenReturn(1);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", holding.read("lb-in", request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());
        when(apicJobs.activeF5Logins()).thenReturn(0);
        assertEquals("READ_REQUESTED", holding.read("lb-in", request()).getBody().get("outcome"));

        // While held, the confirm stays open by hand, one unit alone, also when a unit of the account has logged in.
        device("lb-other", "f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        when(devices.listGeneric()).thenReturn(List.of(summary("lb-other", DeviceEnrollmentState.ENROLLED)));
        when(apicJobs.activeF5Logins()).thenReturn(1);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", holding.read("lb-draft", request()).getBody().get("error"));
        when(apicJobs.activeF5Logins()).thenReturn(0);
        assertEquals("CONFIRM_REQUESTED", holding.read("lb-draft", request()).getBody().get("outcome"));

        when(alerts.hasOpenAlert("cred-1")).thenReturn(false);
        assertEquals("READ_REQUESTED", holding.read("lb-in", request()).getBody().get("outcome"));
        verify(admission, org.mockito.Mockito.times(2)).submit(eq("f5_bigip_topology_read"), eq("lb-in"), startsWith("f5_bigip_topology_read:lb-in:"),
                eq("synthetic-actor"), eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void aDraftRouterIsConfirmedAndAnEnrolledOneIsReadUnderTheSourceLimit() {
        device("rt-draft", "cisco_ios", DeviceEnrollmentState.DRAFT, false);
        device("rt-ok", "cisco_iosxr", DeviceEnrollmentState.ENROLLED, false);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));

        when(apicJobs.running("rt-ok")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE", controller.read("rt-ok", request()).getBody().get("error"));
        when(apicJobs.running("rt-ok")).thenReturn(false);
        when(apicJobs.activeReads()).thenReturn(2);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("rt-ok", request()).getBody().get("error"));
        assertEquals("SOURCE_RUN_LIMIT_REACHED", controller.read("rt-draft", request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());

        when(apicJobs.activeReads()).thenReturn(1);
        var masked = request();
        masked.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        assertEquals("CONFIRM_REQUESTED", controller.read("rt-draft", masked).getBody().get("outcome"));
        assertEquals("READ_REQUESTED", controller.read("rt-ok", masked).getBody().get("outcome"));
        verify(admission).submit(eq("device_confirm_cisco_router"), eq("rt-draft"),
                startsWith("device_confirm_cisco_router:rt-draft:"), eq("synthetic-actor"),
                eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
        verify(admission).submit(eq("cisco_router_inventory_read"), eq("rt-ok"),
                startsWith("cisco_router_inventory_read:rt-ok:"), eq("synthetic-actor"),
                eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void afterARefusedRouterLoginOnlyASecurityAdminStartsOneRouterAlone() {
        device("rt-ok", "cisco_ios", DeviceEnrollmentState.ENROLLED, false);
        RouterLoginHold hold = mock(RouterLoginHold.class);
        F5LoginHistory logins = mock(F5LoginHistory.class);
        when(logins.unit("rt-ok")).thenReturn(F5LoginHistory.Unit.NEVER);
        var held = new GenericDeviceReadController(devices, admission, apicJobs).withRouterLogins(hold, logins);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        when(hold.held("cisco_ios")).thenReturn(true);
        String run = UUID.randomUUID().toString();
        var masked = request();
        masked.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);

        assertEquals("ROUTER_LOGIN_HOLD", held.read("rt-ok", run, request()).getBody().get("error"));
        assertEquals("ROUTER_LOGIN_HOLD", held.read("rt-ok", masked).getBody().get("error"));
        when(hold.active("cisco_ios")).thenReturn(true);
        assertEquals("SOURCE_RUN_LIMIT_REACHED", held.read("rt-ok", request()).getBody().get("error"));
        when(hold.active("cisco_ios")).thenReturn(false);
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());
        assertEquals("READ_REQUESTED", held.read("rt-ok", request()).getBody().get("outcome"));

        // A router whose own last login was refused is left alone by a bulk start, held or not.
        when(hold.held("cisco_ios")).thenReturn(false);
        when(logins.unit("rt-ok")).thenReturn(new F5LoginHistory.Unit(true, Optional.empty()));
        assertEquals("ROUTER_LOGIN_REFUSED_LAST_TIME", held.read("rt-ok", run, request()).getBody().get("error"));
    }

    private static DeviceSummaryRecord summary(String id, DeviceEnrollmentState state) {
        return new DeviceSummaryRecord(id, "gateway", "f5_bigip", state, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty());
    }

    @Test
    void aBulkStartStopsAtTheHoldAndLeavesARefusedUnitAloneWhileASingleStartDoesNot() {
        device("lb-in", "f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        CredentialFailureAlertRepository alerts = mock(CredentialFailureAlertRepository.class);
        F5LoginHistory logins = mock(F5LoginHistory.class);
        when(logins.unit("lb-in")).thenReturn(F5LoginHistory.Unit.NEVER);
        var bulk = new GenericDeviceReadController(devices, admission, apicJobs, null, null, alerts, logins);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        String run = UUID.randomUUID().toString();

        assertEquals("INVALID_RUN", bulk.read("lb-in", "a b", request()).getBody().get("error"));
        when(alerts.isHeld("cred-1")).thenReturn(true);
        assertEquals("F5_CREDENTIAL_HOLD", bulk.read("lb-in", run, request()).getBody().get("error"));
        when(alerts.isHeld("cred-1")).thenReturn(false);
        when(logins.unit("lb-in")).thenReturn(new F5LoginHistory.Unit(true, Optional.empty()));
        assertEquals("F5_LOGIN_REFUSED_LAST_TIME", bulk.read("lb-in", run, request()).getBody().get("error"));
        verify(admission, never()).submit(anyString(), anyString(), anyString(), anyString(), anyString());

        // The same unit started by itself by a person.
        assertEquals("READ_REQUESTED", bulk.read("lb-in", request()).getBody().get("outcome"));
        // An open alert that holds nothing lets the run go on, and the job is marked as one of the run.
        when(logins.unit("lb-in")).thenReturn(F5LoginHistory.Unit.NEVER);
        when(alerts.hasOpenAlert("cred-1")).thenReturn(true);
        assertEquals("READ_REQUESTED", bulk.read("lb-in", run, request()).getBody().get("outcome"));
        verify(admission).submit(eq("f5_bigip_topology_read"), eq("lb-in"),
                org.mockito.ArgumentMatchers.endsWith(":bulk:" + run), eq("synthetic-actor"),
                eq(ActionRegistry.GENERIC_DEVICE_READ_RUN));
    }

    @Test
    void anotherKindADisabledDeviceOrAFirewallStartsNothing() {
        device("lb-off", "f5_bigip", DeviceEnrollmentState.DRAFT, true);
        device("off", "cisco_nxos", DeviceEnrollmentState.ENROLLED, true);
        device("fw", "check_point", DeviceEnrollmentState.ENROLLED, false);

        for (String router : new String[] {"cisco_iosxr", "cisco_ios"}) {
            device(router, router, DeviceEnrollmentState.DRAFT, false);
            assertEquals("NO_CONFIGURATION_READ_FOR_THIS_KIND",
                    controller.readConfiguration(router, request()).getBody().get("error"));
        }
        assertEquals("DEVICE_DISABLED", controller.read("off", request()).getBody().get("error"));
        assertEquals("DEVICE_DISABLED", controller.read("lb-off", request()).getBody().get("error"));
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
