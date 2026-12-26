package com.securityexpert.nexus.ui2.service.device;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ClosedConnection;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5LoginQuestion;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqCredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.schedule.FamilySwitch;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobFamily;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Generic Devices (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md): switches, ACI, NetScaler
 * and F5 with their connection state. Stored state only, the service contacts no device. The replay viewer gets pseudonyms
 * and no address. The manual check is an operator action and belongs to the Operations module
 * ({@code device.diagnostic.GenericDeviceCheckController}).
 */
@RestController
public final class GenericDeviceController {

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final GenericDeviceConnectionRepository connections;
    private final TopologyNamePseudonymizer names;
    private final SwitchReadRepository switchReads;
    private final JobRecordDao jobs;
    private final TopologySourceRepository sources;
    /** Null only where no configuration read exists (older tests). */
    private SwitchConfigRepository configurations;
    private CredentialFailureAlertRepository alerts = CredentialFailureAlertRepository.NONE;
    private F5LoginHistory f5Logins = F5LoginHistory.NONE;
    private RouterLoginHold routerHold = RouterLoginHold.NONE;
    private F5LoginHistory routerLogins = F5LoginHistory.NONE;
    private final FamilySwitch switches;
    private final Clock clock;
    private static final Pattern CLOSED_CODE = Pattern.compile("[A-Z][A-Z0-9_]{0,59}");

    @Autowired
    public GenericDeviceController(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            TransactionBoundary transactions, TopologyNamePseudonymizer names, JobRecordDao jobs, FamilySwitch switches) {
        this(devices, declaredNames, new JooqGenericDeviceConnectionRepository(transactions), names,
                new JooqSwitchReadRepository(transactions), jobs, new JooqTopologySourceRepository(transactions), switches,
                Clock.systemUTC());
        this.configurations = new JooqSwitchConfigRepository(transactions);
        withF5Logins(new JooqCredentialFailureAlertRepository(transactions),
                F5LoginHistory.of(transactions, F5BigIpRead.LOGIN_JOB_TYPES));
        withRouterLogins(RouterLoginHold.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES,
                Arrays.stream(JobState.values()).filter(state -> !state.isTerminal()).map(Enum::name).toList()),
                F5LoginHistory.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES));
    }

    GenericDeviceController withRouterLogins(RouterLoginHold hold, F5LoginHistory history) {
        this.routerHold = hold;
        this.routerLogins = history;
        return this;
    }

    GenericDeviceController withF5Logins(CredentialFailureAlertRepository alerts, F5LoginHistory history) {
        this.alerts = alerts;
        this.f5Logins = history;
        return this;
    }

    GenericDeviceController(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            GenericDeviceConnectionRepository connections, TopologyNamePseudonymizer names, SwitchReadRepository switchReads,
            JobRecordDao jobs, TopologySourceRepository sources) {
        this(devices, declaredNames, connections, names, switchReads, jobs, sources, FamilySwitch.ALWAYS_ON,
                Clock.systemUTC());
    }

    GenericDeviceController(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            GenericDeviceConnectionRepository connections, TopologyNamePseudonymizer names, SwitchReadRepository switchReads,
            JobRecordDao jobs, TopologySourceRepository sources, FamilySwitch switches, Clock clock) {
        this.switches = switches;
        this.clock = clock;
        this.sources = sources;
        this.devices = devices;
        this.declaredNames = declaredNames;
        this.connections = connections;
        this.names = names;
        this.switchReads = switchReads;
        this.jobs = jobs;
    }

    @GetMapping("/api/v2/generic-devices")
    public ResponseEntity<GenericDeviceResponse> list(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        var states = connections.connections();
        Set<String> pending = connections.pendingRequests();
        var declared = declaredNames.findAll();
        List<Map<String, Object>> rows = new ArrayList<>();
        List<DeviceSummaryRecord> generic = devices.listGeneric();
        var reads = switchReads.summaries(generic.stream().filter(d -> switchStored(d.vendorHint()))
                .map(DeviceSummaryRecord::deviceId).toList());
        Instant now = clock.instant();
        boolean schedulingOn = switches.isOn(ScheduledJobFamily.NIGHTLY_INVENTORY);
        // F5 logins: which units share an account (an ordinal of this answer, never the reference), and what refused.
        Map<String, F5LoginHistory.Unit> logins = generic.stream().anyMatch(d -> F5BigIpRead.VENDOR.equals(d.vendorHint()))
                ? f5Logins.units() : Map.of();
        Map<String, Integer> accounts = new LinkedHashMap<>();
        Map<String, Boolean> heldAccounts = new LinkedHashMap<>();
        // Router logins: what refused, and whether a kind is held after a refused login.
        Map<String, F5LoginHistory.Unit> routerUnits = generic.stream()
                .anyMatch(d -> CiscoRouterRead.VENDORS.contains(d.vendorHint())) ? routerLogins.units() : Map.of();
        Map<String, Boolean> heldKinds = new LinkedHashMap<>();
        for (DeviceSummaryRecord device : generic) {
            String known = device.observedHostname().orElseGet(() -> declared.containsKey(device.deviceId())
                    ? declared.get(device.deviceId()).name() : null);
            var state = states.get(device.deviceId());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", device.deviceId());
            row.put("name", masked ? pseudonym(known, device) : known != null ? known : device.managementIp().orElse(null));
            row.put("vendor", device.vendorHint());
            // The summary row does not carry the flag; these lists are short.
            Optional<DeviceRecord> record = devices.find(device.deviceId());
            boolean disabled = record.map(DeviceRecord::disabled).orElse(false);
            row.put("disabled", disabled);
            if (F5BigIpRead.VENDOR.equals(device.vendorHint())) {
                String reference = record.map(DeviceRecord::credentialReferenceId).orElse(null);
                F5LoginHistory.Unit login = logins.getOrDefault(device.deviceId(), F5LoginHistory.Unit.NEVER);
                row.put("login_account", reference == null ? null
                        : accounts.computeIfAbsent(reference, r -> accounts.size() + 1));
                row.put("login_held", reference != null && heldAccounts.computeIfAbsent(reference, alerts::isHeld));
                row.put("login_refused", login.lastLoginRefused());
                row.put("last_login_at", login.lastLoginAt().map(Instant::toString).orElse(null));
            }
            if (CiscoRouterRead.VENDORS.contains(device.vendorHint())) {
                F5LoginHistory.Unit login = routerUnits.getOrDefault(device.deviceId(), F5LoginHistory.Unit.NEVER);
                row.put("login_held", heldKinds.computeIfAbsent(device.vendorHint(), routerHold::held));
                row.put("login_refused", login.lastLoginRefused());
                row.put("last_login_at", login.lastLoginAt().map(Instant::toString).orElse(null));
            }
            // Never checked stays UNKNOWN; it is never shown as reachable.
            row.put("connection_state", state == null ? "UNKNOWN" : state.state().name());
            row.put("last_check_result", state == null ? null : state.lastResult().name());
            row.put("last_checked_at", state == null ? null : state.lastCheckedAt().toString());
            row.put("state_changed_at", state == null ? null : state.stateChangedAt().toString());
            row.put("check_requested", pending.contains(device.deviceId()));
            // Switches, routers, a Cisco APIC, a NetScaler and an F5 have a regular read; any other kind stays "never read".
            boolean source = ApicRead.VENDOR.equals(device.vendorHint()) || NetscalerRead.VENDOR.equals(device.vendorHint())
                    || F5BigIpRead.VENDOR.equals(device.vendorHint());
            boolean readSupported = source || switchStored(device.vendorHint());
            var read = reads.getOrDefault(device.deviceId(), SwitchReadRepository.Summary.NEVER);
            row.put("enrollment_state", device.enrollmentState().name());
            row.put("read_supported", readSupported);
            row.put("identity_warning", readSupported && devices.findConfirmFacts(device.deviceId())
                    .map(f -> DeviceConfirmFacts.IDENTITY_MISMATCH_OPEN.equals(f.identityMismatchState())).orElse(false));
            row.put("last_job", readSupported ? lastJob(device.deviceId()) : null);
            row.put("last_successful_read_at", (source ? lastSourceRead(device)
                    .map(TopologySourceRepository.Run::finishedAt) : read.lastReadAt()).map(Instant::toString).orElse(null));
            putSchedule(row, device, source, disabled, schedulingOn, now);
            row.put("read", source ? sourceReadView(device.deviceId())
                    : read.lastRun().map(last -> readView(last, read.classes())).orElse(null));
            rows.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devices", rows);
        body.put("total", rows.size());
        body.put("check_interval_minutes", GenericDeviceConnectionRepository.INTERVAL.toMinutes());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new GenericDeviceResponse(masked, body));
    }

    /**
     * The daily read of this unit: the age of the last complete read, whether it is stale, and the next planned read. Null
     * next read for a unit that is not scheduled; {@code scheduled_reads_off} says the switch is the reason.
     */
    private void putSchedule(Map<String, Object> row, DeviceSummaryRecord device, boolean source, boolean disabled,
            boolean schedulingOn, Instant now) {
        // The F5 has a read and no schedule: its complete read has an age, and nothing makes it stale.
        boolean kind = GenericDailyReadSchedule.capability(device.vendorHint()).isPresent();
        Optional<Instant> complete = source
                ? lastSourceRead(device)
                        .map(TopologySourceRepository.Run::finishedAt)
                : switchStored(device.vendorHint()) ? switchReads.latestCompleteReadAt(device.deviceId()) : Optional.empty();
        boolean scheduled = GenericDailyReadSchedule.scheduled(device.vendorHint(), device.enrollmentState(), disabled);
        row.put("last_complete_read_at", complete.map(Instant::toString).orElse(null));
        row.put("read_stale", kind ? GenericDailyReadSchedule.stale(complete, disabled, now).orElse(null) : null);
        row.put("next_scheduled_read_at", scheduled && schedulingOn
                ? GenericDailyReadSchedule.nextPlanned(complete, now).toString() : null);
        row.put("scheduled_reads_off", scheduled && !schedulingOn);
    }

    /** The kinds whose read is stored in the switch read tables. */
    private static boolean switchStored(String vendor) {
        return NxosSwitchRead.VENDOR.equals(vendor) || CiscoRouterRead.VENDORS.contains(vendor);
    }

    /** The newest run that counts as a read; for an F5 the count-only classes do not stand against it. */
    private Optional<TopologySourceRepository.Run> lastSourceRead(DeviceSummaryRecord device) {
        return F5BigIpRead.VENDOR.equals(device.vendorHint()) ? sources.latestReadRun(device.deviceId())
                : sources.latestCompleteRun(device.deviceId());
    }

    /** Counts and closed codes only: no VRF, interface, address or peer leaves through this list. */
    private static Map<String, Object> readView(SwitchReadRepository.LastRun last,
            List<SwitchReadRepository.RowOutcome> classes) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("state", last.state());
        view.put("finished_at", last.finishedAt().toString());
        view.put("rows", last.rows().stream().map(row -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("row", row.rowId());
            out.put("outcome", row.outcome());
            out.put("reason", row.reason().orElse(null));
            return out;
        }).toList());
        // Each class keeps its own age: a class not read this run shows the earlier read.
        view.put("classes", classes.stream().map(row -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("row", row.rowId());
            out.put("outcome", row.outcome());
            out.put("items", row.itemCount().orElse(null));
            out.put("skipped", row.skippedCount());
            out.put("read_at", row.readAt().toString());
            return out;
        }).toList());
        return view;
    }

    /**
     * The same form for an APIC, a NetScaler or an F5: the newest ended run and the object count of each class; no name, address or key.
     */
    private Map<String, Object> sourceReadView(String deviceId) {
        var run = sources.latestRun(deviceId).orElse(null);
        // A run in progress shows as the job; its outcomes are not there yet.
        if (run == null || run.finishedAt() == null) return null;
        Map<String, Object> view = new LinkedHashMap<>();
        var outcomes = sources.outcomes(run.runId());
        // F5 contract 7: pools and source pools are counted and not evaluated yet; that alone is not a partial read.
        view.put("state", TopologySourceRepository.viewState(run, outcomes));
        view.put("finished_at", run.finishedAt().toString());
        view.put("rows", outcomes.entrySet().stream().filter(e -> e.getKey().data()).map(e -> {
            boolean ok = e.getValue() == TopologySourceRepository.Outcome.OK;
            boolean notSent = e.getValue() == TopologySourceRepository.Outcome.NOT_SENT;
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("row", e.getKey().name());
            out.put("outcome", ok ? "OK" : notSent ? "NOT_SENT" : "NOT_READ");
            out.put("reason", ok ? null : e.getValue().name());
            return out;
        }).toList());
        view.put("classes", sources.classCounts(deviceId).stream().map(count -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("row", count.request().name());
            out.put("items", count.objects());
            out.put("skipped", 0);
            out.put("read_at", count.readAt().toString());
            return out;
        }).toList());
        return view;
    }

    /**
     * The newest job of a switch, a router, an APIC, a NetScaler or an F5 when it is its confirm or read: in progress, or why it
     * failed.
     */
    private Map<String, Object> lastJob(String deviceId) {
        JobRow job = jobs.findMostRecentByTargetDeviceId(deviceId).orElse(null);
        if (job == null) return null;
        String type = job.capabilityId();
        String state = job.state();
        String reason = job.terminalReason();
        // A configuration text read is a job of its own and hides neither the confirm nor the read before it.
        if (NxosSwitchConfigRead.CAPABILITY.equals(type) && configurations != null) {
            var before = configurations.lastJob(deviceId,
                    List.of(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS, NxosSwitchRead.CAPABILITY)).orElse(null);
            if (before == null) return null;
            type = before.jobType();
            state = before.state();
            reason = before.reason().orElse(null);
        }
        boolean confirm = Set.of(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
                ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC, ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP,
                ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER).contains(type);
        if (!confirm && !Set.of(NxosSwitchRead.CAPABILITY, ApicRead.CAPABILITY, NetscalerRead.CAPABILITY, F5BigIpRead.CAPABILITY,
                CiscoRouterRead.CAPABILITY).contains(type)) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", confirm ? "confirm" : "read");
        out.put("state", state);
        out.put("reason", reason != null && CLOSED_CODE.matcher(reason).matches() ? reason : null);
        // The CLI prints this answer unchanged, so the words travel with the code.
        F5LoginQuestion.words(reason).ifPresent(words -> out.put("reason_words", words));
        ClosedConnection.words(reason).ifPresent(words -> out.put("reason_words", words));
        return out;
    }

    /** The same pseudonym the notification mail uses for the same device. */
    private String pseudonym(String known, DeviceSummaryRecord device) {
        return known == null || known.isBlank() ? names.maskManagedDeviceName(device.deviceId())
                : names.maskDeviceName(known, null, device.deviceId());
    }
}
