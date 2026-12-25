package com.securityexpert.nexus.ui2.service.device;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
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

import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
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
        var reads = switchReads.summaries(generic.stream().filter(d -> NxosSwitchRead.VENDOR.equals(d.vendorHint()))
                .map(DeviceSummaryRecord::deviceId).toList());
        Instant now = clock.instant();
        boolean schedulingOn = switches.isOn(ScheduledJobFamily.NIGHTLY_INVENTORY);
        for (DeviceSummaryRecord device : generic) {
            String known = device.observedHostname().orElseGet(() -> declared.containsKey(device.deviceId())
                    ? declared.get(device.deviceId()).name() : null);
            var state = states.get(device.deviceId());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", device.deviceId());
            row.put("name", masked ? pseudonym(known, device) : known != null ? known : device.managementIp().orElse(null));
            row.put("vendor", device.vendorHint());
            // The summary row does not carry the flag; these lists are short.
            boolean disabled = devices.find(device.deviceId()).map(DeviceRecord::disabled).orElse(false);
            row.put("disabled", disabled);
            // Never checked stays UNKNOWN; it is never shown as reachable.
            row.put("connection_state", state == null ? "UNKNOWN" : state.state().name());
            row.put("last_check_result", state == null ? null : state.lastResult().name());
            row.put("last_checked_at", state == null ? null : state.lastCheckedAt().toString());
            row.put("state_changed_at", state == null ? null : state.stateChangedAt().toString());
            row.put("check_requested", pending.contains(device.deviceId()));
            // A Cisco NX-OS switch, a Cisco APIC and a NetScaler have a regular read; the others stay "never read". An F5 has
            // its confirm only: offered while it is DRAFT, and its outcome stays visible afterwards.
            boolean source = ApicRead.VENDOR.equals(device.vendorHint()) || NetscalerRead.VENDOR.equals(device.vendorHint());
            boolean f5 = F5BigIpRead.VENDOR.equals(device.vendorHint());
            boolean readSupported = source || NxosSwitchRead.VENDOR.equals(device.vendorHint())
                    || f5 && device.enrollmentState() == DeviceEnrollmentState.DRAFT;
            var read = reads.getOrDefault(device.deviceId(), SwitchReadRepository.Summary.NEVER);
            row.put("enrollment_state", device.enrollmentState().name());
            row.put("read_supported", readSupported);
            row.put("identity_warning", readSupported && devices.findConfirmFacts(device.deviceId())
                    .map(f -> DeviceConfirmFacts.IDENTITY_MISMATCH_OPEN.equals(f.identityMismatchState())).orElse(false));
            row.put("last_job", readSupported || f5 ? lastJob(device.deviceId()) : null);
            row.put("last_successful_read_at", (source ? sources.latestCompleteRun(device.deviceId())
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
        boolean kind = GenericDailyReadSchedule.capability(device.vendorHint()).isPresent();
        Optional<Instant> complete = !kind ? Optional.empty() : source
                ? sources.latestCompleteRun(device.deviceId()).map(TopologySourceRepository.Run::finishedAt)
                : switchReads.latestCompleteReadAt(device.deviceId());
        boolean scheduled = GenericDailyReadSchedule.scheduled(device.vendorHint(), device.enrollmentState(), disabled);
        row.put("last_complete_read_at", complete.map(Instant::toString).orElse(null));
        row.put("read_stale", GenericDailyReadSchedule.stale(complete, disabled, now).orElse(null));
        row.put("next_scheduled_read_at", scheduled && schedulingOn
                ? GenericDailyReadSchedule.nextPlanned(complete, now).toString() : null);
        row.put("scheduled_reads_off", scheduled && !schedulingOn);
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
     * The same form for an APIC or a NetScaler: the newest ended run and the object count of each class; no name, address or key.
     */
    private Map<String, Object> sourceReadView(String deviceId) {
        var run = sources.latestRun(deviceId).orElse(null);
        // A run in progress shows as the job; its outcomes are not there yet.
        if (run == null || run.finishedAt() == null) return null;
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("state", run.state().name());
        view.put("finished_at", run.finishedAt().toString());
        view.put("rows", sources.outcomes(run.runId()).entrySet().stream().filter(e -> e.getKey().data()).map(e -> {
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
     * The newest job of a switch, an APIC, a NetScaler or an F5 when it is its confirm or read: in progress, or why it failed.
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
                ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC, ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP).contains(type);
        if (!confirm && !Set.of(NxosSwitchRead.CAPABILITY, ApicRead.CAPABILITY, NetscalerRead.CAPABILITY).contains(type)) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", confirm ? "confirm" : "read");
        out.put("state", state);
        out.put("reason", reason != null && CLOSED_CODE.matcher(reason).matches() ? reason : null);
        return out;
    }

    /** The same pseudonym the notification mail uses for the same device. */
    private String pseudonym(String known, DeviceSummaryRecord device) {
        return known == null || known.isBlank() ? names.maskManagedDeviceName(device.deviceId())
                : names.maskDeviceName(known, null, device.deviceId());
    }
}
