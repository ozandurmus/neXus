package com.securityexpert.nexus.ui2.service.device;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Logger;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Submits the daily read of the switches, the APIC, the NetScaler and the Cisco routers through the normal job admission; the service contacts
 * no device. Safe to call many times in the window: the idempotency key holds one scheduled job per unit and day, so a run
 * that was missed or failed is not repeated that day. A unit with a job still running, or a source over the limit of
 * {@value ApicRead#MAX_CONCURRENT_RUNS} concurrent source reads, is left for the next call. Routers share that limit. A
 * router kind held after a refused login, and a router whose own last login was refused, are not started by the schedule.
 */
@Component
public class GenericDailyReadService {

    private static final Logger LOG = Logger.getLogger(GenericDailyReadService.class.getName());

    private final DeviceRepository devices;
    private final SwitchReadRepository switchReads;
    private final TopologySourceRepository sources;
    private final ApicSourceJobs sourceJobs;
    private final JobRecordDao jobs;
    private final JobAdmissionService admission;
    private final JobWindowPolicy windows;
    private final Clock clock;
    private final RouterLoginHold routerHold;
    private final F5LoginHistory routerLogins;

    @Autowired
    public GenericDailyReadService(DeviceRepository devices, TransactionBoundary transactions, JobRecordDao jobs,
            JobAdmissionService admission) {
        this(devices, new JooqSwitchReadRepository(transactions), new JooqTopologySourceRepository(transactions),
                ApicSourceJobs.of(transactions), jobs, admission, JobWindowPolicy.SYSTEM, Clock.systemUTC(),
                RouterLoginHold.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES,
                        Arrays.stream(JobState.values()).filter(state -> !state.isTerminal()).map(Enum::name).toList()),
                F5LoginHistory.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES));
    }

    GenericDailyReadService(DeviceRepository devices, SwitchReadRepository switchReads, TopologySourceRepository sources,
            ApicSourceJobs sourceJobs, JobRecordDao jobs, JobAdmissionService admission, JobWindowPolicy windows,
            Clock clock, RouterLoginHold routerHold, F5LoginHistory routerLogins) {
        this.routerHold = Objects.requireNonNull(routerHold, "routerHold");
        this.routerLogins = Objects.requireNonNull(routerLogins, "routerLogins");
        this.devices = Objects.requireNonNull(devices, "devices");
        this.switchReads = Objects.requireNonNull(switchReads, "switchReads");
        this.sources = Objects.requireNonNull(sources, "sources");
        this.sourceJobs = Objects.requireNonNull(sourceJobs, "sourceJobs");
        this.jobs = Objects.requireNonNull(jobs, "jobs");
        this.admission = Objects.requireNonNull(admission, "admission");
        this.windows = Objects.requireNonNull(windows, "windows");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The number of jobs this call admitted. */
    public int submitDue(String actorFingerprint) {
        Instant now = clock.instant();
        if (!windows.isOpen(now)) return 0;
        int admitted = 0;
        for (DeviceSummaryRecord device : devices.listGeneric()) {
            try {
                if (submit(device, actorFingerprint, now)) admitted++;
            } catch (RuntimeException e) {
                LOG.warning("[GENERIC_DAILY_READ] device=" + device.deviceId() + " failed: " + e.getClass().getSimpleName());
            }
        }
        if (admitted > 0) LOG.info("[GENERIC_DAILY_READ] admitted=" + admitted);
        return admitted;
    }

    private boolean submit(DeviceSummaryRecord device, String actor, Instant now) {
        String vendor = device.vendorHint();
        String capability = GenericDailyReadSchedule.capability(vendor).orElse(null);
        if (capability == null) return false;
        boolean disabled = devices.find(device.deviceId()).map(DeviceRecord::disabled).orElse(true);
        boolean router = CiscoRouterRead.VENDORS.contains(vendor);
        // Where the last read is stored: the switch read tables (switches and routers) or the topology source runs.
        boolean source = !router && !NxosSwitchRead.VENDOR.equals(vendor);
        if (!GenericDailyReadSchedule.due(vendor, device.enrollmentState(), disabled, lastComplete(device.deviceId(), source),
                now)) {
            return false;
        }
        boolean running = jobs.findMostRecentByTargetDeviceId(device.deviceId())
                .filter(job -> !JobState.valueOf(job.state()).isTerminal()).isPresent();
        if (running) return false;
        if (router && (routerHold.held(vendor) || routerLogins.unit(device.deviceId()).lastLoginRefused())) return false;
        if ((source || router) && sourceJobs.activeReads() >= ApicRead.MAX_CONCURRENT_RUNS) return false;
        AdmissionResult result = admission.submit(capability, device.deviceId(),
                "daily-read:" + device.deviceId() + ":" + GenericDailyReadSchedule.day(now), actor,
                ActionRegistry.GENERIC_DEVICE_READ_RUN);
        if (result instanceof AdmissionResult.Refused refused) {
            LOG.warning("[GENERIC_DAILY_READ] device=" + device.deviceId() + " refused=" + refused.code());
        }
        return result instanceof AdmissionResult.Admitted;
    }

    private Optional<Instant> lastComplete(String deviceId, boolean source) {
        return source ? sources.latestCompleteRun(deviceId).map(TopologySourceRepository.Run::finishedAt)
                : switchReads.latestCompleteReadAt(deviceId);
    }
}
