package com.securityexpert.nexus.ui2.service.device.inventory;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import java.util.logging.Logger;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.service.device.GenericDailyReadSchedule;
import com.securityexpert.nexus.ui2.service.device.GenericDailyReadService;
import com.securityexpert.nexus.ui2.service.schedule.FamilySwitch;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobFamily;

/**
 * Collects the enrolled fleet at the shared six-hour slots; in the 06:00 slot it also starts the one daily read of the
 * switches, the APIC, the NetScaler and the Cisco routers, under the same switch and system actor.
 */
@Component
public class NightlyInventoryScheduler {

    private static final Logger LOG = Logger.getLogger(NightlyInventoryScheduler.class.getName());
    public static final String ACTOR = "system:nightly-inventory";

    private final InventoryCollectService collectService;
    private final FamilySwitch switches;

    private final GenericDailyReadService genericReads;

    public NightlyInventoryScheduler(InventoryCollectService collectService, FamilySwitch switches,
            GenericDailyReadService genericReads) {
        this.genericReads = genericReads;
        this.collectService = collectService;
        this.switches = switches;
    }

    @Scheduled(cron = JobWindowPolicy.CRON, zone = JobWindowPolicy.ZONE)
    public void nightly() {
        if (!switches.allows(ScheduledJobFamily.NIGHTLY_INVENTORY, "NIGHTLY_INVENTORY")) return;
        try {
            InventoryCollectService.BulkOutcome o = collectService.requestCollectAll(ACTOR);
            LOG.info("[NIGHTLY_INVENTORY] enrolled=" + o.enrolledDevices() + " admitted=" + o.admitted() + " refused=" + o.refused());
        } catch (RuntimeException e) {
            LOG.warning("[NIGHTLY_INVENTORY] failed: " + e.getMessage());
        }
    }

    /**
     * Every minute of the 06:00 slot: a unit waiting for a free source slot, or for its running job, is taken up by a later
     * minute. A unit is submitted once a day whatever the outcome.
     */
    @Scheduled(cron = "0 * " + GenericDailyReadSchedule.HOUR + " * * *", zone = JobWindowPolicy.ZONE)
    public void genericDailyRead() {
        if (!switches.isOn(ScheduledJobFamily.NIGHTLY_INVENTORY)) return;
        try {
            genericReads.submitDue(ACTOR);
        } catch (RuntimeException e) {
            LOG.warning("[GENERIC_DAILY_READ] failed: " + e.getClass().getSimpleName());
        }
    }
}
