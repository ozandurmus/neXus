package com.securityexpert.nexus.ui2.service.changes;

import java.time.Clock;
import java.util.List;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.changes.JooqChangeFeedRepository;
import com.securityexpert.nexus.ui2.persistence.changes.JooqChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobSwitches;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.systemlog.LogMasking;

/** Wires Operations > Change feed: the read-only repository, the chunk reader over the artefact store, both projections. */
@Configuration(proxyBeanMethods = false)
public class ChangeFeedConfiguration {

    /** The Changes settings (stale-read window, default and longest range, failed-read look-back): read by the feed (cached 60 s, defaults on a read failure), written by its route. */
    @Bean
    public ChangeFeedSettingsService changeFeedSettingsService(TransactionBoundary transactions) {
        // No Clock parameter: a Clock bean is not visible to every configuration at context start, so the system clock is passed.
        ChangeFeedSettingsRepository repository = new JooqChangeFeedSettingsRepository(transactions);
        return new ChangeFeedSettingsService(repository, Clock.systemUTC());
    }

    @Bean
    public ChangeFeedService changeFeedService(TransactionBoundary transactions, PolicyChangesService policy,
            ArtefactStoreAccess artefacts, DeviceRepository devices, TopologyNamePseudonymizer names, LogMasking masking,
            DeviceConfigurationRepository configuration, ChangeFeedSettingsService staleWindow,
            ObjectProvider<ScheduledJobSwitches> schedule) {
        ChunkTextReader reader = new ChunkTextReader(artefacts.storeOrNull());
        return new ChangeFeedService(new JooqChangeFeedRepository(transactions), policy, reader,
                plainProjection(devices, names), maskedProjection(devices, names, masking), configuration, staleWindow,
                staleWindow::feedWindows)
                .withSchedule(schedule.getIfAvailable());
    }

    /** The plain per-request projection: inventory names as they are. Shared with Packet Analysis > Device events. */
    public static Supplier<DefaultProjection> plainProjection(DeviceRepository devices, TopologyNamePseudonymizer names) {
        return () -> new DefaultProjection(false, inventory(devices), names, null, null);
    }

    /** The aiview per-request projection: pseudonyms and one masking session; fails closed when the session cannot be built. */
    public static Supplier<DefaultProjection> maskedProjection(DeviceRepository devices, TopologyNamePseudonymizer names, LogMasking masking) {
        return () -> {
            LogMasking.Session session = null;
            RuntimeException failure = null;
            try {
                session = masking.session();
            } catch (RuntimeException e) {
                failure = e; // fail closed: the text sources say UNAVAILABLE, nothing raw is shown
            }
            return new DefaultProjection(true, inventory(devices), names, session, failure);
        };
    }

    private static List<DeviceSummaryRecord> inventory(DeviceRepository devices) {
        return devices.listAll();
    }
}
