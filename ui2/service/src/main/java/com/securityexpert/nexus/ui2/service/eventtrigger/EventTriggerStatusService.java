package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitchSummarizer.Summary;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.PendingDeferState;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.Projection;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.ProjectedUnitRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse.SourceRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse.Traffic;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Assembles the read-only event-trigger status for the operator and {@code aiview} screens from what exists: the
 * kill-switch settings snapshot, the event source status provider and {@link EventTriggerOperatorProjection}.
 *
 * <p>Nothing here starts a collection, writes a setting or touches a device. Fail-closed rules: an unreadable
 * settings snapshot is reported as unavailable (never "enabled"); an unreadable source provider is reported as
 * {@code sourceStatusAvailable = false} (UNKNOWN), and the "no event source is configured" sentence is only said
 * when the provider answered with an empty list.</p>
 */
public final class EventTriggerStatusService {

    private static final Logger LOG = Logger.getLogger(EventTriggerStatusService.class.getName());

    /** Most unit rows in one response; the rest is a count. */
    public static final int MAX_UNIT_ROWS = 200;

    /** Most event source rows in one response; the rest is a count. */
    public static final int MAX_SOURCE_ROWS = 50;

    /** Shown when the status was read and no event source is configured (never green). */
    public static final String NO_EVENT_SOURCE_MESSAGE =
            "No event source is configured; policy is collected on the 6-hourly schedule only";

    /** Always shown: an event never replaces the schedule (PO record 2026-11-26 Q4, Q6 safeguard 3). */
    public static final String SCHEDULE_FALLBACK_MESSAGE =
            "The scheduled collection at 00:00, 06:00, 12:00 and 18:00 (Europe/Istanbul) remains the fallback: "
                    + "an event only starts an earlier collection and never replaces a scheduled one.";

    private static final String SOURCE_TOKEN_KIND = "EVSRC";

    private final Supplier<SettingsSnapshot> settings;
    private final EventTriggerStatusSource source;
    private final TopologyNamePseudonymizer pseudonymizer;
    private final Clock clock;

    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock) {
        this.settings = settings;
        this.source = Objects.requireNonNull(source, "source");
        this.pseudonymizer = Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * @param masked true for the {@code aiview} persona: unit and source names leave as pseudonyms and tokens
     */
    public EventTriggerStatusResponse status(boolean masked) {
        Instant now = clock.instant();

        Summary killSwitch = EventTriggerKillSwitchSummarizer.summarize(
                readSettings(), id -> sourceRef(id, masked));

        boolean sourceStatusAvailable = true;
        List<SourceStatus> sources = List.of();
        List<UnitActivity> units = List.of();
        Optional<EventTriggerStatusSource.TrafficCounters> traffic = Optional.empty();
        try {
            sources = nullToEmpty(source.sources());
            units = nullToEmpty(source.units());
            Optional<EventTriggerStatusSource.TrafficCounters> read = source.traffic();
            traffic = read == null ? Optional.empty() : read;
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] event source status unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting UNKNOWN", unreadable);
            sourceStatusAvailable = false;
            sources = List.of();
            units = List.of();
            traffic = Optional.empty();
        }

        boolean configured = sourceStatusAvailable && (!sources.isEmpty() || !units.isEmpty());
        String emptyState = sourceStatusAvailable && !configured ? NO_EVENT_SOURCE_MESSAGE : null;

        List<SourceRow> sourceRows = new ArrayList<>(sources.size());
        for (SourceStatus status : sources) {
            String liveness = EventSourceLiveness.derive(status, now);
            sourceRows.add(new SourceRow(
                    sourceRef(status.sourceId(), masked),
                    vendorOrUnknown(status.vendor()),
                    status.transport() == null ? "UNKNOWN" : status.transport().name(),
                    liveness,
                    "CONNECTED".equals(liveness) || "HEARTBEAT_OK".equals(liveness),
                    status.lastEventAt(),
                    status.lastHeartbeatAt()));
        }
        sourceRows.sort(Comparator.comparing(SourceRow::livenessHealthy)
                .thenComparing(SourceRow::sourceRef));
        int sourcesMore = Math.max(0, sourceRows.size() - MAX_SOURCE_ROWS);
        List<SourceRow> shownSources = sourceRows.subList(0, Math.min(sourceRows.size(), MAX_SOURCE_ROWS));

        Projection full = EventTriggerOperatorProjection.project(units, now, masked, pseudonymizer);
        List<ProjectedUnitRow> ordered = new ArrayList<>(full.units());
        ordered.sort(Comparator
                .comparing((ProjectedUnitRow row) -> row.pendingDeferState() == PendingDeferState.NONE)
                .thenComparing(ProjectedUnitRow::livenessHealthy)
                .thenComparing(ProjectedUnitRow::displayName));
        int unitsMore = Math.max(0, ordered.size() - MAX_UNIT_ROWS);
        Projection shown = new Projection(
                full.masked(),
                full.projectedAt(),
                ordered.subList(0, Math.min(ordered.size(), MAX_UNIT_ROWS)),
                full.fleetCoverageByVendor());

        return new EventTriggerStatusResponse(
                masked,
                now,
                killSwitch,
                sourceStatusAvailable,
                configured,
                emptyState,
                SCHEDULE_FALLBACK_MESSAGE,
                shownSources,
                sourcesMore,
                shown,
                unitsMore,
                traffic.map(EventTriggerStatusService::toTraffic).orElse(null));
    }

    private SettingsSnapshot readSettings() {
        if (settings == null) {
            return null;
        }
        try {
            return settings.get();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] kill-switch settings unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting fail-closed", unreadable);
            return null;
        }
    }

    private String sourceRef(String sourceId, boolean masked) {
        if (!masked) {
            return sourceId;
        }
        return pseudonymizer.maskPayloadToken(SOURCE_TOKEN_KIND, sourceId);
    }

    private static String vendorOrUnknown(String vendor) {
        return vendor == null || vendor.isBlank() ? "UNKNOWN" : vendor.trim();
    }

    private static <T> List<T> nullToEmpty(List<T> list) {
        return list == null ? List.of() : list;
    }

    private static Traffic toTraffic(EventTriggerStatusSource.TrafficCounters c) {
        return new Traffic(c.countedSince(), c.unenrolledRfc1918(), c.unenrolledOtherIpv4(), c.unenrolledIpv6(),
                c.refusedRateLimited(), c.refusedQueueFull(), c.refusedFloodFuse());
    }
}
