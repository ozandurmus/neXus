package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSilenceDays;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitchSummarizer.Summary;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.PendingDeferState;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.Projection;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.ProjectedUnitRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse.SourceRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse.Traffic;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntSupplier;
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

    /** Said with every scope: when a remembered change starts a read. */
    public static final String SCOPE_NOTE =
            "a change starts a read only while every switch is on and the source names its management server";

    private static final String SOURCE_TOKEN_KIND = "EVSRC";

    private final Supplier<SettingsSnapshot> settings;
    private final EventTriggerStatusSource source;
    private final TopologyNamePseudonymizer pseudonymizer;
    private final Clock clock;
    private final EventTriggerDecisionLog decisions;
    private final IntSupplier silenceDays;
    private final Supplier<EffectiveLivenessWindows> livenessWindows;
    private final Supplier<EffectiveDegradedLookback> degradedLookback;

    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock) {
        this(settings, source, pseudonymizer, clock, null);
    }

    /** @param decisions the in-memory submit-decision log; {@code null} = decision counts are not measured */
    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock,
            EventTriggerDecisionLog decisions) {
        this(settings, source, pseudonymizer, clock, decisions, () -> EventSilenceDays.SHIPPED_DAYS);
    }

    /**
     * @param silenceDays the stored day count of the informational silent-source notice ({@code EventTriggerSilenceSettingsService::effectiveDays});
     *                    it never throws and falls back to the shipped 14, so the status read never depends on it
     */
    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock,
            EventTriggerDecisionLog decisions,
            IntSupplier silenceDays) {
        this(settings, source, pseudonymizer, clock, decisions, silenceDays, () -> EffectiveLivenessWindows.SHIPPED);
    }

    /**
     * @param livenessWindows the relay heartbeat window and reconnect grace of the source liveness
     *                        ({@code EventTriggerSilenceSettingsService::effectiveWindows}); it never throws and falls back to the
     *                        shipped 15 and 5 minutes, saying so, so the status read never depends on it
     */
    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock,
            EventTriggerDecisionLog decisions,
            IntSupplier silenceDays,
            Supplier<EffectiveLivenessWindows> livenessWindows) {
        this(settings, source, pseudonymizer, clock, decisions, silenceDays, livenessWindows, () -> EffectiveDegradedLookback.SHIPPED);
    }

    /**
     * @param degradedLookback the DEGRADED lookback the source status read used ({@code EventTriggerSilenceSettingsService::effectiveDegradedLookback});
     *                         it never throws and falls back to the shipped 7 days, saying so, so the status read never depends on it
     */
    public EventTriggerStatusService(
            Supplier<SettingsSnapshot> settings,
            EventTriggerStatusSource source,
            TopologyNamePseudonymizer pseudonymizer,
            Clock clock,
            EventTriggerDecisionLog decisions,
            IntSupplier silenceDays,
            Supplier<EffectiveLivenessWindows> livenessWindows,
            Supplier<EffectiveDegradedLookback> degradedLookback) {
        this.degradedLookback = Objects.requireNonNull(degradedLookback, "degradedLookback");
        this.livenessWindows = Objects.requireNonNull(livenessWindows, "livenessWindows");
        this.silenceDays = Objects.requireNonNull(silenceDays, "silenceDays");
        this.decisions = decisions;
        this.settings = settings;
        this.source = Objects.requireNonNull(source, "source");
        this.pseudonymizer = Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * @param masked true for the {@code aiview} persona: unit and source names leave as pseudonyms and tokens
     */
    public EventTriggerStatusResponse status(boolean masked) {
        return status(masked, false);
    }

    /**
     * The identity-free intake badge for Policy Manager &gt; Changes (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5
     * item 3): three fields, so the policy module shows the event trigger's state without calling an Operations route.
     * {@code enabled}: the global kill switch allows the trigger; {@code halted}: it is off globally or for at least one
     * vendor or source; {@code active_sources_count}: how many enrolled event sources have a healthy liveness. A value
     * the server could not read is null (UNKNOWN), never false or 0. Built from the masked status, so no name or
     * address is ever read for it.
     */
    public java.util.Map<String, Object> changeFeedSummary() {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        EventTriggerStatusResponse status;
        try {
            status = status(true, false);
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] change feed summary unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting UNKNOWN");
            out.put("enabled", null);
            out.put("halted", null);
            out.put("active_sources_count", null);
            return out;
        }
        Summary kill = status.killSwitch();
        boolean known = kill != null && !kill.failClosedUnknown();
        out.put("enabled", known ? kill.globalEnabled() : null);
        out.put("halted", known ? (!kill.globalEnabled() || !kill.haltedVendors().isEmpty() || kill.haltedVendorsMore() > 0
                || !kill.haltedSources().isEmpty() || kill.haltedSourcesMore() > 0) : null);
        // The rows are capped; the count covers the shown rows plus the capped ones only when every row is shown.
        out.put("active_sources_count", status.sourceStatusAvailable() && status.sourcesMore() == 0
                ? (int) status.sources().stream().filter(SourceRow::livenessHealthy).count() : null);
        return out;
    }

    /**
     * @param mayWrite whether this session may change the receiver and the kill switch, decided by the caller with the check the
     *                 write routes make
     */
    public EventTriggerStatusResponse status(boolean masked, boolean mayWrite) {
        Instant now = clock.instant();

        boolean sourceStatusAvailable = true;
        List<SourceStatus> sources = List.of();
        List<UnitActivity> units = List.of();
        Optional<EventTriggerStatusSource.TrafficCounters> traffic = Optional.empty();
        EventTriggerStatusResponse.Receiver receiver = null;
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
        try {
            receiver = toReceiver(source.receiver(), mayWrite && !masked);
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] receiver state unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting UNKNOWN");
            receiver = null;
        }

        // Only enrolled sources are listed as halted; an unreadable enrolled list lists every halted row (fail closed).
        Summary killSwitch = EventTriggerKillSwitchSummarizer.summarize(
                readSettings(), id -> sourceRef(id, masked), sourceStatusAvailable ? enrolledIds(sources) : null);

        boolean configured = sourceStatusAvailable && (!sources.isEmpty() || !units.isEmpty());
        String emptyState = sourceStatusAvailable && !configured ? NO_EVENT_SOURCE_MESSAGE : null;

        EffectiveLivenessWindows windows = windowsNow();
        EffectiveDegradedLookback lookback = lookbackNow();
        Map<String, EventTriggerStatusSource.TriggerFacts> facts = triggerFactsNow();
        List<SourceRow> sourceRows = new ArrayList<>(sources.size());
        for (SourceStatus status : sources) {
            sourceRows.add(toSourceRow(status, now, masked, windows, lookback,
                    facts == null ? null : facts.get(status.sourceId())));
        }
        sourceRows.sort(Comparator.comparing(SourceRow::livenessHealthy)
                .thenComparing(SourceRow::sourceRef));
        int sourcesMore = Math.max(0, sourceRows.size() - MAX_SOURCE_ROWS);
        List<SourceRow> shownSources = sourceRows.subList(0, Math.min(sourceRows.size(), MAX_SOURCE_ROWS));

        Projection full = EventTriggerOperatorProjection.project(units, now, masked, pseudonymizer, silenceDaysNow());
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
                full.fleetCoverageByVendor(),
                full.silenceThresholdDays());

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
                traffic.map(EventTriggerStatusService::toTraffic).orElse(null),
                receiver,
                decisionOutcomes(now),
                lookback.days(),
                lookback.limitedByRetention(),
                lookback.settingUnreadable(),
                mayWrite && !masked ? managerOptionsNow() : List.of(),
                silentTrialNow());
    }

    private PolicyPublishTrialRepository.Summary silentTrialNow() {
        try {
            return source.silentTrial();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] silent trial counts unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting not known");
            return null;
        }
    }

    private Map<String, EventTriggerStatusSource.TriggerFacts> triggerFactsNow() {
        try {
            return source.triggerFacts();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] trigger facts unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting not known");
            return null;
        }
    }

    private List<EventTriggerStatusSource.ManagerOption> managerOptionsNow() {
        try {
            return nullToEmpty(source.managerOptions());
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] manager list unreadable ("
                    + unreadable.getClass().getSimpleName() + ")");
            return List.of();
        }
    }

    private static Set<String> enrolledIds(List<SourceStatus> sources) {
        Set<String> ids = new HashSet<>();
        for (SourceStatus status : sources) {
            ids.add(status.sourceId());
        }
        return ids;
    }

    /**
     * The ids of the sources enrolled now; {@code null} when the enrolled list cannot be read, which the kill-switch summary
     * answers by listing every halted source row.
     */
    public Set<String> enrolledSourceIds() {
        try {
            return enrolledIds(nullToEmpty(source.sources()));
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] enrolled sources unreadable ("
                    + unreadable.getClass().getSimpleName() + "); every halted source row is listed");
            return null;
        }
    }

    /** The stored threshold; the shipped value when it cannot be read or is out of range, so a settings failure never breaks the status read. */
    private int silenceDaysNow() {
        try {
            int days = silenceDays.getAsInt();
            return days >= EventSilenceDays.MIN_DAYS && days <= EventSilenceDays.MAX_DAYS ? days : EventSilenceDays.SHIPPED_DAYS;
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] silence day count unreadable ("
                    + unreadable.getClass().getSimpleName() + "); the shipped value applies");
            return EventSilenceDays.SHIPPED_DAYS;
        }
    }

    /** Counts per decision outcome in the last 24 h (counts only, identical masked and unmasked); null when not measured. */
    private EventTriggerStatusResponse.DecisionOutcomes decisionOutcomes(Instant now) {
        if (decisions == null) {
            return null;
        }
        try {
            return new EventTriggerStatusResponse.DecisionOutcomes(decisions.countedSince(), decisions.countsLast24h(now));
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] decision counts unreadable ("
                    + unreadable.getClass().getSimpleName() + "); reporting not measured");
            return null;
        }
    }

    /** The row of one enrolled source by id (an operator's own id, never masked here); empty when it is not enrolled or unreadable. */
    public Optional<SourceRow> sourceRow(String sourceId, boolean masked) {
        try {
            for (SourceStatus status : nullToEmpty(source.sources())) {
                if (status.sourceId().equals(sourceId)) {
                    var facts = triggerFactsNow();
                    return Optional.of(toSourceRow(status, clock.instant(), masked, windowsNow(), lookbackNow(),
                            facts == null ? null : facts.get(sourceId)));
                }
            }
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] event source status unreadable ("
                    + unreadable.getClass().getSimpleName() + ")");
        }
        return Optional.empty();
    }

    /** The receiver object of the status body, built from the receiver state; {@code null} when it cannot be read. */
    public EventTriggerStatusResponse.Receiver receiver(boolean mayWrite) {
        try {
            return toReceiver(source.receiver(), mayWrite);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /** The degraded sentence of a source whose lookback holds an identity problem and no dropped or lost frame. */
    static final String IDENTITY_ONLY_FRAMES = "Frames that did not match the enrolled vendor or could not be evaluated";

    private SourceRow toSourceRow(SourceStatus status, Instant now, boolean masked, EffectiveLivenessWindows windows,
            EffectiveDegradedLookback lookback, EventTriggerStatusSource.TriggerFacts facts) {
        String liveness = EventSourceLiveness.derive(status, now, windows.windows());
        return new SourceRow(
                sourceRef(status.sourceId(), masked),
                vendorOrUnknown(status.vendor()),
                transportWord(status),
                liveness,
                "CONNECTED".equals(liveness) || "HEARTBEAT_OK".equals(liveness),
                status.lastEventAt(),
                status.lastHeartbeatAt(),
                maskLabel(status.domainLabel(), masked),
                status.countsSinceStart(),
                status.durable() == null ? null : status.durable().eventsStored24h(),
                toScope(status.durable(), facts == null ? null : facts.submitReason()),
                withLookbackNote(
                        EventSourceLiveness.windowNote(status, now, windows.windows(), windows.settingUnreadable()), liveness, lookback,
                        status.outcomeWindow()),
                status.outcomeWindow(),
                status.lastReceivedAt(),
                facts == null ? null : new EventTriggerStatusResponse.Trigger(projected(facts.binding(), masked), facts.latestRead()));
    }

    private EventTriggerStatusSource.Binding projected(EventTriggerStatusSource.Binding binding, boolean masked) {
        if (binding == null || !masked) {
            return binding;
        }
        return new EventTriggerStatusSource.Binding(
                pseudonymizer.maskPayloadToken("MGR", binding.managerDeviceId()),
                binding.managerName() == null ? null
                        : pseudonymizer.maskDeviceName(binding.managerName(), null, binding.managerDeviceId()),
                binding.domainRef() == null ? null : pseudonymizer.maskPayloadToken("DOMREF", binding.domainRef()),
                binding.domainName() == null ? null : pseudonymizer.maskDomainName(binding.domainName()));
    }

    /**
     * A DEGRADED source names the lookback that decided it ("Dropped or unmatched frames in the last 14 days"), and says when the
     * counter retention cut it or the shipped number is in use because the setting could not be read; any other state keeps its
     * window note.
     */
    private static String withLookbackNote(
            String windowNote, String liveness, EffectiveDegradedLookback lookback, EventTriggerStatusSource.OutcomeWindow outcomeWindow) {
        if (!"DEGRADED".equals(liveness)) {
            return windowNote;
        }
        // A source degraded by an identity problem alone says so; any dropped or lost frame keeps the general sentence.
        String frames = outcomeWindow != null && outcomeWindow.identityOnly()
                ? IDENTITY_ONLY_FRAMES : "Dropped or unmatched frames";
        StringBuilder note = new StringBuilder(frames).append(" in the last ").append(lookback.days())
                .append(lookback.days() == 1 ? " day" : " days");
        if (lookback.limitedByRetention()) {
            note.append("; ").append(EffectiveDegradedLookback.LIMITED_BY_RETENTION_NOTE);
        }
        if (lookback.settingUnreadable() && (windowNote == null || !windowNote.contains(EventSourceLiveness.SETTING_UNREADABLE_NOTE))) {
            note.append("; ").append(EventSourceLiveness.SETTING_UNREADABLE_NOTE);
        }
        return windowNote == null ? note.toString() : windowNote + "; " + note;
    }

    /** The lookback the source read used; the shipped 7 days, flagged unreadable, when it cannot be read, so a settings failure never breaks the status read. */
    private EffectiveDegradedLookback lookbackNow() {
        try {
            EffectiveDegradedLookback lookback = degradedLookback.get();
            if (lookback != null) {
                return lookback;
            }
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] degraded lookback unreadable ("
                    + unreadable.getClass().getSimpleName() + "); the shipped value applies");
        }
        return new EffectiveDegradedLookback(EffectiveDegradedLookback.SHIPPED.days(), EffectiveDegradedLookback.SHIPPED.days(), false, true);
    }

    /** The stored liveness windows; the shipped default, flagged unreadable, when they cannot be read, so a settings failure never breaks the status read. */
    private EffectiveLivenessWindows windowsNow() {
        try {
            EffectiveLivenessWindows windows = livenessWindows.get();
            if (windows != null) {
                return windows;
            }
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] liveness windows unreadable ("
                    + unreadable.getClass().getSimpleName() + "); the shipped values apply");
        }
        return new EffectiveLivenessWindows(com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows.SHIPPED, true);
    }

    /** The Transport cell: the source's display word when it carries one, else the enrolled transport token, else UNKNOWN. */
    private static String transportWord(SourceStatus status) {
        if (status.transportWord() != null) {
            return status.transportWord();
        }
        return status.transport() == null ? "UNKNOWN" : status.transport().name();
    }

    /** The scope word of a source: UNKNOWN (with its reason) when the durable store was not readable, never IDLE. */
    private static EventTriggerStatusResponse.Scope toScope(EventTriggerStatusSource.DurableEvidence durable, String submitReason) {
        if (durable == null) {
            return null;
        }
        if (durable.unknownReason() != null || durable.scope() == null) {
            return new EventTriggerStatusResponse.Scope(
                    "UNKNOWN", null, null, SCOPE_NOTE, durable.unknownReason() == null ? "STORE_UNREADABLE" : durable.unknownReason());
        }
        EventTriggerStatusSource.ScopeView scope = durable.scope();
        return new EventTriggerStatusResponse.Scope(scope.state(), scope.triggerDueAt(), scope.maxDueAt(), SCOPE_NOTE, submitReason);
    }

    private String maskLabel(String label, boolean masked) {
        if (label == null || !masked) {
            return label;
        }
        return pseudonymizer.maskDomainName(label);
    }

    private static EventTriggerStatusResponse.Receiver toReceiver(EventTriggerStatusSource.ReceiverState state, boolean mayWrite) {
        if (state == null) {
            return null;
        }
        List<String> warnings = state.configuredPort() != null
                && state.configuredPort() < SyslogListenerSettings.FIRST_UNPRIVILEGED_PORT
                ? List.of(SyslogListenerSettings.Warning.PRIVILEGED_PORT.name()) : List.of();
        return new EventTriggerStatusResponse.Receiver(
                new EventTriggerStatusResponse.ListenerSetting(state.configuredTransport(), state.configuredPort()),
                new EventTriggerStatusResponse.ListenerSetting(state.effectiveTransport(), state.effectivePort()),
                state.listening(), state.problem(), warnings, mayWrite);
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
