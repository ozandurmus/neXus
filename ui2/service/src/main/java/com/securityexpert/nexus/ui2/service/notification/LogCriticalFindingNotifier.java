package com.securityexpert.nexus.ui2.service.notification;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.service.logdetect.LogCardSuppressions;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * CRITICAL log-detection cards to the existing notification forwarder (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section
 * 12 question 7, PO decision row 7: after the P3 card-volume check, CRITICAL memory, disk and unexpected-reboot cards go
 * to the forwarder). Off by default: the {@code notify_critical} setting (V337) is a security_admin switch.
 *
 * <p>Every tick (a Spring property, default 5 minutes) with {@code enabled}, {@code notify_critical} and the P1 shadow
 * period over (shadow findings are shown only on the admin screen and never notify), the scenario cards of the last days
 * are derived from the stored layer A findings ({@link LogScenarioCards}: a card is derived at read time and carries the
 * severity cap of its provenance, so a PROVISIONAL card is never CRITICAL and never announced). A card is announced when
 * it is RAISED, CRITICAL, one of the closed list {@link #CARDS}, its review state is OPEN (an acknowledged or suppressed
 * card is not announced) and {@code notification_state} holds no key {@code log_finding_notified:<card>:<device>:<day>}.
 * One card of one device-day is announced once, ever: a REOPEN of its findings does not repeat it.</p>
 *
 * <p>Send: the syslog line when syslog is enabled, and a {@code notification_state} row (the mail digest route
 * {@code log_finding_critical} reads it) when that route is enabled. The state row is written only after a successful
 * send, so a failed send is retried on the next tick. With both channels off nothing is sent and nothing is recorded, so
 * enabling one later reports a condition that still holds. The line and the mail carry counts, the closed card id, the
 * severity word, device-local times and the notification identity's device label; never a log line, a template text, a
 * serial, an address or a hostname (in masked mode). A device whose label cannot be resolved is "a device" with a
 * finding id.</p>
 *
 * <p>EXPLICIT TIME: the selection takes {@code now} as a parameter; the tick passes the injected clock's instant.</p>
 */
@Service
public class LogCriticalFindingNotifier {

    private static final System.Logger LOG = System.getLogger(LogCriticalFindingNotifier.class.getName());

    static final String STATE_KEY_PREFIX = "log_finding_notified:";
    static final String TAG = "LOG_FINDING_CRITICAL";
    static final String ROUTE_TYPE = "log_finding_critical";
    static final String UNRESOLVED_DEVICE = "a device";
    static final String SEVERITY = "CRITICAL";
    private static final long LOCK_ID = 10010053L;
    /** The closed list of cards that may be announced; a card outside it is never announced. */
    static final List<String> CARDS = List.of(LogScenarioCards.CARD_REBOOT_UNEXPECTED_ID, LogScenarioCards.CARD_DIMM,
            LogScenarioCards.CARD_DISK);
    /** Per card, the markers whose rows are counted in the announcement (the card's own trigger rows, not its context). */
    private static final Map<String, Set<String>> COUNTED_MARKERS = Map.of(
            LogScenarioCards.CARD_DIMM, Set.of("hw.edac.ce", "hw.edac.ue"),
            LogScenarioCards.CARD_DISK, Set.of("fs.readonly", "io.error"));
    static final ZoneId DAY_ZONE = ZoneId.of("Europe/Istanbul");
    static final int PAGE = 1000;
    static final int MAX_PAGES = 5;
    /** At most this many announcements per tick; the rest follow on the next tick. */
    static final int MAX_PER_TICK = 50;

    /** One announced card as carried in the state row (device id, closed card id, counts, device-local times). */
    record Notice(String deviceId, String cardId, String severity, long count, String first, String last, String findingId) {
        String serialise() {
            return String.join("\t", deviceId, cardId, severity, Long.toString(count), first, last, findingId);
        }

        /** Null when the value is not a notice (a row written by another version is skipped, never guessed). */
        static Notice parse(String value) {
            if (value == null) return null;
            String[] p = value.split("\t", -1);
            if (p.length != 7) return null;
            try {
                return new Notice(p[0], p[1], p[2], Long.parseLong(p[3]), p[4], p[5], p[6]);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    /** The state, the route flag and the device lookup of one pass; the database in production, a fake in tests. */
    interface Store {
        boolean notified(String key);

        void record(String key, String value);

        boolean mailRouteEnabled();

        /** The device row ({@code device_id}, {@code device_name}, {@code observed_hostname}), or null when unresolved. */
        Record device(String deviceId);
    }

    private final NotificationSettingsStore settingsStore;
    private final TransactionBoundary transactionBoundary;
    private final LogDetectionRepository repository;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ips;
    private final Clock clock;
    private final int lookbackDays;
    private final BiFunction<List<FindingRow>, LogScenarioCards.Thresholds, List<LogScenarioCards.Card>> deriver;
    private NotificationForwarder.SyslogSink syslog = SyslogSender::send;
    /** The suppressions a card id can be held by (design 7.3); null where none is wired (no card is then read as suppressed). */
    private LogSuppressionRepository suppressions;

    @Autowired
    public LogCriticalFindingNotifier(NotificationSettingsStore settingsStore, TransactionBoundary transactionBoundary,
            LogDetectionRepository repository, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips,
            @Value("${ui2.log-detection.notify.lookback-days:3}") int lookbackDays) {
        this(settingsStore, transactionBoundary, repository, names, ips, Clock.systemUTC(), lookbackDays,
                (rows, thresholds) -> LogScenarioCards.derive(rows, LogScenarioCards.Lookups.NONE, thresholds));
    }

    /** Tests inject the clock and the card derivation (the stored provenance constants cap every card below CRITICAL today). */
    LogCriticalFindingNotifier(NotificationSettingsStore settingsStore, TransactionBoundary transactionBoundary,
            LogDetectionRepository repository, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips, Clock clock,
            int lookbackDays,
            BiFunction<List<FindingRow>, LogScenarioCards.Thresholds, List<LogScenarioCards.Card>> deriver) {
        this.settingsStore = Objects.requireNonNull(settingsStore, "settingsStore");
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.names = names;
        this.ips = ips;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.lookbackDays = Math.max(1, Math.min(lookbackDays, 30));
        this.deriver = Objects.requireNonNull(deriver, "deriver");
    }

    /** Tests that fix the derived cards whatever the thresholds are. */
    LogCriticalFindingNotifier(NotificationSettingsStore settingsStore, TransactionBoundary transactionBoundary,
            LogDetectionRepository repository, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips, Clock clock,
            int lookbackDays, Function<List<FindingRow>, List<LogScenarioCards.Card>> fixedDeriver) {
        this(settingsStore, transactionBoundary, repository, names, ips, clock, lookbackDays,
                (BiFunction<List<FindingRow>, LogScenarioCards.Thresholds, List<LogScenarioCards.Card>>) (rows, thresholds) -> fixedDeriver.apply(rows));
    }

    /** Wires the suppression store: a card held by an active suppression of its card id reads SUPPRESSED and is not announced. */
    @Autowired(required = false)
    public LogCriticalFindingNotifier withSuppressions(LogSuppressionRepository repositoryOrNull) {
        this.suppressions = repositoryOrNull;
        return this;
    }

    LogCriticalFindingNotifier withSyslog(NotificationForwarder.SyslogSink sink) {
        this.syslog = Objects.requireNonNull(sink, "sink");
        return this;
    }

    @Scheduled(fixedDelayString = "${ui2.log-detection.notify.interval-ms:300000}",
            initialDelayString = "${ui2.log-detection.notify.initial-delay-ms:150000}")
    public void tick() {
        try {
            run(clock.instant());
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "[LOG_FINDING_NOTIFY_FAILED] {0}", e.getClass().getSimpleName());
        }
    }

    /** One pass at {@code now}; returns the number of cards announced. */
    int run(Instant now) {
        Settings logSettings = repository.settings();
        if (!eligible(logSettings, now)) {
            return 0;
        }
        NotificationSettings settings = settingsStore.read();
        List<FindingRow> stored = storedFindings(now);
        List<LogScenarioCards.Card> derived = deriver.apply(stored, LogScenarioCards.Thresholds.of(logSettings.tuning()));
        // A card held by a suppression of its card id is not announced, as a card of suppressed findings is not. A failed read
        // of the suppressions ends the pass: nothing is recorded, and the next tick reads again.
        List<LogScenarioCards.Card> cards = announceable(suppressions == null ? derived
                : LogCardSuppressions.apply(derived, stored, suppressions.list(false, now),
                        d -> suppressions.deviceVendor(d).orElse(null), now));
        if (cards.isEmpty()) {
            return 0;
        }
        Map<String, FindingRow> byId = new HashMap<>();
        for (FindingRow r : stored) byId.put(r.findingId(), r);
        Integer sent = transactionBoundary.inTransaction(dsl -> {
            if (!Boolean.TRUE.equals(dsl.fetchValue("select pg_try_advisory_xact_lock(" + LOCK_ID + ")", Boolean.class))) {
                return 0;
            }
            NotificationIdentity identity = NotificationIdentity.of(settings, names, ips);
            identity.warm(dsl);
            return process(settings, identity, cards, byId, databaseStore(dsl), syslog);
        });
        return sent == null ? 0 : sent;
    }

    /** The setting is on, the engine is on and the P1 shadow period (findings shown only on the admin screen) is over. */
    static boolean eligible(Settings logSettings, Instant now) {
        return logSettings.enabled() && logSettings.notifyCritical() && !logSettings.shadow(now);
    }

    /** The stored layer A findings the cards read, newest days first, bounded by {@link #MAX_PAGES} pages. */
    private List<FindingRow> storedFindings(Instant now) {
        LocalDate since = LocalDate.ofInstant(now, DAY_ZONE).minusDays(lookbackDays - 1L);
        List<FindingRow> all = new ArrayList<>();
        for (int page = 0; page < MAX_PAGES; page++) {
            List<FindingRow> part = repository.findingsOfMarkers(LogScenarioCards.INPUT_MARKERS, since, PAGE, page * PAGE);
            all.addAll(part);
            if (part.size() < PAGE) break;
        }
        return all;
    }

    /** The cards to announce: RAISED, CRITICAL, in the closed list, review state OPEN; in a stable order. */
    static List<LogScenarioCards.Card> announceable(List<LogScenarioCards.Card> cards) {
        return cards.stream()
                .filter(c -> LogScenarioCards.RAISED.equals(c.state()) && SEVERITY.equals(c.severity())
                        && CARDS.contains(c.cardId()) && "OPEN".equals(c.reviewState()))
                .sorted(Comparator.comparing(LogScenarioCards.Card::windowDay).thenComparing(LogScenarioCards.Card::deviceId)
                        .thenComparing(LogScenarioCards.Card::cardId))
                .toList();
    }

    static String key(LogScenarioCards.Card card) {
        return STATE_KEY_PREFIX + card.cardId() + ":" + card.deviceId() + ":" + card.windowDay();
    }

    /** What the announcement counts and times: the card's trigger markers among the findings it names. */
    static Notice notice(LogScenarioCards.Card card, Map<String, FindingRow> byId) {
        Set<String> counted = COUNTED_MARKERS.getOrDefault(card.cardId(), Set.of());
        long count = 0;
        LocalDateTime first = null;
        LocalDateTime last = null;
        String findingId = null;
        for (String id : card.findingIds()) {
            FindingRow r = byId.get(id);
            if (r == null || !counted.contains(r.markerId())) continue;
            count += r.eventCount();
            if (first == null || r.windowStart().isBefore(first)) first = r.windowStart();
            if (last == null || r.windowEnd().isAfter(last)) last = r.windowEnd();
            if (findingId == null || id.compareTo(findingId) < 0) findingId = id;
        }
        if (findingId == null) findingId = card.findingIds().isEmpty() ? "unknown" : card.findingIds().getFirst();
        return new Notice(card.deviceId(), card.cardId(), SEVERITY, count, first == null ? "not recorded" : first.toString(),
                last == null ? "not recorded" : last.toString(), findingId);
    }

    static String label(NotificationIdentity identity, Store store, Notice notice) {
        Record device = store.device(notice.deviceId());
        if (device == null) return UNRESOLVED_DEVICE + " (finding " + notice.findingId() + ")";
        String label = identity.device(device, "device_id");
        return label == null || label.isBlank() ? UNRESOLVED_DEVICE + " (finding " + notice.findingId() + ")" : label;
    }

    static String message(String label, Notice n) {
        return "critical log finding: " + n.cardId() + " on " + label + ", severity " + n.severity() + ", " + n.count()
                + " line(s), first " + n.first() + ", last " + n.last() + " (device-local time)";
    }

    /**
     * One pass over the announceable cards; returns the number announced. The state row is written only after the send
     * succeeded (or, with syslog off, when the mail route is on and will carry it); with both channels off nothing is sent
     * and nothing is recorded.
     */
    static int process(NotificationSettings settings, NotificationIdentity identity, List<LogScenarioCards.Card> cards,
            Map<String, FindingRow> byId, Store store, NotificationForwarder.SyslogSink sink) {
        boolean mail = store.mailRouteEnabled();
        if (!settings.syslogEnabled() && !mail) {
            return 0;
        }
        int announced = 0;
        for (LogScenarioCards.Card card : cards) {
            if (announced >= MAX_PER_TICK) break;
            String key = key(card);
            if (store.notified(key)) continue;
            Notice notice = notice(card, byId);
            if (settings.syslogEnabled()) {
                try {
                    sink.send(settings, SyslogSender.Severity.CRITICAL, TAG, message(label(identity, store, notice), notice));
                    com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordNotificationSend("syslog_log_finding", "success");
                } catch (IOException e) {
                    com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordNotificationSend("syslog_log_finding", "failure");
                    LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SYSLOG_FAILED] log finding: {0}", e.getMessage());
                    continue;
                }
            }
            store.record(key, notice.serialise());
            announced++;
        }
        return announced;
    }

    private static Store databaseStore(DSLContext dsl) {
        return new Store() {
            @Override
            public boolean notified(String key) {
                return dsl.fetchOne("select 1 from notification_state where key = {0}", key) != null;
            }

            @Override
            public void record(String key, String value) {
                dsl.execute("insert into notification_state(key, value) values ({0}, {1}) "
                        + "on conflict (key) do nothing", key, value);
            }

            @Override
            public boolean mailRouteEnabled() {
                Record row = dsl.fetchOne("select enabled from notification_routes where type = {0}", ROUTE_TYPE);
                return row != null && Boolean.TRUE.equals(row.get("enabled", Boolean.class));
            }

            @Override
            public Record device(String deviceId) {
                return dsl.fetchOne("select device_id, coalesce(observed_hostname, device_id) as device_name, observed_hostname "
                        + "from devices where device_id = {0}", deviceId);
            }
        };
    }
}
