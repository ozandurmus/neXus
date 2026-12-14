package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Breakdown;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.BreakdownKind;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.BreakdownTotal;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.BudgetRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingQuery;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Retention;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;

/**
 * The read side of the log detection engine, phase P1 (design sections 7.2 to 7.4 and 9): findings, the log chip of the
 * devices list, the coverage strip, the alert-budget counters and the audited acknowledgement.
 *
 * <p>Every answer says what it counts. A device with no findings is answered with its coverage ("no findings, N of M
 * recorded windows evaluated"), and a device whose windows were not all evaluated is never green. While the shadow
 * period runs ({@code shadow: true}) the findings are stored and listed here, and the clients show them on the admin
 * screen only (design section 10). Evidence is pointers: the line itself is reached through the masked chunk read route.</p>
 */
public final class LogFindingReadService {
    private static final System.Logger LOG = System.getLogger(LogFindingReadService.class.getName());
    public static final int CHIP_WINDOW_DAYS = 7;
    public static final int BUDGET_WINDOW_DAYS = 28;
    /** The windows the budget breakdown can be read over (whole weeks, so the per-device-week numbers have no partial week). */
    static final List<Integer> BREAKDOWN_WINDOWS = List.of(7, 14, 28);
    /** Kinds listed one by one in the breakdown; the rest are summed as "other kinds (N)". */
    static final int BREAKDOWN_TOP_KINDS = 10;
    /** Chips read the open findings page by page; the bound is reported, never silent. */
    static final int CHIP_PAGE = 1000;
    static final int CHIP_MAX_PAGES = 50;
    /** The PROVISIONAL alert budget of design section 7.2: the defaults; the live numbers are operator settings (V340). */
    public static final int DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK = Tuning.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK;
    public static final int DEFAULT_BUDGET_P95_DEVICE_WEEK = Tuning.DEFAULT_BUDGET_P95_DEVICE_WEEK;
    public static final int DEFAULT_BUDGET_FLEET_DAY = Tuning.DEFAULT_BUDGET_FLEET_DAY;
    /** The tuning keys of the settings write and read, in screen order. */
    static final List<String> TUNING_KEYS = List.of("fleet_finding_min_devices", "budget_median_device_week",
            "budget_p95_device_week", "budget_fleet_day", "fleet_finding_spread_days", "unparsed_share_bp",
            "card_ce_threshold", "card_io_error_threshold", "incident_gap_minutes", "expected_window_minutes");
    /** The retention keys (V356), in screen order: the roll-up age and the keep age, in days. */
    static final List<String> RETENTION_KEYS = List.of("retention_event_count_days", "retention_keep_days");
    private static final Pattern FINDING_ID = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final int MAX_NOTE = 500;
    /** Rows read for the cards of one device-day on the detail route. */
    private static final int DAY_ROWS = 500;

    /** A refusal: HTTP status, stable code, sentence. */
    public record Refusal(int status, String code, String message) {
    }

    /** A JSON-shaped answer or a refusal. */
    public record Answer(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() {
            return refusal == null;
        }

        static Answer ok(Map<String, Object> body) {
            return new Answer(body, null);
        }

        static Answer refused(int status, String code, String message) {
            return new Answer(null, new Refusal(status, code, message));
        }
    }

    private final LogDetectionRepository repository;
    private final Clock clock;
    /** The peer member's own count of the detail answer; null where no device registry is wired (the field is then absent). */
    private final LogFindingPeer peer;
    /** Names the suppression that holds a SUPPRESSED finding (design section 7.3); null: the reading carries no suppression object. */
    private final LogSuppressionRepository suppressions;
    /** The template catalog store, for the P2 readiness block only; null: the block then says no catalog is known. */
    private LogTemplateRepository templates;
    /** The live tuning numbers (V340) with their 60 second cache. */
    private final LogDetectionTuningSource tuning;

    /** Wires the catalog store the read-only {@code p2_status} block reads (the active FROZEN catalog and its template count). */
    public LogFindingReadService withTemplates(LogTemplateRepository templateRepository) {
        this.templates = templateRepository;
        return this;
    }

    public LogFindingReadService(LogDetectionRepository repository, Clock clock) {
        this(repository, clock, (LogFindingPeer) null, (LogSuppressionRepository) null);
    }

    public LogFindingReadService(LogDetectionRepository repository, Clock clock, LogFindingPeer peer) {
        this(repository, clock, peer, null);
    }

    public LogFindingReadService(LogDetectionRepository repository, Clock clock, LogSuppressionRepository suppressions) {
        this(repository, clock, null, suppressions);
    }

    public LogFindingReadService(LogDetectionRepository repository, Clock clock, LogFindingPeer peer,
            LogSuppressionRepository suppressions) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.peer = peer;
        this.suppressions = suppressions;
        this.tuning = new LogDetectionTuningSource(repository, clock);
    }

    private LocalDate today() {
        return LocalDate.now(clock.withZone(ZoneId.of("Europe/Istanbul")));
    }

    private Map<String, Object> envelope() {
        Settings s = repository.settings();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", s.enabled());
        m.put("shadow", s.enabled() && s.shadow(clock.instant()));
        m.put("shadow_until", iso(s.shadowUntil()));
        m.put("phase", s.p2Runs() ? "P2" : "P1");
        m.put("layers", s.p2Runs() ? List.of("A", "B") : List.of("A"));
        m.put("p2_enabled", s.p2Enabled());
        m.put("time_basis", "DEVICE_LOCAL");
        return m;
    }

    /**
     * The compact, read-only engine readiness block (counts, a version label and closed codes; never a template text or a
     * line). {@code p2_reason} is {@code ACTIVE}, {@code P1_SWITCH_OFF} (P2 runs only with P1), {@code P2_SWITCH_OFF} or
     * {@code NO_FROZEN_CATALOG}; the sources outside {@code analysed_sources} are {@code UNSUPPORTED} until the template
     * census measures them (design 3.1, 7.4).
     */
    Map<String, Object> p2Status() {
        Settings s = repository.settings();
        LogTemplateRepository.CatalogRow active = templates == null ? null : templates.activeCatalog().orElse(null);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("p1_enabled", s.enabled());
        m.put("p2_enabled", s.p2Enabled());
        m.put("frozen_catalog_version", active == null ? null : active.catalogVersion());
        m.put("template_count", active == null ? 0 : active.templateCount());
        m.put("analysed_sources", new java.util.TreeSet<>(LogEvidenceExtractor.ANALYSED_SOURCES));
        String reason = !s.enabled() ? "P1_SWITCH_OFF" : !s.p2Enabled() ? "P2_SWITCH_OFF" : active == null ? "NO_FROZEN_CATALOG" : "ACTIVE";
        m.put("p2_reason", reason);
        return m;
    }

    public Answer findings(String deviceId, String severity, String state, int days, int limit) {
        if (deviceId != null && !DEVICE_ID.matcher(deviceId).matches()) {
            return Answer.refused(400, "DEVICE_ID_INVALID", "The device id is not a valid opaque identifier.");
        }
        if (severity != null && !List.of("CRITICAL", "ATTENTION", "INFO", "UNKNOWN").contains(severity)) {
            return Answer.refused(400, "SEVERITY_INVALID", "Severity is CRITICAL, ATTENTION, INFO or UNKNOWN.");
        }
        if (state != null && !List.of("OPEN", "ACKNOWLEDGED", "SUPPRESSED", "CLOSED").contains(state)) {
            return Answer.refused(400, "REVIEW_STATE_INVALID", "Review state is OPEN, ACKNOWLEDGED, SUPPRESSED or CLOSED.");
        }
        int boundedDays = Math.max(1, Math.min(days, 180));
        int bounded = Math.max(1, Math.min(limit, 500));
        List<FindingRow> rows = repository.findings(new FindingQuery(deviceId, severity, state, today().minusDays(boundedDays), bounded));
        Map<String, Object> body = envelope();
        body.put("p2_status", p2Status());
        body.put("device_id", deviceId);
        body.put("days", boundedDays);
        putOverflow(body, rows, bounded, new FindingQuery(deviceId, severity, state, today().minusDays(boundedDays), bounded));
        List<Map<String, Object>> list = new ArrayList<>();
        for (FindingRow r : rows) list.add(finding(r));
        attachEvidenceStates(rows, list);
        attachSuppressions(list);
        attachAcknowledgements(list);
        body.put("findings", list);
        // Layer C cards (design section 5) are read from the stored rows of the device, never from the filtered list: a
        // severity or state filter must not remove the evidence a card counts.
        boolean filtered = severity != null || state != null;
        List<FindingRow> cardRows = filtered
                ? repository.findings(new FindingQuery(deviceId, null, null, today().minusDays(boundedDays), bounded))
                : rows;
        putCards(body, cardRows, cardRows.size() < bounded, bootLookup(today().minusDays(boundedDays)), null,
                LogScenarioCards.Thresholds.of(tuning.current().tuning()));
        return Answer.ok(body);
    }

    private static final List<String> SEVERITY_ORDER = List.of("CRITICAL", "ATTENTION", "UNKNOWN", "INFO");

    /**
     * What a findings list left out (design 7.2, "Alert budget": overflow stays listed and is counted). A read that did not reach
     * its bound left nothing out and runs no count. A read that reached it asks for one grouped count of the same filters:
     * {@code total_matching}, {@code overflow_total} and {@code overflow_by_severity} (the rows NOT returned, per severity, in the
     * list order, only severities above 0); {@code truncated} is then exact. A count that cannot be read is UNKNOWN (null
     * counts and a note), never 0, and {@code truncated} keeps its bound-reached meaning.
     */
    private void putOverflow(Map<String, Object> body, List<FindingRow> rows, int bounded, FindingQuery query) {
        boolean reachedBound = rows.size() >= bounded;
        if (!reachedBound) {
            body.put("truncated", false);
            body.put("total_matching", rows.size());
            body.put("overflow_total", 0);
            body.put("overflow_by_severity", new LinkedHashMap<String, Integer>());
            body.put("overflow_counts", OVERFLOW_COUNTS_NOTE);
            return;
        }
        Map<String, Integer> totals;
        try {
            totals = repository.findingSeverityCounts(query);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log finding overflow count failed cause={0}", e.getClass().getSimpleName());
            body.put("truncated", true);
            body.put("overflow_total", null);
            body.put("overflow_by_severity", null);
            body.put("overflow_counts", "UNKNOWN: the count of the findings left out could not be read");
            return;
        }
        Map<String, Integer> returned = new LinkedHashMap<>();
        for (FindingRow r : rows) returned.merge(r.severity(), 1, Integer::sum);
        List<String> order = new ArrayList<>(SEVERITY_ORDER);
        totals.keySet().stream().filter(k -> !order.contains(k)).sorted().forEach(order::add);
        int total = 0;
        Map<String, Integer> bySeverity = new LinkedHashMap<>();
        for (String sev : order) {
            int all = totals.getOrDefault(sev, 0);
            total += all;
            int left = Math.max(0, all - returned.getOrDefault(sev, 0));
            if (left > 0) bySeverity.put(sev, left);
        }
        body.put("truncated", total > rows.size());
        body.put("total_matching", total);
        body.put("overflow_total", Math.max(0, total - rows.size()));
        body.put("overflow_by_severity", bySeverity);
        body.put("overflow_counts", OVERFLOW_COUNTS_NOTE);
    }

    private static final String OVERFLOW_COUNTS_NOTE = "findings of the selection beyond the read limit, per severity (not the rows returned)";

    /** {@code cards}: additive; {@code cards_complete} is false when the read of the rows reached its bound. */
    private void putCards(Map<String, Object> body, List<FindingRow> rows, boolean complete, LogScenarioCards.RebootLookup boots,
            LogScenarioCards.PeerLookup peers, LogScenarioCards.Thresholds thresholds) {
        List<Map<String, Object>> cards = new ArrayList<>();
        for (LogScenarioCards.Card c : withCardSuppressions(
                LogScenarioCards.derive(rows, new LogScenarioCards.Lookups(boots, peers), thresholds), rows)) cards.add(c.toMap());
        body.put("cards", cards);
        body.put("cards_complete", complete);
        body.put("cards_counts", "scenario cards derived from the stored layer A findings of the same device-day; a card names the findings it reads"
                + (complete ? "" : "; the findings read reached its bound, so a card may be missing or its counts partial"));
    }

    /**
     * The cards as the active suppressions of a card id hold them (design 7.3, {@link LogCardSuppressions}): the same date and
     * scope rules as a finding suppression, one list read and at most one vendor read per device. A failed read leaves every card
     * as derived: a card is never hidden by a suppression that could not be read.
     */
    List<LogScenarioCards.Card> withCardSuppressions(List<LogScenarioCards.Card> cards, List<FindingRow> rows) {
        if (suppressions == null || cards.isEmpty()) return cards;
        try {
            Instant now = clock.instant();
            return LogCardSuppressions.apply(cards, rows, suppressions.list(false, now), d -> suppressions.deviceVendor(d).orElse(null), now);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log card suppression read failed cause={0}", e.getClass().getSimpleName());
            return cards;
        }
    }

    /** Reboots per device-day from the stored kern.boot anchors, read once per device; a failed read is "not read". */
    private LogScenarioCards.RebootLookup bootLookup(LocalDate since) {
        Map<String, List<java.time.LocalDateTime>> byDevice = new LinkedHashMap<>();
        return (device, day) -> {
            List<java.time.LocalDateTime> anchors = byDevice.computeIfAbsent(device, d -> repository.bootAnchors(d, since));
            int n = (int) anchors.stream().filter(t -> t.toLocalDate().equals(day)).count();
            return Optional.of(new LogScenarioCards.Reboots(n, anchors.size() >= LogDetectionRepository.BOOT_ANCHOR_LIMIT));
        };
    }

    public Answer finding(String findingId) {
        if (findingId == null || !FINDING_ID.matcher(findingId).matches()) {
            return Answer.refused(400, "FINDING_ID_INVALID", "The finding id is not a valid opaque identifier.");
        }
        Optional<FindingRow> row = repository.finding(findingId);
        if (row.isEmpty()) return Answer.refused(404, "FINDING_NOT_FOUND", "No such finding.");
        Map<String, Object> body = envelope();
        Map<String, Object> shaped = finding(row.get());
        attachEvidenceStates(List.of(row.get()), List.of(shaped));
        attachSuppressions(List.of(shaped));
        attachAcknowledgements(List.of(shaped));
        peerOf(row.get()).ifPresent(p -> shaped.put("peer", p));
        body.put("finding", shaped);
        FindingRow r = row.get();
        List<FindingRow> dayRows = new ArrayList<>();
        dayRows.add(r);
        List<FindingRow> stored = repository.findings(new FindingQuery(r.deviceId(), null, null, r.windowDay(), DAY_ROWS));
        for (FindingRow o : stored) {
            if (o.windowDay().equals(r.windowDay()) && !o.findingId().equals(r.findingId())) dayRows.add(o);
        }
        putCards(body, dayRows, stored.size() < DAY_ROWS, bootLookup(r.windowDay()), this::cardPeer,
                LogScenarioCards.Thresholds.of(tuning.current().tuning()));
        return Answer.ok(body);
    }

    /** The peer of a card (detail route): the same answer as {@link #peerOf}; no registry wired is an UNKNOWN, never "no peer". */
    private Optional<Map<String, Object>> cardPeer(FindingRow row) {
        if (peer == null) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", LogFindingPeer.UNKNOWN);
            m.put("reason", LogFindingPeer.PEER_NOT_RESOLVED);
            return Optional.of(m);
        }
        return peerOf(row);
    }

    /**
     * The peer member's own count (design section 9); the detail route only, so the list stays one query. A failed peer
     * read is an UNKNOWN answer, never a failed detail and never a count.
     */
    private Optional<Map<String, Object>> peerOf(FindingRow row) {
        if (peer == null) return Optional.empty();
        try {
            return peer.of(row);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log finding peer read failed cause={0}", e.getClass().getSimpleName());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("device_ref", null);
            m.put("label", null);
            m.put("cluster_member_ref", null);
            m.put("source", row.sourceKey());
            m.put("marker_id", row.markerId());
            m.put("day", row.windowDay().toString());
            m.put("state", LogFindingPeer.UNKNOWN);
            m.put("reason", LogFindingPeer.PEER_READ_FAILED);
            m.put("note", LogFindingPeer.NOTE);
            return Optional.of(m);
        }
    }

    /**
     * Says whether the evidence behind each finding can still be read (design section 8.5): {@code evidence_state} is AVAILABLE,
     * EXPIRED (the evidence rows were rolled up or the pointed chunks were removed; the counts stay as stored) or UNKNOWN.
     * A store that cannot be read gives UNKNOWN for every finding, never EXPIRED.
     */
    private void attachEvidenceStates(List<FindingRow> rows, List<Map<String, Object>> shaped) {
        Map<String, LogDetectionRepository.EvidenceFacts> facts = Map.of();
        boolean readable = true;
        try {
            facts = repository.evidenceFacts(rows);
        } catch (RuntimeException e) {
            readable = false;
            LOG.log(System.Logger.Level.WARNING, "log finding evidence read failed cause={0}", e.getClass().getSimpleName());
        }
        for (int i = 0; i < rows.size(); i++) {
            String state = readable ? LogEvidenceState.of(facts.get(rows.get(i).findingId())) : LogEvidenceState.UNKNOWN;
            shaped.get(i).put("evidence_state", state);
            shaped.get(i).put("evidence_note", LogEvidenceState.note(state));
        }
    }

    /**
     * A finding read as SUPPRESSED names the suppression that holds it (design section 7.3: "carry the suppression id"): its
     * id, reason, expiry and whether the finding was also acknowledged on its own. Every other finding carries
     * {@code suppression: null}. The state itself is derived by the repository from the active suppression rows.
     */
    private void attachSuppressions(List<Map<String, Object>> findings) {
        List<String> held = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            f.put("suppression", null);
            if ("SUPPRESSED".equals(f.get("review_state"))) held.add((String) f.get("finding_id"));
        }
        if (held.isEmpty() || suppressions == null) return;
        Map<String, LogSuppressionRepository.Reference> refs = suppressions.referencesFor(held);
        for (Map<String, Object> f : findings) {
            LogSuppressionRepository.Reference ref = refs.get((String) f.get("finding_id"));
            if (ref == null) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("suppression_id", ref.suppressionId());
            m.put("reason", ref.reason());
            m.put("expires_at", iso(ref.expiresAt()));
            m.put("acknowledged", ref.acknowledged());
            f.put("suppression", m);
        }
    }

    /**
     * A finding read as ACKNOWLEDGED carries {@code acknowledgement: {at, by, note}} from the newest {@code ACKNOWLEDGE} row of
     * {@code log_finding_action} (design section 7.3: acknowledged "with a note"; the note is optional, so {@code note} may be
     * null). {@code by} is the stored actor fingerprint, shown as other principals of these routes are; for aiview the
     * response masking turns {@code by} into the user token and the note into masked free text. Every other finding, a
     * reopened one included, carries {@code acknowledgement: null}: the old note is not shown once the state is OPEN again.
     * One batched read for the whole list. When that read fails, or a legacy finding has no such row, the field stays null:
     * the card then says only that the finding is acknowledged, never that it has no note.
     */
    private void attachAcknowledgements(List<Map<String, Object>> findings) {
        List<String> acknowledged = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            f.put("acknowledgement", null);
            if ("ACKNOWLEDGED".equals(f.get("review_state"))) acknowledged.add((String) f.get("finding_id"));
        }
        if (acknowledged.isEmpty()) return;
        Map<String, LogDetectionRepository.AcknowledgementRow> rows;
        try {
            rows = repository.latestAcknowledgements(acknowledged);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log finding acknowledgement read failed cause={0}", e.getClass().getSimpleName());
            return;
        }
        for (Map<String, Object> f : findings) {
            LogDetectionRepository.AcknowledgementRow row = rows.get((String) f.get("finding_id"));
            if (row == null) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("at", iso(row.at()));
            m.put("by", row.actor());
            m.put("note", row.note());
            f.put("acknowledgement", m);
        }
    }

    /** One chip per device that has a finding in the window: the worst open finding, or only its coverage when none. */
    public Answer chips() {
        LocalDate today = today();
        LocalDate since = today.minusDays(CHIP_WINDOW_DAYS);
        List<FindingRow> rows = new ArrayList<>();
        boolean truncated = false;
        for (int page = 0; ; page++) {
            if (page == CHIP_MAX_PAGES) {
                truncated = true; // more open findings than the bound reads: say so instead of showing partial counts as whole
                break;
            }
            List<FindingRow> batch = repository.findings(new FindingQuery(null, null, "OPEN", since, CHIP_PAGE, page * CHIP_PAGE));
            rows.addAll(batch);
            if (batch.size() < CHIP_PAGE) break;
        }
        Map<String, List<FindingRow>> byDevice = new TreeMap<>();
        for (FindingRow r : rows) byDevice.computeIfAbsent(r.deviceId(), k -> new ArrayList<>()).add(r);
        Map<String, List<CoverageRow>> coverageByDevice = new TreeMap<>();
        for (CoverageRow c : repository.coverage(null, since)) coverageByDevice.computeIfAbsent(c.deviceId(), k -> new ArrayList<>()).add(c);
        List<Map<String, Object>> chips = new ArrayList<>();
        Map<String, Boolean> seen = new LinkedHashMap<>();
        for (var e : byDevice.entrySet()) {
            seen.put(e.getKey(), true);
            chips.add(chip(e.getKey(), e.getValue(), coverageByDevice.getOrDefault(e.getKey(), List.of()), today));
        }
        for (var e : coverageByDevice.entrySet()) {
            if (seen.containsKey(e.getKey())) continue;
            chips.add(chip(e.getKey(), List.of(), e.getValue(), today));
        }
        Map<String, Object> body = envelope();
        body.put("window_days", CHIP_WINDOW_DAYS);
        body.put("counts", "open findings of ATTENTION or higher in the last " + CHIP_WINDOW_DAYS + " days; INFO is listed, not counted");
        body.put("chips", chips);
        body.put("truncated", truncated);
        if (truncated) {
            body.put("truncated_note", "more than " + CHIP_MAX_PAGES * CHIP_PAGE + " open findings in the window; per-device counts are partial");
        }
        return Answer.ok(body);
    }

    /** The chip of one device; {@code today} (the service clock's day) bounds the silent days of its coverage (design section 7.4). */
    static Map<String, Object> chip(String deviceId, List<FindingRow> open, List<CoverageRow> coverage, LocalDate today) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("device_id", deviceId);
        List<FindingRow> counted = open.stream().filter(f -> LogSeverity.rank(f.severity()) >= LogSeverity.rank("ATTENTION")).toList();
        FindingRow worst = counted.stream().max((a, b) -> Integer.compare(LogSeverity.rank(a.severity()), LogSeverity.rank(b.severity())))
                .orElse(null);
        Map<String, Object> cov = coverageSummary(coverage, today);
        m.put("coverage", cov);
        if (worst == null) {
            // Nothing to count: say what the device's coverage allows to be said, never plain "healthy". A day with no
            // coverage row at all (a silent day) is an UNKNOWN window, so it keeps the device from being green.
            int silentDays = (int) cov.get("silent_days");
            boolean allEvaluated = (int) cov.get("windows_total") > 0 && (int) cov.get("windows_evaluated") == (int) cov.get("windows_total")
                    && silentDays == 0;
            m.put("state", allEvaluated ? "NO_FINDINGS" : "UNKNOWN");
            m.put("severity", null);
            m.put("count", 0);
            m.put("text", allEvaluated
                    ? "No findings; " + cov.get("windows_evaluated") + " of " + cov.get("windows_total") + " recorded windows evaluated"
                    : (int) cov.get("windows_total") == 0 ? "UNKNOWN: no windows evaluated"
                            : silentDays > 0
                                    ? "No findings in the evaluated windows; " + ((int) cov.get("windows_expected") - (int) cov.get("windows_evaluated"))
                                            + " UNKNOWN (" + silentDays + " day(s) with no collection record)"
                                    : "No findings in the evaluated windows; " + (int) ((int) cov.get("windows_total") - (int) cov.get("windows_evaluated"))
                                            + " of " + cov.get("windows_total") + " windows UNKNOWN");
            return m;
        }
        m.put("state", "FINDINGS");
        m.put("severity", worst.severity());
        m.put("count", counted.size());
        m.put("text", worst.markerId() + (worst.keyToken().isEmpty() ? "" : " " + worst.keyToken()) + ": " + worst.eventCount()
                + " lines on " + worst.windowDay());
        return m;
    }

    public Answer coverage(String deviceId) {
        if (deviceId == null || !DEVICE_ID.matcher(deviceId).matches()) {
            return Answer.refused(400, "DEVICE_ID_INVALID", "The device id is not a valid opaque identifier.");
        }
        LocalDate since = today().minusDays(CHIP_WINDOW_DAYS);
        List<CoverageRow> rows = repository.coverage(deviceId, since);
        Map<String, Object> body = envelope();
        body.put("p2_status", p2Status());
        body.put("device_id", deviceId);
        body.put("window_days", CHIP_WINDOW_DAYS);
        Map<String, Object> summary = coverageSummary(rows, today());
        body.put("summary", summary);
        Map<String, List<CoverageRow>> bySource = new TreeMap<>();
        for (CoverageRow c : rows) bySource.computeIfAbsent(c.sourceKey(), k -> new ArrayList<>()).add(c);
        List<Map<String, Object>> sources = new ArrayList<>();
        for (var e : bySource.entrySet()) {
            Map<String, Object> s = coverageSummary(e.getValue());
            s.put("source_key", e.getKey());
            sources.add(s);
        }
        body.put("sources", sources);
        List<Map<String, Object>> windows = new ArrayList<>();
        int unparsedShareBp = tuning.current().tuning().unparsedShareBp();
        body.put("unparsed_share_limit_bp", unparsedShareBp);
        Map<String, LogDetectionRepository.WindowSpan> spans = new java.util.HashMap<>();
        for (LogDetectionRepository.WindowSpan sp : repository.windowSpans(deviceId, since)) spans.put(sp.sourceKey() + "|" + sp.jobId(), sp);
        for (CoverageRow c : rows) {
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("source_key", c.sourceKey());
            w.put("job_id", c.jobId());
            w.put("window_day", c.windowDay().toString());
            // The span of the window's evidence (design section 9): null when no chunk of this source and job has a line time.
            // Never the time the job ran or was analysed.
            LogDetectionRepository.WindowSpan span = spans.get(c.sourceKey() + "|" + c.jobId());
            w.put("window_start", span == null ? null : localTime(span.firstLineTime()));
            w.put("window_end", span == null ? null : localTime(span.lastLineTime()));
            w.put("state", c.state());
            w.put("reason", c.reason());
            w.put("history_days", c.historyDays());
            // The contract's sentence of the stored closed word; the two unparsed words read with the limit in force now. A word
            // the class does not know gives null, never a guess.
            w.put("reason_sentence", LogCoverageReasonWords.sentence(c.reason(), unparsedShareBp));
            windows.add(w);
        }
        body.put("windows", windows);
        body.put("windows_counts", "window_start and window_end are the first and last stored line time of the window's chunks "
                + "(device-local); not the time of collection. A window with no stored line time has no clock position (null). "
                + "reason_sentence is the wording of the stored reason word taken from the collection contract (null for a word it does not "
                + "define; the unparsed words carry the limit in force).");
        putBootAnchors(body, deviceId, since);
        return Answer.ok(body);
    }

    /** A device-local time as ISO local date-time to the second, the form {@code boot_anchors} uses. */
    private static String localTime(java.time.LocalDateTime t) {
        return t.truncatedTo(java.time.temporal.ChronoUnit.SECONDS).format(java.time.format.DateTimeFormatter.ISO_LOCAL_DATE_TIME);
    }

    /** "More than 5 % of the window's lines could not be read", the percentage being the live operator setting. */
    static String unparsedSentence(int shareBp) {
        return "more than " + percentText(shareBp) + " % of the window's lines could not be read";
    }

    /** Basis points as a percentage without trailing zeros: 500 is "5", 450 is "4.5". */
    static String percentText(int bp) {
        java.math.BigDecimal pct = java.math.BigDecimal.valueOf(bp, 2).stripTrailingZeros();
        return pct.scale() < 0 ? pct.setScale(0).toPlainString() : pct.toPlainString();
    }

    /**
     * The device timeline's boot anchors (design section 9): the device-local times of the stored {@code kern.boot}
     * evidence, each with its device-local day. Times only; a boot that left no stored evidence is not shown, and the
     * sentence says so. {@code boot_anchors_truncated} is true when the read reached its cap (older anchors are dropped).
     */
    private void putBootAnchors(Map<String, Object> body, String deviceId, LocalDate since) {
        List<java.time.LocalDateTime> anchors = repository.bootAnchors(deviceId, since);
        List<Map<String, Object>> list = new ArrayList<>();
        for (java.time.LocalDateTime t : anchors) {
            java.time.LocalDateTime second = t.truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("at", second.format(java.time.format.DateTimeFormatter.ISO_LOCAL_DATE_TIME));
            a.put("day", second.toLocalDate().toString());
            list.add(a);
        }
        body.put("boot_anchors", list);
        body.put("boot_anchors_counts", "kern.boot anchors seen in stored evidence for the last " + CHIP_WINDOW_DAYS
                + " days (device-local times); a boot with no stored evidence is not shown");
        body.put("boot_anchors_truncated", anchors.size() >= LogDetectionRepository.BOOT_ANCHOR_LIMIT);
    }

    /** The most silent days listed by name; older ones are still counted in {@code silent_days}. */
    static final int SILENT_DAY_LIST_CAP = 14;

    /** One source's summary: a source can be legitimately absent, so it carries no silent days. */
    static Map<String, Object> coverageSummary(List<CoverageRow> rows) {
        Map<String, Integer> byState = new TreeMap<>();
        int evaluated = 0;
        for (CoverageRow c : rows) {
            byState.merge(c.state(), 1, Integer::sum);
            if (LogCoverage.evaluated(c.state())) evaluated++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("windows_total", rows.size());
        m.put("windows_evaluated", evaluated);
        m.put("by_state", byState);
        m.put("counts", "recorded collection windows of the last " + CHIP_WINDOW_DAYS + " days; a window without a row is not counted");
        putHistoryDays(m, rows);
        return m;
    }

    /**
     * {@code history_days_least} (design section 9, section 12 question 1; amendment 2026-12-13, history days): the smallest
     * {@code historyDays} among the newest recorded window of each source whose newest window is still learning, that is
     * NOT_EVALUABLE with the reason HISTORY_UNDER_7_DAYS or BASELINE_LEARNING. Null when no source is in either state (no history
     * word is needed) and null, with the sentence saying so, when a learning window's history is not a readable non-negative
     * number. When a source has several windows on its newest day, each of them counts on its own state.
     */
    private static void putHistoryDays(Map<String, Object> m, List<CoverageRow> rows) {
        Map<String, LocalDate> newestDay = new java.util.HashMap<>();
        for (CoverageRow c : rows) newestDay.merge(c.sourceKey(), c.windowDay(), (a, b) -> a.isAfter(b) ? a : b);
        Integer least = null;
        boolean unreadable = false;
        for (CoverageRow c : rows) {
            if (!c.windowDay().equals(newestDay.get(c.sourceKey()))) continue;
            boolean learning = LogCoverage.BASELINE_LEARNING.equals(c.state())
                    || (LogCoverage.NOT_EVALUABLE.equals(c.state()) && "HISTORY_UNDER_7_DAYS".equals(c.reason()));
            if (!learning) continue;
            if (c.historyDays() < 0) {
                unreadable = true;
            } else if (least == null || c.historyDays() < least) {
                least = c.historyDays();
            }
        }
        m.put("history_days_least", unreadable ? null : least);
        m.put("history_days_counts", unreadable
                ? "UNKNOWN: the history of a learning source is not a readable number of days, so no history is shown"
                : "days with an indexed chunk, all time, of the least-covered source whose newest window is still learning "
                        + "(under 7 days: not evaluated yet; 7 to 13 days: baseline learning); null when no source is learning");
    }

    /**
     * The device summary (design section 7.4, amendment 2026-12-13): the recorded windows as {@link #coverageSummary(List)}
     * plus the silent days. A silent day is a calendar day from the device's first recorded {@code window_day} in the rows
     * up to and including yesterday ({@code today} is still being collected and is never counted) on which no source wrote
     * a coverage row; each is one UNKNOWN window with the reason {@code NO_COVERAGE_RECORD}. A device with no row has none
     * (it is UNKNOWN as a whole), and neither has one whose only row is today's.
     */
    static Map<String, Object> coverageSummary(List<CoverageRow> rows, LocalDate today) {
        Map<String, Object> m = coverageSummary(rows);
        List<LocalDate> silent = silentDays(rows, today);
        List<String> list = new ArrayList<>();
        for (LocalDate d : silent.subList(Math.max(0, silent.size() - SILENT_DAY_LIST_CAP), silent.size())) list.add(d.toString());
        m.put("silent_days", silent.size());
        m.put("silent_day_list", list);
        m.put("windows_expected", rows.size() + silent.size());
        m.put("counts", "recorded collection windows of the last " + CHIP_WINDOW_DAYS + " days; windows_expected adds silent_days, the calendar days "
                + "from the first recorded day up to yesterday with no coverage row of any source (reason NO_COVERAGE_RECORD)");
        return m;
    }

    /** The days without any coverage row between the first recorded day and yesterday, oldest first. */
    static List<LocalDate> silentDays(List<CoverageRow> rows, LocalDate today) {
        if (rows.isEmpty()) return List.of();
        LocalDate first = rows.stream().map(CoverageRow::windowDay).min(LocalDate::compareTo).orElseThrow();
        java.util.Set<LocalDate> recorded = new java.util.HashSet<>();
        for (CoverageRow c : rows) recorded.add(c.windowDay());
        List<LocalDate> silent = new ArrayList<>();
        for (LocalDate d = first; d.isBefore(today); d = d.plusDays(1)) {
            if (!recorded.contains(d)) silent.add(d);
        }
        return silent;
    }

    /**
     * The alert-budget counters of design section 7.2 over the last four weeks: ATTENTION-or-higher findings per
     * device-week (median, p95; devices with coverage and no finding count as 0) and per fleet-day, against the
     * PROVISIONAL budget. The budget is a tuning target, not a filter: nothing here drops a finding.
     */
    public Answer budget() {
        return budget(BUDGET_WINDOW_DAYS);
    }

    /**
     * The budget answer with a breakdown window the operator picked (design section 6.2 item 2): {@code windowText} is
     * {@code 7}, {@code 14} or {@code 28}; absent means 28; anything else is a 400 {@code BUDGET_WINDOW_INVALID}.
     */
    public Answer budget(String windowText) {
        if (windowText == null || windowText.isBlank()) return budget(BUDGET_WINDOW_DAYS);
        int days;
        try {
            days = Integer.parseInt(windowText.strip());
        } catch (NumberFormatException e) {
            days = -1;
        }
        if (!BREAKDOWN_WINDOWS.contains(days)) {
            return Answer.refused(400, "BUDGET_WINDOW_INVALID", "window_days must be 7, 14 or 28.");
        }
        return budget(days);
    }

    /**
     * The three counters (median and p95 per device-week, busiest fleet day) always cover the fixed four weeks of
     * {@link #BUDGET_WINDOW_DAYS}, whatever window is asked; the breakdown keys cover {@code breakdownDays} (7, 14 or 28).
     */
    public Answer budget(int breakdownDays) {
        if (!BREAKDOWN_WINDOWS.contains(breakdownDays)) {
            return Answer.refused(400, "BUDGET_WINDOW_INVALID", "window_days must be 7, 14 or 28.");
        }
        LocalDate today = today();
        // Exactly four 7-day weeks that end today: today is the last day of week 3, so no day of the window is left out.
        LocalDate since = today.minusDays(BUDGET_WINDOW_DAYS - 1L);
        List<BudgetRow> rows = repository.attentionCounts(since);
        Map<LocalDate, Integer> fleetDay = new TreeMap<>();
        Map<String, Map<Long, Integer>> deviceWeek = new TreeMap<>();
        int critical = 0;
        for (BudgetRow r : rows) {
            fleetDay.merge(r.day(), r.findings(), Integer::sum);
            long week = java.time.temporal.ChronoUnit.DAYS.between(since, r.day()) / 7;
            deviceWeek.computeIfAbsent(r.deviceId(), k -> new TreeMap<>()).merge(week, r.findings(), Integer::sum);
            if (r.severity().equals("CRITICAL")) critical += r.findings();
        }
        List<CoverageRow> coverage = repository.coverage(null, since);
        java.util.Set<String> devices = new java.util.TreeSet<>();
        for (CoverageRow c : coverage) devices.add(c.deviceId());
        List<Integer> perDeviceWeek = new ArrayList<>();
        for (String d : devices) {
            Map<Long, Integer> weeks = deviceWeek.getOrDefault(d, Map.of());
            for (long w = 0; w < BUDGET_WINDOW_DAYS / 7; w++) perDeviceWeek.add(weeks.getOrDefault(w, 0));
        }
        Collections.sort(perDeviceWeek);
        int median = percentile(perDeviceWeek, 50);
        int p95 = percentile(perDeviceWeek, 95);
        int maxFleetDay = fleetDay.values().stream().mapToInt(Integer::intValue).max().orElse(0);
        LogDetectionTuningSource.Live live = tuning.current();
        Tuning target = live.tuning();
        Map<String, Object> body = envelope();
        body.put("window_days", BUDGET_WINDOW_DAYS);
        body.put("counts", "findings of ATTENTION or higher (not suppressed) per device-week and fleet-day, over devices with coverage");
        body.put("devices_with_coverage", devices.size());
        body.put("median_device_week", median);
        body.put("p95_device_week", p95);
        body.put("max_fleet_day", maxFleetDay);
        body.put("critical_total", critical);
        Map<String, Object> budget = new LinkedHashMap<>();
        budget.put("median_device_week", target.budgetMedianDeviceWeek());
        budget.put("p95_device_week", target.budgetP95DeviceWeek());
        budget.put("fleet_day", target.budgetFleetDay());
        budget.put("status", "PROVISIONAL");
        budget.put("source", live.budgetSource());
        body.put("budget", budget);
        body.put("within_budget", !devices.isEmpty() && median <= target.budgetMedianDeviceWeek()
                && p95 <= target.budgetP95DeviceWeek() && maxFleetDay <= target.budgetFleetDay());
        body.put("evaluable", !devices.isEmpty());
        putBreakdown(body, today, breakdownDays, coverage);
        return Answer.ok(body);
    }

    private static final String UNKNOWN_VENDOR = "UNKNOWN";

    /** Display words of the two vendors the engine reads today; any other vendor word is shown as stored. */
    private static String vendorLabel(String vendor) {
        return switch (vendor) {
            case "check_point" -> "Check Point";
            case "palo_alto" -> "Palo Alto";
            default -> vendor;
        };
    }

    /**
     * The "where do the findings come from" part of the budget (design 6.2 item 2): per vendor, layer, kind and severity and per
     * day, over the last {@code days} days ending {@code today} (passed in: no clock is read here). Only stored findings are
     * counted, as they were raised; layer C is the count of derived cards ({@link LogCardVolume}), kept apart from every finding
     * count. Nothing here changes the three counters or {@code within_budget}.
     */
    private void putBreakdown(Map<String, Object> body, LocalDate today, int days, List<CoverageRow> coverage) {
        LocalDate since = today.minusDays(days - 1L);
        Breakdown breakdown = repository.attentionBreakdown(since);
        Map<String, String> vendorOf = new TreeMap<>();
        Map<String, Map<LocalDate, Integer>> deviceDay = new TreeMap<>();
        Map<LocalDate, Integer> fleetDay = new TreeMap<>();
        Map<String, Integer> vendorFindings = new TreeMap<>();
        Map<String, Integer> layerFindings = new TreeMap<>();
        Map<String, Integer> severityFindings = new TreeMap<>();
        int total = 0;
        for (BreakdownTotal t : breakdown.totals()) {
            vendorOf.putIfAbsent(t.deviceId(), t.vendor());
            deviceDay.computeIfAbsent(t.deviceId(), k -> new TreeMap<>()).merge(t.day(), t.findings(), Integer::sum);
            fleetDay.merge(t.day(), t.findings(), Integer::sum);
            vendorFindings.merge(t.vendor(), t.findings(), Integer::sum);
            layerFindings.merge(t.layer(), t.findings(), Integer::sum);
            severityFindings.merge(t.severity(), t.findings(), Integer::sum);
            total += t.findings();
        }
        java.util.Set<String> covered = new java.util.TreeSet<>();
        for (CoverageRow c : coverage) {
            if (!c.windowDay().isBefore(since)) covered.add(c.deviceId());
        }
        List<String> missing = covered.stream().filter(d -> !vendorOf.containsKey(d)).toList();
        Map<String, String> stored = missing.isEmpty() ? Map.of() : repository.deviceVendors(missing);
        for (String d : missing) vendorOf.put(d, stored.getOrDefault(d, UNKNOWN_VENDOR));

        java.util.Set<String> vendors = new java.util.TreeSet<>(vendorOf.values());
        vendors.addAll(vendorFindings.keySet());
        List<String> order = new ArrayList<>(List.of("check_point", "palo_alto"));
        for (String v : vendors) if (!order.contains(v) && !v.equals(UNKNOWN_VENDOR)) order.add(v);
        if (vendors.contains(UNKNOWN_VENDOR)) order.add(UNKNOWN_VENDOR);
        List<Map<String, Object>> byVendor = new ArrayList<>();
        for (String v : order) {
            List<String> ofVendor = covered.stream().filter(d -> vendorOf.getOrDefault(d, UNKNOWN_VENDOR).equals(v)).toList();
            byVendor.add(vendorEntry(v, ofVendor, deviceDay, vendorFindings.getOrDefault(v, 0), total, since, days));
        }
        body.put("breakdown_window_days", days);
        body.put("breakdown_since", since.toString());
        body.put("breakdown_until", today.toString());
        body.put("breakdown_findings", total);
        body.put("by_vendor", byVendor);
        body.put("by_vendor_counts", "findings of ATTENTION or higher (not suppressed) per device-day and per device-week over devices "
                + "with coverage, per vendor (devices.vendor_hint; a device with no stored vendor reads UNKNOWN); a device with coverage "
                + "and no finding counts as 0; share is the vendor's part of all findings in the window; a vendor with no device "
                + "with coverage in the window is NOT_EVALUABLE");

        List<Map<String, Object>> byLayer = new ArrayList<>();
        for (String layer : List.of("A", "B")) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("layer", layer);
            m.put("state", "COUNTED");
            m.put("findings", layerFindings.getOrDefault(layer, 0));
            byLayer.add(m);
        }
        LogCardVolume.Result cardVolume = cardVolume(since, today);
        Map<String, Object> layerC = new LinkedHashMap<>();
        layerC.put("layer", "C");
        layerC.put("state", cardVolume.state());
        layerC.put("findings", cardVolume.cards());
        byLayer.add(layerC);
        body.put("by_layer", byLayer);
        if (!LogCardVolume.UNKNOWN.equals(cardVolume.state())) {
            List<Map<String, Object>> byCard = new ArrayList<>();
            for (LogCardVolume.Entry e : cardVolume.byCard()) byCard.add(e.toMap());
            body.put("by_card", byCard);
        }
        body.put("by_layer_counts", "layers A and B count findings of ATTENTION or higher (not suppressed); layer C counts derived scenario cards "
                + "(RAISED, ATTENTION or higher, not suppressed), derived from the stored layer A findings of the same device-day without a "
                + "reboot or peer lookup (the lookup the critical-finding notice uses), and is not a count of findings; layer C is not added to "
                + "the findings total, the vendor or severity counts, the per-day counts or the three budget counters; UNKNOWN means the cards "
                + "could not be counted, and PARTIAL means the read limit was reached so the count is at least that many");

        List<Map<String, Object>> bySeverity = new ArrayList<>();
        for (String severity : List.of("CRITICAL", "ATTENTION")) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("severity", severity);
            m.put("findings", severityFindings.getOrDefault(severity, 0));
            bySeverity.add(m);
        }
        body.put("by_severity", bySeverity);
        body.put("by_severity_counts", "findings of ATTENTION or higher (not suppressed) per severity");

        putKinds(body, breakdown.kinds());

        int budgetFleetDay = tuning.current().tuning().budgetFleetDay();
        List<Map<String, Object>> perDay = new ArrayList<>();
        List<String> overBudget = new ArrayList<>();
        for (int i = 0; i < days; i++) {
            LocalDate day = since.plusDays(i);
            int n = fleetDay.getOrDefault(day, 0);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("day", day.toString());
            m.put("findings", n);
            m.put("over_budget", n > budgetFleetDay);
            perDay.add(m);
            if (n > budgetFleetDay) overBudget.add(day.toString());
        }
        body.put("fleet_per_day", perDay);
        body.put("days_over_budget", overBudget);
        body.put("fleet_per_day_counts", "findings of ATTENTION or higher (not suppressed) per device-local day over the whole fleet, oldest "
                + "day first; over budget means more than the PROVISIONAL fleet-day budget of " + budgetFleetDay);
    }

    /** The card thresholds of the live tuning (the design defaults when the settings could not be read); the backtest reads them here. */
    LogScenarioCards.Thresholds cardThresholds() {
        return LogScenarioCards.Thresholds.of(tuning.current().tuning());
    }

    /** The layer C card count for {@code since..today}; a failed tuning read is UNKNOWN too, never 0. */
    private LogCardVolume.Result cardVolume(LocalDate since, LocalDate today) {
        try {
            LogScenarioCards.Thresholds thresholds = LogScenarioCards.Thresholds.of(tuning.current().tuning());
            return LogCardVolume.read(repository, since, today, thresholds, this::withCardSuppressions);
        } catch (RuntimeException e) {
            return LogCardVolume.Result.unknown();
        }
    }

    private static Map<String, Object> vendorEntry(String vendor, List<String> devices, Map<String, Map<LocalDate, Integer>> deviceDay,
            int findings, int fleetTotal, LocalDate since, int days) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("vendor", vendor);
        m.put("label", vendorLabel(vendor));
        boolean evaluable = !devices.isEmpty();
        m.put("state", evaluable ? "EVALUABLE" : "NOT_EVALUABLE");
        m.put("devices_with_coverage", devices.size());
        m.put("findings", findings);
        m.put("share_percent", fleetTotal == 0 ? null : Math.round(findings * 1000.0 / fleetTotal) / 10.0);
        List<Integer> dayCells = new ArrayList<>();
        List<Integer> weekCells = new ArrayList<>();
        for (String d : devices) {
            Map<LocalDate, Integer> perDay = deviceDay.getOrDefault(d, Map.of());
            int[] weeks = new int[days / 7];
            for (int i = 0; i < days; i++) {
                int n = perDay.getOrDefault(since.plusDays(i), 0);
                dayCells.add(n);
                weeks[i / 7] += n;
            }
            for (int w : weeks) weekCells.add(w);
        }
        m.put("per_device_day", spread(dayCells, evaluable));
        m.put("per_device_week", spread(weekCells, evaluable));
        return m;
    }

    /** Median, p90 and maximum by the nearest-rank {@link #percentile}; null each when nothing could be evaluated. */
    private static Map<String, Object> spread(List<Integer> cells, boolean evaluable) {
        Map<String, Object> m = new LinkedHashMap<>();
        List<Integer> sorted = new ArrayList<>(cells);
        Collections.sort(sorted);
        m.put("median", evaluable ? percentile(sorted, 50) : null);
        m.put("p90", evaluable ? percentile(sorted, 90) : null);
        m.put("max", evaluable ? percentile(sorted, 100) : null);
        return m;
    }

    private static void putKinds(Map<String, Object> body, List<BreakdownKind> rows) {
        Map<String, Integer> byKind = new TreeMap<>();
        Map<String, String> layerOf = new TreeMap<>();
        for (BreakdownKind k : rows) {
            byKind.merge(k.kind(), k.findings(), Integer::sum);
            layerOf.putIfAbsent(k.kind(), k.layer());
        }
        List<Map.Entry<String, Integer>> ranked = new ArrayList<>(byKind.entrySet());
        ranked.sort(java.util.Comparator.<Map.Entry<String, Integer>>comparingInt(Map.Entry::getValue).reversed()
                .thenComparing(Map.Entry::getKey));
        List<Map<String, Object>> top = new ArrayList<>();
        int otherKinds = 0;
        int otherFindings = 0;
        for (int i = 0; i < ranked.size(); i++) {
            Map.Entry<String, Integer> e = ranked.get(i);
            if (i < BREAKDOWN_TOP_KINDS) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("kind", e.getKey());
                m.put("layer", layerOf.get(e.getKey()));
                m.put("findings", e.getValue());
                top.add(m);
            } else {
                otherKinds++;
                otherFindings += e.getValue();
            }
        }
        body.put("by_kind", top);
        body.put("kinds_total", ranked.size());
        if (otherKinds > 0) {
            Map<String, Object> other = new LinkedHashMap<>();
            other.put("label", "other kinds (" + otherKinds + ")");
            other.put("kinds", otherKinds);
            other.put("findings", otherFindings);
            body.put("other_kinds", other);
        } else {
            body.put("other_kinds", null);
        }
        body.put("by_kind_counts", "findings of ATTENTION or higher (not suppressed) per kind, the " + BREAKDOWN_TOP_KINDS
                + " largest kinds listed; a layer B finding with several kinds is counted once under each of its kinds here and once "
                + "in every other total, so the kinds can add up to more than the findings");
    }

    static int percentile(List<Integer> sorted, int percent) {
        if (sorted.isEmpty()) return 0;
        int index = (int) Math.ceil(percent / 100.0 * sorted.size()) - 1;
        return sorted.get(Math.max(0, Math.min(index, sorted.size() - 1)));
    }

    public Answer acknowledge(String actorFingerprint, String findingId, String note) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return Answer.refused(403, "LOG_FINDING_ACK_NOT_PERMITTED", "No authenticated session.");
        }
        if (findingId == null || !FINDING_ID.matcher(findingId).matches()) {
            return Answer.refused(400, "FINDING_ID_INVALID", "The finding id is not a valid opaque identifier.");
        }
        if (note != null && note.length() > MAX_NOTE) {
            return Answer.refused(400, "NOTE_TOO_LONG", "The note is at most " + MAX_NOTE + " characters.");
        }
        Optional<FindingRow> row = repository.acknowledge(actorFingerprint, findingId, note == null || note.isBlank() ? null : note.strip());
        if (row.isEmpty()) return Answer.refused(404, "FINDING_NOT_FOUND", "No such finding.");
        Map<String, Object> body = envelope();
        Map<String, Object> one = finding(row.get());
        attachEvidenceStates(List.of(row.get()), List.of(one));
        attachSuppressions(List.of(one));
        attachAcknowledgements(List.of(one));
        body.put("finding", one);
        return Answer.ok(body);
    }

    public Map<String, Object> settings() {
        Settings s = repository.settings();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", s.enabled());
        m.put("shadow_until", iso(s.shadowUntil()));
        m.put("shadow", s.enabled() && s.shadow(clock.instant()));
        m.put("p2_enabled", s.p2Enabled());
        m.put("p2_runs", s.p2Runs());
        m.put("notify_critical", s.notifyCritical());
        Tuning t = s.tuning();
        m.put("fleet_finding_min_devices", t.fleetFindingMinDevices());
        m.put("budget_median_device_week", t.budgetMedianDeviceWeek());
        m.put("budget_p95_device_week", t.budgetP95DeviceWeek());
        m.put("budget_fleet_day", t.budgetFleetDay());
        m.put("fleet_finding_spread_days", t.fleetFindingSpreadDays());
        m.put("unparsed_share_bp", t.unparsedShareBp());
        m.put("card_ce_threshold", t.cardCeThreshold());
        m.put("card_io_error_threshold", t.cardIoErrorThreshold());
        m.put("incident_gap_minutes", t.incidentGapMinutes());
        m.put("expected_window_minutes", t.expectedWindowMinutes());
        m.put("tuning_limits", tuningLimits());
        Retention ret = s.retention();
        m.put("retention_event_count_days", ret.eventCountDays());
        m.put("retention_keep_days", ret.keepDays());
        m.put("retention_limits", retentionLimits());
        m.put("updated_at", iso(s.updatedAt()));
        m.put("updated_by", s.updatedBy() == null ? null : "recorded");
        return m;
    }

    /** The default and the technical range of each tuning number: what the screen shows beside the live value. */
    private static Map<String, Object> tuningLimits() {
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("fleet_finding_min_devices", limit(Tuning.DEFAULT_FLEET_FINDING_MIN_DEVICES,
                Tuning.MIN_FLEET_FINDING_MIN_DEVICES, Tuning.MAX_FLEET_FINDING_MIN_DEVICES));
        limits.put("budget_median_device_week", limit(Tuning.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK,
                Tuning.MIN_BUDGET_MEDIAN_DEVICE_WEEK, Tuning.MAX_BUDGET_MEDIAN_DEVICE_WEEK));
        limits.put("budget_p95_device_week", limit(Tuning.DEFAULT_BUDGET_P95_DEVICE_WEEK,
                Tuning.MIN_BUDGET_P95_DEVICE_WEEK, Tuning.MAX_BUDGET_P95_DEVICE_WEEK));
        limits.put("budget_fleet_day", limit(Tuning.DEFAULT_BUDGET_FLEET_DAY, Tuning.MIN_BUDGET_FLEET_DAY, Tuning.MAX_BUDGET_FLEET_DAY));
        limits.put("fleet_finding_spread_days", limit(Tuning.DEFAULT_FLEET_FINDING_SPREAD_DAYS,
                Tuning.MIN_FLEET_FINDING_SPREAD_DAYS, Tuning.MAX_FLEET_FINDING_SPREAD_DAYS));
        limits.put("unparsed_share_bp", limit(Tuning.DEFAULT_UNPARSED_SHARE_BP, Tuning.MIN_UNPARSED_SHARE_BP,
                Tuning.MAX_UNPARSED_SHARE_BP));
        limits.put("card_ce_threshold", limit(Tuning.DEFAULT_CARD_CE_THRESHOLD, Tuning.MIN_CARD_CE_THRESHOLD,
                Tuning.MAX_CARD_CE_THRESHOLD));
        limits.put("card_io_error_threshold", limit(Tuning.DEFAULT_CARD_IO_ERROR_THRESHOLD, Tuning.MIN_CARD_IO_ERROR_THRESHOLD,
                Tuning.MAX_CARD_IO_ERROR_THRESHOLD));
        limits.put("incident_gap_minutes", limit(Tuning.DEFAULT_INCIDENT_GAP_MINUTES, Tuning.MIN_INCIDENT_GAP_MINUTES,
                Tuning.MAX_INCIDENT_GAP_MINUTES));
        limits.put("expected_window_minutes", limit(Tuning.DEFAULT_EXPECTED_WINDOW_MINUTES, Tuning.MIN_EXPECTED_WINDOW_MINUTES,
                Tuning.MAX_EXPECTED_WINDOW_MINUTES));
        return limits;
    }

    /** The default and the technical range of each retention age, in days: what the screen shows beside the live value. */
    private static Map<String, Object> retentionLimits() {
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("retention_event_count_days", limit(Retention.DEFAULT_EVENT_COUNT_DAYS, Retention.MIN_EVENT_COUNT_DAYS,
                Retention.MAX_EVENT_COUNT_DAYS));
        limits.put("retention_keep_days", limit(Retention.DEFAULT_KEEP_DAYS, Retention.MIN_KEEP_DAYS, Retention.MAX_KEEP_DAYS));
        return limits;
    }

    private static Map<String, Object> limit(int def, int min, int max) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("default", def);
        m.put("min", min);
        m.put("max", max);
        return m;
    }

    private static int[] rangeOf(String key) {
        return switch (key) {
            case "retention_event_count_days" -> new int[] {Retention.MIN_EVENT_COUNT_DAYS, Retention.MAX_EVENT_COUNT_DAYS};
            case "retention_keep_days" -> new int[] {Retention.MIN_KEEP_DAYS, Retention.MAX_KEEP_DAYS};
            case "fleet_finding_min_devices" -> new int[] {Tuning.MIN_FLEET_FINDING_MIN_DEVICES, Tuning.MAX_FLEET_FINDING_MIN_DEVICES};
            case "budget_median_device_week" -> new int[] {Tuning.MIN_BUDGET_MEDIAN_DEVICE_WEEK, Tuning.MAX_BUDGET_MEDIAN_DEVICE_WEEK};
            case "budget_p95_device_week" -> new int[] {Tuning.MIN_BUDGET_P95_DEVICE_WEEK, Tuning.MAX_BUDGET_P95_DEVICE_WEEK};
            case "fleet_finding_spread_days" -> new int[] {Tuning.MIN_FLEET_FINDING_SPREAD_DAYS, Tuning.MAX_FLEET_FINDING_SPREAD_DAYS};
            case "unparsed_share_bp" -> new int[] {Tuning.MIN_UNPARSED_SHARE_BP, Tuning.MAX_UNPARSED_SHARE_BP};
            case "card_ce_threshold" -> new int[] {Tuning.MIN_CARD_CE_THRESHOLD, Tuning.MAX_CARD_CE_THRESHOLD};
            case "card_io_error_threshold" -> new int[] {Tuning.MIN_CARD_IO_ERROR_THRESHOLD, Tuning.MAX_CARD_IO_ERROR_THRESHOLD};
            case "incident_gap_minutes" -> new int[] {Tuning.MIN_INCIDENT_GAP_MINUTES, Tuning.MAX_INCIDENT_GAP_MINUTES};
            case "expected_window_minutes" -> new int[] {Tuning.MIN_EXPECTED_WINDOW_MINUTES, Tuning.MAX_EXPECTED_WINDOW_MINUTES};
            default -> new int[] {Tuning.MIN_BUDGET_FLEET_DAY, Tuning.MAX_BUDGET_FLEET_DAY};
        };
    }

    /**
     * {@code enabled} (the P1 switch) and an optional {@code shadow_days} (0 to 90: the shadow period starts now), and/or
     * {@code p2_enabled} (the P2 switch, V273), and/or {@code notify_critical} (the CRITICAL card notification switch,
     * off by default; a patch field: absent keeps the stored value). One audited write of the one settings row, by the
     * same action. P2 can be
     * switched on only while P1 is on and its shadow period has ended (design section 10: no phase starts before the
     * previous phase's exit check, which follows the shadow period); switching it off is always allowed.
     *
     * <p>The ten tuning numbers (V340: {@code fleet_finding_min_devices}, {@code budget_median_device_week},
     * {@code budget_p95_device_week}, {@code budget_fleet_day}; the migration of 2026-12-09: {@code fleet_finding_spread_days},
     * 1 to 7; V383: {@code unparsed_share_bp}, 100 to 5000 basis points of lines; V384: {@code card_ce_threshold}, 2 to 1000, and
     * {@code card_io_error_threshold}, 1 to 100; the migration of 2026-12-12: {@code incident_gap_minutes}, 1 to 240, the
     * gap within which findings of one device and one template form one incident, applied to evaluations made after the change
     * only: stored findings are not regrouped; V390: {@code expected_window_minutes}, 1 to 240, the window after a software
     * upgrade or policy install in which a layer B finding is EXPECTED_WINDOW, applied the same way) are patch fields too: whole numbers inside their range (the
     * refusal names the range, never the input), the median not above the effective p95; a value equal to the stored one is
     * not written. They change what the fleet view and the budget counters compare against, never what a finding is.</p>
     *
     * <p>The two retention ages (V356: {@code retention_event_count_days} 14 to 90, {@code retention_keep_days} 90 to 730) are
     * patch fields as well: whole numbers inside their range, and the merged result must keep the roll-up age at or below the
     * keep age (the refusal names both values). The next daily pass uses them; lowering one removes rows the next pass reaches.</p>
     */
    public Answer updateSettings(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return Answer.refused(403, "LOG_DETECTION_SETTINGS_NOT_PERMITTED", "No authenticated session.");
        }
        boolean switchKeys = body != null && (body.containsKey("enabled") || body.containsKey("p2_enabled")
                || body.containsKey("notify_critical"));
        boolean tuningKeys = body != null && TUNING_KEYS.stream().anyMatch(body::containsKey);
        boolean retentionKeys = body != null && RETENTION_KEYS.stream().anyMatch(body::containsKey);
        if (body == null || body.isEmpty() || (!switchKeys && !tuningKeys && !retentionKeys)) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID",
                    "The body must carry enabled, p2_enabled or notify_critical (true or false), a tuning number or a retention age.");
        }
        if (body.containsKey("shadow_days") && !switchKeys) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "shadow_days: send it together with enabled.");
        }
        for (String key : body.keySet()) {
            if (!key.equals("enabled") && !key.equals("shadow_days") && !key.equals("p2_enabled") && !key.equals("notify_critical")
                    && !TUNING_KEYS.contains(key) && !RETENTION_KEYS.contains(key)) {
                return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", key + ": not a log detection setting");
            }
        }
        Settings current = repository.settings();
        if (body.containsKey("enabled") && !(body.get("enabled") instanceof Boolean)) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "enabled: must be true or false");
        }
        if (body.containsKey("p2_enabled") && !(body.get("p2_enabled") instanceof Boolean)) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "p2_enabled: must be true or false");
        }
        if (body.containsKey("notify_critical") && !(body.get("notify_critical") instanceof Boolean)) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "notify_critical: must be true or false");
        }
        Tuning currentTuning = current.tuning();
        int[] wanted = {currentTuning.fleetFindingMinDevices(), currentTuning.budgetMedianDeviceWeek(),
                currentTuning.budgetP95DeviceWeek(), currentTuning.budgetFleetDay(), currentTuning.fleetFindingSpreadDays(), currentTuning.unparsedShareBp(),
                currentTuning.cardCeThreshold(), currentTuning.cardIoErrorThreshold(), currentTuning.incidentGapMinutes(),
                currentTuning.expectedWindowMinutes()};
        for (int i = 0; i < TUNING_KEYS.size(); i++) {
            String key = TUNING_KEYS.get(i);
            if (!body.containsKey(key)) continue;
            int[] range = rangeOf(key);
            Object v = body.get(key);
            if (!(v instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue()) || n.doubleValue() < range[0]
                    || n.doubleValue() > range[1]) {
                return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID",
                        key + ": must be a whole number from " + range[0] + " to " + range[1]);
            }
            wanted[i] = n.intValue();
        }
        if (wanted[1] > wanted[2]) {
            boolean medianNamed = body.containsKey("budget_median_device_week");
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", medianNamed
                    ? "budget_median_device_week: must not be above budget_p95_device_week"
                    : "budget_p95_device_week: must not be below budget_median_device_week");
        }
        Tuning wantedTuning = new Tuning(wanted[0], wanted[1], wanted[2], wanted[3], wanted[4], wanted[5], wanted[6], wanted[7], wanted[8], wanted[9]);
        Retention currentRetention = current.retention();
        int[] wantedAges = {currentRetention.eventCountDays(), currentRetention.keepDays()};
        for (int i = 0; i < RETENTION_KEYS.size(); i++) {
            String key = RETENTION_KEYS.get(i);
            if (!body.containsKey(key)) continue;
            int[] range = rangeOf(key);
            Object v = body.get(key);
            if (!(v instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue()) || n.doubleValue() < range[0]
                    || n.doubleValue() > range[1]) {
                return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID",
                        key + ": must be a whole number of days from " + range[0] + " to " + range[1]);
            }
            wantedAges[i] = n.intValue();
        }
        if (wantedAges[0] > wantedAges[1]) {
            return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "retention_event_count_days (" + wantedAges[0]
                    + "): must not be above retention_keep_days (" + wantedAges[1] + ")");
        }
        Retention wantedRetention = new Retention(wantedAges[0], wantedAges[1]);
        boolean enabled = body.containsKey("enabled") ? (Boolean) body.get("enabled") : current.enabled();
        boolean notifyCritical = body.containsKey("notify_critical") ? (Boolean) body.get("notify_critical") : current.notifyCritical();
        boolean p2Enabled = body.containsKey("p2_enabled") ? (Boolean) body.get("p2_enabled") : current.p2Enabled();
        Instant shadowUntil = current.shadowUntil();
        if (body.containsKey("shadow_days")) {
            Object v = body.get("shadow_days");
            if (!(v instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue()) || n.intValue() < 0 || n.intValue() > 90) {
                return Answer.refused(400, "LOG_DETECTION_SETTINGS_INVALID", "shadow_days: must be a whole number from 0 to 90");
            }
            shadowUntil = n.intValue() == 0 ? null : clock.instant().plus(java.time.Duration.ofDays(n.intValue()));
        }
        boolean switchingP2On = p2Enabled && !current.p2Enabled();
        if (switchingP2On && !enabled) {
            return Answer.refused(409, "LOG_DETECTION_P2_NEEDS_P1", "P2 runs only together with P1: switch P1 on first.");
        }
        if (switchingP2On && shadowUntil != null && shadowUntil.isAfter(clock.instant())) {
            return Answer.refused(409, "LOG_DETECTION_P2_BEFORE_P1_EXIT",
                    "P2 cannot start while the P1 shadow period runs (until " + shadowUntil + "); it starts after the P1 exit check.");
        }
        if (body.containsKey("notify_critical")) {
            repository.writeSettings(actorFingerprint, enabled, shadowUntil, p2Enabled, notifyCritical);
        } else if (body.containsKey("p2_enabled")) {
            repository.writeSettings(actorFingerprint, enabled, shadowUntil, p2Enabled);
        } else if (switchKeys) {
            repository.writeSettings(actorFingerprint, enabled, shadowUntil);
        }
        if (tuningKeys && !wantedTuning.equals(currentTuning)) {
            repository.writeTuning(actorFingerprint, wantedTuning);
            tuning.invalidate();
        }
        if (retentionKeys && !wantedRetention.equals(currentRetention)) {
            repository.writeRetention(actorFingerprint, wantedRetention);
        }
        return Answer.ok(settings());
    }

    // ------------------------------------------------------------ shape

    static Map<String, Object> finding(FindingRow f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("finding_id", f.findingId());
        m.put("device_id", f.deviceId());
        m.put("source_key", f.sourceKey());
        m.put("phase", f.phase());
        m.put("layer", f.layerB() == null ? "A" : "B");
        m.put("rule_id", f.ruleId());
        m.put("rule_version", f.ruleVersion());
        m.put("kind", f.kind());
        m.put("marker_id", f.markerId());
        m.put("key_token", f.keyToken());
        m.put("window_day", f.windowDay().toString());
        m.put("window_start", f.windowStart().toString());
        m.put("window_end", f.windowEnd().toString());
        m.put("time_basis", "DEVICE_LOCAL");
        m.put("severity", f.severity());
        m.put("severity_rule", f.severityRule());
        Map<String, Object> score = new LinkedHashMap<>();
        score.put("s", f.severityWeight());
        if (f.layerB() == null) {
            score.put("r", null);
            score.put("c", null);
            score.put("score", null);
            score.put("note", "layer A finding: rarity (R) and change (C) belong to layer B");
        } else {
            score.put("r", round(f.layerB().rarity(), 4));
            score.put("c", round(f.layerB().change(), 4));
            score.put("score", round(f.layerB().score(), 2));
            score.put("note", "100 x S x R x C, used to order findings only; severity comes from rules");
        }
        m.put("score", score);
        if (f.layerB() != null) {
            Map<String, Object> b = new LinkedHashMap<>();
            b.put("template_id", f.layerB().templateId());
            b.put("template_text", f.layerB().templateText());
            b.put("kinds", f.layerB().kinds());
            b.put("z", f.layerB().z() == null ? null : round(f.layerB().z(), 2));
            b.put("baseline_median", f.layerB().baselineMedian());
            b.put("baseline_mad", f.layerB().baselineMad());
            b.put("device_first_seen", f.layerB().deviceFirstSeen() == null ? null : f.layerB().deviceFirstSeen().toString());
            b.put("fleet_first_seen", f.layerB().fleetFirstSeen() == null ? null : f.layerB().fleetFirstSeen().toString());
            b.put("prevalence", f.prevalenceDevices() + " other of " + f.cohortDevices() + " cohort devices");
            m.put("layer_b", b);
        }
        m.put("provenance", f.provenance());
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("lines", f.eventCount());
        counts.put("peak_bucket_lines", f.peakBucketCount());
        counts.put("history_days", f.historyDays());
        counts.put("baseline_days", f.baselineDays());
        counts.put("presence_days", f.presenceDays());
        counts.put("cohort_devices", f.cohortDevices());
        counts.put("prevalence_devices", f.prevalenceDevices());
        counts.put("counts", "lines of the marker on the device-local day; baseline and presence count usable days of the last 28");
        m.put("counts", counts);
        m.put("chronic", f.chronic());
        m.put("fleet_background", f.fleetBackground());
        m.put("labels", f.labels());
        m.put("incident_group", f.incidentGroup());
        m.put("coverage_state", f.coverageState());
        List<Map<String, Object>> pointers = new ArrayList<>();
        for (Pointer p : f.pointers()) {
            Map<String, Object> pm = new LinkedHashMap<>();
            pm.put("chunk_id", p.chunkId());
            pm.put("offset", p.offset());
            pm.put("length", p.length());
            pointers.add(pm);
        }
        m.put("evidence_pointers", pointers);
        Map<String, Object> versions = new LinkedHashMap<>();
        versions.put("masking_rule_set", f.maskingRuleSet());
        versions.put("marker_list", f.markerListVersion());
        versions.put("config", f.configVersion());
        versions.put("catalog", f.layerB() == null ? null : f.layerB().catalogVersion());
        versions.put("normaliser", f.layerB() == null ? null : f.layerB().normaliserVersion());
        m.put("versions", versions);
        m.put("review_state", f.reviewState());
        m.put("review_at", iso(f.reviewAt()));
        m.put("first_raised_at", iso(f.firstRaisedAt()));
        m.put("updated_at", iso(f.updatedAt()));
        return m;
    }

    private static double round(double v, int scale) {
        return java.math.BigDecimal.valueOf(v).setScale(scale, java.math.RoundingMode.HALF_UP).doubleValue();
    }

    private static String iso(Instant instant) {
        return instant == null ? null : instant.toString();
    }
}
