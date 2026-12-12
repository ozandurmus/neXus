package com.securityexpert.nexus.ui2.service.changes;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.admission.ConfigurationCapabilityIds;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository.ChunkRow;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository.CrashAlertRow;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository.EvidenceRow;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository.JobRow;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository.PolicyInstallRow;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ChangeState;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationEntry;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationSummary;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRunHead;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.changes.ChangeEvent.Kind;
import com.securityexpert.nexus.ui2.service.changes.ChangeEvent.Links;
import com.securityexpert.nexus.ui2.service.changes.ChangeEvent.Tone;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobFamily;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobSwitches;

/**
 * Operations > Change feed: "who changed what, when" across the estate as one timeline, newest first, from what
 * neXus already stores and nothing else (no device command). The feed orders and shows; it never interprets
 * causality ("Yorum yapmaz; sıralar ve gösterir", mockup 2026-10-17 screen 3).
 *
 * <p><b>Sources</b> (each a bounded read, each reported in {@code coverage} with its state, so an absent source is
 * named, never shown as "no changes"):</p>
 * <ol>
 *   <li>{@code policy_rule_history} (USER): stored rule revisions with field diffs, Check Point and Palo Alto, through
 *       {@link PolicyChangesService#recent}.</li>
 *   <li>{@code pan_config} (USER): the stored Palo Alto config log, parsed from the encrypted JSON Lines chunks
 *       ({@link PanConfigEvents}).</li>
 *   <li>{@code device_policy_install} (USER): the last policy install each gateway reported (V60; no actor is stored).</li>
 *   <li>{@code policy_change_evidence} (USER): the V163 Panorama config-log and Check Point show-changes evidence,
 *       whose readers are off by default; an empty table is said so.</li>
 *   <li>{@code config_deviation} (USER): the stored section-level deviation of each primary configuration run that
 *       differs from its predecessor (V22, V176), every vendor: section names, their context (VDOM, virtual system,
 *       domain) and entry counts, never a value. It is USER because it is a configuration change nobody is named for
 *       ("UNKNOWN" actor, like {@code device_policy_install}); no kind fits "a device observation" better, and the
 *       time is when neXus read the configuration (detected between two collections), not when it was changed.</li>
 *   <li>{@code jobs} (NEXUS_JOB): neXus's own runs, in a neutral colour; a window's identical jobs are folded into one
 *       line with their outcome counts.</li>
 *   <li>{@code cp_cpwd_elg} (DEVICE_EVENT): cpwd restart/termination lines ({@link CpwdEvents}).</li>
 *   <li>{@code device_crash_alert} (DEVICE_EVENT): new crash/dump file alerts (V160).</li>
 * </ol>
 *
 * <p><b>Last successful read per device.</b> {@code coverage_by_device} answers, for every enrolled device the vendor and
 * device filters select, how old its newest primary configuration read is and whether a configuration job failed
 * after it ("never read" and "last read failed" are named, never "no changes"); a read older than
 * the stale window (a security_admin setting, default 48 h, see {@link StaleWindow}) is flagged because changes since then may be missing. Closed words, ages and counts only.</p>
 *
 * <p><b>Next automatic reads.</b> {@code automatic_reads} says when the product next reads on a schedule and whether that
 * schedule is switched on, from the scheduled-job switches (read only; nothing is submitted or changed): the configuration
 * refresh (daily, every vendor; Cisco ASA and FortiGate policy is derived on read from that stored configuration) and the
 * discovery refresh, after which the Check Point and Palo Alto policy collection is queued (its mode for the next window is
 * {@link PolicyCollectionRepository#automaticMode}, the rule the worker applies). Nothing else schedules a policy read.
 * Each item carries a closed state (ON, OFF, LOCKED, UNKNOWN; a switch that cannot be read is UNKNOWN, never ON), the
 * window of the family and {@code will_run}; a manual or event-triggered read is not predicted, and a device read waits
 * for the job queue after its window opens. The block is {@code null} when no schedule service is wired. It holds closed
 * words, family keys, booleans and instants only.</p>
 *
 * <p><b>Paging.</b> Each source answers {@code [from, upper)} newest first within its own bound; the merge sorts by
 * (time, key) descending. The cursor is the boundary instant plus the keys already shown at exactly that instant;
 * the next page queries {@code upper = boundary + 1 s} and drops those keys, so an event is shown once and none is
 * skipped. When a source hit its bound, the page is cut at the oldest instant every bounded source still covers (the
 * horizon) and the cursor is placed there.</p>
 *
 * <p><b>Masking.</b> The aiview persona gets device pseudonyms, keyed {@code USR-} principal tokens and the
 * system-log masking rules on free text, applied here; the response carries {@code masked} so the body advice does
 * not mask twice.</p>
 */
public final class ChangeFeedService {
    public static final int DEFAULT_LIMIT = 50;
    public static final int MAX_LIMIT = 200;
    /** A chunk collected at the end of a job window holds lines from the window before it. */
    static final Duration CHUNK_SLACK = Duration.ofHours(6);
    /** Chunks read per source per request; more is PARTIAL with a note. */
    static final int CHUNK_CAP = 400;
    static final int JOB_CAP = 5000;
    static final int ROW_CAP = 2000;
    /** Devices listed in {@code coverage_by_device}; the rest is "+N more". */
    static final int DEVICE_ROW_CAP = 30;
    /** Section lines per configuration event; the rest is one "+N more sections" line. */
    static final int SECTION_LINE_CAP = 40;
    /** Identical jobs submitted in one hour fold into one line from this count on. */
    static final int FOLD_FROM = 3;
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Set<String> VENDORS = Set.of("check_point", "palo_alto", "cisco_asa", "fortinet");
    private static final DateTimeFormatter STORED_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
    static final String ACTOR_FILTER_NOTE = "Filtered to changes whose actor is %s; this is a view of the stored changes, "
            + "not a count of all changes.";
    private static final Set<String> ACTORS = Set.of("unknown", "known");
    static final String ORDERING_NOTE = "Device-clock times (DEVICE_LOCAL) are shown as the device wrote them and ordered "
            + "as Europe/Istanbul; no device prints a zone.";

    /** The request as the route and the CLI pass it: ISO instants or empty, kinds as a comma list or empty for all. */
    public record Request(String from, String to, String kinds, String vendor, String device, String cursor, int limit,
            String actor) {
        /** Without an actor filter (every caller before the filter existed). */
        public Request(String from, String to, String kinds, String vendor, String device, String cursor, int limit) {
            this(from, to, kinds, vendor, device, cursor, limit, "");
        }
    }

    /** Which sources the caller's role may read; the route decides (system logs need {@code system_log_read}). */
    public record Permissions(boolean systemLogs) {
    }

    /** Why a request was refused: the HTTP status, a stable code and a sentence. */
    public record Refusal(int status, String code, String message) {
    }

    public static final class RefusedException extends RuntimeException {
        public final Refusal refusal;

        RefusedException(int status, String code, String message) {
            super(code);
            this.refusal = new Refusal(status, code, message);
        }
    }

    record Cursor(Instant boundary, Set<String> keys) {
    }

    /** One source's answer: its events, whether its bound was hit (and the oldest instant it still covers), its note. */
    record SourceResult(String source, Kind kind, List<ChangeEvent> events, boolean boundHit, Instant oldest, String state, String note) {
        static SourceResult of(String source, Kind kind, List<ChangeEvent> events, boolean boundHit, String note) {
            Instant oldest = events.stream().map(ChangeEvent::time).min(Comparator.naturalOrder()).orElse(null);
            return new SourceResult(source, kind, events, boundHit, oldest, boundHit ? "PARTIAL" : "OK", note);
        }

        static SourceResult absent(String source, Kind kind, String state, String note) {
            return new SourceResult(source, kind, List.of(), false, null, state, note);
        }
    }

    private final ChangeFeedRepository repository;
    private final DeviceConfigurationRepository configuration;
    private final PolicyChangesService policy;
    private final ChunkTextReader chunks;
    private final Supplier<DefaultProjection> plain;
    private final Supplier<DefaultProjection> masked;
    private ScheduledJobSwitches schedule;
    /** A newest configuration read older than this may hide changes (the daily configuration refresh runs at 00:00). */
    private final Supplier<StaleWindow> staleWindow;
    /** The default range, the longest range and the failed-read look-back in force (security_admin settings; defaults 24 h, 31 d, 7 d). */
    private final Supplier<FeedWindows> feedWindows;

    /**
     * @param plain  builds the plain projection for one request
     * @param masked builds the aiview projection for one request (names snapshot and masking session)
     * @param configuration the stored configuration runs and their deviation summaries (read only)
     */
    public ChangeFeedService(ChangeFeedRepository repository, PolicyChangesService policy, ChunkTextReader chunks,
            Supplier<DefaultProjection> plain, Supplier<DefaultProjection> masked, DeviceConfigurationRepository configuration) {
        this(repository, policy, chunks, plain, masked, configuration, () -> StaleWindow.DEFAULT);
    }

    /**
     * @param staleWindow the stale-read window in force, read once per answer (the stored setting in production, the
     *                    48-hour default in the constructor above)
     */
    public ChangeFeedService(ChangeFeedRepository repository, PolicyChangesService policy, ChunkTextReader chunks,
            Supplier<DefaultProjection> plain, Supplier<DefaultProjection> masked, DeviceConfigurationRepository configuration,
            Supplier<StaleWindow> staleWindow) {
        this(repository, policy, chunks, plain, masked, configuration, staleWindow, () -> FeedWindows.DEFAULT);
    }

    /**
     * @param feedWindows the default range, longest range and failed-read look-back in force, read once per answer (the
     *                    stored setting in production, 24 hours / 31 days / 7 days in the constructors above)
     */
    public ChangeFeedService(ChangeFeedRepository repository, PolicyChangesService policy, ChunkTextReader chunks,
            Supplier<DefaultProjection> plain, Supplier<DefaultProjection> masked, DeviceConfigurationRepository configuration,
            Supplier<StaleWindow> staleWindow, Supplier<FeedWindows> feedWindows) {
        this.feedWindows = Objects.requireNonNull(feedWindows, "feedWindows");
        this.staleWindow = Objects.requireNonNull(staleWindow, "staleWindow");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.configuration = Objects.requireNonNull(configuration, "configuration");
        this.policy = Objects.requireNonNull(policy, "policy");
        this.chunks = Objects.requireNonNull(chunks, "chunks");
        this.plain = Objects.requireNonNull(plain, "plain");
        this.masked = Objects.requireNonNull(masked, "masked");
    }

    /** Adds the read-only scheduled-job switches that {@code automatic_reads} is built from; without them it is {@code null}. */
    public ChangeFeedService withSchedule(ScheduledJobSwitches switches) {
        this.schedule = switches;
        return this;
    }

    // ---------------------------------------------------------------- request

    record Window(Instant from, Instant to, Instant upper, Set<Kind> kinds, Optional<String> vendor, Optional<String> device,
            Cursor cursor, int limit, Optional<String> actor) {
    }

    Window window(Request request, Instant now) {
        return window(request, now, currentFeedWindows());
    }

    /** EXPLICIT TIME: {@code now} and the three durations are parameters; nothing here reads a clock or a setting. */
    Window window(Request request, Instant now, FeedWindows windows) {
        int limit = request.limit() <= 0 ? DEFAULT_LIMIT : request.limit();
        if (limit > MAX_LIMIT) throw new RefusedException(400, "LIMIT_INVALID", "limit must be 1.." + MAX_LIMIT + ".");
        Instant to = parseInstant(request.to(), "to").orElse(now);
        Instant from = parseInstant(request.from(), "from").orElse(to.minus(windows.defaultRange()));
        if (!from.isBefore(to)) throw new RefusedException(400, "RANGE_INVALID", "from must be before to.");
        if (Duration.between(from, to).compareTo(windows.maxRange()) > 0) {
            throw new RefusedException(400, "RANGE_TOO_LONG", "The range may span at most " + days(windows.maxRange()) + ".");
        }
        Optional<String> actor = Optional.ofNullable(request.actor()).map(String::strip).filter(s -> !s.isEmpty());
        if (actor.isPresent() && !ACTORS.contains(actor.get())) {
            throw new RefusedException(400, "ACTOR_INVALID", "actor is unknown or known.");
        }
        Set<Kind> kinds = EnumSet.allOf(Kind.class);
        if (request.kinds() != null && !request.kinds().isBlank()) {
            kinds = EnumSet.noneOf(Kind.class);
            for (String word : request.kinds().split(",")) {
                String w = word.strip().toUpperCase(Locale.ROOT);
                if (w.isEmpty()) continue;
                try {
                    kinds.add(Kind.valueOf(w));
                } catch (IllegalArgumentException e) {
                    throw new RefusedException(400, "KIND_INVALID", "kinds is a comma list of USER, NEXUS_JOB, DEVICE_EVENT.");
                }
            }
            if (kinds.isEmpty()) kinds = EnumSet.allOf(Kind.class);
        }
        if (actor.isPresent()) {
            // An actor is a property of a person's or a device's change: jobs and device events have none to judge.
            if (!kinds.contains(Kind.USER)) {
                throw new RefusedException(400, "ACTOR_NEEDS_USER_KIND", "The actor filter judges USER changes; kinds must include USER.");
            }
            kinds = EnumSet.of(Kind.USER);
        }
        Optional<String> vendor = Optional.ofNullable(request.vendor()).map(String::strip).filter(s -> !s.isEmpty());
        if (vendor.isPresent() && !VENDORS.contains(vendor.get())) {
            throw new RefusedException(400, "VENDOR_INVALID", "vendor is check_point, palo_alto, cisco_asa or fortinet.");
        }
        Optional<String> device = Optional.ofNullable(request.device()).map(String::strip).filter(s -> !s.isEmpty());
        if (device.isPresent() && !DEVICE_ID.matcher(device.get()).matches()) {
            throw new RefusedException(400, "DEVICE_ID_INVALID", "The device id is not a valid opaque identifier.");
        }
        Cursor cursor = parseCursor(request.cursor());
        Instant upper = to;
        if (cursor != null) {
            if (cursor.boundary().isBefore(from) || !cursor.boundary().isBefore(to)) {
                throw new RefusedException(400, "CURSOR_INVALID", "The cursor does not belong to this range.");
            }
            upper = cursor.boundary().plusSeconds(1);
            if (upper.isAfter(to)) upper = to;
        }
        return new Window(from, to, upper, kinds, vendor, device, cursor, limit, actor);
    }

    private static Optional<Instant> parseInstant(String text, String name) {
        if (text == null || text.isBlank()) return Optional.empty();
        try {
            return Optional.of(Instant.parse(text.strip()));
        } catch (DateTimeParseException e) {
            throw new RefusedException(400, "TIME_INVALID", name + " must be an ISO-8601 instant.");
        }
    }

    static Cursor parseCursor(String cursor) {
        if (cursor == null || cursor.isBlank()) return null;
        if (cursor.length() > 8192) throw new RefusedException(400, "CURSOR_INVALID", "The cursor is too long.");
        try {
            String[] parts = new String(Base64.getUrlDecoder().decode(cursor.strip()), StandardCharsets.UTF_8).split("\\|", -1);
            if (parts.length != 2) throw new IllegalArgumentException();
            Instant boundary = Instant.parse(parts[0]);
            Set<String> keys = new LinkedHashSet<>();
            for (String key : parts[1].split(",")) {
                if (!key.isEmpty()) keys.add(key);
            }
            return new Cursor(boundary, keys);
        } catch (RuntimeException e) {
            throw new RefusedException(400, "CURSOR_INVALID", "The cursor is not one this route returned.");
        }
    }

    static String encodeCursor(Cursor cursor) {
        String text = cursor.boundary() + "|" + String.join(",", cursor.keys());
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------- the feed

    public ChangeFeedResponse feed(Request request, boolean maskedView, Permissions permissions) {
        return feed(request, maskedView, permissions, Instant.now());
    }

    public ChangeFeedResponse feed(Request request, boolean maskedView, Permissions permissions, Instant now) {
        FeedWindows windows = currentFeedWindows(); // one read per answer: the range, the look-back and the sentences agree
        Window w = window(request, now, windows);
        DefaultProjection projection = maskedView ? masked.get() : plain.get();
        List<SourceResult> results = new ArrayList<>();
        // One read of the configuration run heads serves the deviation source and the per-device block.
        Instant lookbackStart = now.minus(windows.failureLookback());
        Instant headsSince = w.from().isBefore(lookbackStart) ? w.from() : lookbackStart;
        Once<List<ConfigurationRunHead>> heads = new Once<>(() -> configuration.findPrimaryRunHeadsSince(headsSince));
        if (w.kinds().contains(Kind.USER)) {
            results.add(guard("policy_rule_history", Kind.USER, () -> policyHistory(w, projection)));
            results.add(guard("pan_config", Kind.USER, () -> panConfig(w, projection, permissions)));
            results.add(guard("device_policy_install", Kind.USER, () -> policyInstalls(w, projection)));
            results.add(guard("policy_change_evidence", Kind.USER, () -> evidence(w, projection)));
            results.add(guard("config_deviation", Kind.USER, () -> configDeviation(w, projection, heads)));
        }
        if (w.kinds().contains(Kind.NEXUS_JOB)) {
            results.add(guard("jobs", Kind.NEXUS_JOB, () -> jobs(w, projection)));
        }
        if (w.kinds().contains(Kind.DEVICE_EVENT)) {
            results.add(guard("cp_cpwd_elg", Kind.DEVICE_EVENT, () -> cpwd(w, projection, permissions)));
            results.add(guard("device_crash_alert", Kind.DEVICE_EVENT, () -> crashAlerts(w, projection)));
        }
        Map<String, Object> byDevice = w.kinds().contains(Kind.USER) ? coverageByDevice(w, projection, heads, now, windows) : null;
        return assemble(w, projection, results, byDevice, automaticReads(now));
    }

    static final String AUTOMATIC_NOTE = "A manual read and an event-triggered read are not predicted here; a read starts at the "
            + "earliest at its window and may wait for the job queue.";
    static final String FEEDS_CONFIGURATION = "configuration, all vendors; Cisco ASA and FortiGate policy follows it";
    static final String FEEDS_POLICY = "policy, Check Point and Palo Alto: runs after each scheduled discovery";

    /** The {@code automatic_reads} block at {@code now}, or null when no schedule service is wired. */
    Map<String, Object> automaticReads(Instant now) {
        ScheduledJobSwitches switches = schedule;
        if (switches == null) return null;
        List<ScheduledJobSwitches.AutomaticRead> reads;
        try {
            reads = switches.automaticReads(List.of(ScheduledJobFamily.CONFIGURATION_REFRESH, ScheduledJobFamily.DISCOVERY_REFRESH), now);
        } catch (RuntimeException e) {
            reads = List.of();
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (ScheduledJobFamily f : List.of(ScheduledJobFamily.CONFIGURATION_REFRESH, ScheduledJobFamily.DISCOVERY_REFRESH)) {
            ScheduledJobSwitches.AutomaticRead read = reads.stream().filter(r -> r.family() == f).findFirst().orElse(null);
            boolean unknown = read == null || "UNKNOWN".equals(read.state());
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("family", f.key());
            item.put("label", f.label());
            item.put("feeds", f == ScheduledJobFamily.CONFIGURATION_REFRESH ? FEEDS_CONFIGURATION : FEEDS_POLICY);
            item.put("state", unknown ? "UNKNOWN" : read.state());
            item.put("will_run", unknown ? null : read.willRun());
            item.put("next_window_at", unknown ? null : read.nextWindow().toOffsetDateTime().toString());
            if (f == ScheduledJobFamily.DISCOVERY_REFRESH) {
                Map<String, Object> modes = null;
                if (!unknown) {
                    Instant windowStart = read.nextWindow().toInstant();
                    modes = new LinkedHashMap<>();
                    for (String vendor : List.of("check_point", "palo_alto")) {
                        modes.put(vendor, PolicyCollectionRepository.automaticMode(true, vendor, windowStart, switches.windows()).name());
                    }
                }
                item.put("next_window_reads", modes);
            }
            items.add(item);
        }
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("as_of", now.toString());
        block.put("items", items);
        block.put("note", AUTOMATIC_NOTE);
        return block;
    }

    private static SourceResult guard(String source, Kind kind, Supplier<SourceResult> read) {
        try {
            return read.get();
        } catch (RuntimeException e) {
            // A failing source is UNKNOWN for this page, never "no changes" and never a failed page.
            return SourceResult.absent(source, kind, "UNAVAILABLE", "query failed: " + e.getClass().getSimpleName());
        }
    }

    ChangeFeedResponse assemble(Window w, DefaultProjection projection, List<SourceResult> results, Map<String, Object> coverageByDevice,
            Map<String, Object> automaticReads) {
        List<ChangeEvent> all = new ArrayList<>();
        Instant horizon = null;
        for (SourceResult r : results) {
            for (ChangeEvent e : r.events()) {
                if (!inWindow(e, w)) continue;
                if (w.vendor().isPresent() && !w.vendor().get().equals(e.vendor())) continue;
                // policy_rule_history was already filtered by device at the source, which matches any of its targets; a
                // multi-target event carries no single deviceId, so it must not be re-filtered on that field here.
                if (w.device().isPresent() && !"policy_rule_history".equals(e.source())
                        && !w.device().get().equals(e.deviceId())) continue;
                if (w.actor().isPresent() && (e.kind() != Kind.USER || e.actorUnknown() != "unknown".equals(w.actor().get()))) continue;
                all.add(e);
            }
            if (r.boundHit() && r.oldest() != null && (horizon == null || r.oldest().isAfter(horizon))) horizon = r.oldest();
        }
        all.sort(Comparator.comparing(ChangeEvent::time).thenComparing(ChangeEvent::key).reversed());
        List<ChangeEvent> page = new ArrayList<>();
        boolean remaining = false;
        for (ChangeEvent e : all) {
            // Below the horizon a bounded source may hold events this read did not fetch: the page stops there.
            if (horizon != null && e.time().isBefore(horizon)) {
                remaining = true;
                break;
            }
            if (page.size() >= w.limit()) {
                remaining = true;
                break;
            }
            page.add(e);
        }
        boolean more = remaining || (horizon != null && horizon.isAfter(w.from()));
        String nextCursor = "";
        if (more) {
            Instant boundary = page.isEmpty() ? (horizon != null ? horizon : w.from()) : page.get(page.size() - 1).time();
            Set<String> keys = new LinkedHashSet<>();
            if (w.cursor() != null && w.cursor().boundary().equals(boundary)) keys.addAll(w.cursor().keys());
            for (ChangeEvent e : page) {
                if (e.time().equals(boundary)) keys.add(e.key());
            }
            Cursor next = new Cursor(boundary, keys);
            // No progress is possible when the page is empty and the cursor would repeat itself: stop rather than loop.
            boolean stuck = page.isEmpty() && w.cursor() != null && w.cursor().boundary().equals(boundary)
                    && w.cursor().keys().equals(keys);
            if (!stuck) nextCursor = encodeCursor(next);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("events", page.stream().map(ChangeEvent::toJson).toList());
        body.put("next_cursor", nextCursor);
        body.put("range_start", w.from().toString());
        body.put("range_end", w.to().toString());
        body.put("kinds", w.kinds().stream().map(Enum::name).toList());
        body.put("vendor", w.vendor().orElse(null));
        body.put("device_id", w.device().orElse(null));
        body.put("actor", w.actor().orElse(null));
        body.put("masked", projection.masked());
        body.put("ordering_note", ORDERING_NOTE);
        if (w.actor().isPresent()) body.put("actor_filter", ACTOR_FILTER_NOTE.formatted(w.actor().get()));
        List<Map<String, Object>> coverage = new ArrayList<>();
        for (SourceResult r : results) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("source", r.source());
            c.put("kind", r.kind().name());
            c.put("state", r.state());
            c.put("note", r.note());
            c.put("events", r.events().size());
            coverage.add(c);
        }
        body.put("coverage", coverage);
        body.put("coverage_by_device", coverageByDevice);
        body.put("automatic_reads", automaticReads);
        return new ChangeFeedResponse(projection.masked(), body);
    }

    private static boolean inWindow(ChangeEvent e, Window w) {
        if (e.time().isBefore(w.from()) || !e.time().isBefore(w.to())) return false;
        if (w.cursor() == null) return true;
        Instant b = w.cursor().boundary();
        if (e.time().isAfter(b)) return false;
        return !(e.time().equals(b) && w.cursor().keys().contains(e.key()));
    }

    // ---------------------------------------------------------------- sources

    SourceResult policyHistory(Window w, DefaultProjection p) {
        List<Map<String, Object>> rows = policy.recent(w.from(), w.upper(), w.device().orElse(""), p.masked());
        List<ChangeEvent> events = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            Instant time;
            try {
                time = Instant.parse(String.valueOf(row.get("changedOn")));
            } catch (DateTimeParseException e) {
                continue;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> targets = row.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
            // An event is attributed to one gateway only when exactly one target carries it; several targets are not one gateway.
            String deviceId = targets.size() == 1 ? String.valueOf(targets.get(0).get("deviceId")) : null;
            String deviceName = targets.isEmpty() ? "Unassigned"
                    : String.join(", ", targets.stream().map(t -> String.valueOf(t.get("name"))).toList());
            String changeType = String.valueOf(row.get("changeType"));
            String name = String.valueOf(row.getOrDefault("name", "UNKNOWN"));
            Object number = row.get("number");
            String what = changeType + " rule " + (number == null ? "?" : number) + " · " + name + " · policy " + row.get("policyName");
            List<ChangeEvent.DiffLine> diff = new ArrayList<>();
            if (row.get("changes") instanceof List<?> changes) {
                for (Object c : changes) {
                    if (!(c instanceof Map<?, ?> m)) continue;
                    String field = String.valueOf(m.get("field"));
                    if (m.get("before") != null) diff.add(new ChangeEvent.DiffLine("-", field + ": " + json(m.get("before"))));
                    if (m.get("after") != null) diff.add(new ChangeEvent.DiffLine("+", field + ": " + json(m.get("after"))));
                }
            }
            boolean observed = Boolean.TRUE.equals(row.get("observedAtCollection"));
            String vendor = targetsVendor(targets, deviceId, p);
            String installedOn = targets.size() > 1 ? "installed on " + targets.size() + " gateways" : null;
            String detail = observed ? "time observed at collection, not the change time" : null;
            if (installedOn != null) detail = detail == null ? installedOn : detail + " · " + installedOn;
            String collectedAt = row.get("observedAt") == null ? null : String.valueOf(row.get("observedAt"));
            String policyId = String.valueOf(row.get("policyId"));
            ChangeEvent.Batch batch = new ChangeEvent.Batch("batch:" + policyId + ":" + (collectedAt == null ? time : collectedAt),
                    "COLLECTION", policyId, collectedAt);
            ChangeEvent.Attribution attribution = new ChangeEvent.Attribution(
                    row.get("attributionState") == null ? null : String.valueOf(row.get("attributionState")),
                    row.get("actorReason") == null ? null : String.valueOf(row.get("actorReason")),
                    row.get("changedAt") == null ? null : String.valueOf(row.get("changedAt")),
                    row.get("changedAtBasis") == null ? null : String.valueOf(row.get("changedAtBasis")),
                    collectedAt, batch, targets.stream().map(t -> String.valueOf(t.get("name"))).toList());
            events.add(new ChangeEvent("policy:" + row.get("revision"), Kind.USER, "policy_rule_history", time, "UTC", null, vendor,
                    deviceId, deviceName, String.valueOf(row.getOrDefault("changedBy", PolicyChangesService.UNKNOWN_ACTOR)), what,
                    detail,
                    "removed".equals(changeType) ? Tone.WARN : Tone.NEUTRAL, diff,
                    new Links(deviceId == null ? null : PanConfigEvents.deviceLink(deviceId), String.valueOf(row.get("policyId")),
                            String.valueOf(row.get("ruleId")), null, null), attribution));
        }
        return SourceResult.of("policy_rule_history", Kind.USER, events, rows.size() >= PolicyChangesService.RECENT_BATCH,
                "stored rule revisions with field diffs; the actor is the vendor's last-modifier where stored, else UNKNOWN");
    }

    /** The vendor of the one target, or the vendor every target shares; null when there is none or they differ or one is unknown. */
    private static String targetsVendor(List<Map<String, Object>> targets, String deviceId, DefaultProjection p) {
        if (deviceId != null) return p.vendor(deviceId);
        String common = null;
        for (Map<String, Object> t : targets) {
            Object id = t.get("deviceId");
            String v = id == null ? null : p.vendor(String.valueOf(id));
            if (v == null || (common != null && !common.equals(v))) return null;
            common = v;
        }
        return common;
    }

    SourceResult panConfig(Window w, DefaultProjection p, Permissions permissions) {
        return chunkSource("pan_config", Kind.USER, w, p, permissions, "palo_alto",
                (chunk, lines) -> PanConfigEvents.parse(lines, chunk.deviceId(), chunk.chunkId(), p).events());
    }

    SourceResult cpwd(Window w, DefaultProjection p, Permissions permissions) {
        return chunkSource("cp_cpwd_elg", Kind.DEVICE_EVENT, w, p, permissions, "check_point",
                (chunk, lines) -> CpwdEvents.parse(lines, chunk.deviceId(), chunk.chunkId(), chunk.collectedAt(), p).events());
    }

    private interface ChunkParser {
        List<ChangeEvent> parse(ChunkRow chunk, List<String> lines);
    }

    private SourceResult chunkSource(String source, Kind kind, Window w, DefaultProjection p, Permissions permissions, String vendor,
            ChunkParser parser) {
        if (!permissions.systemLogs()) {
            return SourceResult.absent(source, kind, "NOT_PERMITTED", "needs system_log_read");
        }
        if (w.vendor().isPresent() && !w.vendor().get().equals(vendor)) {
            return SourceResult.absent(source, kind, "OK", "not read: vendor filter");
        }
        if (!chunks.available()) {
            return SourceResult.absent(source, kind, "UNAVAILABLE", "SYSTEM_LOG_STORE_UNAVAILABLE: no artefact store mounted");
        }
        if (!p.textAvailable()) {
            return SourceResult.absent(source, kind, "UNAVAILABLE", "SYSTEM_LOG_MASKING_UNAVAILABLE: " + p.textUnavailableReason());
        }
        List<ChunkRow> rows = repository.chunks(source, w.from(), w.upper().plus(CHUNK_SLACK), w.device(), CHUNK_CAP + 1);
        boolean capped = rows.size() > CHUNK_CAP;
        if (capped) rows = rows.subList(0, CHUNK_CAP);
        List<ChangeEvent> events = new ArrayList<>();
        int skipped = 0;
        for (ChunkRow chunk : rows) {
            try {
                events.addAll(parser.parse(chunk, chunks.lines(chunk)));
            } catch (java.io.IOException | IllegalStateException e) {
                skipped++;
            }
        }
        String note = rows.size() + " chunk" + (rows.size() == 1 ? "" : "s") + " read"
                + (skipped > 0 ? ", " + skipped + " unreadable" : "")
                + (capped ? ", more than " + CHUNK_CAP + " in range: narrow the range" : "")
                + "; lines are the device's own text, redacted on write";
        SourceResult result = SourceResult.of(source, kind, events, capped, note);
        if (skipped > 0 && !capped) return new SourceResult(source, kind, result.events(), false, result.oldest(), "PARTIAL", note);
        return result;
    }

    SourceResult policyInstalls(Window w, DefaultProjection p) {
        List<PolicyInstallRow> rows = repository.policyInstalls(w.from(), w.upper(), w.device(), ROW_CAP + 1);
        boolean capped = rows.size() > ROW_CAP;
        List<ChangeEvent> events = new ArrayList<>();
        for (PolicyInstallRow row : capped ? rows.subList(0, ROW_CAP) : rows) {
            String policyName = row.policyName() == null || row.policyName().isBlank() ? "UNKNOWN" : p.policyName(row.policyName());
            events.add(new ChangeEvent("install:" + row.deviceId() + ":" + row.installedAt().getEpochSecond(), Kind.USER,
                    "device_policy_install", row.installedAt(), "UTC", null, p.vendor(row.deviceId()), row.deviceId(),
                    p.device(row.deviceId()), "UNKNOWN", "policy installed · " + policyName + " (as the device reports)",
                    "read by " + row.sourceRead() + " · observed " + row.observedAt(), Tone.NEUTRAL, List.of(),
                    new Links(PanConfigEvents.deviceLink(row.deviceId()), null, null, null, null)));
        }
        return SourceResult.of("device_policy_install", Kind.USER, events, capped,
                "the last install each gateway reports (nightly read); no actor is stored; earlier installs are overwritten");
    }

    SourceResult evidence(Window w, DefaultProjection p) {
        List<EvidenceRow> rows = repository.evidence(w.from(), w.upper(), ROW_CAP + 1);
        boolean capped = rows.size() > ROW_CAP;
        List<ChangeEvent> events = new ArrayList<>();
        for (EvidenceRow row : capped ? rows.subList(0, ROW_CAP) : rows) {
            Instant time;
            String basis;
            String deviceTime = null;
            if (row.changeTime() == null || row.timeBasis() == null) {
                time = row.observedAt();
                basis = "UTC";
            } else {
                LocalDateTime local;
                try {
                    local = LocalDateTime.parse(row.changeTime(), STORED_TIME);
                } catch (DateTimeParseException e) {
                    continue;
                }
                if ("UTC".equals(row.timeBasis())) {
                    time = local.toInstant(ZoneOffset.UTC);
                    basis = "UTC";
                } else {
                    time = local.atZone(PanConfigEvents.ORDERING_ZONE).toInstant();
                    basis = "DEVICE_LOCAL";
                    deviceTime = row.changeTime();
                }
            }
            String actor = evidenceActor(row, p);
            boolean cp = "CP_SHOW_CHANGES".equals(row.evidenceKind());
            String what = cp
                    ? "published session · " + count(row.addedCount()) + " added · " + count(row.modifiedCount()) + " modified · "
                            + count(row.deletedCount()) + " deleted" + (row.objectChangesTruncated() ? " (list cut)" : "")
                    : (row.commandClass() == null ? "config command UNKNOWN" : row.commandClass()) + " (Panorama config log)"
                            + (row.resultClass() == null ? "" : " · result " + row.resultClass());
            events.add(new ChangeEvent("evidence:" + row.evidenceId(), Kind.USER, "policy_change_evidence", time, basis, deviceTime,
                    row.vendor(), row.sourceId(), p.device(row.sourceId()), actor, what,
                    row.containerRef() == null ? null : "container " + row.containerRef(), Tone.NEUTRAL, List.of(),
                    new Links(row.sourceId() == null || row.sourceId().isBlank() ? null : PanConfigEvents.deviceLink(row.sourceId()),
                            null, null, row.jobId(), null)));
        }
        long cpStored = repository.evidenceCount("CP_SHOW_CHANGES");
        long panStored = repository.evidenceCount("PAN_CONFIG_LOG");
        String note = (cpStored == 0 ? "Check Point show-changes: no evidence stored (the V163 reader is off by default)"
                : "Check Point show-changes: " + cpStored + " rows stored")
                + "; " + (panStored == 0 ? "Panorama config log: no evidence stored (the V163 reader is off by default)"
                : "Panorama config log: " + panStored + " rows stored")
                + "; a Panorama configuration-change entry names its administrator (PO D2 2026-11-12), every other entry keeps a keyed reference, never a name";
        SourceResult result = SourceResult.of("policy_change_evidence", Kind.USER, events, capped, note);
        if (cpStored == 0 && panStored == 0) return new SourceResult(result.source(), result.kind(), result.events(), false, null, "OFF", note);
        return result;
    }

    /**
     * The actor of one evidence row: the stored administrator name, through the projection (the aiview persona gets the
     * keyed {@code USR-} token), for a {@code PAN_CONFIG_LOG} row that stored one; the keyed reference otherwise. Fails
     * closed to the keyed reference when the projection cannot answer, never to the raw name.
     */
    static String evidenceActor(EvidenceRow row, Projection p) {
        String name = row.adminName();
        if (!"PAN_CONFIG_LOG".equals(row.evidenceKind()) || name == null || name.isBlank()) return adminWords(row.adminRef());
        try {
            String shown = p.principal(name.strip());
            if (shown == null || shown.isBlank() || (p.masked() && shown.equals(name.strip()))) return adminWords(row.adminRef());
            return shown;
        } catch (RuntimeException e) {
            return adminWords(row.adminRef());
        }
    }

    static String adminWords(String adminRef) {
        if (adminRef == null || adminRef.isBlank() || "UNKNOWN".equals(adminRef)) return "UNKNOWN";
        if (adminRef.startsWith("masked:")) return "admin (masked)";
        return "admin ref " + (adminRef.length() > 8 ? adminRef.substring(0, 8) : adminRef);
    }

    private static String count(Integer n) {
        return n == null ? "UNKNOWN" : String.valueOf(n);
    }

    SourceResult jobs(Window w, DefaultProjection p) {
        List<JobRow> rows = repository.jobs(w.from(), w.upper(), w.device(), JOB_CAP + 1);
        boolean capped = rows.size() > JOB_CAP;
        if (capped) rows = rows.subList(0, JOB_CAP);
        // Fold: identical job types submitted in the same hour, three or more, become one line with their outcome counts.
        Map<String, List<JobRow>> groups = new LinkedHashMap<>();
        for (JobRow row : rows) {
            if (w.vendor().isPresent() && !w.vendor().get().equals(p.vendor(row.targetDeviceId()))) continue;
            String bucket = row.jobType() + "|" + row.submittedAt().getEpochSecond() / 3600;
            groups.computeIfAbsent(bucket, k -> new ArrayList<>()).add(row);
        }
        List<ChangeEvent> events = new ArrayList<>();
        for (List<JobRow> group : groups.values()) {
            if (group.size() >= FOLD_FROM && w.device().isEmpty()) {
                events.add(folded(group, p));
            } else {
                for (JobRow row : group) events.add(single(row, p));
            }
        }
        return SourceResult.of("jobs", Kind.NEXUS_JOB, events, capped,
                "Overwatch's own runs (collections, backups, readiness, failover); " + FOLD_FROM + " or more identical jobs in one hour fold into one line");
    }

    private static ChangeEvent folded(List<JobRow> group, DefaultProjection p) {
        Map<String, Integer> states = new TreeMap<>();
        Set<String> devices = new LinkedHashSet<>();
        Instant first = null;
        for (JobRow row : group) {
            states.merge(row.state() == null ? "UNKNOWN" : row.state(), 1, Integer::sum);
            if (row.targetDeviceId() != null) devices.add(row.targetDeviceId());
            if (first == null || row.submittedAt().isBefore(first)) first = row.submittedAt();
        }
        int failed = states.getOrDefault("FAILED", 0);
        int unknown = states.getOrDefault("OUTCOME_UNKNOWN", 0);
        int running = states.getOrDefault("REQUESTED", 0) + states.getOrDefault("CLAIMED", 0) + states.getOrDefault("EXECUTING", 0);
        StringBuilder what = new StringBuilder(group.size() + " jobs · " + devices.size() + " device" + (devices.size() == 1 ? "" : "s"));
        for (Map.Entry<String, Integer> e : states.entrySet()) {
            what.append(" · ").append(e.getValue()).append(' ').append(e.getKey().toLowerCase(Locale.ROOT).replace('_', ' '));
        }
        Tone tone = failed > 0 ? Tone.WARN : unknown > 0 ? Tone.UNKNOWN : running > 0 ? Tone.NEUTRAL : Tone.OK;
        String type = group.get(0).jobType();
        return new ChangeEvent("jobs:" + type + ":" + first.getEpochSecond(), Kind.NEXUS_JOB, "jobs", first, "UTC", null,
                vendorOf(group, p), null, null, "Overwatch", what.toString(), "job type " + type, tone, List.of(),
                new Links(null, null, null, null, type));
    }

    private static String vendorOf(List<JobRow> group, DefaultProjection p) {
        String vendor = null;
        for (JobRow row : group) {
            String v = p.vendor(row.targetDeviceId());
            if (v == null) continue;
            if (vendor == null) vendor = v;
            else if (!vendor.equals(v)) return null;
        }
        return vendor;
    }

    private static ChangeEvent single(JobRow row, DefaultProjection p) {
        String state = row.state() == null ? "UNKNOWN" : row.state();
        Tone tone = switch (state) {
            case "COMPLETED" -> Tone.OK;
            case "FAILED" -> Tone.BAD;
            case "OUTCOME_UNKNOWN" -> Tone.UNKNOWN;
            case "CANCELLED", "REJECTED" -> Tone.WARN;
            default -> Tone.NEUTRAL;
        };
        String what = state.toLowerCase(Locale.ROOT).replace('_', ' ') + " · job type " + row.jobType()
                + (row.outcome() == null || row.outcome().isBlank() || row.outcome().equalsIgnoreCase(state) ? "" : " · outcome " + row.outcome());
        String detail = row.terminalReason() == null || row.terminalReason().isBlank() ? null : p.text(row.terminalReason());
        String deviceName = row.targetDeviceId() == null ? (row.targetRef() == null ? null : row.targetKind() + " target") : p.device(row.targetDeviceId());
        return new ChangeEvent("job:" + row.jobId(), Kind.NEXUS_JOB, "jobs", row.submittedAt(), "UTC", null,
                p.vendor(row.targetDeviceId()), row.targetDeviceId(), deviceName, "Overwatch", what, detail, tone, List.of(),
                new Links(row.targetDeviceId() == null ? null : PanConfigEvents.deviceLink(row.targetDeviceId()), null, null, row.jobId(), null));
    }

    // ---------------------------------------------------------------- device configuration

    /** A value read once per request; a failure is kept and rethrown to every reader, so each guard names it. */
    private static final class Once<T> {
        private final Supplier<T> source;
        private T value;
        private RuntimeException failure;
        private boolean done;

        Once(Supplier<T> source) {
            this.source = source;
        }

        synchronized T get() {
            if (!done) {
                try {
                    value = source.get();
                } catch (RuntimeException e) {
                    failure = e;
                }
                done = true;
            }
            if (failure != null) throw failure;
            return value;
        }
    }

    SourceResult configDeviation(Window w, DefaultProjection p, Once<List<ConfigurationRunHead>> heads) {
        if (!p.textAvailable()) {
            return SourceResult.absent("config_deviation", Kind.USER, "UNAVAILABLE", "MASKING_UNAVAILABLE: " + p.textUnavailableReason());
        }
        List<ConfigurationRunHead> all = heads.get();
        List<ConfigurationRunHead> changed = new ArrayList<>();
        for (ConfigurationRunHead run : all) {
            if (!ChangeState.CHANGED.equals(run.changeState())) continue;
            if (run.collectedAt().isBefore(w.from()) || !run.collectedAt().isBefore(w.upper())) continue;
            if (w.device().isPresent() && !w.device().get().equals(run.deviceId())) continue;
            if (w.vendor().isPresent() && !w.vendor().get().equals(configVendor(run, p))) continue;
            changed.add(run);
        }
        changed.sort(Comparator.comparing(ConfigurationRunHead::collectedAt).thenComparing(ConfigurationRunHead::runId).reversed());
        boolean capped = changed.size() > ROW_CAP;
        List<ChangeEvent> events = new ArrayList<>();
        int notComputable = 0;
        for (ConfigurationRunHead run : capped ? changed.subList(0, ROW_CAP) : changed) {
            if (run.deviationSummary().map(s -> s.status() != ConfigurationDeviationSummary.Status.COMPUTED).orElse(true)) notComputable++;
            events.add(configEvent(run, p));
        }
        String note = "the stored section-level deviation of each configuration run that differs from the previous read (every vendor); "
                + "section names, their context and entry counts only, never a value; the time is when " + "neXus read it, no actor is stored"
                + (notComputable > 0 ? "; " + notComputable + " run" + (notComputable == 1 ? "" : "s")
                        + " changed with the sections not known (the previous read's index was not stored)" : "")
                + (capped ? "; more than " + ROW_CAP + " runs in range: narrow the range" : "");
        if (all.isEmpty() && configuration.findDevicesWithPrimaryRun().isEmpty()) {
            return SourceResult.absent("config_deviation", Kind.USER, "EMPTY", "no configuration run is stored yet; " + note);
        }
        return SourceResult.of("config_deviation", Kind.USER, events, capped, note);
    }

    private static String configVendor(ConfigurationRunHead run, DefaultProjection p) {
        String v = p.vendor(run.deviceId());
        if (v != null) return v;
        String stored = run.vendor().toLowerCase(Locale.ROOT);
        return VENDORS.contains(stored) ? stored : null;
    }

    private static ChangeEvent configEvent(ConfigurationRunHead run, DefaultProjection p) {
        String deviceId = run.deviceId();
        List<ChangeEvent.DiffLine> diff = new ArrayList<>();
        String what;
        String detail;
        Tone tone = Tone.NEUTRAL;
        ConfigurationDeviationSummary summary = run.deviationSummary().orElse(null);
        if (summary == null || summary.status() != ConfigurationDeviationSummary.Status.COMPUTED) {
            what = "configuration changed · which sections is UNKNOWN";
            detail = "the previous read's section index was not stored, so the sections cannot be compared";
            tone = Tone.UNKNOWN;
        } else if (summary.entries().isEmpty()) {
            what = "configuration changed · no section difference recorded";
            detail = "the read differs from the previous one; no section name or entry count differs";
        } else {
            List<ConfigurationDeviationEntry> entries = new ArrayList<>(summary.entries());
            entries.sort(Comparator.comparing((ConfigurationDeviationEntry e) -> e.context() == null ? "" : e.context())
                    .thenComparing(ConfigurationDeviationEntry::section).thenComparing(e -> e.kind().name()));
            for (ConfigurationDeviationEntry e : entries.size() > SECTION_LINE_CAP ? entries.subList(0, SECTION_LINE_CAP) : entries) {
                diff.add(new ChangeEvent.DiffLine(sectionOp(e), sectionWords(e, p)));
            }
            if (entries.size() > SECTION_LINE_CAP) {
                diff.add(new ChangeEvent.DiffLine(" ", "+" + (entries.size() - SECTION_LINE_CAP) + " more sections"));
            }
            what = "configuration changed · " + entries.size() + " section" + (entries.size() == 1 ? "" : "s");
            detail = "sections and entry counts only, never a value";
        }
        return new ChangeEvent("config:" + deviceId + ":" + run.runId(), Kind.USER, "config_deviation", run.collectedAt(), "UTC", null,
                configVendor(run, p), deviceId, p.device(deviceId), "UNKNOWN", what, detail, tone, diff,
                new Links(PanConfigEvents.deviceLink(deviceId), null, null, null, null));
    }

    static String sectionOp(ConfigurationDeviationEntry e) {
        return switch (e.kind()) {
            case ADDED -> "+";
            case REMOVED -> "-";
            case RECOUNTED, MODIFIED -> " ";
        };
    }

    /** One section in words: names and counts only; the section and context go through the projection's masking. */
    static String sectionWords(ConfigurationDeviationEntry e, DefaultProjection p) {
        String section = p.text(e.section());
        String context = e.context() == null || e.context().isBlank() ? "" : " · context " + p.text(e.context());
        return switch (e.kind()) {
            case ADDED -> "section " + section + " added" + context;
            case REMOVED -> "section " + section + " removed" + context;
            case RECOUNTED -> "section " + section + ": entries " + e.oldCount() + " -> " + e.newCount() + context;
            case MODIFIED -> "section " + section + " modified" + context;
        };
    }

    private static String days(Duration d) {
        long n = d.toDays();
        return n + (n == 1 ? " day" : " days");
    }

    /** One read per answer; a failing or empty supplier gives today's 24 h / 31 d / 7 d, so a feed read never fails on the setting. */
    private FeedWindows currentFeedWindows() {
        try {
            FeedWindows windows = feedWindows.get();
            return windows == null ? FeedWindows.DEFAULT : windows;
        } catch (RuntimeException e) {
            return FeedWindows.DEFAULT;
        }
    }

    /** One read per answer, so the hours shown and the verdicts use the same value; a failing supplier gives the default. */
    private StaleWindow currentStaleWindow() {
        try {
            StaleWindow window = staleWindow.get();
            return window == null ? StaleWindow.DEFAULT : window;
        } catch (RuntimeException e) {
            return StaleWindow.DEFAULT;
        }
    }

    /**
     * The last successful configuration read of every enrolled device the filters select, and whether a configuration
     * job failed after it. Never "no changes": a device never read, or whose last read failed, or whose newest read is
     * older than the stale window is named. A failing read gives {@code state UNAVAILABLE} with no row.
     */
    Map<String, Object> coverageByDevice(Window w, DefaultProjection p, Once<List<ConfigurationRunHead>> heads, Instant now,
            FeedWindows windows) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("state", "OK");
        StaleWindow window = currentStaleWindow();
        block.put("stale_after_hours", window.value().toHours());
        block.put("stale_after_source", window.source());
        block.put("failure_lookback_days", windows.failureLookback().toDays());
        block.put("cap", DEVICE_ROW_CAP);
        try {
            List<DefaultProjection.ConfigurationDevice> scope = p.configurationDevices().stream()
                    .filter(d -> w.vendor().isEmpty() || w.vendor().get().equals(d.vendor()))
                    .filter(d -> w.device().isEmpty() || w.device().get().equals(d.deviceId())).toList();
            Set<String> scopeIds = new LinkedHashSet<>();
            for (DefaultProjection.ConfigurationDevice d : scope) scopeIds.add(d.deviceId());
            Map<String, Instant> newest = new HashMap<>();
            for (ConfigurationRunHead head : heads.get()) {
                if (scopeIds.contains(head.deviceId())) newest.merge(head.deviceId(), head.collectedAt(), (a, b) -> a.isAfter(b) ? a : b);
            }
            List<String> unseen = scopeIds.stream().filter(id -> !newest.containsKey(id)).toList();
            if (!unseen.isEmpty()) {
                // No read inside the look-back: the newest one may still exist, older (or the device was never read).
                Set<String> known = configuration.findDevicesWithPrimaryRun().keySet();
                List<String> older = unseen.stream().filter(known::contains).toList();
                for (ConfigurationRun run : configuration.findLatestRuns(older)) {
                    newest.merge(run.deviceId(), run.collectedAt(), (a, b) -> a.isAfter(b) ? a : b);
                }
            }
            String failedReads = "OK";
            Map<String, Integer> failedAfter = new HashMap<>();
            try {
                List<JobRow> jobs = repository.jobs(now.minus(windows.failureLookback()), now.plusSeconds(1), w.device(), JOB_CAP + 1);
                if (jobs.size() > JOB_CAP) {
                    failedReads = "CAPPED";
                    jobs = jobs.subList(0, JOB_CAP);
                }
                for (JobRow job : jobs) {
                    if (!"FAILED".equals(job.state()) || job.targetDeviceId() == null || !scopeIds.contains(job.targetDeviceId())) continue;
                    if (!ConfigurationCapabilityIds.isConfigurationCapability(job.jobType())) continue;
                    Instant read = newest.get(job.targetDeviceId());
                    if (read == null || job.submittedAt().isAfter(read)) failedAfter.merge(job.targetDeviceId(), 1, Integer::sum);
                }
            } catch (RuntimeException e) {
                failedReads = "UNAVAILABLE"; // whether a read failed is unknown; the rows then say only what the stored reads show
            }
            block.put("failed_reads", failedReads);
            record Row(String id, String name, String vendor, String state, Instant read, boolean stale, int failed) {
                int rank() {
                    return "NEVER_READ".equals(state) ? 0 : "LAST_READ_FAILED".equals(state) ? 1 : stale ? 2 : 3;
                }
            }
            List<Row> rows = new ArrayList<>();
            int read = 0, failed = 0, never = 0, stale = 0;
            for (DefaultProjection.ConfigurationDevice d : scope) {
                Instant at = newest.get(d.deviceId());
                int fails = failedAfter.getOrDefault(d.deviceId(), 0);
                String state = at == null ? "NEVER_READ" : fails > 0 ? "LAST_READ_FAILED" : "READ";
                boolean isStale = at != null && Duration.between(at, now).compareTo(window.value()) > 0;
                switch (state) {
                    case "NEVER_READ" -> never++;
                    case "LAST_READ_FAILED" -> failed++;
                    default -> read++;
                }
                if (isStale) stale++;
                rows.add(new Row(d.deviceId(), p.device(d.deviceId()), d.vendor(), state, at, isStale, fails));
            }
            rows.sort(Comparator.comparingInt(Row::rank).thenComparing(r -> r.read() == null ? Instant.MIN : r.read())
                    .thenComparing(Row::name).thenComparing(Row::id));
            List<Map<String, Object>> shown = new ArrayList<>();
            for (Row r : rows.size() > DEVICE_ROW_CAP ? rows.subList(0, DEVICE_ROW_CAP) : rows) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("device_id", r.id());
                m.put("device_name", r.name());
                m.put("vendor", r.vendor());
                m.put("state", r.state());
                m.put("newest_read_at", r.read() == null ? null : r.read().toString());
                m.put("stale", r.stale());
                m.put("failed_reads_since", r.failed());
                shown.add(m);
            }
            Map<String, Object> counts = new LinkedHashMap<>();
            counts.put("read", read);
            counts.put("last_read_failed", failed);
            counts.put("never_read", never);
            counts.put("stale", stale);
            block.put("counts", counts);
            block.put("total", rows.size());
            block.put("shown", shown.size());
            block.put("more", rows.size() - shown.size());
            block.put("rows", shown);
            block.put("note", "newest primary configuration read per enrolled gateway (and Check Point management server); a failed "
                    + "configuration job counts only when submitted after that read and within the last " + days(windows.failureLookback()));
        } catch (RuntimeException e) {
            block.put("state", "UNAVAILABLE");
            block.put("note", "query failed: " + e.getClass().getSimpleName());
            block.put("failed_reads", "UNAVAILABLE");
            block.put("counts", null);
            block.put("total", 0);
            block.put("shown", 0);
            block.put("more", 0);
            block.put("rows", List.of());
        }
        return block;
    }

    SourceResult crashAlerts(Window w, DefaultProjection p) {
        List<CrashAlertRow> rows = repository.crashAlerts(w.from(), w.upper(), w.device(), ROW_CAP + 1);
        boolean capped = rows.size() > ROW_CAP;
        List<ChangeEvent> events = new ArrayList<>();
        for (CrashAlertRow row : capped ? rows.subList(0, ROW_CAP) : rows) {
            String process = row.process() == null || row.process().isBlank() ? "UNKNOWN" : p.text(row.process());
            events.add(new ChangeEvent("crash:" + row.alertId(), Kind.DEVICE_EVENT, "device_crash_alert", row.createdAt(), "UTC", null,
                    p.vendor(row.deviceId()), row.deviceId(), p.device(row.deviceId()), "device",
                    "new crash or dump file" + (row.fileCount() == 1 ? "" : "s") + " · process " + process + " · " + row.fileCount(),
                    "newest file mtime (device epoch) " + row.newestMtime(), Tone.BAD, List.of(),
                    new Links(PanConfigEvents.deviceLink(row.deviceId()), null, null, row.jobId(), null)));
        }
        return SourceResult.of("device_crash_alert", Kind.DEVICE_EVENT, events, capped,
                "one alert per device, run and process when the crash/dump listing shows a new file");
    }

    private static String json(Object value) {
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            return String.valueOf(value);
        }
    }
}
