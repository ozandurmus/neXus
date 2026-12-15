package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CollectionOutcomeRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CollectionRuns;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexProgress;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.SourceLines;
import com.securityexpert.nexus.ui2.service.systemlog.LogMasking;

/**
 * The log detection pipeline status (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.3, 7.4 and 10; the G980-D15 record of
 * LOG_DETECTION_ENGINE_P1_IMPLEMENTATION_2026_11_24.md): whether the indexer is on, how far it is under the current marker list
 * version and masking rule set, and what it could not read. Counts only, never a device id or a line.
 *
 * <p>Fail-closed words: while the switch is off nothing is analysed and no findings sentence is written (zero findings would read
 * as "no problems"); while chunks are pending a finding count is "so far", never a verdict; a repository that cannot be read gives
 * state {@code UNKNOWN} and no number, never a zero. Nothing here says healthy, ok or safe: a chunk that was not indexed is a
 * device-day that is not evaluated.</p>
 */
public final class LogPipelineStatusService {
    public static final String STATE_OFF = "OFF";
    public static final String STATE_INDEXING = "INDEXING";
    public static final String STATE_COMPLETE = "COMPLETE";
    public static final String STATE_NO_CHUNKS = "NO_CHUNKS";
    public static final String STATE_UNKNOWN = "UNKNOWN";

    /** Chunks one pass indexes and the minutes between passes ({@link LogDetectionConfiguration}); the estimate says so. */
    static final int PASS_CHUNKS = LogDetectionConfiguration.PASS_MAX_CHUNKS;
    static final int PASS_MINUTES = 5;

    /** The statuses a chunk can end in other than INDEXED, with what each means in plain words (a closed list). */
    static final Map<String, String> MEANINGS = meanings();

    private static Map<String, String> meanings() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("MASKING_UNAVAILABLE", "The masking rule set could not be applied, so the chunk was not read. It is tried again after 15 minutes and counted as waiting again from then on.");
        m.put("UNREADABLE", "The stored bytes of the chunk could not be read or decoded. It is tried again after 15 minutes and counted as waiting again from then on.");
        m.put("STORE_UNAVAILABLE", "The chunk store could not be reached when the chunk was read. It is tried again after 15 minutes and counted as waiting again from then on.");
        m.put("LINE_TOO_LONG", "A line of the chunk is longer than the indexer reads, so the whole chunk was refused; its device-day is not evaluated.");
        m.put("LINE_COUNT_MISMATCH", "The masked text has a different number of lines than the stored bytes, so the chunk was refused; its device-day is not evaluated.");
        m.put("UNSUPPORTED", "The source of the chunk is not analysed in phase P1, so the chunk is not read.");
        m.put("PRUNED", "The chunk was removed from the store before it was indexed, so its evidence is gone.");
        m.put("NOT_APPLICABLE", "The device does not produce this log, so there is nothing to index.");
        return java.util.Collections.unmodifiableMap(m);
    }

    /** The days of collection runs the {@code collection} key covers; a run exactly this old is counted ({@code created_at >= since}). */
    static final int COLLECTION_WINDOW_DAYS = 7;

    /**
     * The closed run outcomes ({@code system_log_run.outcome}, V160) with what each means, in the words of
     * DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 9 (no meaning is added where the contract gives none).
     */
    static final Map<String, String> OUTCOME_MEANINGS = outcomeMeanings();

    private static Map<String, String> outcomeMeanings() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("COLLECTED", "New bytes were stored.");
        m.put("NO_NEW_DATA", "There was nothing new.");
        m.put("BACKLOG", "Stored up to the budget; the exact pending bytes remain on the device.");
        m.put("GAP", "A gap was recorded, and whatever remained was collected.");
        m.put("ABSENT", "The source is not present on this device (missing file or directory).");
        m.put("UNSUPPORTED", "The platform is not covered (Gaia Embedded, management server while disabled).");
        m.put("TOO_LARGE", "A whole-file fetch was over its bound.");
        m.put("STORAGE_REFUSED", "The free-space guard refused the write: no chunk is written when the artefact volume has less free space than the guard (15 % unless an administrator changed it).");
        m.put("UNKNOWN", "Transport failure, timeout, unreadable output, stat parse failure, SFTP unavailable, or anchor region not received.");
        return java.util.Collections.unmodifiableMap(m);
    }

    private static final String LOW_SPACE_WORDS = "artefact volume low on space";

    private static final List<String> SOURCES = List.of(LogEvidenceExtractor.SOURCE_MESSAGES, LogEvidenceExtractor.SOURCE_PAN_SYSTEM);
    private static final List<String> SEVERITIES = List.of(LogSeverity.FINDING_CRITICAL, LogSeverity.FINDING_ATTENTION,
            LogSeverity.FINDING_INFO, LogSeverity.FINDING_UNKNOWN);

    private final LogDetectionRepository repository;
    private final Clock clock;

    public LogPipelineStatusService(LogDetectionRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The status as a closed JSON-shaped map. Never throws: an unreadable store is state UNKNOWN. */
    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("marker_list_version", HardwareMarkers.LIST_VERSION);
        m.put("masking_rule_set", LogMasking.RULE_SET);
        m.put("pass_chunks", PASS_CHUNKS);
        m.put("pass_minutes", PASS_MINUTES);
        Settings settings;
        try {
            settings = repository.settings();
        } catch (RuntimeException e) {
            m.put("unparsed_share_limit_bp", null);
            return unknown(m, "The log detection switch could not be read, so nothing can be said about the pipeline.", null,
                    clock.instant());
        }
        m.put("unparsed_share_limit_bp", settings.tuning().unparsedShareBp());
        Instant now = clock.instant();
        boolean shadow = settings.enabled() && settings.shadow(now);
        m.put("enabled", settings.enabled());
        m.put("shadow", shadow);
        m.put("shadow_until", settings.shadowUntil() == null ? null : settings.shadowUntil().toString());
        m.put("switch_sentence", switchSentence(settings.enabled(), shadow, settings.shadowUntil()));
        if (!settings.enabled()) {
            m.put("state", STATE_OFF);
            m.put("headline", "Log detection is off: nothing is analysed.");
            m.put("chunks", null);
            m.put("estimate", null);
            m.put("sources", null);
            m.put("newest_indexed_at", null);
            m.put("newest_indexed_age_minutes", null);
            m.put("findings", null);
            m.put("findings_sentence", null);
            m.put("collection", collection(now));
            return m;
        }
        IndexProgress p;
        try {
            p = repository.indexProgress(LogMasking.RULE_SET, HardwareMarkers.LIST_VERSION);
        } catch (RuntimeException e) {
            return unknown(m, "The index state could not be read: whether findings are missing because there is nothing or because "
                    + "indexing is not finished is UNKNOWN.", settings, now);
        }
        long indexed = p.statusChunks().getOrDefault("INDEXED", 0L);
        long notIndexed = p.statusChunks().entrySet().stream().filter(e -> !"INDEXED".equals(e.getKey()))
                .mapToLong(Map.Entry::getValue).sum();
        m.put("state", p.storedChunks() == 0 ? STATE_NO_CHUNKS : p.pendingChunks() > 0 ? STATE_INDEXING : STATE_COMPLETE);
        m.put("headline", headline(p, indexed, notIndexed));
        Map<String, Object> chunks = new LinkedHashMap<>();
        chunks.put("stored", p.storedChunks());
        chunks.put("indexed", indexed);
        chunks.put("pending", p.pendingChunks());
        chunks.put("not_indexed", notIndexed);
        List<Map<String, Object>> statuses = new ArrayList<>();
        MEANINGS.forEach((status, meaning) -> {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("status", status);
            s.put("chunks", p.statusChunks().getOrDefault(status, 0L));
            s.put("meaning", meaning);
            statuses.add(s);
        });
        chunks.put("statuses", statuses);
        m.put("chunks", chunks);
        m.put("estimate", estimate(p.pendingChunks()));
        double limit = settings.tuning().unparsedShareLimit();
        m.put("sources", sources(p.sources(), limit));
        Instant newest = p.newestIndexedAt();
        m.put("newest_indexed_at", newest == null ? null : newest.toString());
        m.put("newest_indexed_age_minutes", newest == null ? null : Math.max(0, Duration.between(newest, now).toMinutes()));
        long total = p.findingsBySeverity().values().stream().mapToLong(Long::longValue).sum();
        Map<String, Object> findings = new LinkedHashMap<>();
        findings.put("total", total);
        findings.put("devices", p.findingDevices());
        Map<String, Object> bySeverity = new LinkedHashMap<>();
        SEVERITIES.forEach(sev -> bySeverity.put(sev, p.findingsBySeverity().getOrDefault(sev, 0L)));
        findings.put("by_severity", bySeverity);
        m.put("findings", findings);
        m.put("findings_sentence", findingsSentence(total, p.findingDevices(), p.pendingChunks(), shadow));
        m.put("collection", collection(now));
        return m;
    }

    private Map<String, Object> unknown(Map<String, Object> m, String headline, Settings settings, Instant now) {
        if (settings == null) {
            m.put("enabled", null);
            m.put("shadow", null);
            m.put("shadow_until", null);
            m.put("switch_sentence", "The state of the log detection switch is UNKNOWN.");
        }
        m.put("state", STATE_UNKNOWN);
        m.put("headline", headline);
        m.put("chunks", null);
        m.put("estimate", null);
        m.put("sources", null);
        m.put("newest_indexed_at", null);
        m.put("newest_indexed_age_minutes", null);
        m.put("findings", null);
        m.put("findings_sentence", null);
        m.put("collection", collection(now));
        return m;
    }

    /**
     * How the collection runs of the last {@value #COLLECTION_WINDOW_DAYS} days ended (design 7.4 and 9; one read of
     * {@code system_log_run}): runs and distinct devices, per outcome and per source, counts and closed words only. Collection is
     * phase B and independent of the detection switch, so this is present in every state. A store that cannot be read is
     * {@code UNKNOWN}, never zeros; a readable store with no run in the window says none was recorded, not that all is well.
     */
    private Map<String, Object> collection(Instant now) {
        Map<String, Object> c = new LinkedHashMap<>();
        CollectionRuns runs;
        try {
            runs = Objects.requireNonNull(repository.collectionRuns(now.minus(Duration.ofDays(COLLECTION_WINDOW_DAYS))), "runs");
        } catch (RuntimeException e) {
            c.put("state", STATE_UNKNOWN);
            c.put("sentence", "The collection run records could not be read: how the collection runs of the last "
                    + COLLECTION_WINDOW_DAYS + " days ended is UNKNOWN, which is not a statement that they ended well.");
            return c;
        }
        c.put("window_days", COLLECTION_WINDOW_DAYS);
        c.put("runs", runs.runs());
        c.put("devices", runs.devices());
        long notCollectedRuns = runs.rows().stream().filter(r -> !LogDetectionRepository.COLLECTION_OK_OUTCOMES.contains(r.outcome()))
                .mapToLong(CollectionOutcomeRow::runs).sum();
        c.put("not_collected_runs", notCollectedRuns);
        c.put("not_collected_devices", runs.notCollectedDevices());
        List<Map<String, Object>> byOutcome = new ArrayList<>();
        OUTCOME_MEANINGS.forEach((outcome, meaning) -> {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("outcome", outcome);
            o.put("runs", runs.rows().stream().filter(r -> r.outcome().equals(outcome)).mapToLong(CollectionOutcomeRow::runs).sum());
            o.put("devices", runs.outcomeDevices().getOrDefault(outcome, 0L));
            o.put("low_space_runs", lowSpaceRuns(runs.rows().stream().filter(r -> r.outcome().equals(outcome)).toList()));
            o.put("meaning", meaning);
            byOutcome.add(o);
        });
        c.put("by_outcome", byOutcome);
        List<String> sourceKeys = runs.rows().stream().map(CollectionOutcomeRow::sourceKey).distinct().sorted().toList();
        List<Map<String, Object>> sources = new ArrayList<>();
        for (String key : sourceKeys) {
            List<CollectionOutcomeRow> rows = runs.rows().stream().filter(r -> r.sourceKey().equals(key)).toList();
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("source_key", key);
            s.put("runs", rows.stream().mapToLong(CollectionOutcomeRow::runs).sum());
            Map<String, Long> outcomes = new LinkedHashMap<>();
            OUTCOME_MEANINGS.keySet().forEach(o -> outcomes.put(o,
                    rows.stream().filter(r -> r.outcome().equals(o)).mapToLong(CollectionOutcomeRow::runs).sum()));
            s.put("outcomes", outcomes);
            s.put("low_space_runs", lowSpaceRuns(rows));
            // V392: what the refused runs recorded of the volume; null is UNKNOWN (older runs, or a volume that could not be
            // measured), never 0.
            var seen = runs.lowSpaceSeen().stream().filter(l -> l.sourceKey().equals(key)).findFirst();
            s.put("lowest_free_percent", seen.map(LogDetectionRepository.LowSpaceSeen::lowestFreePercent).orElse(null));
            s.put("guard_percent_newest", seen.map(LogDetectionRepository.LowSpaceSeen::newestGuardPercent).orElse(null));
            Instant newest = rows.stream().map(CollectionOutcomeRow::newestAt).filter(Objects::nonNull).max(Instant::compareTo).orElse(null);
            s.put("newest_run_at", newest == null ? null : newest.toString());
            s.put("newest_run_age_minutes", newest == null ? null : Math.max(0, Duration.between(newest, now).toMinutes()));
            sources.add(s);
        }
        c.put("sources", sources);
        long lowSpace = lowSpaceRuns(runs.rows().stream().filter(r -> "STORAGE_REFUSED".equals(r.outcome())).toList());
        c.put("sentence", collectionSentence(runs, notCollectedRuns, lowSpace));
        c.put("counts", "These numbers count collection runs and the distinct devices of the stored run records of the last "
                + COLLECTION_WINDOW_DAYS + " days (one run is one source on one device in one job), not windows or device-days: "
                + "a day or a device with no run record is not counted here, and that is a gap, not a good result.");
        return c;
    }

    private static long lowSpaceRuns(List<CollectionOutcomeRow> rows) {
        return rows.stream().filter(r -> LogDetectionRepository.REASON_LOW_SPACE.equals(r.reason()))
                .mapToLong(CollectionOutcomeRow::runs).sum();
    }

    private static String collectionSentence(CollectionRuns runs, long notCollectedRuns, long lowSpace) {
        if (runs.runs() == 0) {
            return "No collection run was recorded in the last " + COLLECTION_WINDOW_DAYS + " days: why is UNKNOWN, so nothing "
                    + "can be said about whether the collection works.";
        }
        String head = "Last " + COLLECTION_WINDOW_DAYS + " days: " + count(runs.runs(), "collection run") + " on "
                + count(runs.devices(), "device");
        if (notCollectedRuns == 0) {
            return head + "; no run ended in an outcome other than COLLECTED or NO_NEW_DATA.";
        }
        return head + "; " + count(notCollectedRuns, "run") + " on " + count(runs.notCollectedDevices(), "device")
                + " did not end COLLECTED or NO_NEW_DATA"
                + (lowSpace > 0 ? ", " + lowSpace + " of them STORAGE_REFUSED (" + LOW_SPACE_WORDS + ")" : "") + ".";
    }

    static String switchSentence(boolean enabled, boolean shadow, Instant shadowUntil) {
        if (!enabled) return "The log detection switch is off.";
        if (shadow) {
            return "The log detection switch is on. The shadow period ends " + shadowUntil
                    + ": until then findings are stored, not alerting.";
        }
        return "The log detection switch is on and the shadow period is over, so findings are alerting.";
    }

    private static String headline(IndexProgress p, long indexed, long notIndexed) {
        if (p.storedChunks() == 0) {
            return "There are no stored chunks to analyse yet: no device-day is evaluated.";
        }
        if (p.pendingChunks() > 0) {
            return "Indexing is not finished: " + count(indexed, "chunk") + " of " + count(p.storedChunks(), "stored chunk")
                    + " are indexed and " + count(p.pendingChunks(), "chunk") + " are waiting. Device-days that depend on a waiting chunk "
                    + "are not evaluated yet.";
        }
        if (notIndexed > 0) {
            return "Every stored chunk was tried: " + count(indexed, "chunk") + " indexed, " + count(notIndexed, "chunk")
                    + " not indexed (see the statuses below). A device-day with a chunk that was not indexed is not evaluated.";
        }
        return "Every stored chunk is indexed under the current marker list and masking rule set: "
                + count(indexed, "chunk") + " of " + count(p.storedChunks(), "stored chunk") + ".";
    }

    /** About how long the waiting chunks take at one pass per five minutes; null when nothing is waiting. */
    private static Map<String, Object> estimate(long pending) {
        if (pending <= 0) return null;
        long passes = (pending + PASS_CHUNKS - 1) / PASS_CHUNKS;
        long minutes = passes * PASS_MINUTES;
        String span = minutes < 90 ? "about " + minutes + " minutes" : "about " + ((minutes + 59) / 60) + " hours";
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("passes", passes);
        e.put("minutes", minutes);
        e.put("estimate", true);
        e.put("sentence", "Estimate: " + span + " for " + count(pending, "waiting chunk") + " at " + PASS_CHUNKS
                + " chunks per " + PASS_MINUTES + "-minute pass. It assumes every pass runs and does not count chunks that are "
                + "collected meanwhile.");
        return e;
    }

    /**
     * The sources with their unparsed share. {@code limit} is the live operator setting (a fraction of lines): a source whose
     * share of lines without a readable time passes it is UNPARSED_HIGH in the coverage state (design 7.4).
     */
    private static List<Map<String, Object>> sources(List<SourceLines> rows, double limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String key : SOURCES) {
            SourceLines row = rows.stream().filter(r -> r.sourceKey().equals(key)).findFirst().orElse(null);
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("source_key", key);
            s.put("lines", row == null ? 0L : row.lines());
            s.put("unparsed_lines", row == null ? 0L : row.unparsed());
            boolean readable = row != null && row.lines() > 0;
            s.put("unparsed_share", readable ? (double) row.unparsed() / row.lines() : null);
            s.put("over_limit", readable && LogCoverage.exceeds(row.unparsed(), row.lines(), limit));
            s.put("sentence", !readable
                    ? "No indexed lines of this source yet, so the share of lines without a readable device-local time is UNKNOWN."
                    : count(row.unparsed(), "line") + " of " + count(row.lines(), "indexed line")
                            + " have no readable device-local time (" + percent((double) row.unparsed() / row.lines()) + ")."
                            + (LogCoverage.exceeds(row.unparsed(), row.lines(), limit)
                                    ? " That is above the " + percent(limit)
                                            + " limit, so the windows of this source are not evaluated (UNPARSED_HIGH)."
                                    : ""));
            out.add(s);
        }
        return out;
    }

    private static String findingsSentence(long total, long devices, long pending, boolean shadow) {
        String stored = shadow ? " Findings are stored, not alerting, until the shadow period ends." : "";
        if (pending > 0) {
            return count(total, "finding") + " on " + count(devices, "device") + " so far. Indexing is not finished, so this is not a "
                    + "complete count and says nothing about the device-days still waiting." + stored;
        }
        return count(total, "finding") + " on " + count(devices, "device") + " produced so far." + stored;
    }

    static String percent(double share) {
        return String.format(java.util.Locale.ROOT, "%.1f%%", share * 100);
    }

    static String count(long n, String noun) {
        return n + " " + noun + (n == 1 ? "" : "s");
    }
}
