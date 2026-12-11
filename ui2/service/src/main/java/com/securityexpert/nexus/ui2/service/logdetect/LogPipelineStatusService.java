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
            return unknown(m, "The log detection switch could not be read, so nothing can be said about the pipeline.", null);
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
            return m;
        }
        IndexProgress p;
        try {
            p = repository.indexProgress(LogMasking.RULE_SET, HardwareMarkers.LIST_VERSION);
        } catch (RuntimeException e) {
            return unknown(m, "The index state could not be read: whether findings are missing because there is nothing or because "
                    + "indexing is not finished is UNKNOWN.", settings);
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
        return m;
    }

    private Map<String, Object> unknown(Map<String, Object> m, String headline, Settings settings) {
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
        return m;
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
