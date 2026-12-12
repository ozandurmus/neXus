package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.Reclassification;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ReclassifyOutcome;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateStatAggregate;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The admin side of the template catalog (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.5 and 9, CLI parity
 * {@code log-catalog}, {@code log-catalog-diff}, {@code log-catalog-freeze}): list versions, show a diff, start the
 * offline build of a DRAFT and freeze a DRAFT. Reading uses {@code log_detection_settings_read}, building and freezing
 * {@code log_detection_settings_write} (security_admin, never aiview): the same actions as the switch, no new action id.
 * Answers carry versions, ids, digests and counts, never template words beyond the stored vocabulary form.
 *
 * <p>The build is offline and long: it runs on one background thread, one at a time; the answer to the start is
 * {@code STARTED} and the outcome is read back from the list ({@code build}).</p>
 */
public final class LogCatalogAdmin {
    private static final Pattern VERSION = Pattern.compile("cat-[0-9]{1,6}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final LogCatalogService catalogs;
    private final LogTemplateRepository repository;
    private final LogSuppressionRepository suppressions;
    private final Executor executor;
    private final Clock clock;
    private final AtomicBoolean building = new AtomicBoolean();
    private final AtomicReference<Map<String, Object>> lastBuild = new AtomicReference<>(Map.of("state", "IDLE"));

    public LogCatalogAdmin(LogCatalogService catalogs, LogTemplateRepository repository,
            LogSuppressionRepository suppressions, Executor executor, Clock clock) {
        this.catalogs = Objects.requireNonNull(catalogs, "catalogs");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.suppressions = Objects.requireNonNull(suppressions, "suppressions");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Answer list() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("catalogs", catalogs.catalogs());
        body.put("active", repository.activeCatalog().map(CatalogRow::catalogVersion).orElse(null));
        body.put("build", lastBuild.get());
        body.put("note", "only a FROZEN version is matched online, and only while the P2 switch is on");
        return Answer.ok(body);
    }

    /** The diff of {@code version} against {@code from}; without {@code from}, the diff stored when it was frozen. */
    public Answer diff(String version, String from) {
        if (version == null || !VERSION.matcher(version).matches() || (from != null && !VERSION.matcher(from).matches())) {
            return Answer.refused(400, "CATALOG_VERSION_INVALID", "A catalog version is cat- and a number.");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if (from == null) {
            Optional<CatalogRow> row = repository.catalog(version);
            if (row.isEmpty()) return Answer.refused(404, "CATALOG_NOT_FOUND", "No such catalog version.");
            body.put("catalog_version", version);
            body.put("state", row.get().state());
            body.put("previous_version", row.get().previousVersion());
            body.put("manifest", parse(row.get().manifestJson()));
            body.put("diff", parse(row.get().diffJson()));
            body.put("class_counts", catalogs.classCounts(version));
            return Answer.ok(body);
        }
        Optional<Map<String, Object>> diff = catalogs.diff(from, version);
        if (diff.isEmpty()) return Answer.refused(404, "CATALOG_NOT_FOUND", "No such catalog version.");
        body.put("diff", diff.get());
        return Answer.ok(body);
    }

    /** Starts the offline build of a DRAFT over {@code from}..{@code to} (device-local days, 7 to 92 days). */
    public Answer startBuild(String actorFingerprint, Map<String, Object> request) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return Answer.refused(403, "LOG_DETECTION_SETTINGS_NOT_PERMITTED", "No authenticated session.");
        }
        LocalDate from;
        LocalDate to;
        try {
            if (request == null || !(request.get("from") instanceof String f) || !(request.get("to") instanceof String t)) {
                return Answer.refused(400, "CATALOG_WINDOW_INVALID", "The body must carry from and to (yyyy-mm-dd).");
            }
            for (String key : request.keySet()) {
                if (!key.equals("from") && !key.equals("to")) {
                    return Answer.refused(400, "CATALOG_WINDOW_INVALID", key + ": not a catalog build field");
                }
            }
            from = LocalDate.parse(f);
            to = LocalDate.parse(t);
        } catch (DateTimeParseException e) {
            return Answer.refused(400, "CATALOG_WINDOW_INVALID", "from and to are dates (yyyy-mm-dd).");
        }
        long days = java.time.temporal.ChronoUnit.DAYS.between(from, to) + 1;
        if (days < LogCatalogService.MIN_WINDOW_DAYS || days > LogCatalogService.MAX_WINDOW_DAYS) {
            return Answer.refused(400, "CATALOG_WINDOW_INVALID", "The training window is 7 to 92 days.");
        }
        if (!building.compareAndSet(false, true)) {
            return Answer.refused(409, "CATALOG_BUILD_RUNNING", "A catalog build is already running.");
        }
        Map<String, Object> started = new LinkedHashMap<>();
        started.put("state", "RUNNING");
        started.put("from", from.toString());
        started.put("to", to.toString());
        started.put("started_at", clock.instant().toString());
        lastBuild.set(started);
        try {
            executor.execute(() -> run(actorFingerprint, from, to, started));
        } catch (RuntimeException e) {
            building.set(false);
            lastBuild.set(Map.of("state", "FAILED", "reason", "NOT_STARTED"));
            return Answer.refused(503, "CATALOG_BUILD_NOT_STARTED", "The build could not be started.");
        }
        return Answer.ok(started);
    }

    private void run(String actor, LocalDate from, LocalDate to, Map<String, Object> started) {
        Map<String, Object> done = new LinkedHashMap<>(started);
        try {
            LogCatalogService.BuildResult r = catalogs.build(actor, from, to, LogCatalogBuilder.Params.defaults());
            done.put("state", r.stored() ? "DONE" : "REFUSED");
            done.put("reason", r.reason());
            done.put("catalog_version", r.catalogVersion());
            done.put("templates", r.templates());
            done.put("chunks_read", r.chunksRead());
            done.put("chunks_skipped", r.chunksSkipped());
            done.put("digest", r.digest());
        } catch (RuntimeException e) {
            done.put("state", "FAILED");
            done.put("reason", e.getClass().getSimpleName());
        } finally {
            done.put("finished_at", clock.instant().toString());
            lastBuild.set(done);
            building.set(false);
        }
    }

    public Answer freeze(String actorFingerprint, String version) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return Answer.refused(403, "LOG_DETECTION_SETTINGS_NOT_PERMITTED", "No authenticated session.");
        }
        if (version == null || !VERSION.matcher(version).matches()) {
            return Answer.refused(400, "CATALOG_VERSION_INVALID", "A catalog version is cat- and a number.");
        }
        LogCatalogService.FreezeResult r = catalogs.freeze(actorFingerprint, version);
        if (!r.frozen()) {
            return switch (r.reason()) {
                case "CATALOG_NOT_FOUND" -> Answer.refused(404, r.reason(), "No such catalog version.");
                default -> Answer.refused(409, r.reason(), "Only a DRAFT version can be frozen; a frozen version is never edited.");
            };
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("catalog_version", r.catalog().catalogVersion());
        body.put("state", r.catalog().state());
        body.put("previous_version", r.catalog().previousVersion());
        body.put("digest", r.catalog().digest());
        body.put("diff", parse(r.catalog().diffJson()));
        return Answer.ok(body);
    }

    // ------------------------------------------------------------ templates and reclassification (design section 7.3)

    /** Default and largest page of the template list. */
    public static final int TEMPLATE_PAGE_DEFAULT = 100;
    public static final int TEMPLATE_PAGE_MAX = 500;
    private static final Pattern TEMPLATE_ID = Pattern.compile("t[0-9a-f]{31}");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9_]{1,39}");
    private static final java.util.Set<String> CLASSES = java.util.Set.of("MARKER", "VENDOR_SEVERITY", "UNCLASSED");
    private static final java.util.Set<String> RECLASSIFY_FIELDS = java.util.Set.of("template_id", "s_weight", "template_class", "reason");
    private static final int REASON_MIN = 8;
    private static final int REASON_MAX = 500;
    private static final int FILTER_MAX = 100;

    /**
     * The templates of one catalog version, filtered by source and by a case-insensitive text (vocabulary form) or id
     * fragment, at most {@code limit} (default 100, at most 500) in source and id order, with the count of the rest. Vocabulary
     * form only (the miner already masked and placeholder-typed it); a template an operator reclassified carries
     * {@code reclassified: true} and the reason of the last record.
     *
     * <p>Each row also carries what an administrator needs to tell a background template from a rare one (design section 9):
     * {@code lines_per_day} (lines divided by usable days, summed over the devices that have the template, one decimal),
     * {@code stat_devices} and {@code chronic_devices} with {@code chronic_share}, and {@code active_suppressions} (the
     * suppressions active now whose rule key is the template id or its marker id) and {@code linked_cards} (the scenario
     * cards derived from the template's marker, {@code card_id} and {@code name}; an empty list when none). A figure that could not be read, or has
     * nothing to divide, is {@code null} with a {@code *_state} of {@code NOT_MEASURED} (or {@code NO_BASELINE}): never 0.
     * Counts only; no log text.</p>
     */
    public Answer templates(String version, String source, String text, Integer limit) {
        if (version == null || !VERSION.matcher(version).matches()) {
            return Answer.refused(400, "CATALOG_VERSION_INVALID", "A catalog version is cat- and a number.");
        }
        if (source != null && !source.isEmpty() && !SOURCE.matcher(source).matches()) {
            return Answer.refused(400, "SOURCE_INVALID", "A source is a lower-case word such as cp_messages.");
        }
        if (text != null && text.length() > FILTER_MAX) {
            return Answer.refused(400, "FILTER_INVALID", "The text filter is at most " + FILTER_MAX + " characters.");
        }
        Optional<CatalogRow> catalog = repository.catalog(version);
        if (catalog.isEmpty()) return Answer.refused(404, "CATALOG_NOT_FOUND", "No such catalog version.");
        int page = limit == null || limit < 1 ? TEMPLATE_PAGE_DEFAULT : Math.min(limit, TEMPLATE_PAGE_MAX);
        String needle = text == null || text.isBlank() ? null : text.strip().toLowerCase(java.util.Locale.ROOT);
        Map<String, Reclassification> last = new java.util.HashMap<>();
        for (Reclassification r : repository.reclassifications(version)) last.put(r.templateId(), r);
        Map<String, TemplateStatAggregate> stats = readStats(version);
        Map<String, Integer> active = readActiveSuppressions();
        List<Map<String, Object>> shown = new java.util.ArrayList<>();
        int matching = 0;
        for (TemplateRow t : repository.templates(version)) {
            if (source != null && !source.isEmpty() && !source.equals(t.sourceKey())) continue;
            if (needle != null && !t.templateText().toLowerCase(java.util.Locale.ROOT).contains(needle)
                    && !t.templateId().startsWith(needle)) continue;
            matching++;
            if (shown.size() >= page) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("template_id", t.templateId());
            m.put("source_key", t.sourceKey());
            m.put("template_text", t.templateText());
            m.put("template_class", t.templateClass());
            m.put("s_weight", t.severityWeight());
            m.put("marker_id", t.markerId());
            m.put("provenance", t.provenance());
            m.put("prevalence_devices", t.prevalenceDevices());
            m.put("cohort_devices", t.cohortDevices());
            m.put("line_count", t.lineCount());
            putStats(m, stats == null ? null : stats.get(t.templateId()), stats == null);
            putSuppressions(m, active, t);
            m.put("linked_cards", linkedCards(t.markerId()));
            Reclassification r = last.get(t.templateId());
            m.put("reclassified", r != null);
            if (r != null) {
                m.put("reclassified_reason", r.reason());
                m.put("reclassified_at", r.createdAt() == null ? null : r.createdAt().toString());
            }
            shown.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("catalog_version", version);
        body.put("state", catalog.get().state());
        body.put("matching", matching);
        body.put("shown", shown.size());
        body.put("more", matching - shown.size());
        body.put("limit", page);
        body.put("templates", shown);
        body.put("note", "lines per day = lines / usable days, both summed over the devices that have the template "
                + "(device-days of the catalog's training window); chronic = present on at least "
                + Math.round(LogSeverity.CHRONIC_PRESENCE_SHARE * 100) + " % of at least " + LogSeverity.MIN_BASELINE_DAYS
                + " usable days; suppressions = active ones whose rule is this template or its marker; NOT_MEASURED = not read, "
                + "never zero");
        return Answer.ok(body);
    }

    /** The scenario cards derived from a template's marker (design section 9, linked cards): fixed ids and names, [] when none. */
    private static List<Map<String, Object>> linkedCards(String markerId) {
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        for (String id : LogScenarioCards.cardsForMarker(markerId)) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("card_id", id);
            c.put("name", LogScenarioCards.cardName(id));
            out.add(c);
        }
        return out;
    }

    /** The per-template baseline aggregates of the version, or {@code null} when the read failed (UNKNOWN, never empty). */
    private Map<String, TemplateStatAggregate> readStats(String version) {
        try {
            return repository.templateStatAggregates(version, LogSeverity.MIN_BASELINE_DAYS, LogSeverity.CHRONIC_PRESENCE_SHARE);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void putStats(Map<String, Object> m, TemplateStatAggregate a, boolean readFailed) {
        if (readFailed) {
            m.put("lines_per_day", null);
            m.put("lines_per_day_state", "NOT_MEASURED");
            m.put("stat_devices", null);
            m.put("chronic_devices", null);
            m.put("chronic_share", null);
            m.put("chronic_state", "NOT_MEASURED");
            return;
        }
        if (a == null || a.statDevices() == 0) {
            m.put("lines_per_day", null);
            m.put("lines_per_day_state", "NOT_MEASURED");
            m.put("stat_devices", 0);
            m.put("chronic_devices", 0);
            m.put("chronic_share", null);
            m.put("chronic_state", "NO_BASELINE");
            return;
        }
        if (a.usableDays() <= 0) {
            m.put("lines_per_day", null);
            m.put("lines_per_day_state", "NOT_MEASURED");
        } else {
            m.put("lines_per_day", new java.math.BigDecimal(a.lineCount())
                    .divide(new java.math.BigDecimal(a.usableDays()), 1, java.math.RoundingMode.HALF_UP).doubleValue());
            m.put("lines_per_day_state", "OK");
        }
        m.put("stat_devices", a.statDevices());
        m.put("chronic_devices", a.chronicDevices());
        m.put("chronic_share", (double) a.chronicDevices() / a.statDevices());
        m.put("chronic_state", "OK");
    }

    /** Active suppressions by rule kind and key at the injected clock; {@code null} when the read failed. */
    private Map<String, Integer> readActiveSuppressions() {
        try {
            Instant now = clock.instant();
            Map<String, Integer> out = new java.util.HashMap<>();
            for (SuppressionRow s : suppressions.list(false, now)) {
                if (!"ACTIVE".equals(s.state(now))) continue;
                out.merge(s.ruleKind() + "|" + s.ruleKey(), 1, Integer::sum);
            }
            return out;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void putSuppressions(Map<String, Object> m, Map<String, Integer> active, TemplateRow t) {
        if (active == null) {
            m.put("active_suppressions", null);
            m.put("suppressions_state", "NOT_MEASURED");
            return;
        }
        int n = active.getOrDefault(LogSuppressionRepository.RULE_KIND_TEMPLATE + "|" + t.templateId(), 0);
        if (t.markerId() != null) n += active.getOrDefault(LogSuppressionRepository.RULE_KIND_MARKER + "|" + t.markerId(), 0);
        m.put("active_suppressions", n);
        m.put("suppressions_state", "OK");
    }

    /**
     * Reclassifies the template named by the body's {@code template_id} in a DRAFT version: its S weight (0.05 to 1, at most two decimals), its class, or both, with a
     * reason of 8 to 500 characters. One transaction writes the row, the record and the recomputed digest; the freeze diff
     * then carries the change. A FROZEN version is refused 409, never edited. Reclassifying a layer-A marker template away from
     * S 1.0 is allowed and answered with {@code warning: LAYER_A_MARKER_RECLASSIFIED}. The caller has checked Security Admin.
     */
    public Answer reclassify(String actorFingerprint, String version, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return Answer.refused(403, "LOG_DETECTION_SETTINGS_NOT_PERMITTED", "No authenticated session.");
        }
        if (version == null || !VERSION.matcher(version).matches()) {
            return Answer.refused(400, "CATALOG_VERSION_INVALID", "A catalog version is cat- and a number.");
        }
        if (body == null) return Answer.refused(400, "TEMPLATE_RECLASSIFY_INVALID", "The body must carry a template id, a reason and a change.");
        String templateId = body.get("template_id") instanceof String t ? t : null;
        if (templateId == null || !TEMPLATE_ID.matcher(templateId).matches()) {
            return Answer.refused(400, "TEMPLATE_ID_INVALID", "A template id is t and 31 hex characters.");
        }
        for (String key : body.keySet()) {
            if (!RECLASSIFY_FIELDS.contains(key)) {
                return Answer.refused(400, "TEMPLATE_RECLASSIFY_INVALID", key + ": not a reclassification field");
            }
        }
        Double newS = null;
        if (body.get("s_weight") != null) {
            newS = parseS(body.get("s_weight"));
            if (newS == null) return Answer.refused(400, "S_WEIGHT_INVALID", "S is a number from 0.05 to 1 with at most two decimals.");
        }
        String newClass = null;
        if (body.get("template_class") != null) {
            if (!(body.get("template_class") instanceof String c) || !CLASSES.contains(c)) {
                return Answer.refused(400, "TEMPLATE_CLASS_INVALID", "The class is MARKER, VENDOR_SEVERITY or UNCLASSED.");
            }
            newClass = c;
        }
        String reason = body.get("reason") instanceof String r ? r.strip() : null;
        if (reason == null || reason.codePointCount(0, reason.length()) < REASON_MIN
                || reason.codePointCount(0, reason.length()) > REASON_MAX) {
            return Answer.refused(400, "REASON_INVALID", "The reason is " + REASON_MIN + " to " + REASON_MAX + " characters.");
        }
        if (newS == null && newClass == null) {
            return Answer.refused(400, "NO_CHANGE", "Give a new S weight, a new class, or both.");
        }
        Optional<CatalogRow> catalog = repository.catalog(version);
        if (catalog.isEmpty()) return Answer.refused(404, "CATALOG_NOT_FOUND", "No such catalog version.");
        if (catalog.get().frozen()) {
            return Answer.refused(409, "CATALOG_NOT_DRAFT", "Only a DRAFT version can be reclassified; a frozen version is never edited.");
        }
        TemplateRow current = repository.templates(version).stream().filter(t -> t.templateId().equals(templateId)).findFirst()
                .orElse(null);
        if (current == null) return Answer.refused(404, "TEMPLATE_NOT_FOUND", "No such template in this catalog version.");
        double toS = newS == null ? current.severityWeight() : newS;
        String toClass = newClass == null ? current.templateClass() : newClass;
        if (toClass.equals(current.templateClass()) && Math.abs(toS - current.severityWeight()) < 0.005) {
            return Answer.refused(400, "NO_CHANGE", "The template already has this class and S weight.");
        }
        ReclassifyOutcome out = catalogs.reclassify(actorFingerprint, version, templateId, toClass, toS, reason);
        if (!out.ok()) {
            return switch (out.status()) {
                case "CATALOG_NOT_FOUND" -> Answer.refused(404, out.status(), "No such catalog version.");
                case "TEMPLATE_NOT_FOUND" -> Answer.refused(404, out.status(), "No such template in this catalog version.");
                default -> Answer.refused(409, "CATALOG_NOT_DRAFT",
                        "Only a DRAFT version can be reclassified; a frozen version is never edited.");
            };
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("catalog_version", version);
        answer.put("template_id", templateId);
        answer.put("from", Map.of("template_class", out.before().templateClass(), "s_weight", out.before().severityWeight()));
        answer.put("to", Map.of("template_class", out.after().templateClass(), "s_weight", out.after().severityWeight()));
        answer.put("reclassified", true);
        answer.put("digest", out.digest());
        boolean lowered = out.before().severityWeight() >= 1.0 && (out.after().severityWeight() < 1.0
                || !out.after().templateClass().equals(out.before().templateClass()));
        if (out.before().markerId() != null && lowered) answer.put("warning", "LAYER_A_MARKER_RECLASSIFIED");
        return Answer.ok(answer);
    }

    /** S as a JSON number (or a numeric string) in 0.05..1 with at most two decimals; null when it is none. */
    private static Double parseS(Object value) {
        java.math.BigDecimal d;
        try {
            if (value instanceof Number n) {
                if (n instanceof Double || n instanceof Float) {
                    double v = n.doubleValue();
                    if (Double.isNaN(v) || Double.isInfinite(v)) return null;
                }
                d = new java.math.BigDecimal(n.toString());
            } else if (value instanceof String t && t.length() <= 12) {
                d = new java.math.BigDecimal(t.strip());
            } else {
                return null;
            }
        } catch (NumberFormatException e) {
            return null;
        }
        if (d.stripTrailingZeros().scale() > 2) return null;
        if (d.compareTo(new java.math.BigDecimal("0.05")) < 0 || d.compareTo(java.math.BigDecimal.ONE) > 0) return null;
        return d.doubleValue();
    }

    private static Object parse(String json) {
        if (json == null) return null;
        try {
            return JSON.readValue(json, Object.class);
        } catch (JsonProcessingException e) {
            return null;
        }
    }
}
