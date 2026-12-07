package com.securityexpert.nexus.ui2.service.logdetect;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.LabelOutcome;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.LabelRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.SampleRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The review sample of the log detection shadow period (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6):
 * draw a stratified sample of findings of one closed period, let two labellers label it, and show the precision proxy against the
 * PROVISIONAL targets. The controller has already checked the role of the session (draw: security_admin; label: operation_admin
 * and above; never aiview); this class checks the content. Every refusal is a closed code with a fixed sentence and echoes nothing
 * of the input. A labeller is the authenticated actor, never a typed name; the other labeller's label is not shown to a caller who
 * has not labelled that item. The draw itself ({@link ReviewSampleDraw}) reads no clock; the clock is read only to name the default
 * period and to stamp the rows.
 */
public final class ReviewSampleService {
    public static final int DEFAULT_PERIOD_DAYS = 28;
    public static final int MAX_PERIOD_DAYS = 180;
    /** Seeds stay within what a browser number holds exactly, so the screen and the CLI can pass one back. */
    public static final long MAX_SEED = 9_007_199_254_740_991L;
    private static final Pattern FINDING_ID = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern SAMPLE_ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Set<String> DRAW_KEYS = Set.of("period_from", "period_to", "seed");
    private static final Set<String> LABEL_KEYS = Set.of("finding_id", "label");
    private static final ZoneId DAY_ZONE = ZoneId.of("Europe/Istanbul");

    private final LogReviewSampleRepository samples;
    private final LogDetectionRepository findings;
    private final Clock clock;
    private final LongSupplier seedSource;

    public ReviewSampleService(LogReviewSampleRepository samples, LogDetectionRepository findings, Clock clock) {
        this(samples, findings, clock, () -> new SecureRandom().nextLong() & MAX_SEED);
    }

    public ReviewSampleService(LogReviewSampleRepository samples, LogDetectionRepository findings, Clock clock, LongSupplier seedSource) {
        this.samples = Objects.requireNonNull(samples, "samples");
        this.findings = Objects.requireNonNull(findings, "findings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.seedSource = Objects.requireNonNull(seedSource, "seedSource");
    }

    /** The default period: the 28 days that end yesterday (device-local day of the service). */
    public LocalDate[] defaultPeriod() {
        LocalDate yesterday = LocalDate.now(clock.withZone(DAY_ZONE)).minusDays(1);
        return new LocalDate[] {yesterday.minusDays(DEFAULT_PERIOD_DAYS - 1L), yesterday};
    }

    public Answer draw(String actor, Map<String, Object> body) {
        if (actor == null || actor.isBlank()) return refused(403, "REVIEW_SAMPLE_NOT_PERMITTED", "No authenticated session.");
        Map<String, Object> in = body == null ? Map.of() : body;
        for (String key : in.keySet()) {
            if (!DRAW_KEYS.contains(key)) return refused(400, "REVIEW_SAMPLE_BODY_INVALID", "The body holds a field that is not part of a draw.");
        }
        LocalDate from;
        LocalDate to;
        if (in.get("period_from") == null && in.get("period_to") == null) {
            LocalDate[] period = defaultPeriod();
            from = period[0];
            to = period[1];
        } else {
            from = date(in.get("period_from"));
            to = date(in.get("period_to"));
            if (from == null || to == null) {
                return refused(400, "REVIEW_SAMPLE_PERIOD_INVALID", "The period is two dates, period_from and period_to, as yyyy-MM-dd.");
            }
        }
        if (to.isBefore(from)) return refused(400, "REVIEW_SAMPLE_PERIOD_INVALID", "period_to is before period_from.");
        if (to.toEpochDay() - from.toEpochDay() + 1 > MAX_PERIOD_DAYS) {
            return refused(400, "REVIEW_SAMPLE_PERIOD_TOO_LONG", "The period is at most " + MAX_PERIOD_DAYS + " days.");
        }
        if (!to.isBefore(LocalDate.now(clock.withZone(DAY_ZONE)))) {
            return refused(400, "REVIEW_SAMPLE_PERIOD_NOT_CLOSED", "The period must be closed: period_to is yesterday or earlier.");
        }
        long seed;
        if (in.get("seed") == null) {
            seed = seedSource.getAsLong();
        } else if (in.get("seed") instanceof Number n && n.doubleValue() == Math.rint(n.doubleValue()) && n.longValue() >= 0
                && n.longValue() <= MAX_SEED) {
            seed = n.longValue();
        } else {
            return refused(400, "REVIEW_SAMPLE_SEED_INVALID", "The seed is a whole number from 0 to " + MAX_SEED + ".");
        }
        List<LogReviewSampleRepository.Candidate> pool = samples.pool(from, to);
        if (pool.isEmpty()) {
            return refused(409, "REVIEW_SAMPLE_PERIOD_EMPTY",
                    "The period holds no finding that is not suppressed, so there is nothing to sample.");
        }
        ReviewSampleDraw.Result drawn = ReviewSampleDraw.draw(pool, seed);
        SampleRow row = new SampleRow(java.util.UUID.randomUUID().toString(), from, to, seed, LogReviewSampleRepository.ORDERING_RULE,
                pool.size(), actor, clock.instant(), drawn.items().size(), drawn.shortfallNote());
        SampleRow stored = samples.create(actor, row, drawn.items());
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("sample", shape(stored, drawn.items()));
        return Answer.ok(answer);
    }

    public Answer list() {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (SampleRow r : samples.list(LogReviewSampleRepository.MAX_LIST)) rows.add(shape(r, null));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("samples", rows);
        body.put("counts", "review samples, newest first, at most " + LogReviewSampleRepository.MAX_LIST);
        return Answer.ok(body);
    }

    /** One sample with its items, the caller's own labels and who has labelled; never another labeller's label before the caller's own. */
    public Answer sample(String callerActor, String sampleId) {
        Answer invalid = checkId(sampleId);
        if (invalid != null) return invalid;
        Optional<SampleRow> sample = samples.find(sampleId);
        if (sample.isEmpty()) return refused(404, "REVIEW_SAMPLE_NOT_FOUND", "No such review sample.");
        List<ItemRow> items = samples.items(sampleId);
        List<LabelRow> labels = samples.labels(sampleId);
        List<String> labellers = labellers(labels);
        int me = callerActor == null ? -1 : labellers.indexOf(callerActor);

        Map<String, Map<Integer, String>> byItem = new HashMap<>();
        for (LabelRow l : labels) byItem.computeIfAbsent(l.findingId(), k -> new HashMap<>()).put(labellers.indexOf(l.labeller()), l.label());

        List<Map<String, Object>> rows = new ArrayList<>();
        for (ItemRow i : items) {
            Map<Integer, String> given = byItem.getOrDefault(i.findingId(), Map.of());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("finding_id", i.findingId());
            m.put("stratum", i.stratum());
            m.put("rank_in_stratum", i.rankInStratum());
            m.put("key_value", i.keyValue());
            Optional<FindingRow> found = findings.finding(i.findingId());
            if (found.isPresent()) {
                m.put("finding", summary(found.get()));
                m.put("finding_state", "STORED");
            } else {
                m.put("finding", null);
                m.put("finding_state", "NOT_STORED");
            }
            String mine = me < 0 ? null : given.get(me);
            m.put("labelled_by_count", given.size());
            List<String> refs = new ArrayList<>();
            for (Integer k : new TreeSet<>(given.keySet())) refs.add("LABELLER_" + (k + 1));
            m.put("labelled_by", refs);
            m.put("i_labelled", mine != null);
            m.put("my_label", mine);
            // The other labeller's label appears only once the caller has labelled this item.
            String other = null;
            if (mine != null) {
                for (Map.Entry<Integer, String> e : given.entrySet()) {
                    if (e.getKey() != me) other = e.getValue();
                }
            }
            m.put("other_label", other);
            rows.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sample", shape(sample.get(), items));
        body.put("labellers", labellerProgress(labellers, labels, items.size(), me));
        body.put("items", rows);
        body.put("counts", "items of the sample; labelled_by_count counts labellers who labelled the item; the other labeller's label is shown "
                + "only after you have labelled the item");
        return Answer.ok(body);
    }

    public Answer label(String actor, String sampleId, Map<String, Object> body) {
        if (actor == null || actor.isBlank()) return refused(403, "REVIEW_LABEL_NOT_PERMITTED", "No authenticated session.");
        Answer invalid = checkId(sampleId);
        if (invalid != null) return invalid;
        if (body == null || body.isEmpty()) return refused(400, "REVIEW_LABEL_BODY_INVALID", "The body must name a finding and a label.");
        for (String key : body.keySet()) {
            if (!LABEL_KEYS.contains(key)) {
                return refused(400, "REVIEW_LABEL_BODY_INVALID", "The body holds a field that is not part of a label; a label is one word.");
            }
        }
        if (!(body.get("finding_id") instanceof String findingId) || !FINDING_ID.matcher(findingId).matches()) {
            return refused(400, "FINDING_ID_INVALID", "The finding id is not a valid opaque identifier.");
        }
        if (!(body.get("label") instanceof String label) || !LogReviewSampleRepository.LABELS.contains(label)) {
            return refused(400, "REVIEW_LABEL_INVALID", "The label is ACTIONABLE, INFORMATIVE, NOISE or CANNOT_TELL.");
        }
        if (samples.find(sampleId).isEmpty()) return refused(404, "REVIEW_SAMPLE_NOT_FOUND", "No such review sample.");
        LabelOutcome outcome = samples.putLabel(actor, sampleId, findingId, label, clock.instant());
        if (outcome == LabelOutcome.NOT_IN_SAMPLE) return refused(404, "REVIEW_SAMPLE_ITEM_NOT_FOUND", "That finding is not an item of this sample.");
        if (outcome == LabelOutcome.LABELLERS_FULL) {
            return refused(409, "REVIEW_SAMPLE_LABELLERS_FULL", "This sample already has its two labellers; a third cannot label it.");
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("finding_id", findingId);
        answer.put("label", label);
        answer.put("outcome", outcome.name());
        return Answer.ok(answer);
    }

    public Answer result(String callerActor, String sampleId) {
        Answer invalid = checkId(sampleId);
        if (invalid != null) return invalid;
        Optional<SampleRow> sample = samples.find(sampleId);
        if (sample.isEmpty()) return refused(404, "REVIEW_SAMPLE_NOT_FOUND", "No such review sample.");
        List<LabelRow> labels = samples.labels(sampleId);
        List<String> labellers = labellers(labels);
        List<ReviewSampleResult.Item> items = new ArrayList<>();
        for (ItemRow i : samples.items(sampleId)) {
            String severity = findings.finding(i.findingId()).map(FindingRow::severity).orElse("UNKNOWN");
            items.add(new ReviewSampleResult.Item(i.findingId(), severity, i.stratum()));
        }
        List<ReviewSampleResult.Label> given = new ArrayList<>();
        for (LabelRow l : labels) given.add(new ReviewSampleResult.Label(l.findingId(), labellers.indexOf(l.labeller()), l.label()));
        Map<String, Object> result = new LinkedHashMap<>(ReviewSampleResult.compute(items, given, labellers.size()));
        result.put("sample", shape(sample.get(), null));
        int me = callerActor == null ? -1 : labellers.indexOf(callerActor);
        result.put("your_ref", me < 0 ? null : "LABELLER_" + (me + 1));
        result.put("independence_note", "Read the result after you have finished labelling: it shows the other labeller's counts, and the "
                + "design asks for independent labels.");
        return Answer.ok(result);
    }

    /** The labellers of a sample in a fixed order (sorted by actor fingerprint), so LABELLER_1 and LABELLER_2 are stable. */
    private static List<String> labellers(List<LabelRow> labels) {
        return new ArrayList<>(new TreeSet<>(labels.stream().map(LabelRow::labeller).toList()));
    }

    private static List<Map<String, Object>> labellerProgress(List<String> labellers, List<LabelRow> labels, int items, int me) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (int k = 0; k < labellers.size(); k++) {
            String who = labellers.get(k);
            long n = labels.stream().filter(l -> l.labeller().equals(who)).count();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ref", "LABELLER_" + (k + 1));
            m.put("is_you", k == me);
            m.put("labelled", n);
            m.put("of", items);
            m.put("progress", n + " of " + items + " labelled");
            out.add(m);
        }
        return out;
    }

    private static Map<String, Object> shape(SampleRow r, List<ItemRow> items) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sample_id", r.sampleId());
        m.put("period_from", r.periodFrom().toString());
        m.put("period_to", r.periodTo().toString());
        m.put("seed", r.seed());
        m.put("ordering_rule", r.orderingRule());
        m.put("ordering_rule_note", "orders findings for the top-decile and bottom-half strata: the layer B score, or for a layer A finding "
                + "(it has no score) its severity weight x 100; an engineering choice");
        m.put("pool_size", r.poolSize());
        m.put("pool_counts", "findings of the period that were not SUPPRESSED when the sample was drawn");
        m.put("item_count", r.itemCount());
        m.put("asked", Map.of("TOP_DECILE", ReviewSampleDraw.TOP_ASKED, "RANDOM", ReviewSampleDraw.RANDOM_ASKED,
                "BOTTOM_HALF", ReviewSampleDraw.BOTTOM_ASKED));
        if (items != null) {
            Map<String, Object> drawn = new LinkedHashMap<>();
            for (String stratum : List.of("TOP_DECILE", "RANDOM", "BOTTOM_HALF")) {
                drawn.put(stratum, items.stream().filter(i -> i.stratum().equals(stratum)).count());
            }
            m.put("drawn", drawn);
        }
        m.put("shortfall_note", r.shortfallNote());
        m.put("created_by_actor_fingerprint", r.createdBy());
        m.put("created_at", r.createdAt().toString());
        return m;
    }

    /** The masked finding summary of an item: the keys of the findings list the labeller reads, with the same names so the same masking applies. */
    private static Map<String, Object> summary(FindingRow row) {
        Map<String, Object> full = LogFindingReadService.finding(row);
        Map<String, Object> m = new LinkedHashMap<>();
        for (String key : List.of("finding_id", "device_id", "source_key", "phase", "layer", "rule_id", "kind", "marker_id", "key_token",
                "window_day", "severity", "severity_rule", "score", "layer_b", "provenance", "counts", "labels", "coverage_state",
                "review_state")) {
            if (full.containsKey(key)) m.put(key, full.get(key));
        }
        return m;
    }

    private static Answer checkId(String sampleId) {
        if (sampleId == null || !SAMPLE_ID.matcher(sampleId).matches()) {
            return refused(400, "REVIEW_SAMPLE_ID_INVALID", "The sample id is not a valid identifier.");
        }
        return null;
    }

    private static LocalDate date(Object value) {
        if (!(value instanceof String s)) return null;
        try {
            return LocalDate.parse(s);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Answer refused(int status, String code, String message) {
        return Answer.refused(status, code, message);
    }
}
