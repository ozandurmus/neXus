package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.Candidate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.ItemRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The review sample draw and labelling (design section 6.2 item 5) on a synthetic pool: strata sizes, determinism, no duplicates,
 * the shortfall, the refusals, representation, and the rule that the other labeller's label stays hidden until the caller's own.
 * The period is passed in and the draw reads no clock; the fixed clock below only names the default period and stamps rows.
 */
class ReviewSampleServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");
    private static final String PO = "actor-po-synthetic";
    private static final String AGENT = "actor-agent-synthetic";
    private static final String THIRD = "actor-third-synthetic";

    private final InMemoryLogReviewSampleRepository samples = new InMemoryLogReviewSampleRepository();
    private final InMemoryLogDetectionRepository findings = new InMemoryLogDetectionRepository();
    private final ReviewSampleService service = new ReviewSampleService(samples, findings, Clock.fixed(NOW, ZoneOffset.UTC), () -> 7L);

    private static String id(int n) {
        return String.format("%032x", n);
    }

    /** A pool of {@code n} findings: layer A (CRITICAL, ATTENTION, INFO by weight) and layer B (ATTENTION, INFO by score). */
    private void pool(int n) {
        samples.pool.clear();
        for (int i = 1; i <= n; i++) {
            boolean layerB = i % 4 == 0;
            String severity;
            double key;
            if (layerB) {
                severity = i % 8 == 0 ? "INFO" : "ATTENTION";
                key = severity.equals("INFO") ? 2 + (i % 17) : 20 + (i % 43);
            } else if (i % 100 == 1) {
                severity = "CRITICAL";
                key = 100;
            } else if (i % 3 == 0) {
                severity = "ATTENTION";
                key = 50 + (i % 40);
            } else {
                severity = "INFO";
                key = 5 + (i % 25);
            }
            samples.pool.add(new Candidate(id(i), layerB ? "B" : "A", severity, key));
        }
    }

    private static Map<String, Object> body(String from, String to, Object seed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("period_from", from);
        m.put("period_to", to);
        if (seed != null) m.put("seed", seed);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> sampleOf(Answer a) {
        assertTrue(a.isOk(), () -> String.valueOf(a.refusal()));
        return (Map<String, Object>) a.body().get("sample");
    }

    private List<ItemRow> drawn(Answer a) {
        return samples.items((String) sampleOf(a).get("sample_id"));
    }

    private Answer draw(Object seed) {
        return service.draw(PO, body("2026-11-08", "2026-12-05", seed));
    }

    private static long count(List<ItemRow> items, String stratum) {
        return items.stream().filter(i -> i.stratum().equals(stratum)).count();
    }

    @Test
    void aPoolOf400GivesTheThreeStrataOf40And40And20() {
        pool(400);
        Answer a = draw(11);
        List<ItemRow> items = drawn(a);
        assertEquals(100, items.size());
        assertEquals(40, count(items, "TOP_DECILE"));
        assertEquals(40, count(items, "RANDOM"));
        assertEquals(20, count(items, "BOTTOM_HALF"));
        Map<String, Object> s = sampleOf(a);
        assertEquals(100, s.get("item_count"));
        assertEquals(400, s.get("pool_size"));
        assertNull(s.get("shortfall_note"));
        assertEquals("LAYER_B_SCORE_OR_LAYER_A_SEVERITY_WEIGHT_X100", s.get("ordering_rule"));
        assertEquals(PO, s.get("created_by_actor_fingerprint"));
    }

    @Test
    void theTopDecileComesFromTheTopTenthAndTheBottomHalfFromTheLowestHalfByKey() {
        pool(400);
        List<ItemRow> items = drawn(draw(11));
        List<Candidate> ranked = new ArrayList<>(samples.pool);
        ranked.sort(java.util.Comparator.comparingDouble(Candidate::keyValue).reversed().thenComparing(Candidate::findingId));
        Set<String> top = ranked.subList(0, 40).stream().map(Candidate::findingId).collect(Collectors.toSet());
        Set<String> bottom = ranked.subList(200, 400).stream().map(Candidate::findingId).collect(Collectors.toSet());
        items.stream().filter(i -> i.stratum().equals("TOP_DECILE")).forEach(i -> assertTrue(top.contains(i.findingId())));
        items.stream().filter(i -> i.stratum().equals("BOTTOM_HALF")).forEach(i -> assertTrue(bottom.contains(i.findingId())));
        // ranks run 1..n inside a stratum, highest key first
        List<ItemRow> bottomItems = items.stream().filter(i -> i.stratum().equals("BOTTOM_HALF")).toList();
        for (int k = 0; k < bottomItems.size(); k++) assertEquals(k + 1, bottomItems.get(k).rankInStratum());
    }

    @Test
    void theSameSeedGivesTheSameDrawAndAnotherSeedAnotherOne() {
        pool(400);
        List<ItemRow> first = drawn(draw(5));
        List<ItemRow> again = drawn(draw(5));
        List<ItemRow> other = drawn(draw(6));
        assertEquals(first, again);
        assertNotEquals(first, other);
    }

    @Test
    void noFindingIsDrawnTwice() {
        pool(400);
        List<ItemRow> items = drawn(draw(3));
        assertEquals(items.size(), new HashSet<>(items.stream().map(ItemRow::findingId).toList()).size());
        pool(120);
        List<ItemRow> small = drawn(draw(3));
        assertEquals(small.size(), new HashSet<>(small.stream().map(ItemRow::findingId).toList()).size());
    }

    @Test
    void aPoolOf60FillsWhatItCanAndSaysWhatItCouldNotNeverPadding() {
        pool(60);
        Answer a = draw(9);
        List<ItemRow> items = drawn(a);
        assertEquals(60, items.size());
        assertEquals(6, count(items, "TOP_DECILE"));
        assertEquals(20, count(items, "BOTTOM_HALF"));
        assertEquals(34, count(items, "RANDOM"));
        String note = (String) sampleOf(a).get("shortfall_note");
        assertTrue(note.contains("TOP_DECILE held 6 of 40"), note);
        assertTrue(note.contains("RANDOM held 34 of 40"), note);
        assertFalse(note.contains("BOTTOM_HALF"), note);
        assertEquals(60, sampleOf(a).get("item_count"));
    }

    @Test
    void anEmptyPeriodIsARefusalNotAnEmptySample() {
        Answer a = draw(1);
        assertFalse(a.isOk());
        assertEquals(409, a.refusal().status());
        assertEquals("REVIEW_SAMPLE_PERIOD_EMPTY", a.refusal().code());
        assertTrue(samples.samples.isEmpty());
    }

    @Test
    void suppressedFindingsAreNeverDrawn() {
        pool(400);
        Set<String> held = new HashSet<>();
        for (int i = 1; i <= 400; i += 2) held.add(id(i));
        samples.suppressed.addAll(held);
        Answer a = draw(2);
        List<ItemRow> items = drawn(a);
        // 200 findings are left: the top decile holds 20 (asked 40), so the sample is 80 and says so
        assertEquals(80, items.size());
        items.forEach(i -> assertFalse(held.contains(i.findingId()), i.findingId()));
        assertEquals(200, sampleOf(a).get("pool_size"));
        assertTrue(((String) sampleOf(a).get("shortfall_note")).contains("TOP_DECILE held 20 of 40"));
    }

    @Test
    void everyLayerAndSeverityOfThePoolIsRepresentedEvenWhenRare() {
        pool(2000);
        // Two CRITICAL layer A findings and one layer B UNKNOWN finding sit at the very bottom of a pool of 2000: a plain draw
        // misses them in most seeds, and the draw still carries one of each group.
        samples.pool.removeIf(c -> c.severity().equals("CRITICAL"));
        samples.pool.add(new Candidate(id(5001), "A", "CRITICAL", 1.0));
        samples.pool.add(new Candidate(id(5002), "A", "CRITICAL", 1.0));
        samples.pool.add(new Candidate(id(5003), "B", "UNKNOWN", 1.0));
        for (int seed = 0; seed < 25; seed++) {
            List<ItemRow> items = drawn(draw(seed));
            Set<String> inSample = items.stream().map(ItemRow::findingId).collect(Collectors.toSet());
            Set<String> groupsInPool = samples.pool.stream().map(c -> c.layer() + "/" + c.severity()).collect(Collectors.toSet());
            Set<String> groupsInSample = samples.pool.stream().filter(c -> inSample.contains(c.findingId()))
                    .map(c -> c.layer() + "/" + c.severity()).collect(Collectors.toSet());
            assertEquals(groupsInPool, groupsInSample, "seed " + seed);
        }
    }

    @Test
    void aTinyPoolIsDrawnOnceInFullAndTheShortfallIsSaid() {
        pool(10);
        Answer a = draw(4);
        assertEquals(10, drawn(a).size());
        String note = (String) sampleOf(a).get("shortfall_note");
        assertTrue(note.contains("TOP_DECILE held 1 of 40"), note);
        assertFalse(note.contains("not represented"), note);
    }

    @Test
    void theDefaultPeriodIsThe28DaysThatEndYesterdayAndTheDrawSaysSo() {
        pool(50);
        LocalDate[] period = service.defaultPeriod();
        assertEquals(LocalDate.parse("2026-11-08"), period[0]);
        assertEquals(LocalDate.parse("2026-12-05"), period[1]);
        Answer a = service.draw(PO, Map.of());
        assertEquals("2026-11-08", sampleOf(a).get("period_from"));
        assertEquals("2026-12-05", sampleOf(a).get("period_to"));
        assertEquals(7L, sampleOf(a).get("seed"));
    }

    @Test
    void periodAndSeedAndBodyAreChecked() {
        pool(50);
        assertEquals("REVIEW_SAMPLE_PERIOD_NOT_CLOSED", service.draw(PO, body("2026-11-08", "2026-12-06", 1)).refusal().code());
        assertEquals("REVIEW_SAMPLE_PERIOD_INVALID", service.draw(PO, body("2026-12-05", "2026-11-08", 1)).refusal().code());
        assertEquals("REVIEW_SAMPLE_PERIOD_INVALID", service.draw(PO, body("yesterday", "2026-11-08", 1)).refusal().code());
        assertEquals("REVIEW_SAMPLE_PERIOD_TOO_LONG", service.draw(PO, body("2026-01-01", "2026-12-05", 1)).refusal().code());
        assertEquals("REVIEW_SAMPLE_SEED_INVALID", draw(-1).refusal().code());
        assertEquals("REVIEW_SAMPLE_SEED_INVALID", draw(1.5).refusal().code());
        assertEquals("REVIEW_SAMPLE_SEED_INVALID", draw("7").refusal().code());
        Map<String, Object> extra = body("2026-11-08", "2026-12-05", 1);
        extra.put("note", "free text");
        Answer refused = service.draw(PO, extra);
        assertEquals("REVIEW_SAMPLE_BODY_INVALID", refused.refusal().code());
        assertFalse(refused.refusal().message().contains("free text"));
        assertEquals(0, samples.poolReads, "a refusal reads no pool");
        assertEquals(403, service.draw(null, body("2026-11-08", "2026-12-05", 1)).refusal().status());
    }

    // ---- labelling

    private String drawSample() {
        pool(60);
        for (Candidate c : samples.pool) {
            findings.upsertFinding(finding(c));
        }
        return (String) sampleOf(draw(1)).get("sample_id");
    }

    private static FindingRow finding(Candidate c) {
        LocalDate day = LocalDate.parse("2026-12-01");
        return new FindingRow(c.findingId(), "FW-TANGO-04", "cp_messages", "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "", day,
                day.atTime(1, 0), day.atTime(2, 0), c.severity(), "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false,
                false, List.of(), "0123456789abcdef", "NOT_EVALUABLE", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1",
                "p1-config-1", "OPEN", null, null, NOW, NOW);
    }

    private static Map<String, Object> label(String findingId, String word) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("finding_id", findingId);
        m.put("label", word);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> item(Answer detail, String findingId) {
        return ((List<Map<String, Object>>) detail.body().get("items")).stream()
                .filter(i -> i.get("finding_id").equals(findingId)).findFirst().orElseThrow();
    }

    @Test
    void theOtherLabellersLabelStaysHiddenUntilTheCallerHasLabelledThatItem() {
        String sample = drawSample();
        String first = samples.items(sample).get(0).findingId();
        String second = samples.items(sample).get(1).findingId();
        assertEquals("CREATED", service.label(AGENT, sample, label(first, "NOISE")).body().get("outcome"));
        assertEquals("CREATED", service.label(AGENT, sample, label(second, "ACTIONABLE")).body().get("outcome"));

        Map<String, Object> before = item(service.sample(PO, sample), first);
        assertEquals(1, before.get("labelled_by_count"));
        assertEquals(false, before.get("i_labelled"));
        assertNull(before.get("my_label"));
        assertNull(before.get("other_label"), "the other labeller's label is hidden before the caller's own");
        assertEquals(List.of("LABELLER_1"), before.get("labelled_by"));

        service.label(PO, sample, label(first, "ACTIONABLE"));
        Map<String, Object> after = item(service.sample(PO, sample), first);
        assertEquals(true, after.get("i_labelled"));
        assertEquals("ACTIONABLE", after.get("my_label"));
        assertEquals("NOISE", after.get("other_label"));
        // the second item is still hidden for PO
        assertNull(item(service.sample(PO, sample), second).get("other_label"));
    }

    @Test
    void aLabelChangesOnlyTheCallersOwnLabelAndAThirdLabellerIsRefused() {
        String sample = drawSample();
        String f = samples.items(sample).get(0).findingId();
        service.label(AGENT, sample, label(f, "NOISE"));
        service.label(PO, sample, label(f, "ACTIONABLE"));
        assertEquals("CHANGED", service.label(PO, sample, label(f, "INFORMATIVE")).body().get("outcome"));
        assertEquals("UNCHANGED", service.label(PO, sample, label(f, "INFORMATIVE")).body().get("outcome"));
        Answer third = service.label(THIRD, sample, label(f, "NOISE"));
        assertEquals(409, third.refusal().status());
        assertEquals("REVIEW_SAMPLE_LABELLERS_FULL", third.refusal().code());
        // the agent's own label did not move when PO changed theirs
        String agentLabel = samples.labels(sample).stream().filter(l -> l.labeller().equals(AGENT)).findFirst().orElseThrow().label();
        assertEquals("NOISE", agentLabel);
    }

    @Test
    void aLabelBodyIsOneFindingAndOneWordAndNothingElse() {
        String sample = drawSample();
        String f = samples.items(sample).get(0).findingId();
        Map<String, Object> withNote = label(f, "NOISE");
        withNote.put("note", "this is the raw line text");
        Answer extra = service.label(PO, sample, withNote);
        assertEquals("REVIEW_LABEL_BODY_INVALID", extra.refusal().code());
        assertFalse(extra.refusal().message().contains("raw line"));
        assertEquals("REVIEW_LABEL_INVALID", service.label(PO, sample, label(f, "MAYBE")).refusal().code());
        assertEquals("REVIEW_LABEL_INVALID", service.label(PO, sample, label(f, "noise")).refusal().code());
        assertEquals("FINDING_ID_INVALID", service.label(PO, sample, label("../x", "NOISE")).refusal().code());
        assertEquals("REVIEW_SAMPLE_ITEM_NOT_FOUND", service.label(PO, sample, label(id(9999), "NOISE")).refusal().code());
        assertEquals("REVIEW_SAMPLE_NOT_FOUND", service.label(PO, "00000000-0000-0000-0000-000000000000", label(f, "NOISE")).refusal().code());
        assertEquals("REVIEW_SAMPLE_ID_INVALID", service.label(PO, "x", label(f, "NOISE")).refusal().code());
        assertEquals(403, service.label(null, sample, label(f, "NOISE")).refusal().status());
        assertTrue(samples.labels(sample).isEmpty());
    }

    @Test
    @SuppressWarnings("unchecked")
    void theResultNamesLabellersByRefAndShowsProgressPerLabeller() {
        String sample = drawSample();
        List<ItemRow> items = samples.items(sample);
        for (int i = 0; i < 12; i++) service.label(PO, sample, label(items.get(i).findingId(), "ACTIONABLE"));
        for (int i = 0; i < 5; i++) service.label(AGENT, sample, label(items.get(i).findingId(), i % 2 == 0 ? "ACTIONABLE" : "NOISE"));
        Answer detail = service.sample(PO, sample);
        List<Map<String, Object>> labellers = (List<Map<String, Object>>) detail.body().get("labellers");
        assertEquals(2, labellers.size());
        Map<String, Object> you = labellers.stream().filter(l -> Boolean.TRUE.equals(l.get("is_you"))).findFirst().orElseThrow();
        assertEquals("12 of 60 labelled", you.get("progress"));
        assertTrue(labellers.stream().anyMatch(l -> "5 of 60 labelled".equals(l.get("progress"))));
        assertFalse(detail.body().toString().contains(AGENT), "the other labeller is a ref, never a fingerprint");
        Answer result = service.result(PO, sample);
        assertTrue(result.isOk());
        assertEquals(2, result.body().get("labellers"));
        assertEquals("IN_PROGRESS", result.body().get("labelling_state"));
        assertEquals("PROVISIONAL", result.body().get("status"));
    }

    @Test
    void anUnknownSampleIsNotFoundAndAnItemWhoseFindingIsGoneSaysSo() {
        assertEquals("REVIEW_SAMPLE_NOT_FOUND", service.sample(PO, "00000000-0000-0000-0000-000000000000").refusal().code());
        assertEquals("REVIEW_SAMPLE_NOT_FOUND", service.result(PO, "00000000-0000-0000-0000-000000000000").refusal().code());
        pool(60);
        String sample = (String) sampleOf(draw(1)).get("sample_id");
        Map<String, Object> first = item(service.sample(PO, sample), samples.items(sample).get(0).findingId());
        assertEquals("NOT_STORED", first.get("finding_state"));
        assertNull(first.get("finding"));
    }
}
