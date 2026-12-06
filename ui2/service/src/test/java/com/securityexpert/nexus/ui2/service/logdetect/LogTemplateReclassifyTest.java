package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.http.ResponseEntity;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingController;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Reclassifying a template in a DRAFT catalog version (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3): the row, the
 * record and the digest change together, a FROZEN version is never touched, every refusal writes nothing, and the freeze
 * diff carries the class change marked {@code reclassified}. Synthetic templates only.
 */
class LogTemplateReclassifyTest {
    private static final Instant NOW = Instant.parse("2026-11-29T09:00:00Z");
    private static final String ACTOR = "actor-synthetic-security-admin";
    private static final String SRC = "cp_messages";
    private static final String T1 = "t" + "0".repeat(30) + "1";
    private static final String T2 = "t" + "0".repeat(30) + "2";
    private static final String MARKER_T = "t" + "0".repeat(30) + "3";

    private LayerBG1GoldenTest.Rig rig;
    private LogCatalogAdmin admin;

    private static TemplateRow row(String version, String id, String text, String marker, double s, String klass) {
        return new TemplateRow(version, id, SRC, text, text, 4, marker, s, klass, "MEASURED", 100, 3, 10, null);
    }

    @BeforeEach
    void setUp(@TempDir Path dir) throws Exception {
        rig = new LayerBG1GoldenTest.Rig(dir);
        admin = new LogCatalogAdmin(rig.catalogs(), rig.repo, new InMemoryLogSuppressionRepository(), Runnable::run, Clock.fixed(NOW, ZoneOffset.UTC));
        // cat-1 FROZEN (the active version) and cat-2 DRAFT hold the same three templates.
        List<TemplateRow> v1 = List.of(row("cat-1", T1, "kernel: <*> link is down", null, 0.30, "UNCLASSED"),
                row("cat-1", T2, "sshd: login failed for <*>", null, 0.50, "VENDOR_SEVERITY"),
                row("cat-1", MARKER_T, "kernel: DIMM <*> uncorrectable error", "hw.dimm.uce", 1.0, "MARKER"));
        List<TemplateRow> v2 = v1.stream().map(t -> row("cat-2", t.templateId(), t.templateText(), t.markerId(), t.severityWeight(),
                t.templateClass())).toList();
        rig.repo.catalogs.put("cat-1", new CatalogRow("cat-1", "FROZEN", null, "{}", LogCatalogBuilder.digest(v1), 3, "{}", NOW, NOW));
        rig.repo.templates.put("cat-1", v1);
        rig.repo.catalogs.put("cat-2", new CatalogRow("cat-2", "DRAFT", null, "{}", LogCatalogBuilder.digest(v2), 3, "{}", NOW, null));
        rig.repo.templates.put("cat-2", v2);
    }

    private static Map<String, Object> body(Object s, Object klass, Object reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (s != null) m.put("s_weight", s);
        if (klass != null) m.put("template_class", klass);
        if (reason != null) m.put("reason", reason);
        return m;
    }

    /** The route is per version; the template id is a body field (a gate route carries at most one wildcard). */
    private Answer r(String actor, String version, String templateId, Map<String, Object> body) {
        Map<String, Object> withId = new LinkedHashMap<>(body);
        if (templateId != null) withId.put("template_id", templateId);
        return admin.reclassify(actor, version, withId);
    }

    private static Map<String, Object> withId(Map<String, Object> body) {
        body.put("template_id", T1);
        return body;
    }

    private TemplateRow stored(String version, String id) {
        return rig.repo.templates(version).stream().filter(t -> t.templateId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void reclassifyUpdatesTheRowTheRecordAndTheDigestInOneStep() {
        String digestBefore = rig.repo.catalog("cat-2").orElseThrow().digest();
        Answer a = r(ACTOR, "cat-2", T1, body(0.8, "VENDOR_SEVERITY", "serious on this platform"));
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        assertEquals(Map.of("template_class", "UNCLASSED", "s_weight", 0.3), a.body().get("from"));
        assertEquals(Map.of("template_class", "VENDOR_SEVERITY", "s_weight", 0.8), a.body().get("to"));
        assertNull(a.body().get("warning"));
        assertEquals(0.8, stored("cat-2", T1).severityWeight());
        assertEquals("VENDOR_SEVERITY", stored("cat-2", T1).templateClass());
        var records = rig.repo.reclassifications("cat-2");
        assertEquals(1, records.size());
        assertEquals("UNCLASSED", records.get(0).fromClass());
        assertEquals(0.3, records.get(0).fromS());
        assertEquals(0.8, records.get(0).toS());
        assertEquals("serious on this platform", records.get(0).reason());
        assertEquals(ACTOR, records.get(0).actor());
        CatalogRow after = rig.repo.catalog("cat-2").orElseThrow();
        assertNotEquals(digestBefore, after.digest());
        assertEquals(LogCatalogBuilder.digest(rig.repo.templates("cat-2")), after.digest(), "the digest matches the final rows");
        assertEquals(after.digest(), a.body().get("digest"));
        assertEquals("DRAFT", after.state());
        assertEquals(0.3, stored("cat-1", T1).severityWeight(), "the frozen version is untouched");
    }

    @Test
    void anSOnlyOrClassOnlyChangeKeepsTheOtherValueAndASecondChangeKeepsBothRecords() {
        assertTrue(r(ACTOR, "cat-2", T2, body(0.1, null, "routine noise here")).isOk());
        assertEquals("VENDOR_SEVERITY", stored("cat-2", T2).templateClass());
        assertEquals(0.1, stored("cat-2", T2).severityWeight());
        assertTrue(r(ACTOR, "cat-2", T2, body(null, "UNCLASSED", "no vendor severity here")).isOk());
        assertEquals(0.1, stored("cat-2", T2).severityWeight());
        // a change back to the original values is allowed and recorded
        assertTrue(r(ACTOR, "cat-2", T2, body(0.5, "VENDOR_SEVERITY", "undo the two changes")).isOk());
        assertEquals(3, rig.repo.reclassifications("cat-2").size());
        assertEquals(0.5, stored("cat-2", T2).severityWeight());
        assertEquals(LogCatalogBuilder.digest(rig.repo.templates("cat-2")), rig.repo.catalog("cat-2").orElseThrow().digest());
        // the list shows the last reason
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> shown = (List<Map<String, Object>>) admin.templates("cat-2", null, "sshd", null).body().get("templates");
        assertEquals(1, shown.size());
        assertEquals(true, shown.get(0).get("reclassified"));
        assertEquals("undo the two changes", shown.get(0).get("reclassified_reason"));
    }

    @Test
    void aFrozenVersionIsNeverEditedAndNothingIsWritten() {
        Answer a = r(ACTOR, "cat-1", T1, body(0.9, null, "try to edit a frozen version"));
        assertEquals(409, a.refusal().status());
        assertEquals("CATALOG_NOT_DRAFT", a.refusal().code());
        assertEquals(0.3, stored("cat-1", T1).severityWeight());
        assertTrue(rig.repo.reclassifications("cat-1").isEmpty());
    }

    @Test
    void invalidInputWritesNothing() {
        String thirtyChars = "x".repeat(8);
        Object[][] cases = {
                {body(0.04, null, thirtyChars), "S_WEIGHT_INVALID"},
                {body(1.01, null, thirtyChars), "S_WEIGHT_INVALID"},
                {body(0.123, null, thirtyChars), "S_WEIGHT_INVALID"},
                {body("high", null, thirtyChars), "S_WEIGHT_INVALID"},
                {body(true, null, thirtyChars), "S_WEIGHT_INVALID"},
                {body(null, "CRITICAL", thirtyChars), "TEMPLATE_CLASS_INVALID"},
                {body(null, 7, thirtyChars), "TEMPLATE_CLASS_INVALID"},
                {body(0.4, null, null), "REASON_INVALID"},
                {body(0.4, null, "short"), "REASON_INVALID"},
                {body(0.4, null, "   padded   "), "REASON_INVALID"},
                {body(0.4, null, "y".repeat(501)), "REASON_INVALID"},
                {body(null, null, thirtyChars), "NO_CHANGE"},
                {body(0.3, "UNCLASSED", thirtyChars), "NO_CHANGE"},
                {body(0.3, null, thirtyChars), "NO_CHANGE"},
        };
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked")
            Answer a = r(ACTOR, "cat-2", T1, (Map<String, Object>) c[0]);
            assertEquals(400, a.refusal().status(), c[0].toString());
            assertEquals(c[1], a.refusal().code(), c[0].toString());
        }
        Map<String, Object> extra = body(0.4, null, thirtyChars);
        extra.put("template_class_from", "MARKER");
        assertEquals("TEMPLATE_RECLASSIFY_INVALID", r(ACTOR, "cat-2", T1, extra).refusal().code());
        assertEquals("CATALOG_VERSION_INVALID", r(ACTOR, "../cat-2", T1, body(0.4, null, thirtyChars)).refusal().code());
        assertEquals("TEMPLATE_ID_INVALID", r(ACTOR, "cat-2", "../x", body(0.4, null, thirtyChars)).refusal().code());
        assertEquals("TEMPLATE_ID_INVALID", r(ACTOR, "cat-2", null, body(0.4, null, thirtyChars)).refusal().code());
        assertEquals(403, r(" ", "cat-2", T1, body(0.4, null, thirtyChars)).refusal().status());
        assertEquals(0.3, stored("cat-2", T1).severityWeight());
        assertTrue(rig.repo.reclassifications("cat-2").isEmpty());
    }

    @Test
    void anUnknownTemplateOrVersionIsNotFound() {
        assertEquals(404, r(ACTOR, "cat-2", "t" + "f".repeat(31), body(0.4, null, "no such template")).refusal().status());
        assertEquals("TEMPLATE_NOT_FOUND",
                r(ACTOR, "cat-2", "t" + "f".repeat(31), body(0.4, null, "no such template")).refusal().code());
        assertEquals("CATALOG_NOT_FOUND", r(ACTOR, "cat-9", T1, body(0.4, null, "no such version")).refusal().code());
        assertEquals("CATALOG_NOT_FOUND", admin.templates("cat-9", null, null, null).refusal().code());
    }

    @Test
    void aLayerAMarkerTemplateCanBeLoweredButTheAnswerWarns() {
        Answer a = r(ACTOR, "cat-2", MARKER_T, body(0.6, null, "known benign on this model"));
        assertTrue(a.isOk());
        assertEquals("LAYER_A_MARKER_RECLASSIFIED", a.body().get("warning"));
        assertEquals(0.6, stored("cat-2", MARKER_T).severityWeight());
        // a template with no marker never warns
        assertNull(r(ACTOR, "cat-2", T1, body(0.9, null, "more serious than mined")).body().get("warning"));
    }

    @Test
    void theFreezeDiffAndDigestCarryTheReclassification() {
        assertTrue(r(ACTOR, "cat-2", T1, body(0.8, "VENDOR_SEVERITY", "serious on this platform")).isOk());
        String digest = rig.repo.catalog("cat-2").orElseThrow().digest();
        Answer frozen = admin.freeze(ACTOR, "cat-2");
        assertTrue(frozen.isOk(), String.valueOf(frozen.refusal()));
        assertEquals(digest, frozen.body().get("digest"), "the freeze keeps the digest of the final rows");
        @SuppressWarnings("unchecked")
        Map<String, Object> diff = (Map<String, Object>) frozen.body().get("diff");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> changes = (List<Map<String, Object>>) diff.get("class_changes");
        assertEquals(1, changes.size());
        Map<String, Object> change = changes.get(0);
        assertEquals(T1, change.get("template_id"));
        assertEquals("UNCLASSED", change.get("class_from"));
        assertEquals("VENDOR_SEVERITY", change.get("class_to"));
        assertEquals(0.3, change.get("s_from"));
        assertEquals(0.8, change.get("s_to"));
        assertEquals(true, change.get("reclassified"));
        // frozen now: the template list is read-only data and a further change is refused
        assertEquals(409, r(ACTOR, "cat-2", T1, body(0.2, null, "after the freeze, refused")).refusal().status());
        assertEquals("FROZEN", admin.templates("cat-2", null, null, null).body().get("state"));
    }

    @Test
    void aClassChangeWithoutARecordCarriesNoReclassifiedField() {
        // the draft differs from the frozen version for a mined reason, not by an operator: no mark
        List<TemplateRow> v2 = List.of(row("cat-2", T1, "kernel: <*> link is down", null, 0.40, "UNCLASSED"),
                stored("cat-2", T2), stored("cat-2", MARKER_T));
        rig.repo.templates.put("cat-2", v2);
        Map<String, Object> diff = rig.catalogs().diff("cat-1", "cat-2").orElseThrow();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> changes = (List<Map<String, Object>>) diff.get("class_changes");
        assertEquals(1, changes.size());
        assertFalse(changes.get(0).containsKey("reclassified"));
    }

    @Test
    void theTemplateListFiltersByTextAndSourceAndCapsWithAMoreCount() {
        Map<String, Object> all = admin.templates("cat-2", null, null, null).body();
        assertEquals(3, all.get("matching"));
        assertEquals(0, all.get("more"));
        assertEquals(100, all.get("limit"));
        Map<String, Object> capped = admin.templates("cat-2", SRC, null, 2).body();
        assertEquals(2, capped.get("shown"));
        assertEquals(1, capped.get("more"));
        assertEquals(500, admin.templates("cat-2", null, null, 9999).body().get("limit"));
        assertEquals(1, admin.templates("cat-2", null, "LINK IS DOWN", null).body().get("matching"));
        assertEquals(0, admin.templates("cat-2", "pan_system", null, null).body().get("matching"));
        assertEquals("SOURCE_INVALID", admin.templates("cat-2", "../x", null, null).refusal().code());
        assertEquals("FILTER_INVALID", admin.templates("cat-2", null, "z".repeat(101), null).refusal().code());
        @SuppressWarnings("unchecked")
        Map<String, Object> first = ((List<Map<String, Object>>) all.get("templates")).get(0);
        assertEquals(false, first.get("reclassified"));
        assertTrue(first.containsKey("template_text") && first.containsKey("prevalence_devices") && first.containsKey("cohort_devices"));
    }

    @Test
    void theaiviewPersonaAndAnUnauthenticatedCallerNeverReachTheWrite() {
        LogFindingController controller = new LogFindingController(null, admin, null, null);
        MockHttpServletRequest aiview = new MockHttpServletRequest();
        aiview.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR);
        aiview.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        ResponseEntity<Map<String, Object>> refused = controller.reclassifyTemplate("cat-2",
                withId(body(0.9, null, "aiview tries to write")), aiview);
        assertEquals(403, refused.getStatusCode().value());
        assertEquals("LOG_DETECTION_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        ResponseEntity<Map<String, Object>> anonymous = controller.reclassifyTemplate("cat-2",
                withId(body(0.9, null, "no session at all")), new MockHttpServletRequest());
        assertEquals(403, anonymous.getStatusCode().value());
        assertEquals(0.3, stored("cat-2", T1).severityWeight());
        assertTrue(rig.repo.reclassifications("cat-2").isEmpty());
    }
}
