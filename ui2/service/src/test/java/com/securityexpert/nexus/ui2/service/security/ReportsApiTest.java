package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.service.report.ReportsController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.ReportTestSupport;

/**
 * Reports R1 contract "Masking and RBAC" through the real gate chain: the route map, report_read / report_generate for
 * every role (aiview included), RAW only with report_raw_view and never for aiview (preview, generate, history and
 * download), a missing underlying domain read refused, and aiview's responses always masked.
 */
class ReportsApiTest {

    private static final String BASE = "/api/v2/reports";
    private final SessionRepository sessions = mock(SessionRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final Map<String, Set<String>> roles = Map.ofEntries(
            Map.entry("synthetic-secadmin", Set.of(RoleToken.SECURITY_ADMIN)),
            Map.entry("synthetic-viewer", Set.of(RoleToken.VIEWER)),
            Map.entry("synthetic-aiview", Set.of(RoleToken.REPLAY_VIEWER)),
            Map.entry("synthetic-aiview-and-secadmin", Set.of(RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN)),
            Map.entry("synthetic-onboarding", Set.of(RoleToken.ONBOARDING_ADMIN)),
            Map.entry("synthetic-operator", Set.of(RoleToken.OPERATOR)),
            Map.entry("synthetic-opadmin", Set.of(RoleToken.OPERATION_ADMIN)),
            Map.entry("synthetic-backup", Set.of(RoleToken.BACKUP_ADMIN)),
            Map.entry("synthetic-compliance", Set.of(RoleToken.COMPLIANCE_ADMIN)),
            Map.entry("synthetic-policy", Set.of(RoleToken.POLICY_ENGINEER)),
            // Holds the report actions but, by the mock below, not cp_failover_read: no real role does that today
            // (amendment A1), so this actor proves the per-template domain-read check itself.
            Map.entry("synthetic-no-failover", Set.of(RoleToken.OPERATOR)),
            Map.entry("synthetic-unbound", Set.of()));
    @TempDir Path root;
    private MockMvc mvc;
    private final ObjectMapper json = new ObjectMapper();

    @BeforeEach
    void setUp() {
        Instant now = Instant.now();
        for (String actor : roles.keySet()) {
            var session = new SessionRecord(SessionHasher.hash("cookie-" + actor), actor, "csrf-" + actor, SessionState.ACTIVE,
                    now, now, now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty(), false);
            when(sessions.findBySessionId(eq(session.sessionId()), any())).thenReturn(Optional.of(session));
        }
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any())).thenAnswer(call -> {
            Optional<?> token = call.getArgument(1);
            return token.isPresent() && roles.getOrDefault(call.getArgument(0), Set.of()).contains(token.get()) ? permitted : denied;
        });
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> {
            Set<?> wanted = call.getArgument(1);
            if ("synthetic-no-failover".equals(call.getArgument(0))
                    && wanted.equals(new ActionRegistry().find(ActionRegistry.CP_FAILOVER_READ).orElseThrow().requiredRoleTokens())) {
                return denied;
            }
            return roles.getOrDefault(call.getArgument(0), Set.of()).stream().anyMatch(wanted::contains) ? permitted : denied;
        });
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var addresses = new SubnetPreservingIpMasker(new byte[32]);
        var service = ReportTestSupport.service(rbac, root, names, addresses);
        mvc = MockMvcBuilders.standaloneSetup(new ReportsController(service))
                .setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(addresses, names))
                .addInterceptors(new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE)).build();
    }

    private static Cookie cookie(String actor) {
        return new Cookie("ui2_session", "cookie-" + actor);
    }

    private static MockHttpServletRequestBuilder read(String path, String actor) {
        int q = path.indexOf('?');
        String route = q < 0 ? path : path.substring(0, q);
        var builder = get(route).servletPath(route).cookie(cookie(actor));
        if (q >= 0) {
            for (String pair : path.substring(q + 1).split("&")) {
                int eq = pair.indexOf('=');
                builder.queryParam(pair.substring(0, eq), pair.substring(eq + 1));
            }
        }
        return builder;
    }

    private static MockHttpServletRequestBuilder post(String path, String actor, String body) {
        return request(HttpMethod.POST, path).servletPath(path).cookie(cookie(actor)).header("X-CSRF-Token", "csrf-" + actor)
                .header("Origin", "https://example.invalid").contentType("application/json").content(body);
    }

    private static String body(String template, String projection, String format) {
        return "{\"template_id\":\"" + template + "\",\"projection\":\"" + projection + "\""
                + (format == null ? "" : ",\"format\":\"" + format + "\"") + "}";
    }

    private JsonNode jsonOf(org.springframework.test.web.servlet.MvcResult result) throws Exception {
        return json.readTree(streamed(result).getResponse().getContentAsString());
    }

    /** A download route answers through a streaming body: dispatch it to read what was written. */
    private org.springframework.test.web.servlet.MvcResult streamed(org.springframework.test.web.servlet.MvcResult result)
            throws Exception {
        if (!result.getRequest().isAsyncStarted()) return result;
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch(result)).andReturn();
    }

    @Test
    void theRouteMapGatesEveryReportRouteAndRawIsClassOneOutsideTheMap() {
        var map = SecurityWebMvcConfig.ACTION_ID_BY_ROUTE;
        assertEquals(ActionRegistry.REPORT_READ, map.get("GET /api/v2/reports/catalogue"));
        assertEquals(ActionRegistry.REPORT_READ, map.get("POST /api/v2/reports/preview"));
        assertEquals(ActionRegistry.REPORT_READ, map.get("GET /api/v2/reports/runs"));
        assertEquals(ActionRegistry.REPORT_READ, map.get("GET /api/v2/reports/runs/*"));
        assertEquals(ActionRegistry.REPORT_GENERATE, map.get("POST /api/v2/reports/runs"));
        assertEquals(ActionRegistry.REPORT_GENERATE, map.get("GET /api/v2/reports/runs/*/download"));
        assertFalse(map.containsValue(ActionRegistry.REPORT_RAW_VIEW));
        var registry = new ActionRegistry();
        assertTrue(registry.find(ActionRegistry.REPORT_READ).orElseThrow().consoleSubmittable());
        assertTrue(registry.find(ActionRegistry.REPORT_GENERATE).orElseThrow().consoleSubmittable());
        var raw = registry.find(ActionRegistry.REPORT_RAW_VIEW).orElseThrow();
        assertFalse(raw.consoleSubmittable(), "report_raw_view is CLASS_1");
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), raw.requiredRoleTokens());
        assertTrue(registry.find(ActionRegistry.REPORT_READ).orElseThrow().requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        assertTrue(registry.find(ActionRegistry.REPORT_GENERATE).orElseThrow().requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
    }

    @Test
    void theAmendedRolesReadTheCatalogueAndTheRestAreRefused() throws Exception {
        // Module structure step 2 (contract section 4.4): every built-in role reads the catalogue; a session with no role
        // is refused. Each role sees only the templates whose domain reads it holds (its entitled modules).
        Map<String, List<String>> visible = new java.util.LinkedHashMap<>();
        visible.put("synthetic-secadmin", List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17", "ZM-01", "ACI-01", "ADM-01", "LIC-01", "POL-01", "ACC-01", "EXP-01", "SRC-01"));
        visible.put("synthetic-viewer", List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17", "ZM-01", "ACI-01", "ADM-01", "LIC-01", "POL-01", "ACC-01", "EXP-01", "SRC-01"));
        visible.put("synthetic-aiview", List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17", "ZM-01", "ACI-01", "ADM-01", "LIC-01", "POL-01", "ACC-01", "EXP-01", "SRC-01"));
        visible.put("synthetic-operator", List.of("RPT-02", "RPT-05", "RPT-17", "ADM-01", "LIC-01"));
        visible.put("synthetic-opadmin", List.of("RPT-02", "RPT-05", "RPT-17", "ADM-01", "LIC-01"));
        visible.put("synthetic-onboarding", List.of("RPT-02", "RPT-17", "ADM-01", "LIC-01"));
        visible.put("synthetic-compliance", List.of("RPT-02", "RPT-17", "ZM-01", "ACI-01", "ADM-01", "LIC-01", "POL-01", "ACC-01", "EXP-01", "SRC-01"));
        visible.put("synthetic-backup", List.of("RPT-03"));
        visible.put("synthetic-policy", List.of("ZM-01", "ACI-01", "POL-01", "ACC-01", "EXP-01", "SRC-01"));
        for (var entry : visible.entrySet()) {
            JsonNode catalogue = jsonOf(mvc.perform(read(BASE + "/catalogue", entry.getKey())).andExpect(status().isOk()).andReturn());
            List<String> ids = new java.util.ArrayList<>();
            for (JsonNode t : catalogue.path("templates")) {
                ids.add(t.path("template_id").asText());
                assertEquals(0, t.path("missing_reads").size(), entry.getKey() + " " + t.path("template_id").asText());
            }
            assertEquals(entry.getValue(), ids, entry.getKey());
            assertEquals(entry.getKey().equals("synthetic-secadmin"), catalogue.path("permissions").path("raw_view").asBoolean(),
                    "report_raw_view stays security_admin only: " + entry.getKey());
        }
        mvc.perform(read(BASE + "/catalogue", "synthetic-unbound")).andExpect(status().isForbidden());
        JsonNode aiview = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-aiview")).andReturn());
        assertTrue(aiview.path("permissions").path("masked").asBoolean());
        assertFalse(aiview.path("permissions").path("raw_view").asBoolean());
        assertEquals(13, aiview.path("templates").size());
        JsonNode zm01 = aiview.path("templates").get(5);
        assertEquals("ZM-01", zm01.path("template_id").asText());
        assertEquals("[\"PDF\",\"CSV\"]", zm01.path("formats").toString(), "ZM-01 is CSV and PDF only (contract 7.3)");
        assertTrue(zm01.path("zone_matrix_parameters").asBoolean());
        assertEquals(0, zm01.path("missing_reads").size(), "aiview holds zone_matrix_read (masked)");
        JsonNode aci01 = aiview.path("templates").get(6);
        assertEquals("ACI-01", aci01.path("template_id").asText());
        assertEquals("[\"CSV\"]", aci01.path("formats").toString(), "ACI-01 is CSV only in step 1: PDF is not offered");
        assertTrue(aci01.path("assessment_parameter").asBoolean());
        assertFalse(zm01.path("assessment_parameter").asBoolean());
        assertEquals(0, aci01.path("missing_reads").size(), "aiview holds cutover_assessment_read (masked)");
        JsonNode adm01 = aiview.path("templates").get(7);
        assertEquals("ADM-01", adm01.path("template_id").asText());
        assertEquals("Administrator accounts", adm01.path("title").asText());
        assertEquals("[\"PDF\",\"CSV\"]", adm01.path("formats").toString(), "ADM-01 is CSV and PDF only");
        assertFalse(adm01.path("assessment_parameter").asBoolean());
        assertFalse(adm01.path("zone_matrix_parameters").asBoolean());
        assertEquals(0, adm01.path("missing_reads").size(), "aiview holds device_read (masked)");
        JsonNode admin = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-secadmin")).andReturn());
        assertTrue(admin.path("permissions").path("raw_view").asBoolean());
    }

    private static String aciBody(String assessmentId, String projection, String format) {
        return "{\"template_id\":\"ACI-01\"" + (assessmentId == null ? "" : ",\"assessment_id\":\"" + assessmentId + "\"")
                + ",\"projection\":\"" + projection + "\"" + (format == null ? "" : ",\"format\":\"" + format + "\"") + "}";
    }

    private static final String STORED_ASSESSMENT = "33333333-3333-4333-8333-333333333333";
    private static final String UNKNOWN_ASSESSMENT = "99999999-9999-4999-8999-999999999999";

    @Test
    void aci01RefusesAnUnknownAssessmentAPdfRequestAMalformedIdAndACallerWithoutTheAssessmentRead() throws Exception {
        // An unknown id: 404 with its named reason, and no run is queued.
        var unknown = mvc.perform(post(BASE + "/runs", "synthetic-secadmin", aciBody(UNKNOWN_ASSESSMENT, "MASKED", "CSV"))).andReturn();
        assertEquals(404, unknown.getResponse().getStatus());
        JsonNode refusal = jsonOf(unknown);
        assertEquals("ASSESSMENT_NOT_FOUND", refusal.path("error").asText());
        assertFalse(refusal.path("reason").asText().isBlank());
        assertEquals(0, jsonOf(mvc.perform(read(BASE + "/runs", "synthetic-secadmin")).andReturn()).path("runs").size(),
                "an unknown assessment leaves no run row");
        var preview = mvc.perform(post(BASE + "/preview", "synthetic-secadmin", aciBody(UNKNOWN_ASSESSMENT, "MASKED", null))).andReturn();
        assertEquals(404, preview.getResponse().getStatus());
        assertEquals("ASSESSMENT_NOT_FOUND", jsonOf(preview).path("error").asText());

        // PDF and XLSX are not generated for ACI-01 in step 1.
        for (String format : List.of("PDF", "XLSX")) {
            var refused = mvc.perform(post(BASE + "/runs", "synthetic-secadmin", aciBody(STORED_ASSESSMENT, "MASKED", format))).andReturn();
            assertEquals(400, refused.getResponse().getStatus(), format);
            assertEquals("INVALID_FORMAT", jsonOf(refused).path("error").asText());
            assertTrue(jsonOf(refused).path("reason").asText().contains("CSV"));
        }

        // A malformed or missing id, and an id on another template, are refused by name.
        assertEquals("INVALID_ASSESSMENT_ID", jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-secadmin",
                aciBody("not-an-id", "MASKED", "CSV"))).andReturn()).path("error").asText());
        assertEquals("ASSESSMENT_ID_REQUIRED", jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-secadmin",
                aciBody(null, "MASKED", "CSV"))).andReturn()).path("error").asText());
        var onOther = mvc.perform(post(BASE + "/runs", "synthetic-secadmin",
                "{\"template_id\":\"RPT-03\",\"assessment_id\":\"" + STORED_ASSESSMENT + "\",\"projection\":\"MASKED\",\"format\":\"CSV\"}")).andReturn();
        assertEquals(400, onOther.getResponse().getStatus());
        assertEquals("INVALID_PARAMETER", jsonOf(onOther).path("error").asText());

        // A caller without cutover_assessment_read (the operator holds the report actions only) is refused by name.
        var noRead = mvc.perform(post(BASE + "/runs", "synthetic-operator", aciBody(STORED_ASSESSMENT, "MASKED", "CSV"))).andReturn();
        assertEquals(403, noRead.getResponse().getStatus());
        assertEquals("DOMAIN_READ_REQUIRED", jsonOf(noRead).path("error").asText());
        assertTrue(jsonOf(noRead).path("reason").asText().contains("cutover_assessment_read"));
        // Module structure step 2: the template is outside the operator's modules, so its catalogue does not list it.
        for (JsonNode c : jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-operator")).andReturn()).path("templates")) {
            assertFalse("ACI-01".equals(c.path("template_id").asText()), "ACI-01 is listed for the operator");
        }

        // A stored assessment is accepted for the security admin and for aiview (masked); aiview never gets RAW.
        assertEquals(202, mvc.perform(post(BASE + "/runs", "synthetic-secadmin", aciBody(STORED_ASSESSMENT, "RAW", "CSV"))).andReturn()
                .getResponse().getStatus());
        assertEquals(202, mvc.perform(post(BASE + "/runs", "synthetic-aiview", aciBody(STORED_ASSESSMENT, "MASKED", "CSV"))).andReturn()
                .getResponse().getStatus());
        var aiviewRaw = mvc.perform(post(BASE + "/runs", "synthetic-aiview", aciBody(STORED_ASSESSMENT, "RAW", "CSV"))).andReturn();
        assertEquals(403, aiviewRaw.getResponse().getStatus());
        assertEquals("RAW_VIEW_REFUSED", jsonOf(aiviewRaw).path("error").asText());
    }

    @Test
    void rpt17LifecycleAndLicensingAppearsInCatalogueAndRendersMaskedForAiview() throws Exception {
        JsonNode catalogue = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-aiview")).andReturn());
        JsonNode rpt17 = null;
        for (JsonNode card : catalogue.path("templates")) {
            if ("RPT-17".equals(card.path("template_id").asText())) rpt17 = card;
        }
        org.junit.jupiter.api.Assertions.assertNotNull(rpt17, "RPT-17 must be in the catalogue");
        assertEquals("Lifecycle and licensing", rpt17.path("title").asText());
        assertFalse(rpt17.path("framework_parameter").asBoolean());
        assertEquals(0, rpt17.path("missing_reads").size());

        var preview = mvc.perform(post(BASE + "/preview", "synthetic-aiview", body("RPT-17", "MASKED", null))).andReturn();
        assertEquals(200, preview.getResponse().getStatus());
        assertEquals("true", preview.getResponse().getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER));
        String previewText = preview.getResponse().getContentAsString();
        for (String value : ReportTestSupport.rawValues()) {
            assertFalse(previewText.contains(value), "RPT-17 aiview preview leaks a raw value");
        }
        JsonNode doc = jsonOf(preview);
        assertEquals("RPT-17", doc.path("template_id").asText());
        assertEquals("MASKED", doc.path("projection").asText());
        assertEquals(4, doc.path("sections").size());

        for (String format : List.of("PDF", "XLSX", "CSV")) {
            JsonNode run = jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-aiview", body("RPT-17", "MASKED", format)))
                    .andExpect(status().isAccepted()).andReturn());
            assertEquals("SUCCEEDED", run.path("state").asText(), format);
            var download = mvc.perform(read(BASE + "/runs/" + run.path("run_id").asText() + "/download", "synthetic-aiview"))
                    .andReturn();
            assertEquals(200, download.getResponse().getStatus(), format);
            byte[] bytes = streamed(download).getResponse().getContentAsByteArray();
            assertTrue(bytes.length > 0, format);
            String latin1 = new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1);
            for (String value : ReportTestSupport.rawValues()) {
                assertFalse(latin1.contains(value), "RPT-17 " + format + " download leaks a raw value");
            }
        }
    }

    @Test
    void aiviewNeverGetsRawEvenWithAnAdminRole() throws Exception {
        for (String actor : List.of("synthetic-aiview", "synthetic-aiview-and-secadmin")) {
            var preview = mvc.perform(post(BASE + "/preview", actor, body("RPT-03", "RAW", null))).andReturn();
            assertEquals(403, preview.getResponse().getStatus());
            assertEquals("RAW_VIEW_REFUSED", jsonOf(preview).path("error").asText());
            var generate = mvc.perform(post(BASE + "/runs", actor, body("RPT-03", "RAW", "CSV"))).andReturn();
            assertEquals(403, generate.getResponse().getStatus());
            assertEquals("RAW_VIEW_REFUSED", jsonOf(generate).path("error").asText());
        }
        // A RAW run made by a security admin is invisible to aiview and its download refused.
        var raw = jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-secadmin", body("RPT-03", "RAW", "CSV")))
                .andExpect(status().isAccepted()).andReturn());
        String runId = raw.path("run_id").asText();
        assertEquals("SUCCEEDED", raw.path("state").asText());
        String download = BASE + "/runs/" + runId + "/download";
        var refused = mvc.perform(read(download, "synthetic-aiview")).andReturn();
        assertEquals(403, refused.getResponse().getStatus());
        assertEquals("RAW_VIEW_REFUSED", jsonOf(refused).path("error").asText());
        mvc.perform(read(BASE + "/runs/" + runId, "synthetic-aiview")).andExpect(status().isNotFound());
        JsonNode history = jsonOf(mvc.perform(read(BASE + "/runs", "synthetic-aiview")).andReturn());
        assertEquals(0, history.path("runs").size());
        mvc.perform(read(download, "synthetic-secadmin")).andExpect(status().isOk());
        // an operator without report_raw_view is refused the same way
        mvc.perform(read(download, "synthetic-operator")).andExpect(status().isForbidden());
        mvc.perform(post(BASE + "/preview", "synthetic-operator", body("RPT-03", "RAW", null))).andExpect(status().isForbidden());
    }

    @Test
    void theHistoryRouteFiltersPagesAndNeverShowsAMaskedSessionARawRun() throws Exception {
        for (String projection : List.of("RAW", "MASKED", "MASKED")) {
            mvc.perform(post(BASE + "/runs", "synthetic-secadmin", body("RPT-03", projection, "CSV"))).andExpect(status().isAccepted());
        }
        mvc.perform(post(BASE + "/runs", "synthetic-secadmin", body("RPT-01", "MASKED", "CSV"))).andExpect(status().isAccepted());
        JsonNode all = jsonOf(mvc.perform(read(BASE + "/runs", "synthetic-secadmin")).andReturn());
        assertEquals(4, all.path("runs").size());
        assertEquals(4, all.path("total_matching").asLong());
        assertTrue(all.path("next_cursor").isNull());
        // template and state filters, and both
        JsonNode rpt03 = jsonOf(mvc.perform(read(BASE + "/runs?template=RPT-03", "synthetic-secadmin")).andReturn());
        assertEquals(3, rpt03.path("total_matching").asLong());
        JsonNode none = jsonOf(mvc.perform(read(BASE + "/runs?template=RPT-03&state=FAILED", "synthetic-secadmin")).andReturn());
        assertEquals(0, none.path("runs").size());
        assertEquals(0, none.path("total_matching").asLong());
        // paging: one row per page, the cursor is opaque and the walk ends with a null cursor
        JsonNode first = jsonOf(mvc.perform(read(BASE + "/runs?limit=1", "synthetic-secadmin")).andReturn());
        assertEquals(1, first.path("runs").size());
        assertEquals(4, first.path("total_matching").asLong());
        String cursor = first.path("next_cursor").asText();
        int walked = 1;
        while (!cursor.isEmpty()) {
            JsonNode page = jsonOf(mvc.perform(read(BASE + "/runs?limit=1&before=" + cursor, "synthetic-secadmin")).andReturn());
            walked += page.path("runs").size();
            cursor = page.path("next_cursor").isNull() ? "" : page.path("next_cursor").asText();
        }
        assertEquals(4, walked);
        // a masked session never sees the RAW run, under any filter combination, and its total counts only what it sees
        for (String query : List.of("", "?template=RPT-03", "?state=SUCCEEDED", "?template=RPT-03&state=SUCCEEDED", "?limit=200")) {
            for (String actor : List.of("synthetic-aiview", "synthetic-aiview-and-secadmin")) {
                JsonNode page = jsonOf(mvc.perform(read(BASE + "/runs" + query, actor)).andReturn());
                for (JsonNode run : page.path("runs")) assertEquals("MASKED", run.path("projection").asText(), query);
                assertEquals(page.path("runs").size(), page.path("total_matching").asLong(), query);
            }
        }
        assertEquals(3, jsonOf(mvc.perform(read(BASE + "/runs?template=RPT-03", "synthetic-aiview")).andReturn())
                .path("total_matching").asLong() + 1);
    }

    @Test
    void theHistoryRouteRefusesAnUnknownTemplateStateOrCursorWith400() throws Exception {
        var template = mvc.perform(read(BASE + "/runs?template=RPT-99", "synthetic-operator")).andReturn();
        assertEquals(400, template.getResponse().getStatus());
        assertEquals("INVALID_TEMPLATE", jsonOf(template).path("error").asText());
        var state = mvc.perform(read(BASE + "/runs?state=DONE", "synthetic-operator")).andReturn();
        assertEquals(400, state.getResponse().getStatus());
        assertEquals("INVALID_STATE", jsonOf(state).path("error").asText());
        var cursor = mvc.perform(read(BASE + "/runs?before=garbage", "synthetic-operator")).andReturn();
        assertEquals(400, cursor.getResponse().getStatus());
        assertEquals("INVALID_CURSOR", jsonOf(cursor).path("error").asText());
        // an empty filter value is no filter; an over-large limit is clamped, not refused
        mvc.perform(read(BASE + "/runs?template=&state=&before=&limit=100000", "synthetic-operator")).andExpect(status().isOk());
    }

    @Test
    void aMissingUnderlyingDomainReadIsRefused() throws Exception {
        // synthetic-no-failover holds report_read and report_generate but not cp_failover_read (RPT-05 and RPT-01 need it).
        var preview = mvc.perform(post(BASE + "/preview", "synthetic-no-failover", body("RPT-05", "MASKED", null))).andReturn();
        assertEquals(403, preview.getResponse().getStatus());
        assertEquals("DOMAIN_READ_REQUIRED", jsonOf(preview).path("error").asText());
        assertTrue(jsonOf(preview).path("reason").asText().contains(ActionRegistry.CP_FAILOVER_READ));
        mvc.perform(post(BASE + "/runs", "synthetic-no-failover", body("RPT-01", "MASKED", "PDF"))).andExpect(status().isForbidden());
        // RPT-02 needs only the compliance read, which the operator holds (Option N2).
        mvc.perform(post(BASE + "/preview", "synthetic-no-failover", body("RPT-02", "MASKED", null))).andExpect(status().isOk());
        // RPT-03 needs the backup read, which since module structure step 2 the operator no longer holds (recovery module).
        var backup = mvc.perform(post(BASE + "/preview", "synthetic-no-failover", body("RPT-03", "MASKED", null))).andReturn();
        assertEquals(403, backup.getResponse().getStatus());
        assertTrue(jsonOf(backup).path("reason").asText().contains(ActionRegistry.DEVICE_BACKUP_READ));
        // The catalogue lists neither: a template outside the caller's reads is not offered.
        JsonNode catalogue = jsonOf(mvc.perform(read(BASE + "/catalogue", "synthetic-no-failover")).andReturn());
        for (JsonNode t : catalogue.path("templates")) {
            assertFalse(List.of("RPT-01", "RPT-03", "RPT-05").contains(t.path("template_id").asText()), t.toString());
        }
    }

    @Test
    void aiviewGetsTheMaskedProjectionAndCanGenerateAndDownloadIt() throws Exception {
        var preview = mvc.perform(post(BASE + "/preview", "synthetic-aiview", body("RPT-02", "MASKED", null))).andReturn();
        assertEquals(200, preview.getResponse().getStatus());
        assertEquals("true", preview.getResponse().getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER));
        String text = preview.getResponse().getContentAsString();
        for (String value : ReportTestSupport.rawValues()) assertFalse(text.contains(value), "aiview preview leaks a raw value");
        assertEquals("MASKED", jsonOf(preview).path("projection").asText());
        JsonNode run = jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-aiview", body("RPT-02", "MASKED", "CSV")))
                .andExpect(status().isAccepted()).andReturn());
        var download = mvc.perform(read(BASE + "/runs/" + run.path("run_id").asText() + "/download", "synthetic-aiview"))
                .andReturn();
        assertEquals(200, download.getResponse().getStatus(), String.valueOf(download.getResolvedException()));
        String csv = streamed(download).getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.startsWith("\"Report\",\"RPT-02"), csv.substring(0, Math.min(80, csv.length())));
        for (String value : ReportTestSupport.rawValues()) assertFalse(csv.contains(value), "aiview file leaks a raw value");
        assertTrue(download.getResponse().getHeader("Content-Disposition").contains("-masked.csv"));
    }

    @Test
    void badRequestsAreRefusedWithCodes() throws Exception {
        assertEquals("INVALID_TEMPLATE", jsonOf(mvc.perform(post(BASE + "/preview", "synthetic-operator",
                body("RPT-04", "MASKED", null))).andReturn()).path("error").asText());
        assertEquals("INVALID_FORMAT", jsonOf(mvc.perform(post(BASE + "/runs", "synthetic-operator",
                body("RPT-03", "MASKED", "DOCX"))).andReturn()).path("error").asText());
        assertEquals("INVALID_PROJECTION", jsonOf(mvc.perform(post(BASE + "/preview", "synthetic-operator",
                body("RPT-03", "PLAIN", null))).andReturn()).path("error").asText());
        mvc.perform(read(BASE + "/runs/not-a-uuid", "synthetic-operator")).andExpect(status().isBadRequest());
        mvc.perform(read(BASE + "/runs/00000000-0000-4000-8000-000000000000", "synthetic-operator")).andExpect(status().isNotFound());
    }
}
