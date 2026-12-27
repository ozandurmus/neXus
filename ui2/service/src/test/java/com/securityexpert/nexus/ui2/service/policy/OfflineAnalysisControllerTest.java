package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import com.securityexpert.nexus.ui2.service.security.*;
import com.securityexpert.nexus.ui2.platform.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPOutputStream;
import org.mockito.ArgumentCaptor;

class OfflineAnalysisControllerTest {
    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final OfflineAnalysisService analyses = mock(OfflineAnalysisService.class);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final OfflineAnalysisController controller = new OfflineAnalysisController(policies, analyses, rbac);
    static final String DATA = "src,dst,port,proto,ignored\r\n192.0.2.8,198.51.100.8,443,tcp,synthetic-raw-marker\r\n";
    static final String MAPPING = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\"}";
    MockHttpServletRequest request(boolean masked, String mapping, String data, boolean extra) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/offline-analyses");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        String content = "--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping
            + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\"\r\nContent-Type: text/csv\r\n\r\n" + data
            + (extra ? "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\nx" : "") + "\r\n--SyntheticBoundary--\r\n";
        request.setContent(content.getBytes(StandardCharsets.UTF_8)); return request;
    }
    MockHttpServletRequest fileRequest(String filename, byte[] data) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/offline-analyses");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, false);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        var out = new ByteArrayOutputStream();
        out.writeBytes(("--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + MAPPING
            + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\nContent-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        out.writeBytes(data); out.writeBytes("\r\n--SyntheticBoundary--\r\n".getBytes(StandardCharsets.UTF_8));
        request.setContent(out.toByteArray()); return request;
    }
    static byte[] gzip(byte[]... members) throws Exception {
        var out = new ByteArrayOutputStream();
        for (byte[] member : members) { try (var gz = new GZIPOutputStream(out)) { gz.write(member); } }
        return out.toByteArray();
    }
    static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }
    static byte[] concat(byte[]... parts) { var out = new ByteArrayOutputStream(); for (byte[] part : parts) out.writeBytes(part); return out.toByteArray(); }
    void assertRefused(int status, String error, String filename, byte[] body) {
        clearInvocations(analyses);
        var response = controller.upload("p1", fileRequest(filename, body));
        assertEquals(status, response.getStatusCode().value());
        assertEquals(Map.of("error", error), response.getBody());
        assertFalse(response.getBody().toString().contains("synthetic"), "the refusal must not echo a file name or content");
        verify(analyses, never()).save(anyString(), anyString(), anyString(), anyMap());
    }
    void allow() {
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenReturn(new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty()));
        var any = new Cell(List.of("any"), false);
        var rule = new Rule("r1", "uuid-r1", 1, "RULE-SYNTHETIC", true, any, any, any, any, "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any")));
        var meta = new Metadata("p1", "s1", "MGR-ALPHA", "PAN", "c1", "DOM-ALPHA", "POL-ALPHA", "2026-10-09T12:00:00Z", "a1", List.of());
        when(policies.find("p1")).thenReturn(Optional.of(new PolicySnapshot(meta,
            List.of(new Section(ref("p1", "Shared", "pre-rulebase"), "Pre rules", "Shared", null, List.of(rule))),
            Map.of("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED")))));
        when(analyses.save(anyString(), anyString(), anyString(), anyMap())).thenReturn("analysis-1");
    }
    @Test void ruleTighteningAnswersOnceStoresNothingAndRefusesMaskedViews() {
        allow(); String mapping = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"ignored\",\"ruleId\":\"r1\"";
        String data = DATA.replace("synthetic-raw-marker", "uuid-r1");
        var response = controller.tighten("p1", request(false, mapping + "}", data, false));
        assertEquals(200, response.getStatusCode().value()); assertEquals("no-store", response.getHeaders().getCacheControl());
        var body = ((PolicyResponse) response.getBody()).body();
        assertEquals("INSUFFICIENT_EVIDENCE", body.get("status")); assertEquals(1, ((List<?>) body.get("proposedRules")).size());
        assertEquals(400, controller.tighten("p1", request(false, mapping + ",\"maxRules\":\"501\"}", data, false)).getStatusCode().value());
        assertEquals(200, ((Map<?, ?>) body.get("limits")).get("maxEntries"));
        var raised = controller.tighten("p1", request(false, mapping + ",\"maxEntries\":\"1000\"}", data, false));
        assertEquals(200, raised.getStatusCode().value());
        assertEquals(1000, ((Map<?, ?>) ((PolicyResponse) raised.getBody()).body().get("limits")).get("maxEntries"));
        for (String bad : new String[] {"1001", "0", "01", "-1", "many", ""}) {
            var refused = controller.tighten("p1", request(false, mapping + ",\"maxEntries\":\"" + bad + "\"}", data, false));
            assertEquals(400, refused.getStatusCode().value(), bad);
            assertEquals(Map.of("error", "CSV_MAPPING: maxEntries must be between 1 and 1000"), refused.getBody(), bad);
        }
        assertEquals(400, controller.tighten("p1", request(false, MAPPING, data, false)).getStatusCode().value());
        assertEquals(403, controller.tighten("p1", request(true, mapping + "}", data, false)).getStatusCode().value());
        assertEquals(404, controller.tighten("p2", request(false, mapping + "}", data, false)).getStatusCode().value());
        verify(analyses, never()).save(anyString(), anyString(), anyString(), anyMap());
        var upload = request(false, mapping + "}", data, false); upload.setRequestURI("/api/v2/policy/policies/p1/rule-tightening");
        assertFalse(new OfflineMultipartConfiguration().multipartResolver().isMultipart(upload), "streamed after the gates, never spooled");
    }
    @Test void theRepliesColumnBelongsToRuleTighteningOnly() {
        allow(); String replies = ",\"replies\":\"ignored\"";
        assertEquals(400, controller.upload("p1", request(false, MAPPING.replace("}", replies + "}"), DATA, false)).getStatusCode().value());
        verifyNoInteractions(analyses);
        String mapping = MAPPING.replace("}", ",\"rule\":\"ignored\",\"ruleId\":\"r1\"" + replies.replace("ignored", "back") + ",\"leaveOutUnanswered\":\"true\"}");
        var response = controller.tighten("p1", request(false, mapping, "src,dst,port,proto,ignored,back\r\n192.0.2.8,198.51.100.8,443,tcp,uuid-r1,0\r\n", false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(List.of("ONLY_UNANSWERED_FLOWS"), ((PolicyResponse) response.getBody()).body().get("reasons"));
    }
    @Test void streamingUploadPersistsOnlyFinishedAggregatesAndInvalidInputsPersistNothing() {
        allow(); var request = request(false, MAPPING, DATA, false);
        assertFalse(new OfflineMultipartConfiguration().multipartResolver().isMultipart(request));
        assertEquals(201, controller.upload("p1", request).getStatusCode().value());
        verify(analyses).save(eq("p1"), eq("synthetic-actor"), eq("synthetic.csv"), argThat(body -> body.get("rowCount").equals(1L)
            && !body.toString().contains("synthetic-raw-marker") && !body.containsKey("rows") && !body.containsKey("mapping")));
        clearInvocations(analyses);
        for (var invalid : List.of(request(false, "{}", DATA, false), request(false, MAPPING, DATA, true),
                request(false, MAPPING, "src,dst,port,proto\n\"unterminated", false)))
            assertEquals(400, controller.upload("p1", invalid).getStatusCode().value());
        verifyNoInteractions(analyses);
        request.setRequestURI("/unrelated-upload"); assertTrue(new OfflineMultipartConfiguration().multipartResolver().isMultipart(request));
    }
    @Test void aiviewCannotUploadOrDeleteEvenWithAnAdminBinding() {
        allow(); var request = request(true, MAPPING, DATA, false);
        assertEquals(403, controller.upload("p1", request).getStatusCode().value());
        assertEquals(403, controller.delete("analysis-1", request).getStatusCode().value()); verifyNoInteractions(analyses);
        when(analyses.list("p1", 0)).thenReturn(List.of());
        var list = (PolicyResponse) controller.list("p1", 0, request).getBody(); assertEquals(false, list.body().get("canManage"));
    }
    @Test void malformedMultipartIsSanitizedAndReleasesUploadSlot() {
        allow(); var invalid = request(false, MAPPING, DATA, false);
        invalid.setContentType("multipart/form-data");
        var response = controller.upload("p1", invalid);
        assertEquals(400, response.getStatusCode().value());
        assertEquals(Map.of("error", "CSV_UPLOAD_INVALID: UTF-8 CSV only, maximum 100 MB, valid multipart required"), response.getBody());
        verifyNoInteractions(analyses);
        assertEquals(201, controller.upload("p1", request(false, MAPPING, DATA, false)).getStatusCode().value());
    }
    @Test void adminDeleteUsesAuthenticatedActorAndMissingAnalysisStaysMissing() {
        allow(); when(analyses.delete("analysis-1", "synthetic-actor")).thenReturn(true);
        assertEquals(200, controller.delete("analysis-1", request(false, MAPPING, DATA, false)).getStatusCode().value());
        verify(analyses).delete("analysis-1", "synthetic-actor"); assertEquals(404, controller.read("missing").getStatusCode().value());
    }
    @Test void oneRuleUploadKeepsRuleIdOutOfTheMappingAndRefusesUnknownRules() {
        allow();
        String withRule = MAPPING.replace("}", ",\"ruleId\":\"r1\"}");
        assertEquals(201, controller.upload("p1", request(false, withRule, DATA, false)).getStatusCode().value());
        verify(analyses).save(eq("p1"), eq("synthetic-actor"), eq("synthetic.csv"), argThat(body -> "ONE_RULE".equals(body.get("mode")) && "r1".equals(body.get("ruleId"))
            && !body.containsKey("mapping") && ((List<?>) body.get("rules")).size() == 1));
        clearInvocations(analyses);
        var missing = controller.upload("p1", request(false, MAPPING.replace("}", ",\"ruleId\":\"nope\"}"), DATA, false));
        assertEquals(400, missing.getStatusCode().value());
        assertEquals(Map.of("error", "RULE_NOT_FOUND: no rule of the snapshot has this identifier"), missing.getBody());
        verifyNoInteractions(analyses);
    }
    @Test void objectUsageEntriesKeepStatesAndLinksButPseudonymizeNames() {
        var names = new TopologyNamePseudonymizer(new byte[32]); var ips = new SubnetPreservingIpMasker(new byte[32]);
        var entry = new LinkedHashMap<String, Object>();
        entry.put("dimension", "source"); entry.put("objectId", "OBJECT-SYNTHETIC"); entry.put("name", "NAME-SYNTHETIC"); entry.put("parentId", "PARENT-SYNTHETIC");
        entry.put("depth", 1); entry.put("state", "NOT_SEEN"); entry.put("flowCount", 0L); entry.put("reason", "unresolved object");
        var masked = (Map<?, ?>) PolicyPrivacy.mask(Map.of("mode", "ONE_RULE", "objectUsage", List.of(entry)), "", names, ips);
        var item = (Map<?, ?>) ((List<?>) masked.get("objectUsage")).get(0);
        assertEquals("ONE_RULE", masked.get("mode")); assertEquals("NOT_SEEN", item.get("state")); assertEquals("unresolved object", item.get("reason"));
        assertEquals(1, item.get("depth")); assertEquals(0L, item.get("flowCount"));
        for (String raw : List.of("OBJECT-SYNTHETIC", "NAME-SYNTHETIC", "PARENT-SYNTHETIC")) assertFalse(item.toString().contains(raw));
        entry.put("reason", "free text SYNTHETIC-LEAK");
        var leaked = (Map<?, ?>) ((List<?>) ((Map<?, ?>) PolicyPrivacy.mask(Map.of("objectUsage", List.of(entry)), "", names, ips)).get("objectUsage")).get(0);
        assertEquals("UNKNOWN", leaked.get("reason"));
    }
    @Test void perCellObjectCountsAndTheAttributionSplitPassTheMaskedProjectionAsCounts() {
        var names = new TopologyNamePseudonymizer(new byte[32]); var ips = new SubnetPreservingIpMasker(new byte[32]);
        var cell = new LinkedHashMap<String, Object>();
        cell.put("dimension", "source"); cell.put("used", 2L); cell.put("notSeen", 29L); cell.put("notAuditable", 0L); cell.put("unknown", 1L);
        var rule = new LinkedHashMap<String, Object>(); rule.put("ruleId", "r1"); rule.put("number", 1); rule.put("objectStatesByCell", List.of(cell));
        var sample = new LinkedHashMap<String, Object>(); sample.put("attributedByLogRule", 31L); sample.put("rules", List.of(rule));
        var masked = (Map<?, ?>) PolicyPrivacy.mask(sample, "", names, ips);
        assertEquals(31L, masked.get("attributedByLogRule"));
        assertEquals(List.of(cell), ((Map<?, ?>) ((List<?>) masked.get("rules")).get(0)).get("objectStatesByCell"));
        // The cell name is a closed word: anything else is not passed on.
        cell.put("dimension", "SYNTHETIC-LEAK");
        var other = (Map<?, ?>) ((List<?>) ((Map<?, ?>) ((List<?>) ((Map<?, ?>) PolicyPrivacy.mask(sample, "", names, ips)).get("rules")).get(0)).get("objectStatesByCell")).get(0);
        assertEquals("UNKNOWN", other.get("dimension"));
    }
    @Test void projectionMasksEveryObservedAddressNameFilenameAndUploader() {
        var names = new TopologyNamePseudonymizer(new byte[32]); var ips = new SubnetPreservingIpMasker(new byte[32]);
        var sample = new LinkedHashMap<String, Object>(); sample.put("fileName", "synthetic-private.csv"); sample.put("uploader", "synthetic-actor");
        sample.put("observedSource", List.of("192.0.2.8/31")); sample.put("observedDestination", "198.51.100.8"); sample.put("observedService", "tcp/443-444");
        sample.put("name", "RULE-SYNTHETIC"); sample.put("zeroTraffic", "No traffic in this sample (period UNKNOWN–UNKNOWN, 1 rows).");
        sample.put("memberId", "OBJECT-SYNTHETIC"); sample.put("coveragePercent", 100); sample.put("statReason", "invalid IP address");
        var masked = (Map<?, ?>) PolicyPrivacy.mask(sample, "", names, ips); String text = masked.toString();
        for (String raw : List.of("192.0.2.8", "198.51.100.8", "RULE-SYNTHETIC", "synthetic-private.csv", "synthetic-actor", "OBJECT-SYNTHETIC")) assertFalse(text.contains(raw));
        assertEquals("tcp/443-444", masked.get("observedService")); assertEquals(100, masked.get("coveragePercent"));
        assertEquals(sample.get("zeroTraffic"), masked.get("zeroTraffic")); assertEquals("invalid IP address", masked.get("statReason"));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("synthetic-secret-marker", "statReason", names, ips));
    }

    static final String GZIP_REFUSED = "CSV_GZIP_INVALID: the file is not a valid gzip stream";
    static final String ROWS = "src,dst,port,proto\r\n192.0.2.8,198.51.100.8,443,tcp\r\n192.0.2.9,198.51.100.8,443,tcp\r\n";
    @SuppressWarnings("unchecked") Map<String, Object> stored() {
        var captor = ArgumentCaptor.forClass(Map.class);
        verify(analyses).save(eq("p1"), eq("synthetic-actor"), anyString(), captor.capture());
        return (Map<String, Object>) captor.getValue();
    }
    @Test void gzipUploadStoresTheSameAggregatesAsThePlainCsvAndKeepsTheUploadedName() throws Exception {
        allow();
        assertEquals(201, controller.upload("p1", fileRequest("synthetic-log.csv", utf8(ROWS))).getStatusCode().value());
        var plain = stored(); clearInvocations(analyses);
        for (String name : List.of("synthetic-log.csv.gz", "SYNTHETIC-LOG.CSV.GZ")) {
            assertEquals(201, controller.upload("p1", fileRequest(name, gzip(utf8(ROWS)))).getStatusCode().value());
            verify(analyses).save(eq("p1"), eq("synthetic-actor"), eq(name), anyMap());
            assertEquals(plain, stored()); clearInvocations(analyses);
        }
    }
    @Test void concatenatedGzipMembersAreReadAsOneFile() throws Exception {
        allow();
        assertEquals(201, controller.upload("p1", fileRequest("synthetic.csv", utf8(ROWS))).getStatusCode().value());
        var plain = stored(); clearInvocations(analyses);
        var split = gzip(utf8("src,dst,port,proto\r\n192.0.2.8,198.51.100.8,443,tcp\r\n"), utf8("192.0.2.9,198.51.100.8,443,tcp\r\n"));
        assertEquals(201, controller.upload("p1", fileRequest("synthetic.csv.gz", split)).getStatusCode().value());
        assertEquals(plain, stored());
    }
    @Test void onlyCsvAndCsvGzNamesAreAcceptedAndNothingIsEchoed() throws Exception {
        allow(); String expected = "CSV_FILENAME: upload a .csv or .csv.gz file with a name of at most 200 characters";
        byte[] zipped = gzip(utf8(ROWS));
        for (String name : List.of("synthetic.gz", "synthetic.csv.gz.exe", "synthetic.csv.gzip", "syn\u0007thetic.csv.gz", "synthetic\u0001.csv.gz", ".txt"))
            assertRefused(400, expected, name, zipped);
    }
    @Test void aPlainCsvBodyNamedGzipAndABrokenGzipAreRefusedWithAFixedCode() throws Exception {
        allow(); byte[] good = gzip(utf8(ROWS));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", utf8(ROWS));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", new byte[0]);
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", Arrays.copyOf(good, good.length / 2));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", Arrays.copyOf(good, 6));
        var flipped = good.clone(); flipped[flipped.length - 6] ^= 0x55;   // inside the checksum
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", flipped);
        var corrupt = good.clone(); corrupt[15] ^= (byte) 0xff;
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", corrupt);
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", Arrays.copyOf(good, good.length - 1));
    }
    @Test void bytesAfterTheLastMemberAreRefusedNotIgnored() throws Exception {
        allow(); byte[] good = gzip(utf8(ROWS));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", concat(good, utf8("synthetic-trailing-garbage")));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", concat(good, new byte[] {0}));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", concat(good, new byte[] {0x1f}));
        assertRefused(400, GZIP_REFUSED, "synthetic.csv.gz", concat(good, gzip(utf8("x")), utf8("tail")));
    }
    @Test void aSmallGzipThatInflatesPastTheLimitIsRefused413LikeAPlainCsv() throws Exception {
        allow();
        // 1,700 records of about 60 KB each: well over the 100 MB limit once inflated, a few hundred KB compressed.
        var out = new ByteArrayOutputStream(); String pad = "a".repeat(60_000);
        try (var gz = new GZIPOutputStream(out)) {
            gz.write(utf8("src,dst,port,proto,pad\r\n"));
            byte[] row = utf8("192.0.2.8,198.51.100.8,443,tcp," + pad + "\r\n");
            for (int i = 0; i < 1_800; i++) gz.write(row);
        }
        byte[] bomb = out.toByteArray(); assertTrue(bomb.length < 1_000_000, "the test body must be small compressed");
        assertRefused(413, "CSV_SIZE_LIMIT: maximum 100 MB", "synthetic.csv.gz", bomb);
        // the slot and the permit were released: a normal upload still works
        assertEquals(201, controller.upload("p1", fileRequest("synthetic.csv.gz", gzip(utf8(ROWS)))).getStatusCode().value());
    }
}
