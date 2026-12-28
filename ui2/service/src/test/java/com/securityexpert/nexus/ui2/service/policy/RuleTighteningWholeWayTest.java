package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeWriteService;
import com.securityexpert.nexus.ui2.service.change.StoredPolicyEditPlanner;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.rulechange.RuleChangeSettingsController;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The whole way of a narrowing on synthetic data: a log of 3,000 rows, the analysis, the preview, the stored write job and
 * the plan the change worker reads from it. The answers are also what the screen test (PolicyNarrowingWholeWay) replays from
 * {@code frontend/tests/fixtures/narrowingWholeWay.json}: every field of that file has to stand in an answer of the service
 * with the same type, so the screen test cannot invent a shape.
 */
class RuleTighteningWholeWayTest {
    private static final String AT = "2026-10-09T12:00:00Z";
    private static final String POLICY = "p1", MANAGER = "mgr-1", DOMAIN = "domain-1";
    private static final String RULE_UID = "11111111-0000-4000-8000-000000000001";
    private static final Instant NOW = Instant.parse("2026-10-10T22:00:00Z");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String MAPPING = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\","
            + "\"rule\":\"rule\",\"time\":\"time\",\"action\":\"action\",\"ruleId\":\"r1\",\"practical\":\"true\"";

    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final OfflineAnalysisService analyses = mock(OfflineAnalysisService.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final OfflineAnalysisController controller = new OfflineAnalysisController(policies, analyses, rbac);
    private final RuleChangeJobRepository jobs = mock(RuleChangeJobRepository.class);
    private final RuleChangeSettingsRepository settings = mock(RuleChangeSettingsRepository.class);
    private final List<RuleChangeJobRepository.Job> madeJobs = new ArrayList<>();
    private final List<RuleChangeJobRepository.Part> madeParts = new ArrayList<>();
    private final List<RuleChangeJobRepository.Write> madeWrites = new ArrayList<>();

    @BeforeEach
    void setUp() {
        controller.setEditPlanner(new StoredPolicyEditPlanner());
        controller.setRuleWriteJobs(new RuleChangeWriteService(jobs, settings, () -> Map.of(POLICY, "DELIVERED"),
                Clock.fixed(NOW, ZoneOffset.UTC)));
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenReturn(new RbacEvaluator.Decision(
                AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty()));
        when(policies.find(POLICY)).thenReturn(Optional.of(snapshot()));
        when(policies.objectInventories(MANAGER, DOMAIN)).thenReturn(inventories());
        doAnswer(call -> {
            madeJobs.add(call.getArgument(0));
            madeParts.add(call.getArgument(1));
            madeWrites.add(call.getArgument(2));
            return null;
        }).when(jobs).createWrite(any(), any(), any(), anyString());
        when(jobs.find(anyString())).thenAnswer(call -> Optional.of(
                new RuleChangeJobRepository.Stored(madeJobs.get(0), List.of(madeParts.get(0)), List.of())));
        when(jobs.findWrite(anyString())).thenAnswer(call -> Optional.of(madeWrites.get(0)));
        when(settings.dailyRuleLimit(MANAGER)).thenReturn(200);
        when(settings.jobRuleLimit(MANAGER)).thenReturn(3);
    }

    @Test
    void aLogOfThreeThousandRowsBecomesAStoredRehearsalOfThreeRulesWhichAreNotWiderThanTheOldOne() throws Exception {
        String csv = log();
        assertEquals(3001, csv.lines().count());

        var analysis = tree(body(controller.tighten(POLICY, upload(MAPPING + "}", csv))));
        assertEquals("PROVISIONAL_RECOMMENDATION", analysis.path("status").asText(), analysis.toString());
        assertEquals(3, analysis.path("proposedRules").size(), analysis.toString());
        String mapping = MAPPING + ",\"level\":\"EXACT\",\"positions\":\"1,2,3\",\"requestNumber\":\"OCO123456\","
                + "\"resultSha256\":\"" + analysis.path("levelsSha256").asText() + "\"}";

        var preview = tree(body(controller.writePreview(POLICY, upload(mapping, csv))));
        var plan = preview.path("plan");
        assertEquals(0, plan.path("refusals").size(), plan.toString());
        assertPlan(plan);

        ResponseEntity<?> answered = controller.writeJob(POLICY, upload(mapping, csv));
        assertEquals(201, answered.getStatusCode().value(), String.valueOf(answered.getBody()));
        var made = tree(body(answered));
        assertEquals(3, made.path("newRules").asInt());
        assertEquals(9, made.path("newObjects").asInt());
        assertEquals(13, made.path("changes").asInt(), "the label, nine objects and three rules");

        // What the change worker reads: the stored order, with the plan and the request body of every item.
        var write = madeWrites.get(0);
        assertTrue(write.rehearsal());
        assertEquals("Network", write.header().layer());
        assertEquals(RULE_UID, write.header().anchorUid());
        assertPlan(JSON.readTree(write.header().planJson()).path("plan"));
        var items = write.items();
        assertEquals(List.of("LABEL", "OBJECT", "OBJECT", "OBJECT", "OBJECT", "OBJECT", "OBJECT", "OBJECT", "OBJECT",
                "OBJECT", "RULE", "RULE", "RULE"), items.stream().map(RuleChangeJobRepository.WriteItem::kind).toList());
        var bodies = items.stream().filter(i -> "RULE".equals(i.kind())).map(i -> read(i.requestBodyJson())).toList();
        assertEquals(Set.of("uid-h-server"), references(bodies, "destination", "192.0.2.10"));
        assertEquals(Set.of("uid-s-https"), references(bodies, "service", "192.0.2.10"));
        assertEquals(Set.of("{\"newObject\":\"TCP22\"}"), references(bodies, "service", "192.0.2.20"));
        assertEquals(Set.of("uid-s-dns"), references(bodies, "service", "192.0.2.30"));
        for (var rule : bodies) {
            assertEquals(RULE_UID, rule.path("position").path("above").asText());
            assertEquals("OCO123456", rule.path("comments").asText());
        }

        screenFixtureIsOfTheShapeTheServiceAnswers(analysis, preview, made);
    }

    /** The cells of the three rules, the proof and the new and reused objects. */
    private static void assertPlan(JsonNode plan) {
        Set<String> cells = StreamSupport.stream(plan.path("rules").spliterator(), false)
                .map(rule -> values(rule, "source") + " > " + values(rule, "destination") + " : " + values(rule, "service"))
                .collect(Collectors.toSet());
        assertEquals(Set.of(
                "198.51.100.11,198.51.100.13,198.51.100.15 > 192.0.2.10 : 443",
                "198.51.100.21,198.51.100.23 > 192.0.2.20 : 22",
                "198.51.100.31 > 192.0.2.30 : 53"), cells);
        for (JsonNode rule : plan.path("rules")) {
            assertEquals("TO_WRITE", rule.path("state").asText(), rule.toString());
            assertEquals("INSIDE", rule.path("notWider").path("state").asText(), rule.toString());
        }
        assertEquals("INSIDE", plan.path("notWider").path("state").asText());
        assertEquals(3, plan.path("notWider").path("inside").asInt());

        Set<String> created = StreamSupport.stream(plan.path("newObjects").spliterator(), false)
                .map(o -> o.path("type").asText() + " " + o.path("value").asText()).collect(Collectors.toSet());
        assertEquals(Set.of("host 198.51.100.11", "host 198.51.100.13", "host 198.51.100.15", "host 198.51.100.21",
                "host 198.51.100.23", "host 198.51.100.31", "host 192.0.2.20", "host 192.0.2.30", "service-tcp 22"),
                created);
        // OBJ-HTTPS-01 is in no rule of the stored policy and is reused all the same: it stands in the stored object list
        // with the protocol and port the plan needs.
        Set<String> reused = StreamSupport.stream(plan.path("rules").spliterator(), false)
                .flatMap(rule -> List.of("source", "destination", "service").stream()
                        .flatMap(cell -> StreamSupport.stream(rule.path(cell).spliterator(), false)))
                .filter(e -> "FOUND".equals(e.path("state").asText())).map(e -> e.path("name").asText())
                .collect(Collectors.toSet());
        assertEquals(Set.of("OBJ-SERVER-01", "OBJ-HTTPS-01", "svc-dns"), reused);
    }

    private static String values(JsonNode rule, String cell) {
        return StreamSupport.stream(rule.path(cell).spliterator(), false).map(e -> e.path("value").asText()).sorted()
                .collect(Collectors.joining(","));
    }

    /** The references of one cell of the rule body whose destination holds {@code server}, by the items' order. */
    private Set<String> references(List<JsonNode> bodies, String cell, String server) {
        var rules = read(madeWrites.get(0).header().planJson()).path("plan").path("rules");
        for (int i = 0; i < bodies.size(); i++) {
            if (!values(rules.get(i), "destination").equals(server)) continue;
            return StreamSupport.stream(bodies.get(i).path(cell).spliterator(), false)
                    .map(n -> n.isTextual() ? n.asText() : n.toString()).collect(Collectors.toSet());
        }
        throw new AssertionError("no rule to " + server);
    }

    // ---- the shape of the screen test's answers -----------------------------------------------------------------

    private void screenFixtureIsOfTheShapeTheServiceAnswers(JsonNode analysis, JsonNode preview, JsonNode made)
            throws Exception {
        var job = madeJobs.get(0);
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var reading = new RuleChangeJobService(jobs, mock(PolicyRuleIndexRepository.class), Map::of,
                id -> Optional.empty(), names);
        var runs = mock(RuleChangeRunRepository.class);
        when(runs.job(job.jobId())).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(job.jobId(), "WRITE",
                "CHECKED", 1, job.digest(), 0, 100, "", "GO_ON", 30, 1, null, job.selectedRules(), MANAGER, null, false,
                null)));
        var run = new RuleChangeRunService(reading, jobs, runs, settings, null, packages -> List.of(), names,
                new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360), new RuleChangeLock(true));

        when(settings.managers()).thenReturn(List.of(
                new RuleChangeSettingsRepository.Manager(MANAGER, "MGR-ALPHA", RuleChangeVendor.CHECK_POINT)));
        when(settings.manager(MANAGER)).thenReturn(Optional.of(
                new RuleChangeSettingsRepository.Manager(MANAGER, "MGR-ALPHA", RuleChangeVendor.CHECK_POINT)));
        when(settings.vendorSwitches()).thenReturn(List.of(new RuleChangeSettingsRepository.VendorSwitch(
                RuleChangeVendor.CHECK_POINT, true, "synthetic", "person", NOW)));
        when(settings.accounts()).thenReturn(List.of(
                new RuleChangeSettingsRepository.Account("account-1", "change account", "password")));
        var settingsApi = new RuleChangeSettingsController(settings, new RuleChangeLock(true),
                DeviceDeclaredNameRepository.NONE, () -> null, () -> Set.of(MANAGER));

        var view = tree(JSON.valueToTree(reading.read(job.jobId(), false)));
        // The job page stands with the rehearsal chosen and the real run refused with this reason.
        assertTrue(view.path("write").path("rehearsal").asBoolean());
        assertEquals(false, view.path("write").path("realRunAllowed").asBoolean());
        assertEquals("A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.",
                view.path("write").path("realRunBlockedBy").path(0).asText());

        var answers = new LinkedHashMap<String, JsonNode>();
        answers.put("analyses", tree(body(controller.list(POLICY, 0, upload(MAPPING + "}", "")))));
        answers.put("tighten", analysis);
        answers.put("preview", preview);
        answers.put("made", made);
        answers.put("job", view);
        answers.put("run", JSON.valueToTree(run.run(job.jobId(), false)));
        answers.put("approval", JSON.valueToTree(run.preview(job.jobId(), null)));
        answers.put("settings", JSON.valueToTree(settingsApi.read().getBody()));
        answers.put("accounts", JSON.valueToTree(settingsApi.accounts(MANAGER).getBody()));

        JsonNode fixture = JSON.readTree(Files.readString(fixtureFile()));
        List<String> wrong = new ArrayList<>();
        fixture.fieldNames().forEachRemaining(name -> {
            assertNotNull(answers.get(name), "the fixture names an answer this test does not make: " + name);
            differences(name, fixture.get(name), answers.get(name), wrong);
        });
        assertEquals(List.of(), wrong);
        assertEquals(answers.size(), fixture.size());
    }

    /**
     * Every field of the fixture stands in the answer with the same JSON type; a list element of the fixture has the shape of
     * some element of the answer's list. A null of the fixture asks for the field only.
     */
    private static void differences(String at, JsonNode fixture, JsonNode answer, List<String> wrong) {
        if (fixture.isNull()) return;
        if (fixture.getNodeType() != answer.getNodeType()) {
            wrong.add(at + ": fixture " + fixture.getNodeType() + ", service " + answer.getNodeType());
        } else if (fixture.isObject()) {
            fixture.fieldNames().forEachRemaining(field -> {
                if (!answer.has(field)) wrong.add(at + "." + field + ": the service has no such field");
                else differences(at + "." + field, fixture.get(field), answer.get(field), wrong);
            });
        } else if (fixture.isArray()) {
            for (int i = 0; i < fixture.size(); i++) {
                List<String> closest = null;
                for (JsonNode candidate : answer) {
                    List<String> found = new ArrayList<>();
                    differences(at + "[" + i + "]", fixture.get(i), candidate, found);
                    if (closest == null || found.size() < closest.size()) closest = found;
                }
                if (closest == null) wrong.add(at + "[" + i + "]: the service list is empty");
                else wrong.addAll(closest);
            }
        }
    }

    private static Path fixtureFile() {
        for (Path base = Path.of("").toAbsolutePath(); base != null; base = base.getParent()) {
            for (String under : List.of("frontend", "ui2/frontend")) {
                Path file = base.resolve(under).resolve("tests/fixtures/narrowingWholeWay.json");
                if (Files.isRegularFile(file)) return file;
            }
        }
        throw new AssertionError("narrowingWholeWay.json not found");
    }

    // ---- the synthetic estate ------------------------------------------------------------------------------------

    /** 1,500 rows to the first server, 1,000 to the second, 500 to the third, spread over 32 days. */
    private static String log() {
        var csv = new StringBuilder("src,dst,port,proto,rule,time,action\n");
        rows(csv, 1500, List.of("198.51.100.11", "198.51.100.13", "198.51.100.15"), "192.0.2.10", "443", "tcp");
        rows(csv, 1000, List.of("198.51.100.21", "198.51.100.23"), "192.0.2.20", "22", "tcp");
        rows(csv, 500, List.of("198.51.100.31"), "192.0.2.30", "53", "udp");
        return csv.toString();
    }

    private static void rows(StringBuilder csv, int count, List<String> sources, String destination, String port,
            String protocol) {
        for (int i = 0; i < count; i++) {
            csv.append(sources.get(i % sources.size())).append(',').append(destination).append(',').append(port).append(',')
                    .append(protocol).append(',').append(RULE_UID).append(',')
                    // 32 days: more than the 30 a value set needs, after the rule's last change and before the collection.
                    .append(LocalDate.of(2026, 9, 5).plusDays(i % 32)).append("T10:00:00Z,accept\n");
        }
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private static PolicySnapshot snapshot() {
        var objects = new LinkedHashMap<String, PolicySnapshot.PolicyObject>();
        object(objects, "any", "Any", "any");
        object(objects, "targets", "Policy Targets", "gateway");
        object(objects, "net-users", "net-users", "address", "subnet4: 198.51.100.0", "mask-length4: 24");
        object(objects, "net-servers", "net-servers", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object(objects, "s-low", "low-ports", "service", "protocol: tcp", "port: 1-1024");
        object(objects, "s-dns", "svc-dns", "service", "protocol: udp", "port: 53");
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("install-on", List.of(ref("targets")));
        extras.put("time", List.of(ref("any")));
        extras.put("vpn", List.of(ref("any")));
        extras.put("content", List.of(ref("any")));
        extras.put("layer-name", List.of("Network"));
        extras.put("last-modified", List.of("2026-09-01T00:00:00Z"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        var rule = new PolicySnapshot.Rule("r1", RULE_UID, 7, "wide-rule", true, cell("net-users"), cell("net-servers"),
                new PolicySnapshot.Cell(List.of(ref("s-low"), ref("s-dns")), false), cell("any"), "Accept", "Log",
                "old text", extras);
        var metadata = new PolicySnapshot.Metadata(POLICY, MANAGER, "MGR-ALPHA", "CP", DOMAIN, "DOM-ALPHA", "POL-ALPHA",
                AT, "artefact", List.of());
        return new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("s1", "Network", "CP access layer", null, List.of(rule))), objects);
    }

    private static PolicySnapshot.Cell cell(String uid) {
        return new PolicySnapshot.Cell(List.of(ref(uid)), false);
    }

    private static void object(Map<String, PolicySnapshot.PolicyObject> objects, String uid, String name, String type,
            String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, List.of(), List.of(values),
                "RESOLVED"));
    }

    /** The stored object lists. {@code OBJ-HTTPS-01} is in them and in no rule of the policy. */
    private static List<CpObjectInventory> inventories() {
        var items = List.of(
                listed("net-users", "net-users", "network", "subnet4: 198.51.100.0", "mask-length4: 24"),
                listed("net-servers", "net-servers", "network", "subnet4: 192.0.2.0", "mask-length4: 24"),
                listed("h-server", "OBJ-SERVER-01", "host", "ipv4-address: 192.0.2.10"),
                listed("s-low", "low-ports", "service-tcp", "port: 1-1024"),
                listed("s-https", "OBJ-HTTPS-01", "service-tcp", "port: 443"),
                listed("s-dns", "svc-dns", "service-udp", "port: 53"));
        return Map.of("hosts", "host", "networks", "network", "address-ranges", "address-range", "services-tcp",
                "service-tcp", "services-udp", "service-udp").entrySet().stream()
                .map(list -> new CpObjectInventory(MANAGER, DOMAIN, list.getKey(), AT, "RESOLVED", "",
                        items.stream().filter(item -> item.type().equals(list.getValue())).toList(), 1, 0))
                .toList();
    }

    private static CpObjectInventory.Item listed(String uid, String name, String type, String... values) {
        return new CpObjectInventory.Item(PolicySnapshot.ref(MANAGER, DOMAIN, "object", uid), "uid-" + uid, name, type,
                List.of(), List.of(values), null, List.of());
    }

    // ---- small ---------------------------------------------------------------------------------------------------

    private static MockHttpServletRequest upload(String mapping, String csv) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/rule-tightening");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, false);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        String content = "--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping
                + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\"\r\n"
                + "Content-Type: text/csv\r\n\r\n" + csv + "\r\n--SyntheticBoundary--\r\n";
        request.setContent(content.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    private static Map<?, ?> body(ResponseEntity<?> response) {
        assertTrue(response.getStatusCode().is2xxSuccessful(), String.valueOf(response.getBody()));
        return ((PolicyResponse) response.getBody()).body();
    }

    private static JsonNode tree(Object value) {
        return value instanceof JsonNode node ? node : JSON.valueToTree(value);
    }

    private static JsonNode read(String json) {
        try {
            return JSON.readTree(json);
        } catch (JsonProcessingException unreadable) {
            throw new AssertionError(unreadable);
        }
    }
}
