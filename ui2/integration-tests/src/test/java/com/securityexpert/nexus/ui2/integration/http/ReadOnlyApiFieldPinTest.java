package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate.ValueClass;
import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication;
import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication.Account;
import com.securityexpert.nexus.ui2.service.ipam.IpamNetworkService;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/**
 * The field contract of the read-only API (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md section 3.1): {@code read-only-api-fields.txt}
 * names every field of every listed route. A field that is not pinned fails the build until someone has read it: a field of an
 * excluded subject (credentials, jobs, backups, administrators) goes into {@code ReadOnlyApiRoutes.WITHHELD_FIELDS}, any other into
 * the file. The number of a failing test is the line of the object.
 */
class ReadOnlyApiFieldPinTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static ReadOnlyApiTestApplication app;
    private static final Map<String, JsonNode> REAL = new LinkedHashMap<>();
    private static final Map<String, String> MASKED = new LinkedHashMap<>();
    private static final Map<String, JsonNode> MASKED_BODIES = new LinkedHashMap<>();
    private static final Map<String, Integer> STATUS = new LinkedHashMap<>();

    @BeforeAll
    static void readEveryRoute() throws Exception {
        app = new ReadOnlyApiTestApplication("read_api_fields");
        Account real = app.account("REAL", 6000, 600, 8);
        Account masked = app.account("MASKED", 6000, 600, 8);
        for (var target : app.targets().entrySet()) {
            var answer = app.get(target.getValue(), real);
            STATUS.put(target.getKey(), answer.statusCode());
            REAL.put(target.getKey(), JSON.readTree(answer.body()));
            var shown = app.get(target.getValue(), masked);
            MASKED.put(target.getKey(), shown.body());
            // The address lookup is refused to a masked account, as it is to aiview.
            MASKED_BODIES.put(target.getKey(), shown.statusCode() == 200 ? JSON.readTree(shown.body()) : JSON.createObjectNode());
        }
    }

    @AfterAll
    static void close() throws IOException {
        if (app != null) app.close();
    }

    private static String route(String key) {
        return key.split("#", 2)[0];
    }

    /** The test reports give only the number of a dynamic test, never its text: each factory has its own numbers. */
    private static DynamicTest numbered(int number, String name, Executable test) {
        return DynamicTest.dynamicTest("[" + number + "] " + name, test);
    }

    @Test
    void everyListedRouteIsReadWithARealAccount() {
        Set<String> listed = ReadOnlyApiRoutes.all().stream().map(ReadOnlyApiRoutes.Route::path).collect(Collectors.toSet());
        Set<String> read = STATUS.keySet().stream().map(ReadOnlyApiFieldPinTest::route).collect(Collectors.toSet());
        assertEquals(listed, read);
    }

    /** 1001 is the first target of {@code ReadOnlyApiTestApplication.targets()}. */
    @TestFactory
    List<DynamicTest> everyListedRouteAnswers() {
        List<DynamicTest> tests = new ArrayList<>();
        STATUS.forEach((key, status) -> tests.add(numbered(1001 + tests.size(), key, () -> assertEquals(200, status))));
        return tests;
    }

    // ------------------------------------------------------------------ the fields

    /** The fields of one object of a route and the first line of the file that names them. */
    private record Pinned(int line, Set<String> fields) {
    }

    /** The number is the line of the object in the file, or the line of its route when the file does not have the object. */
    @TestFactory
    List<DynamicTest> everyFieldOfEveryAnswerIsPinned() throws IOException {
        Map<String, Map<String, Pinned>> pinned = pinned();
        assertEquals(ReadOnlyApiRoutes.all().stream().map(ReadOnlyApiRoutes.Route::path).collect(Collectors.toSet()), pinned.keySet());
        List<DynamicTest> tests = new ArrayList<>();
        for (String route : pinned.keySet()) {
            Map<String, Set<String>> found = new TreeMap<>();
            for (String key : REAL.keySet()) {
                if (!route(key).equals(route)) continue;
                collect(REAL.get(key), "", found);
                collect(MASKED_BODIES.get(key), "", found);
            }
            found.forEach((path, fields) -> {
                Pinned object = pinned.get(route).get(path);
                Set<String> unread = new TreeSet<>(fields);
                if (object != null) unread.removeAll(object.fields());
                int line = object != null ? object.line() : pinned.get(route).get(ROUTE).line();
                tests.add(numbered(line, route + " " + path, () -> assertEquals(Set.of(), unread, "read these fields first")));
            });
        }
        assertTrue(tests.size() > 60, "the estate has objects of every kind");
        return tests;
    }

    /** A withheld field does not come back by being pinned. */
    @Test
    void noWithheldFieldIsPinned() throws IOException {
        for (Map<String, Pinned> objects : pinned().values()) {
            for (Pinned object : objects.values()) assertTrue(Collections.disjoint(object.fields(), ReadOnlyApiRoutes.WITHHELD_FIELDS));
        }
    }

    private static final String ROUTE = "route";

    private static Map<String, Map<String, Pinned>> pinned() throws IOException {
        List<String> lines;
        try (var in = ReadOnlyApiFieldPinTest.class.getResourceAsStream("/read-only-api-fields.txt")) {
            lines = new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().toList();
        }
        Map<String, Map<String, Pinned>> pinned = new LinkedHashMap<>();
        Map<String, Pinned> route = null;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).strip();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("/")) {
                route = new LinkedHashMap<>();
                route.put(ROUTE, new Pinned(i + 1, Set.of()));
                pinned.put(line, route);
                continue;
            }
            int colon = line.indexOf(':');
            String path = line.substring(0, colon).strip();
            if (!route.containsKey(path)) route.put(path, new Pinned(i + 1, new HashSet<>()));
            route.get(path).fields().addAll(Arrays.asList(line.substring(colon + 1).strip().split("[ ,]+")));
        }
        return pinned;
    }

    /** Objects whose field names are values (device ids, codes, vendor words), not fields: one name, {@code any}. */
    private static final Set<String> DATA_NAMED = Set.of("content_versions", "devices.content_versions",
            "contexts.interfaces.member_addresses", "contexts.interfaces.member_states", "contexts.interfaces.member_macs",
            "contexts.interfaces.member_zones", "counts.load_balancers.not_entered_by_reason", "counts.load_balancers.missing_classes",
            "middle.left_out", "middle.coverage.not_drawn");

    /** The field names of each object by its path; an array adds nothing, and members of members have the path of members. */
    private static void collect(JsonNode node, String path, Map<String, Set<String>> into) {
        if (node.isArray()) {
            for (JsonNode one : node) collect(one, path, into);
        } else if (node.isObject()) {
            Set<String> fields = into.computeIfAbsent(path, p -> new TreeSet<>());
            for (Map.Entry<String, JsonNode> field : node.properties()) {
                String name = DATA_NAMED.contains(path) ? "any" : field.getKey();
                fields.add(name);
                String child = path.isEmpty() ? name : path + "." + name;
                collect(field.getValue(), child.replace(".children.children", ".children"), into);
            }
        }
    }

    // ------------------------------------------------------------------ withheld and masked

    private static Set<String> namesIn(JsonNode node, Set<String> names) {
        if (node.isObject()) node.fieldNames().forEachRemaining(names::add);
        node.forEach(child -> namesIn(child, names));
        return names;
    }

    @Test
    void noWithheldFieldIsInAnyAnswerAndPeopleStillGetAllOfThem() throws Exception {
        Set<String> people = new TreeSet<>();
        for (var target : app.targets().entrySet()) {
            Set<String> api = namesIn(REAL.get(target.getKey()), new TreeSet<>());
            namesIn(MASKED_BODIES.get(target.getKey()), api);
            api.retainAll(ReadOnlyApiRoutes.WITHHELD_FIELDS);
            assertEquals(Set.of(), api, target.getKey());
            namesIn(JSON.readTree(app.person(target.getValue()).body()), people);
        }
        // The session of this test is aiview, which never sees who set a value; what the screen of an operator gets has it.
        assertFalse(people.contains("by"));
        namesIn(JSON.valueToTree(app.context.getBean(IpamNetworkService.class).list(Map.of(), 0, 50, false, false)), people);
        people.retainAll(ReadOnlyApiRoutes.WITHHELD_FIELDS);
        assertEquals(new TreeSet<>(ReadOnlyApiRoutes.WITHHELD_FIELDS), people);
    }

    /** What is left out: the fields the contract lists, and those of an excluded subject that reading every field once found. */
    @Test
    void theWithheldFieldsAreThoseOfTheContract() {
        assertEquals(new HashSet<>(Arrays.asList("login_account", "login_held", "login_refused", "last_login_at", "hold", "job",
                "last_job", "latest_job_state", "latest_job_type", "latest_job_terminal_reason", "onboarding", "check_requested",
                "backup_target", "backup_receiver_supported",
                // Lane 3, 2026-12-30: each names a person.
                "by", "last-modifier")), ReadOnlyApiRoutes.WITHHELD_FIELDS);
    }

    /**
     * The seeded values a masked answer of this route may not hold: all of them, except the interface names in the two inventory
     * routes. The one masker of the product shows those to aiview as they are, and a masked account sees what aiview sees.
     */
    private static Map<String, ValueClass> maskedOn(String route) {
        if (!Set.of("/devices/*/inventory", "/clusters/*/inventory").contains(route)) return app.raw;
        Map<String, ValueClass> raw = new LinkedHashMap<>(app.raw);
        raw.keySet().removeAll(interfaceNames().keySet());
        return raw;
    }

    private static Map<String, ValueClass> interfaceNames() {
        var topo = app.estate.topo();
        Map<String, ValueClass> names = new LinkedHashMap<>();
        for (String name : List.of(topo.cpTransitIf(), topo.cpLeafIf(), topo.panTransitIf(), topo.panLeafIf(), topo.panCutoverIf())) {
            names.put(name, ValueClass.OBJECT_NAME);
        }
        return names;
    }

    /** The exception above is no more than aiview gets on its own screen. */
    @Test
    void aMaskedInventoryShowsInterfaceNamesOnlyAsAiviewSeesThem() throws Exception {
        for (String key : List.of("/devices/*/inventory", "/clusters/*/inventory")) {
            assertEquals(AiviewSweepEstate.count(app.person(app.targets().get(key)).body(), interfaceNames()),
                    AiviewSweepEstate.count(MASKED.get(key), interfaceNames()), key);
        }
    }

    /** 2001 and 3001 are the first tests of the two kinds. */
    @TestFactory
    List<DynamicTest> aMaskedAnswerHoldsNoSeededValueAndARealOneDoes() {
        List<DynamicTest> tests = new ArrayList<>();
        MASKED.forEach((key, body) -> tests.add(numbered(2001 + tests.size(), "masked " + key,
                () -> assertEquals(Map.of(), AiviewSweepEstate.count(body, maskedOn(route(key)))))));
        int number = 3001;
        for (String key : List.of("/devices", "/devices/*/inventory", "/api/v2/generic-devices", "/api/v2/ipam/networks",
                "/api/v2/ipam/dc-networks", "/api/v2/policy/policies/*")) {
            tests.add(numbered(number++, "real " + key,
                    () -> assertFalse(AiviewSweepEstate.count(REAL.get(key).toString(), app.raw).isEmpty())));
        }
        return tests;
    }

    // ------------------------------------------------------------------ sizes and times

    /**
     * 1,000 firewalls, 300 switches and one switch with 20,000 routes: every listed answer is far below the size limit of
     * 32 MB and comes in a few seconds, on a loaded test server and the second time it is asked. 4001 is the first target.
     */
    @TestFactory
    List<DynamicTest> theLargestAnswersFitTheSizeLimit() throws Exception {
        app.seedMany(1_000, 300, 20_000);
        Account real = app.account("REAL", 6000, 600, 8);
        Map<String, String> targets = new LinkedHashMap<>(app.targets());
        targets.put("/api/v2/generic-devices/*#5000 rows", "/api/v2/generic-devices/" + app.switchId + "?table=routes&limit=5000");
        targets.put("/devices/*/inventory#20000 routes", "/devices/" + app.switchId + "/inventory");
        List<DynamicTest> tests = new ArrayList<>();
        for (var target : targets.entrySet()) {
            app.get(target.getValue(), real);
            long started = System.nanoTime();
            var answer = app.get(target.getValue(), real);
            long millis = (System.nanoTime() - started) / 1_000_000;
            int bytes = answer.body().getBytes(StandardCharsets.UTF_8).length;
            tests.add(numbered(4001 + tests.size(), target.getKey(), () -> {
                assertEquals(200, answer.statusCode());
                assertTrue(bytes < 8 * 1024 * 1024, bytes + " bytes");
                assertTrue(millis < TestTimeouts.scaledSeconds(5).toMillis(), millis + " ms");
            }));
        }
        return tests;
    }
}
