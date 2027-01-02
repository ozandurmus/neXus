package com.securityexpert.nexus.ui2.service.apiaccount;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes.Feature;
import com.securityexpert.nexus.ui2.service.security.SecurityWebMvcConfigTestAccess;

/**
 * The closed list of the read-only API (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md section 3), against a literal copy and against
 * every other route of the service. A new route or parameter needs an amendment of the contract and then both places.
 */
class ReadOnlyApiAllowListTest {

    private static final Map<String, List<String>> CONTRACT = new LinkedHashMap<>();

    static {
        CONTRACT.put("/api/v2/ipam/networks", List.of("page", "size", "block", "vlan", "description", "zone", "role", "environment",
                "state", "conflict", "suggested"));
        CONTRACT.put("/api/v2/ipam/dc-networks", List.of("page", "size"));
        CONTRACT.put("/api/v2/ipam/dc-networks/lookup", List.of("address"));
        CONTRACT.put("/devices", List.of());
        CONTRACT.put("/devices/*", List.of());
        CONTRACT.put("/devices/*/inventory", List.of());
        CONTRACT.put("/clusters/*/inventory", List.of());
        CONTRACT.put("/api/v2/generic-devices", List.of());
        CONTRACT.put("/api/v2/generic-devices/*", List.of("table", "filter", "offset", "limit"));
        CONTRACT.put("/api/v2/topology", List.of());
        CONTRACT.put("/api/v2/topology/map", List.of());
        CONTRACT.put("/api/v2/topology/exits", List.of());
        CONTRACT.put("/api/v2/topology/map/nodes/*/routes", List.of());
        CONTRACT.put("/api/v2/policy/tree", List.of("source", "container", "device"));
        CONTRACT.put("/api/v2/policy/policies/*", List.of("page", "q"));
        CONTRACT.put("/api/v2/policy/policies/*/rules", List.of("ruleId"));
        CONTRACT.put("/api/v2/policy/devices/*", List.of("policy", "page", "q"));
        CONTRACT.put("/api/v2/policy/domains/*/objects", List.of("source", "page", "q", "type"));
        CONTRACT.put("/api/v2/policy/domains/*/gateways", List.of("source", "page"));
        CONTRACT.put("/api/v2/policy/objects/*", List.of("device", "policy"));
    }

    /** Amendment A-2026-12-30: each route belongs to exactly one feature. */
    private static final Map<Feature, List<String>> FEATURES = Map.of(
            Feature.IPAM, List.of("/api/v2/ipam/networks", "/api/v2/ipam/dc-networks", "/api/v2/ipam/dc-networks/lookup"),
            Feature.FIREWALLS, List.of("/devices", "/devices/*", "/devices/*/inventory", "/clusters/*/inventory"),
            Feature.OTHER_DEVICES, List.of("/api/v2/generic-devices", "/api/v2/generic-devices/*"),
            Feature.NETWORK_MAP, List.of("/api/v2/topology", "/api/v2/topology/map", "/api/v2/topology/exits",
                    "/api/v2/topology/map/nodes/*/routes"),
            Feature.POLICY, List.of("/api/v2/policy/tree", "/api/v2/policy/policies/*", "/api/v2/policy/policies/*/rules",
                    "/api/v2/policy/devices/*", "/api/v2/policy/domains/*/objects", "/api/v2/policy/domains/*/gateways",
                    "/api/v2/policy/objects/*"));

    private final ReadOnlyApiPort port = new ReadOnlyApiPort(new ReadOnlyApiSettings(ReadOnlyApiPort.PORT, 16, 2,
            java.time.Duration.ofSeconds(1), 8, java.time.Duration.ofSeconds(1), 1, java.time.Duration.ofSeconds(1), 1_000_000, 5_000,
            100_000, 100_000, List.of()));

    private int status(String method, String target) throws Exception {
        port.clock.plus(java.time.Duration.ofMinutes(1));
        return port.send(port.request(method, target)).getStatus();
    }

    private static String concrete(String path) {
        return path.replace("*", "id-1");
    }

    @Test
    void theListEqualsTheContract() {
        Map<String, List<String>> code = new LinkedHashMap<>();
        ReadOnlyApiRoutes.all().forEach(route -> code.put(route.path(), route.parameters()));
        assertEquals(CONTRACT, code);
        assertEquals(Set.of("/devices", "/api/v2/generic-devices", "/api/v2/topology/map"), Set.copyOf(ReadOnlyApiRoutes.all()
                .stream().filter(ReadOnlyApiRoutes.Route::wholeDeviceList).map(ReadOnlyApiRoutes.Route::path).toList()));
    }

    /** A route added without a feature, or to another one, fails here. */
    @Test
    void everyRouteBelongsToTheFeatureOfTheContract() {
        Map<Feature, List<String>> code = new java.util.EnumMap<>(Feature.class);
        ReadOnlyApiRoutes.all().forEach(route -> code.computeIfAbsent(route.feature(), one -> new ArrayList<>()).add(route.path()));
        assertEquals(FEATURES, code);
        assertEquals(CONTRACT.size(), FEATURES.values().stream().mapToInt(List::size).sum());
        assertThrows(NullPointerException.class, () -> new ReadOnlyApiRoutes.Route(null, "/devices", List.of(), false, false, Set.of()));
    }

    /** Amendment A-2026-12-31: only the routes of one device are asked by the feature of the other kind too. */
    @Test
    void onlyTheRoutesOfOneDeviceAreAskedByTwoFeatures() {
        List<String> two = new ArrayList<>();
        ReadOnlyApiRoutes.all().forEach(route -> java.util.Arrays.stream(Feature.values())
                .filter(feature -> feature != route.feature() && route.openedBy(feature))
                .forEach(feature -> two.add(route.path() + " " + feature)));
        assertEquals(List.of("/devices/* OTHER_DEVICES", "/devices/*/inventory OTHER_DEVICES"), two);
    }

    @Test
    void everyListedRouteIsServedWithGetAndHead() throws Exception {
        for (String path : CONTRACT.keySet()) {
            for (String method : List.of("GET", "HEAD")) {
                assertEquals(200, status(method, concrete(path)), method + " " + path);
                assertEquals(concrete(path), port.served.get(port.served.size() - 1));
            }
        }
    }

    /** Every mapped route of the controllers, every key of the gate's map, and paths that no list knows. */
    @Test
    void everyRouteOutsideTheListIsRefused() throws Exception {
        Set<String> others = new TreeSet<>();
        AiviewReachableRoutes.all().forEach(endpoint -> others.add(endpoint.key()));
        others.addAll(SecurityWebMvcConfigTestAccess.routes().keySet());
        others.addAll(List.of("GET /", "GET /index.html", "GET /assets/app.js", "GET /healthz", "GET /actuator/health", "GET /login",
                "GET /session/status", "GET /internal/metrics", "GET /unknown", "GET /devices/id/unknown", "GET /api/v2/ipam/unknown",
                "GET /api/v2/policy/policies/id/rules/id", "GET /read-api/v1/devices"));
        CONTRACT.keySet().forEach(path -> others.remove("GET " + path));
        assertTrue(others.size() > 300, "routes of the service: " + others.size());
        port.served.clear();
        List<String> open = new ArrayList<>();
        for (String route : others) {
            String[] parts = route.split(" ", 2);
            var answer = port.send(port.request(parts[0], concrete(parts[1])));
            port.clock.plus(java.time.Duration.ofMinutes(1));
            if (answer.getStatus() != 403 || !"{\"error\":\"API_ROUTE_NOT_ALLOWED\"}".equals(answer.getContentAsString())) open.add(route);
        }
        assertEquals(List.of(), open);
        assertEquals(List.of(), port.served, "nothing of it reached the service");
    }

    @Test
    void everyMethodButGetAndHeadIsRefusedOnEveryListedRoute() throws Exception {
        for (String path : CONTRACT.keySet()) {
            for (String method : List.of("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get")) {
                assertEquals(403, status(method, concrete(path)), method + " " + path);
                assertEquals("METHOD_NOT_ALLOWED", port.last().result());
            }
        }
        assertEquals(List.of(), port.served);
    }

    @Test
    void aPathThatIsNotPlainIsRefusedOnEveryListedRoute() throws Exception {
        for (String path : CONTRACT.keySet()) {
            String plain = concrete(path);
            int slash = plain.lastIndexOf('/');
            String before = plain.substring(0, slash);
            String last = plain.substring(slash + 1);
            for (String other : List.of(plain + "/", plain + "//", "/" + plain, before + "//" + last, before + "/../" + last,
                    before + "/./" + last, plain + "/..", plain + "/.", "/x/.." + plain, plain + ";x=1", before + ";x=1/" + last,
                    before + "%2F" + last, before + "%2f" + last, before + "/%2e%2e/" + last, before + "/%2E/" + last, plain + "%2F",
                    plain + "%5C", plain + "\\", plain + "%3Bx=1", plain + "%252F", plain + "%00", plain + "%0a", plain + "%",
                    plain + "%zz", plain + "%c3")) {
                assertEquals(403, status("GET", other), other);
                assertEquals("PATH_NOT_PLAIN", port.last().result(), other);
            }
        }
        assertEquals(List.of(), port.served);
        for (String outside : List.of("/devices", "/read-api/v2/devices", "/read-api/v1", "/read-api/v1devices", "/READ-API/v1/devices")) {
            var request = port.request("GET", "/devices");
            request.setRequestURI(outside);
            assertEquals(403, port.send(request).getStatus(), outside);
        }
    }

    /** Plain percent encoding stays usable: names with a space or a letter of another alphabet. */
    @Test
    void anEncodedNameIsReadTheSameByTheGateAndByTheService() throws Exception {
        assertEquals(200, status("GET", "/devices/a%20b%C3%A7"));
        assertEquals("/devices/a b\u00e7", port.served.get(0));
        assertEquals(List.of("a b\u00e7"), port.last().routeIds());
    }

    @Test
    void anUnlistedOrDoubledParameterIsRefusedOnEveryListedRoute() throws Exception {
        for (var route : CONTRACT.entrySet()) {
            String path = concrete(route.getKey());
            List<String> bad = new ArrayList<>(List.of("format=csv", "x=1", "x", "=1", "include=generic", "Page=1", "%zz=1"));
            for (String name : route.getValue()) {
                bad.add(name + "=1&" + name + "=1");
                bad.add(name + "=1&%" + Integer.toHexString(name.charAt(0)) + name.substring(1) + "=2");
                bad.add(name + "=1&format=csv");
                bad.add(name.toUpperCase(java.util.Locale.ROOT) + "=1");
                bad.add(name + "%20=1");
                bad.add(name + "=%zz");
            }
            for (String query : bad) {
                assertEquals(400, status("GET", path + "?" + query), path + "?" + query);
                assertEquals("PARAMETER_NOT_ALLOWED", port.last().result(), query);
                assertEquals("{}", port.last().parametersJson(), "the text of a refused query is not stored");
            }
            for (String name : route.getValue()) assertEquals(200, status("GET", path + "?" + name + "=1"), path + " " + name);
        }
    }
}
