package com.securityexpert.nexus.ui2.service.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The closed list of what an API account may read (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md section 3.1). A path is resolved
 * against the full route map of the service and the route found must be here, so a route added beside a wildcard of this list
 * stays closed. Adding a route or a parameter is an amendment of the contract; {@code ReadOnlyApiAllowListTest} holds a copy.
 */
public final class ReadOnlyApiRoutes {

    /** Every path of the API port starts with this; it is removed before the route is looked up. */
    public static final String PREFIX = "/read-api/v1";

    public static final String REFUSED = "API_ROUTE_NOT_ALLOWED";

    /**
     * Fields of excluded subjects, removed at every depth of every answer of the API port: credentials, jobs and backups as the
     * contract names them, then the two that name a person, found when lane 3 read every field: who set a value of an IPAM
     * network ({@code by}) and the administrator who changed a Check Point rule last ({@code last-modifier}).
     */
    public static final Set<String> WITHHELD_FIELDS = Set.of("login_account", "login_held", "login_refused", "last_login_at",
            "hold", "job", "last_job", "latest_job_state", "latest_job_type", "latest_job_terminal_reason", "onboarding",
            "check_requested", "backup_target", "backup_receiver_supported", "by", "last-modifier");

    /**
     * What a {@code security_admin} chooses for an account (contract, Amendment A-2026-12-30). Each route belongs to exactly one.
     * The names are stored ({@code api_account.allowed_features}) and are the words of the administration.
     */
    public enum Feature {
        IPAM, FIREWALLS, OTHER_DEVICES, NETWORK_MAP, POLICY;

        /** Exactly one of the names; empty for every other word. */
        public static Optional<Feature> named(String word) {
            for (Feature feature : values()) {
                if (feature.name().equals(word)) return Optional.of(feature);
            }
            return Optional.empty();
        }

        /** The stored words of an account. Nothing stored and a word that is not known open nothing. */
        public static Set<Feature> stored(Collection<String> words) {
            Set<Feature> features = EnumSet.noneOf(Feature.class);
            if (words != null) words.forEach(word -> named(word).ifPresent(features::add));
            return Collections.unmodifiableSet(features);
        }
    }

    /**
     * @param feature         an account reads the route only when this feature is chosen for it; see {@link #openedBy}
     * @param path            the route with {@code *} for a path variable
     * @param parameters      the only query parameters
     * @param wholeDeviceList counts against "whole lists of all devices a minute"
     * @param policyRead      passes through {@code PolicyBulkhead}
     * @param rowLists        where the rows of the answer are, field names joined by a dot; empty when the answer is no list
     */
    public record Route(Feature feature, String path, List<String> parameters, boolean wholeDeviceList, boolean policyRead,
            Set<String> rowLists) {

        public Route {
            Objects.requireNonNull(feature, "every route belongs to a feature");
        }

        public String key() {
            return "GET " + path;
        }

        /**
         * Whether the feature lets an account ask the route at all. A route of one device follows the kind of that device
         * (Amendment A-2026-12-31): {@code OTHER_DEVICES} asks it too, and {@link ReadOnlyApiCaller#mayReadKind} decides
         * which devices it answers.
         */
        public boolean openedBy(Feature chosen) {
            return chosen == feature || chosen == Feature.OTHER_DEVICES && ONE_DEVICE.contains(path);
        }

        /** The values in the place of the path variables. */
        public List<String> ids(String servletPath) {
            String[] pattern = path.split("/", -1);
            String[] actual = servletPath.split("/", -1);
            List<String> ids = new ArrayList<>();
            for (int i = 0; i < pattern.length && i < actual.length; i++) {
                if ("*".equals(pattern[i])) ids.add(actual[i]);
            }
            return ids;
        }
    }

    private static final Set<String> ONE_DEVICE = Set.of("/devices/*", "/devices/*/inventory");

    private static final Map<String, Route> ROUTES = new LinkedHashMap<>();

    static {
        add(Feature.IPAM, "/api/v2/ipam/networks", Set.of("rows"), "page", "size", "block", "vlan", "description", "zone", "role",
                "environment", "state", "conflict", "suggested");
        add(Feature.IPAM, "/api/v2/ipam/dc-networks", Set.of("rows"), "page", "size");
        add(Feature.IPAM, "/api/v2/ipam/dc-networks/lookup", Set.of(), "address");
        deviceList(Feature.FIREWALLS, "/devices", "devices");
        add(Feature.FIREWALLS, "/devices/*", Set.of());
        add(Feature.FIREWALLS, "/devices/*/inventory", Set.of());
        add(Feature.FIREWALLS, "/clusters/*/inventory", Set.of());
        deviceList(Feature.OTHER_DEVICES, "/api/v2/generic-devices", "devices");
        add(Feature.OTHER_DEVICES, "/api/v2/generic-devices/*", Set.of("tables.rows"), "table", "filter", "offset", "limit");
        add(Feature.NETWORK_MAP, "/api/v2/topology", Set.of());
        deviceList(Feature.NETWORK_MAP, "/api/v2/topology/map", null);
        add(Feature.NETWORK_MAP, "/api/v2/topology/exits", Set.of("exits"));
        add(Feature.NETWORK_MAP, "/api/v2/topology/map/nodes/*/routes", Set.of("routes"));
        add(Feature.POLICY, "/api/v2/policy/tree", Set.of("sources", "containers", "policies"), "source", "container", "device");
        policy("/api/v2/policy/policies/*", Set.of("sections.rules"), "page", "q");
        policy("/api/v2/policy/policies/*/rules", Set.of(), "ruleId");
        policy("/api/v2/policy/devices/*", Set.of("sections.rules"), "policy", "page", "q");
        policy("/api/v2/policy/domains/*/objects", Set.of("objects"), "source", "page", "q", "type");
        policy("/api/v2/policy/domains/*/gateways", Set.of("objects"), "source", "page");
        policy("/api/v2/policy/objects/*", Set.of(), "device", "policy");
    }

    private static final Set<String> ALL_ROUTE_KEYS = allRouteKeys();

    private ReadOnlyApiRoutes() {
    }

    private static void add(Feature feature, String path, Set<String> rowLists, String... parameters) {
        put(new Route(feature, path, List.of(parameters), false, false, rowLists));
    }

    private static void deviceList(Feature feature, String path, String rows) {
        put(new Route(feature, path, List.of(), true, false, rows == null ? Set.of() : Set.of(rows)));
    }

    private static void policy(String path, Set<String> rowLists, String... parameters) {
        put(new Route(Feature.POLICY, path, List.of(parameters), false, true, rowLists));
    }

    private static void put(Route route) {
        ROUTES.put(route.key(), route);
    }

    private static Set<String> allRouteKeys() {
        Set<String> keys = new HashSet<>(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet());
        keys.addAll(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES);
        return Set.copyOf(keys);
    }

    public static List<Route> all() {
        return List.copyOf(ROUTES.values());
    }

    /** The listed route of a request; {@code HEAD} is looked up as its {@code GET}. Empty for everything else. */
    public static Optional<Route> resolve(String method, String servletPath) {
        if (!"GET".equals(method) && !"HEAD".equals(method)) return Optional.empty();
        String key = RouteActionGate.resolveRouteKey(ALL_ROUTE_KEYS, "GET", servletPath);
        return key == null ? Optional.empty() : Optional.ofNullable(ROUTES.get(key));
    }
}
