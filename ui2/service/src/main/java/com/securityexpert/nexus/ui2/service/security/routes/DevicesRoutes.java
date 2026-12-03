package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The devices module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-devices.golden.txt}.
 */
public final class DevicesRoutes {

    public static final String MODULE = "devices";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            Map.entry("GET /api/v2/lifecycle", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/lifecycle", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/software-history", ActionRegistry.DEVICE_READ),
            Map.entry("GET /api/v2/software-history/changes", ActionRegistry.DEVICE_READ),
            Map.entry("GET /api/v2/lifecycle/catalog", ActionRegistry.DEVICE_READ),
            // Advisory matching part 1 (ADVISORY_MATCHING_CONTRACT.md section 8): read access follows the Lifecycle view.
            Map.entry("GET /api/v2/lifecycle/advisories", ActionRegistry.DEVICE_READ),
            Map.entry("GET /api/v2/lifecycle/advisories/*", ActionRegistry.DEVICE_READ),
            Map.entry("GET /api/v2/lifecycle/advisory-sources", ActionRegistry.DEVICE_READ),
            Map.entry("POST /api/v2/lifecycle/catalog", ActionRegistry.LIFECYCLE_CATALOG_WRITE),
            Map.entry("PUT /api/v2/lifecycle/catalog/*", ActionRegistry.LIFECYCLE_CATALOG_WRITE),
            Map.entry("POST /api/v2/lifecycle/catalog/*/delete", ActionRegistry.LIFECYCLE_CATALOG_WRITE),
            Map.entry("POST /api/v2/lifecycle/catalog/import", ActionRegistry.LIFECYCLE_CATALOG_WRITE),
            Map.entry("GET /api/v2/lifecycle/catalog-sources", ActionRegistry.DEVICE_READ),
            Map.entry("POST /api/v2/lifecycle/catalog/vendor-page", ActionRegistry.LIFECYCLE_CATALOG_WRITE),
            Map.entry("POST /devices/add-single", ActionRegistry.DEVICE_REGISTER),
            Map.entry("POST /devices/*/confirm", ActionRegistry.DEVICE_REGISTER),
            // V77: re-admit the step a stopped onboarding flow stopped at.
            Map.entry("POST /devices/*/onboarding/retry", ActionRegistry.DEVICE_REGISTER),
            Map.entry("POST /devices/*/delete", ActionRegistry.DEVICE_DELETE),
            // PO, 2026-09-24: a device's login credential can be changed after it is added.
            Map.entry("PUT /devices/*/credential", ActionRegistry.DEVICE_REGISTER),
            // GET /devices/{id} is this route map's first path-variable route --
            // "GET /devices/*" is GateChainInterceptor's one-segment wildcard
            // suffix, matched only after an exact-route lookup misses.
            Map.entry("GET /devices", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*", ActionRegistry.DEVICE_READ),
            // NXS-LOCAL-0160 "Routes": the id segment is not the route's
            // last segment for these three -- GateChainInterceptor's
            // wildcard fallback tries every interior segment, not only the
            // last one, so a wildcard entry naming the id's own position
            // ("*") is enough; no change to any single-segment route above.
            Map.entry("GET /devices/*/inventory", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/management-tree", ActionRegistry.DEVICE_READ),
            Map.entry("POST /devices/*/management-tree/acknowledge", ActionRegistry.DISCOVERY_ACKNOWLEDGE),
            Map.entry("POST /devices/*/inventory/collect", ActionRegistry.DEVICE_INVENTORY_COLLECT),
            Map.entry("POST /api/v2/lifecycle/advisories/*/fix-rule-decision", ActionRegistry.ADVISORY_FIX_RULE_DECIDE),
            Map.entry("POST /devices/inventory/collect-all", ActionRegistry.DEVICE_INVENTORY_COLLECT),
            Map.entry("GET /clusters/*/inventory", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/https-certificate", ActionRegistry.DEVICE_READ),
            Map.entry("POST /devices/*/https-certificate/accept", ActionRegistry.HTTPS_CERTIFICATE_ACCEPT),
            Map.entry("PUT /devices/*/https-certificate/strict", ActionRegistry.HTTPS_CERTIFICATE_STRICT),
            Map.entry("GET /api/v2/ssh-trust", ActionRegistry.SSH_TRUST_READ),
            Map.entry("PUT /api/v2/ssh-trust/mode", ActionRegistry.SSH_TRUST_MANAGE),
            Map.entry("POST /api/v2/ssh-trust/observations/*/accept", ActionRegistry.SSH_TRUST_MANAGE),
            Map.entry("POST /api/v2/ssh-trust/observations/*/reject", ActionRegistry.SSH_TRUST_MANAGE),
            // 2026-09-14 CS-1..CS-5: one resource, body-only (no path
            // variable), matching /local-identities' own shape.
            Map.entry("POST /credentials", ActionRegistry.CREDENTIAL_CREATE),
            Map.entry("GET /credentials", ActionRegistry.CREDENTIAL_LIST),
            Map.entry("POST /credentials/replace-secret", ActionRegistry.CREDENTIAL_REPLACE_SECRET),
            Map.entry("POST /credentials/delete", ActionRegistry.CREDENTIAL_DELETE),
            // 14F section 3: body-only start (no path variable, matching
            // /devices/add-single's own shape), a single-segment wildcard
            // read, and a two-segment-deep wildcard import (the run id is
            // not the route's last segment, matching /devices/*/inventory/
            // collect's own wildcard shape above).
            Map.entry("POST /discovery/ssh-trust/enroll", ActionRegistry.DISCOVERY_SSH_TRUST_ENROLL),
            Map.entry("POST /discovery/ssh-trust/re-enroll", ActionRegistry.DISCOVERY_SSH_TRUST_RE_ENROLL),
            Map.entry("POST /discovery/pan-trust/enroll", ActionRegistry.DISCOVERY_PAN_TRUST_ENROLL),
            Map.entry("POST /discovery/pan-trust/re-enroll", ActionRegistry.DISCOVERY_PAN_TRUST_RE_ENROLL),
            Map.entry("POST /discovery/runs", ActionRegistry.DISCOVERY_RUN_START),
            Map.entry("GET /discovery/runs/*", ActionRegistry.DISCOVERY_RUN_READ),
            Map.entry("POST /discovery/runs/*/import", ActionRegistry.DISCOVERY_RUN_IMPORT));

    private DevicesRoutes() {
    }
}
