package com.securityexpert.nexus.ui2.service.security;

import java.util.Map;
import java.util.Set;

import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Registers {@link GateChainInterceptor} against every route this movement
 * gates (contract §7: "{@code E1}-{@code E6} run in one interceptor chain
 * no route can bypass"). {@code /login} and {@code /login/resolve} are
 * deliberately absent from the route map: they run before any session
 * exists (C3 §3.4).
 *
 * <p>No {@code bootJar} is produced at B1 scope (contract §2 skeleton
 * note carried over from B1-1), so this configuration is exercised by
 * Spring context tests only, never a running server, in this slice.</p>
 */
public final class SecurityWebMvcConfig implements WebMvcConfigurer {

    /**
     * The route-to-action map, merged at class initialisation from one map per module
     * ({@code service.security.routes.<Module>Routes}, FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
     * A route declared by two modules stops the merge; the lookup itself is unchanged.
     */
    static final Map<String, String> ACTION_ID_BY_ROUTE = ModuleRoutes.ACTION_ID_BY_ROUTE;

    /**
     * Routes whose endpoint performs its own deliberately non-RBAC security
     * check. Every other route must have an action mapping and is refused by
     * {@link GateChainInterceptor}; this prevents a new controller from
     * becoming open merely because its mapping was omitted here.
     */
    static final Set<String> EXPLICITLY_UNGATED_ROUTES = ungated();

    private static Set<String> ungated() {
        var routes = new java.util.HashSet<>(Set.of(
                "GET /",
                "POST /login",
                "POST /internal/machine-session",
                "POST /auth/login",
                "POST /login/resolve",
                "POST /session/logout",
                "GET /session/status",
                "GET /error",
                "POST /error",
                "POST /local-credentials/change-password",
                "GET /healthz",
                // PO 2026-11-15: HEAD answers like GET (Spring MVC serves HEAD from the GET handler).
                "HEAD /healthz",
                // Kubelet probes (deploy/ui2/50-service-deployment.yaml): /livez shallow, /readyz database check.
                "GET /livez",
                "HEAD /livez",
                "GET /readyz",
                "HEAD /readyz",
                // Migration plan Step 4: the SAML 2.0 handshake runs before any session exists. SamlLoginController answers 404
                // to every one of them while SAML is switched off.
                "GET " + SamlSettingsService.AUTHENTICATE_PATH,
                "POST " + SamlSettingsService.ACS_PATH,
                "GET " + SamlSettingsService.METADATA_PATH));
        // Advisory ingest (ADVISORY_MATCHING_CONTRACT.md section 4): internal port only, authenticated by the fetcher's own
        // token. The lookup is exact, so each source key is listed; an unknown source stays unmapped and is refused.
        for (String source : com.securityexpert.nexus.ui2.service.advisorystore.AdvisorySources.KEYS) {
            routes.add("POST /internal/advisories/" + source);
            routes.add("POST /internal/advisories/" + source + "/complete");
        }
        // Lifecycle-source ingest (LIFECYCLE_CATALOG_SOURCES_CONTRACT.md section 3.1): the same token and port.
        for (String source : com.securityexpert.nexus.ui2.service.lifecyclesource.LifecycleSources.FEED_KEYS) {
            routes.add("POST /internal/lifecycle-sources/" + source);
            routes.add("POST /internal/lifecycle-sources/" + source + "/complete");
        }
        // Script Execution broker (SCRIPT_EXECUTION_CONTRACT.md Amendment 2026-11-18 (b) item 4): internal port only,
        // authenticated by the broker's own token and the job lease it presents.
        for (String path : com.securityexpert.nexus.ui2.service.script.ScriptRunnerInternalController.PATHS) {
            routes.add("POST " + path);
        }
        return Set.copyOf(routes);
    }

    /** The route decision both the interceptor and the Spring Security manager use, over this class's own route map. */
    public static RouteActionGate routeGate(GateChain gateChain, LocalIdentityResolver localIdentityResolver,
            LocalRoleTokenResolver localRoleTokenResolver) {
        return new RouteActionGate(gateChain, ACTION_ID_BY_ROUTE, EXPLICITLY_UNGATED_ROUTES, localIdentityResolver,
                localRoleTokenResolver);
    }

    private final GateChain gateChain;
    private final LocalIdentityResolver localIdentityResolver;
    private final LocalRoleTokenResolver localRoleTokenResolver;
    private final AdminWindowBypass adminWindowBypass;
    private final boolean registerGateInterceptor;

    public SecurityWebMvcConfig(GateChain gateChain) {
        this(gateChain, null, null);
    }

    public SecurityWebMvcConfig(GateChain gateChain, LocalIdentityResolver localIdentityResolver,
            LocalRoleTokenResolver localRoleTokenResolver) {
        this(gateChain, localIdentityResolver, localRoleTokenResolver, null);
    }

    /** @param adminWindowBypass PO 2026-10-20: when set, {@link ManualAdmissionInterceptor} runs after the gate chain */
    public SecurityWebMvcConfig(GateChain gateChain, LocalIdentityResolver localIdentityResolver,
            LocalRoleTokenResolver localRoleTokenResolver, AdminWindowBypass adminWindowBypass) {
        this(gateChain, localIdentityResolver, localRoleTokenResolver, adminWindowBypass, true);
    }

    /**
     * @param registerGateInterceptor {@code false} once {@link NexusRouteActionAuthorizationManager} decides the route in
     *     the security filter chain (migration plan Step 5); {@code true} is the rollback path and the default
     */
    public SecurityWebMvcConfig(GateChain gateChain, LocalIdentityResolver localIdentityResolver,
            LocalRoleTokenResolver localRoleTokenResolver, AdminWindowBypass adminWindowBypass,
            boolean registerGateInterceptor) {
        this.registerGateInterceptor = registerGateInterceptor;
        this.gateChain = gateChain;
        this.localIdentityResolver = localIdentityResolver;
        this.localRoleTokenResolver = localRoleTokenResolver;
        this.adminWindowBypass = adminWindowBypass;
    }

    private int readOnlyApiPort;

    /** See {@link RouteActionGate#withReadOnlyApiPort}; counts for the interceptor of the rollback path. */
    public SecurityWebMvcConfig withReadOnlyApiPort(int port) {
        this.readOnlyApiPort = port;
        return this;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        if (registerGateInterceptor) {
            registry.addInterceptor(new GateChainInterceptor(gateChain, ACTION_ID_BY_ROUTE, EXPLICITLY_UNGATED_ROUTES,
                    localIdentityResolver, localRoleTokenResolver).withReadOnlyApiPort(readOnlyApiPort));
        }
        // Registration order is execution order: the grant is only ever opened for a request the gate chain passed.
        if (adminWindowBypass != null) registry.addInterceptor(new ManualAdmissionInterceptor(adminWindowBypass));
    }
}
