package com.securityexpert.nexus.ui2.service.security;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.Cookie;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.platform.RouteKind;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The route-to-action decision, in one place: resolves the request's {@code action_id} from the route map (exact route, then
 * one wildcarded segment at a time, last segment inward), refuses a route that has neither an action nor an explicit
 * exemption ({@code 403 ACTION_MAPPING_REQUIRED}), refuses a machine-session write first, and otherwise runs {@link GateChain}
 * (E1 to E6). It is servlet-container free apart from reading the request, and writes nothing: the caller turns the
 * {@link Verdict} into a response.
 *
 * <p>Migration plan Step 5: {@link NexusRouteActionAuthorizationManager} (Spring Security) and, as the rollback path,
 * {@link GateChainInterceptor} (Spring MVC) both call {@link #decide}, so the route map ({@code ActionRegistry} actions through
 * {@code SecurityWebMvcConfig.ACTION_ID_BY_ROUTE}) and the decision exist once. The caller says whether Spring MVC selected a
 * static-resource handler for the request: static files carry no product action, but anything under {@code /api/} that is not a
 * controller is refused.</p>
 *
 * <p>A request on the read-only API port takes a path of its own, {@link #decideReadOnlyApi}.</p>
 */
public final class RouteActionGate {

    /** A permit carries the request attributes the controller reads; a refusal carries the response to write. */
    public record Verdict(boolean permitted, int status, Object body, Map<String, Object> attributes) {

        static Verdict permit(Map<String, Object> attributes) {
            return new Verdict(true, 0, null, attributes);
        }

        static Verdict refuse(int status, Object body) {
            return new Verdict(false, status, body, Map.of());
        }
    }

    private record ReplayViewerAnswer(boolean value, Instant until) {
    }

    private final java.util.concurrent.ConcurrentHashMap<Object, ReplayViewerAnswer> replayViewerBySession =
            new java.util.concurrent.ConcurrentHashMap<>();

    private final GateChain gateChain;
    private final Map<String, String> actionIdByRoute;
    private final Set<String> explicitlyUngatedRoutes;
    private final LocalIdentityResolver localIdentityResolver;
    private final LocalRoleTokenResolver localRoleTokenResolver;

    public RouteActionGate(GateChain gateChain, Map<String, String> actionIdByRoute, Set<String> explicitlyUngatedRoutes,
            LocalIdentityResolver localIdentityResolver, LocalRoleTokenResolver localRoleTokenResolver) {
        this.gateChain = gateChain;
        this.actionIdByRoute = actionIdByRoute;
        this.explicitlyUngatedRoutes = explicitlyUngatedRoutes;
        this.localIdentityResolver = localIdentityResolver;
        this.localRoleTokenResolver = localRoleTokenResolver;
    }

    private volatile int readOnlyApiPort;

    /**
     * The port of the read-only API (C3 Amendment A-2026-12-30); 0 is none. A request on it is judged by {@link #decideReadOnlyApi}
     * and by nothing else: no session, cookie or role opens a route there.
     */
    public RouteActionGate withReadOnlyApiPort(int port) {
        this.readOnlyApiPort = port;
        return this;
    }

    /**
     * The request on the API port: the account the port's filter found, the closed route list in place of E4, then E2 and E3. The
     * filter checked the route and its feature already; both are checked again here, on the path Spring MVC will serve.
     */
    private Verdict decideReadOnlyApi(HttpServletRequest request, boolean resourceHandler) {
        Verdict refused = Verdict.refuse(403, Map.of("error", ReadOnlyApiRoutes.REFUSED));
        if (resourceHandler || !(request.getAttribute(ReadOnlyApiCaller.ATTRIBUTE) instanceof ReadOnlyApiCaller caller)) {
            return refused;
        }
        Optional<ReadOnlyApiRoutes.Route> route = ReadOnlyApiRoutes.resolve(request.getMethod(), request.getServletPath())
                .filter(caller::mayRead);
        String actionId = route.map(listed -> actionIdByRoute.get(listed.key())).orElse(null);
        if (actionId == null || gateChain == null) {
            return refused;
        }
        Optional<GateOutcome.Refused> inadmissible = gateChain.refuseInadmissible(actionId);
        if (inadmissible.isPresent()) {
            return Verdict.refuse(inadmissible.get().httpStatus(), inadmissible.get().body());
        }
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, caller.actor());
        if (!caller.realNames()) {
            attributes.put(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        }
        return Verdict.permit(attributes);
    }

    public Verdict decide(HttpServletRequest request, boolean resourceHandler) {
        int apiPort = readOnlyApiPort;
        if (apiPort > 0 && request.getLocalPort() == apiPort) {
            return decideReadOnlyApi(request, resourceHandler);
        }
        String path = (request.getServletPath().length() > 1 && request.getServletPath().endsWith("/"))
                ? request.getServletPath().substring(0, request.getServletPath().length() - 1)
                : request.getServletPath();
        Optional<GateOutcome.Refused> machineRefusal = gateChain == null ? Optional.empty()
                : gateChain.machineWriteRefusal(findSessionCookie(request), request.getMethod(), Instant.now(),
                        actionIdFor(request.getMethod(), path));
        if (machineRefusal.isPresent()) {
            return Verdict.refuse(403, machineRefusal.get().body());
        }
        // Static resources are selected by Spring's resource handler, not a controller. They carry no product action and
        // must not need RBAC.
        if (resourceHandler) {
            if (request.getServletPath().startsWith("/api/")) {
                return Verdict.refuse(403, Map.of("error", "ACTION_MAPPING_REQUIRED"));
            }
            return Verdict.permit(Map.of());
        }
        String actionId = actionIdFor(request.getMethod(), path);
        if (actionId == null) {
            if (explicitlyUngatedRoutes.contains(request.getMethod() + " " + path)) {
                return Verdict.permit(Map.of());
            }
            return Verdict.refuse(403, Map.of("error", "ACTION_MAPPING_REQUIRED"));
        }

        // Module structure step 3 (contract section 3.3): a DOMAIN route of a business module is refused with
        // MODULE_ACCESS_DENIED when the actor holds no entitlement to that module. Shell routes and the capability probe
        // keep the action's own refusal.
        ProductModuleMapping.Placement placement = ProductModuleMapping.placementOf(routeKeyFor(request.getMethod(), path));
        ProductModuleId domainModule = placement != null && placement.kind() == RouteKind.DOMAIN ? placement.module() : null;
        GateRequest gateRequest = new GateRequest(
                request.getMethod(),
                findSessionCookie(request),
                Optional.ofNullable(request.getHeader("X-CSRF-Token")),
                Optional.ofNullable(request.getHeader("Origin")),
                actionId,
                // Module structure step 7 (contract section 6.2 & section 9 row 7): never read untrusted query-string
                // target_ref (which also avoids spooling multipart bodies before authorization). Only routes whose action
                // binds a path-segment identifier extract it from the matched path.
                ActionRegistry.JOB_TRANSCRIPT_READ.equals(actionId)
                        ? Optional.of(path.split("/")[2])
                        : Optional.empty(),
                domainModule);

        GateOutcome outcome = gateChain.evaluate(gateRequest, Instant.now());
        if (outcome instanceof GateOutcome.Proceed proceed) {
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, proceed.actorFingerprint());
            attributes.put(GateChainInterceptor.SESSION_ID_ATTRIBUTE, proceed.sessionId());
            if (gateChain != null || (localIdentityResolver != null && localRoleTokenResolver != null)) {
                // The replay-viewer answer per session, kept 60 s: two lookups on every request otherwise.
                ReplayViewerAnswer cached = replayViewerBySession.get(proceed.sessionId());
                boolean replayViewer;
                if (cached != null && cached.until().isAfter(Instant.now())) {
                    replayViewer = cached.value();
                } else {
                    replayViewer = false;
                    try {
                        if (localIdentityResolver != null && localRoleTokenResolver != null) {
                            var identity = localIdentityResolver.resolve(proceed.actorFingerprint());
                            if (identity.isPresent()) {
                                replayViewer = localRoleTokenResolver.resolve(identity.get().localIdentityId())
                                        .contains(com.securityexpert.nexus.ui2.platform.RoleToken.REPLAY_VIEWER);
                                // The root identity is bound to every role token (ROLE-1), replay_viewer included; like
                                // GateChain.isReplayViewer, it is never the masked persona.
                                if (replayViewer && gateChain != null && gateChain.isRootAuthority(proceed.actorFingerprint())) {
                                    replayViewer = false;
                                }
                            } else if (gateChain != null) {
                                replayViewer = gateChain.isReplayViewer(proceed.actorFingerprint());
                            }
                        } else if (gateChain != null) {
                            replayViewer = gateChain.isReplayViewer(proceed.actorFingerprint());
                        }
                        if (replayViewerBySession.size() > 10_000) {
                            replayViewerBySession.clear();
                        }
                        replayViewerBySession.put(proceed.sessionId(), new ReplayViewerAnswer(replayViewer, Instant.now().plusSeconds(60)));
                    } catch (Exception ignored) {
                        // fail toward masking: an unresolvable identity is treated as a replay viewer
                        replayViewer = true;
                    }
                }
                if (replayViewer) {
                    attributes.put(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
                }
            }
            return Verdict.permit(attributes);
        }
        GateOutcome.Refused refused = (GateOutcome.Refused) outcome;
        return Verdict.refuse(refused.httpStatus(), refused.body());
    }

    String actionIdFor(String method, String servletPath) {
        String key = routeKeyFor(method, servletPath);
        return key == null ? null : actionIdByRoute.get(key);
    }

    /** The route key ({@code "METHOD /path"}, wildcards as written in the route maps) the request resolves to, or {@code null}. */
    String routeKeyFor(String method, String servletPath) {
        return resolveRouteKey(actionIdByRoute.keySet(), method, servletPath);
    }

    /**
     * The route key for a request over any set of route keys: the exact route, then one wildcarded segment at a time, last segment
     * inward. Shared by the gate and by {@link AuditRequestContextFilter}, so the module tag of an audit row and the action of its
     * decision always come from the same route.
     */
    static String resolveRouteKey(java.util.Collection<String> routeKeys, String method, String servletPath) {
        String exact = method + " " + servletPath;
        if (routeKeys.contains(exact)) {
            return exact;
        }
        String[] segments = servletPath.split("/", -1);
        for (int i = segments.length - 1; i >= 1; i--) {
            if (segments[i].isEmpty()) {
                continue;
            }
            String[] wildcarded = segments.clone();
            wildcarded[i] = "*";
            String candidate = method + " " + String.join("/", wildcarded);
            if (routeKeys.contains(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private static Optional<String> findSessionCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return Optional.empty();
        }
        for (Cookie cookie : cookies) {
            if ("ui2_session".equals(cookie.getName())) {
                return Optional.of(cookie.getValue());
            }
        }
        return Optional.empty();
    }
}
