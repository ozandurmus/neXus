package com.securityexpert.nexus.ui2.service.policy;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.MapMiddleSource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Path analysis stage A3 routes (PATH_ANALYSIS_DESIGN.md §7; PO record 2026-11-03 D-8). {@link GateChainInterceptor}
 * has already applied the action gate ({@code topology_read} open like the inventory read; {@code
 * topology_override_write} and {@code topology_rebuild} security_admin only). On top of that gate, a replay viewer
 * (aiview) is refused every write here even when the same account also holds an admin role (D-8), and its read is the
 * masked projection without the override note.
 *
 * <p>Read-only API account (contract 2026-12-30, sections 3.2 and 10, lane 4): a request that carries
 * {@link #MACHINE_ACCOUNT_ATTRIBUTE} is answered by the three map reads from what is held and starts no rebuild.
 */
@RestController
public final class TopologyController {

    /**
     * Request attribute of an API account request. Only the server's API gate sets it; a header, parameter, cookie or
     * body of a client never becomes a request attribute. Its presence counts, for a masked and a real account alike.
     */
    public static final String MACHINE_ACCOUNT_ATTRIBUTE = "ui2.gate.apiAccount";

    private static final Set<String> OVERRIDE_FIELDS = Set.of("action", "link_kind", "a_device_id", "a_context",
            "a_interface_name", "b_device_id", "b_context", "b_interface_name", "assumed_subnet", "reason_code", "note");
    private static final Set<String> REQUIRED_OVERRIDE_FIELDS = Set.of("action", "link_kind", "a_device_id", "a_context",
            "a_interface_name", "b_device_id", "b_context", "b_interface_name", "reason_code");

    private final TopologyService topology;

    private final MapMiddleSource middle;

    public TopologyController(TopologyService topology, MapMiddleSource middle) {
        this.topology = topology;
        this.middle = middle;
    }

    @GetMapping("/api/v2/topology")
    public ResponseEntity<?> read(HttpServletRequest request) {
        refreshCheckFor(request);
        return ok(TopologyView.topology(topology.current(), topology.latestSnapshot()));
    }

    @GetMapping("/api/v2/topology/exits")
    public ResponseEntity<?> exits(HttpServletRequest request) {
        refreshCheckFor(request);
        return ok(TopologyView.exits(topology.current()));
    }

    /** The bounded drawing of the Network map: units, networks, links and the places where paths leave. */
    @GetMapping("/api/v2/topology/map")
    public ResponseEntity<?> map(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        refreshCheckFor(request);
        return ok(TopologyView.map(topology.current(), middle, masked));
    }

    /** One unit's routes, asked only when the unit is opened. An id of an earlier snapshot is not found. */
    @GetMapping("/api/v2/topology/map/nodes/{nodeId}/routes")
    public ResponseEntity<?> mapRoutes(@PathVariable String nodeId) {
        var held = topology.current();
        return held.flatMap(g -> g.node(nodeId).filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD)
                        .map(n -> TopologyView.nodeRoutes(g.snapshotId(), n)))
                .<ResponseEntity<?>>map(TopologyController::ok)
                .orElseGet(() -> refusal(new TopologyService.Refusal("TOPOLOGY_NODE_NOT_FOUND", 404)));
    }

    @GetMapping("/api/v2/topology/overrides")
    public ResponseEntity<?> overrides(HttpServletRequest request) {
        return ok(TopologyView.overrides(topology.overrides(), PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)));
    }

    @PostMapping("/api/v2/topology/overrides")
    public ResponseEntity<?> createOverride(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        Optional<String> actor = actor(request);
        if (actor.isEmpty()) {
            return refusal(new TopologyService.Refusal("UNAUTHENTICATED", 401));
        }
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return refusal(new TopologyService.Refusal("WRONG_ROLE", 403));
        }
        if (body == null || !OVERRIDE_FIELDS.containsAll(body.keySet()) || !body.keySet().containsAll(REQUIRED_OVERRIDE_FIELDS)
                || body.values().stream().anyMatch(v -> v != null && !(v instanceof String))) {
            return refusal(new TopologyService.Refusal("INVALID_REQUEST", 400));
        }
        try {
            var request0 = new TopologyService.OverrideRequest(text(body, "action"), text(body, "link_kind"),
                    text(body, "a_device_id"), text(body, "a_context"), text(body, "a_interface_name"),
                    text(body, "b_device_id"), text(body, "b_context"), text(body, "b_interface_name"),
                    Optional.ofNullable(text(body, "assumed_subnet")), text(body, "reason_code"),
                    Optional.ofNullable(text(body, "note")));
            var created = topology.createOverride(request0, actor.get());
            return ok(TopologyView.override(new TopologyService.OverrideView(created, "PENDING_REBUILD", Optional.empty()),
                    false));
        } catch (TopologyService.Refusal refused) {
            return refusal(refused);
        }
    }

    @PostMapping("/api/v2/topology/overrides/{overrideId}/revoke")
    public ResponseEntity<?> revokeOverride(@PathVariable String overrideId, HttpServletRequest request) {
        Optional<String> actor = actor(request);
        if (actor.isEmpty()) {
            return refusal(new TopologyService.Refusal("UNAUTHENTICATED", 401));
        }
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return refusal(new TopologyService.Refusal("WRONG_ROLE", 403));
        }
        try {
            topology.revokeOverride(overrideId, actor.get());
            return ok(Map.of("override_id", overrideId, "override_status", "REVOKED"));
        } catch (TopologyService.Refusal refused) {
            return refusal(refused);
        }
    }

    @PostMapping("/api/v2/topology/rebuild")
    public ResponseEntity<?> rebuild(HttpServletRequest request) {
        Optional<String> actor = actor(request);
        if (actor.isEmpty()) {
            return refusal(new TopologyService.Refusal("UNAUTHENTICATED", 401));
        }
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return refusal(new TopologyService.Refusal("WRONG_ROLE", 403));
        }
        try {
            var rebuilt = topology.rebuild(actor.get());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("status", "BUILT");
            body.put("snapshot", TopologyView.header(rebuilt.header()));
            return ok(body);
        } catch (TopologyService.Refusal refused) {
            return refusal(refused);
        }
    }

    /** A person's read may start the debounced background system rebuild; aiview's and an API account's never does. */
    private void refreshCheckFor(HttpServletRequest request) {
        if (!PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && request.getAttribute(MACHINE_ACCOUNT_ATTRIBUTE) == null) {
            topology.requestRefreshCheck(); // this read is answered as held
        }
    }

    private static Optional<String> actor(HttpServletRequest request) {
        return request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE) instanceof String s && !s.isBlank()
                ? Optional.of(s) : Optional.empty();
    }

    private static String text(Map<String, Object> body, String key) {
        return (String) body.get(key);
    }

    private static ResponseEntity<?> ok(Object body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** Uniform refusal shape; the code never echoes an input value. */
    private static ResponseEntity<?> refusal(TopologyService.Refusal refused) {
        return ResponseEntity.status(refused.status()).cacheControl(CacheControl.noStore())
                .body(Map.of("code", refused.code()));
    }
}
