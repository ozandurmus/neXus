package com.securityexpert.nexus.ui2.service.label;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Labels for firewalls and policies (PO decision 2026-12-23). The reads are {@code label_read} (inventory and policy
 * readers, aiview masked); every write is {@code label_write}, {@code role:security_admin}, never the aiview persona. Which
 * of the two target lists a reader sees follows that reader's own device and policy read rights.
 */
@RestController
public final class LabelController {

    public record NameRequest(String name, String parts) {
    }

    public record OrderRequest(List<String> ids) {
    }

    public record RetireRequest(boolean confirm) {
    }

    public record DecisionsRequest(List<LabelService.DecisionInput> decisions) {
    }

    private final LabelService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public LabelController(LabelService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/labels")
    public ResponseEntity<LabelResponse> catalog(HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, service.catalog(may(request, ActionRegistry.LABEL_WRITE), masked), masked);
    }

    @GetMapping("/api/v2/labels/assignments")
    public ResponseEntity<LabelResponse> approved(HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, service.approved(masked), masked);
    }

    @GetMapping("/api/v2/labels/targets")
    public ResponseEntity<LabelResponse> targets(HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, service.targets(may(request, ActionRegistry.DEVICE_READ), may(request, ActionRegistry.POLICY_READ), masked),
                masked);
    }

    /** {@code source=networks}: from the connected IPAM networks, on request; without it, from the names. */
    @PostMapping("/api/v2/labels/suggest")
    public ResponseEntity<LabelResponse> suggest(@RequestParam(name = "source", required = false) String source,
            HttpServletRequest request) {
        return write(request, "networks".equals(source) ? service::suggestFromNetworks : service::suggest);
    }

    @PostMapping("/api/v2/labels/decisions")
    public ResponseEntity<LabelResponse> decide(@RequestBody(required = false) DecisionsRequest body, HttpServletRequest request) {
        return write(request, actor -> service.decide(actor, body == null ? null : body.decisions()));
    }

    @PostMapping("/api/v2/labels/groups")
    public ResponseEntity<LabelResponse> createGroup(@RequestBody NameRequest body, HttpServletRequest request) {
        return write(request, actor -> service.createGroup(actor, body.name()));
    }

    @PutMapping("/api/v2/labels/groups/{id}")
    public ResponseEntity<LabelResponse> renameGroup(@PathVariable String id, @RequestBody NameRequest body, HttpServletRequest request) {
        return write(request, actor -> service.renameGroup(actor, id, body.name()));
    }

    @PostMapping("/api/v2/labels/groups/{id}/retire")
    public ResponseEntity<LabelResponse> retireGroup(@PathVariable String id, @RequestBody(required = false) RetireRequest body,
            HttpServletRequest request) {
        return write(request, actor -> service.retireGroup(actor, id, body != null && body.confirm()));
    }

    @PostMapping("/api/v2/labels/groups/{id}/restore")
    public ResponseEntity<LabelResponse> restoreGroup(@PathVariable String id, HttpServletRequest request) {
        return write(request, actor -> service.restoreGroup(actor, id));
    }

    @PostMapping("/api/v2/labels/group-order")
    public ResponseEntity<LabelResponse> reorderGroups(@RequestBody OrderRequest body, HttpServletRequest request) {
        return write(request, actor -> service.reorderGroups(actor, body.ids()));
    }

    @PostMapping("/api/v2/labels/groups/{id}/items")
    public ResponseEntity<LabelResponse> createLabel(@PathVariable String id, @RequestBody NameRequest body, HttpServletRequest request) {
        return write(request, actor -> service.createLabel(actor, id, body.name(), body.parts()));
    }

    @PostMapping("/api/v2/labels/groups/{id}/item-order")
    public ResponseEntity<LabelResponse> reorderLabels(@PathVariable String id, @RequestBody OrderRequest body, HttpServletRequest request) {
        return write(request, actor -> service.reorderLabels(actor, id, body.ids()));
    }

    @PutMapping("/api/v2/labels/items/{id}")
    public ResponseEntity<LabelResponse> updateLabel(@PathVariable String id, @RequestBody NameRequest body, HttpServletRequest request) {
        return write(request, actor -> service.updateLabel(actor, id, body.name(), body.parts()));
    }

    @PostMapping("/api/v2/labels/items/{id}/retire")
    public ResponseEntity<LabelResponse> retireLabel(@PathVariable String id, @RequestBody(required = false) RetireRequest body,
            HttpServletRequest request) {
        return write(request, actor -> service.retireLabel(actor, id, body != null && body.confirm()));
    }

    @PostMapping("/api/v2/labels/items/{id}/restore")
    public ResponseEntity<LabelResponse> restoreLabel(@PathVariable String id, HttpServletRequest request) {
        return write(request, actor -> service.restoreLabel(actor, id));
    }

    private ResponseEntity<LabelResponse> write(HttpServletRequest request, Function<String, Map<String, Object>> work) {
        String actor = actor(request);
        boolean masked = masked(request);
        if (actor == null || masked || !may(request, ActionRegistry.LABEL_WRITE)) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Changing labels needs the Security Admin role."), masked);
        }
        return guarded(() -> answer(200, work.apply(actor), false), masked);
    }

    private static ResponseEntity<LabelResponse> guarded(Supplier<ResponseEntity<LabelResponse>> work, boolean masked) {
        try {
            return work.get();
        } catch (LabelService.Refusal refusal) {
            return answer(refusal.status(), refusal.body(), masked);
        }
    }

    private boolean may(HttpServletRequest request, String actionId) {
        String actor = actor(request);
        return actor != null && rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now())
                .outcome().proceeds();
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static boolean masked(HttpServletRequest request) {
        return PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
    }

    private static ResponseEntity<LabelResponse> answer(int status, Map<String, Object> body, boolean masked) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new LabelResponse(body, masked));
    }
}
