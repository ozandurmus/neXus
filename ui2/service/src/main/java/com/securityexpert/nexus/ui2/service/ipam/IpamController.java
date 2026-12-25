package com.securityexpert.nexus.ui2.service.ipam;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.label.LabelResponse;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The IPAM network list (PO 2026-12-23), beside the labels it feeds: the reads are {@code label_read} (aiview gets rows
 * with no block, VLAN or description), every write, the CSV import included, is {@code label_write},
 * {@code role:security_admin}, never aiview. The import takes the exported CSV as the request body ({@code text/csv}) and
 * is bounded by size and rows; nothing in the file is ever evaluated.
 *
 * <p>The data center network table and its VRF to firewall policy mapping (PO 2026-12-24) follow the same rights, upload
 * steps and masking; policy names are answered only to a caller who may read policies.</p>
 */
@RestController
public final class IpamController {

    static final String CSV = "text/csv";

    public record AssignRequest(IpamNetworkService.Selection selection, String field, String value, Integer expectedCount) {
    }

    public record DecisionRequest(IpamNetworkService.Selection selection, String labelId, String action, Integer expectedCount) {
    }

    public record MappingRequest(List<IpamNetworkService.MappingInput> entries) {
    }

    public record VrfMappingRequest(List<DcNetworkService.VrfInput> entries) {
    }

    private final IpamNetworkService service;
    private final DcNetworkService dcNetworks;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public IpamController(IpamNetworkService service, DcNetworkService dcNetworks, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.dcNetworks = dcNetworks;
        this.actions = actions;
        this.rbac = rbac;
    }

    /** The dry run: counts only, nothing written. */
    @PostMapping(path = "/api/v2/ipam/imports/preview", consumes = CSV)
    public ResponseEntity<LabelResponse> preview(HttpServletRequest request) {
        return write(request, actor -> service.preview(body(request)));
    }

    /** Writes the file of a dry run; {@code sha256} is the {@code fileSha256} that dry run answered. */
    @PostMapping(path = "/api/v2/ipam/imports/commit", consumes = CSV)
    public ResponseEntity<LabelResponse> commit(@RequestParam("sha256") String sha256, HttpServletRequest request) {
        return write(request, actor -> service.commit(actor, body(request), sha256));
    }

    @GetMapping("/api/v2/ipam/networks")
    public ResponseEntity<LabelResponse> networks(@RequestParam Map<String, String> query, HttpServletRequest request) {
        boolean masked = masked(request);
        Map<String, String> filter = new LinkedHashMap<>(query);
        int page = number(filter.remove("page"), 0);
        int size = number(filter.remove("size"), 100);
        return guarded(() -> answer(200, service.list(filter, page, size, may(request, ActionRegistry.LABEL_WRITE), masked), masked),
                masked);
    }

    @PostMapping("/api/v2/ipam/networks/assign")
    public ResponseEntity<LabelResponse> assign(@RequestBody AssignRequest body, HttpServletRequest request) {
        return write(request, actor -> service.assign(actor, body.selection(), body.field(), body.value(), body.expectedCount()));
    }

    @PostMapping("/api/v2/ipam/networks/labels")
    public ResponseEntity<LabelResponse> decide(@RequestBody DecisionRequest body, HttpServletRequest request) {
        return write(request,
                actor -> service.decide(actor, body.selection(), body.labelId(), body.action(), body.expectedCount()));
    }

    @GetMapping("/api/v2/ipam/label-mapping")
    public ResponseEntity<LabelResponse> mapping(HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, service.mapping(may(request, ActionRegistry.LABEL_WRITE), masked), masked);
    }

    @PutMapping("/api/v2/ipam/label-mapping")
    public ResponseEntity<LabelResponse> saveMapping(@RequestBody MappingRequest body, HttpServletRequest request) {
        return write(request, actor -> service.saveMapping(actor, body.entries()));
    }

    // ------------------------------------------------------------------------------------------ data center networks

    /** The dry run of the data center network table: counts, unreadable rows and unmapped keys per site; nothing written. */
    @PostMapping(path = "/api/v2/ipam/dc-networks/preview", consumes = CSV)
    public ResponseEntity<LabelResponse> previewDcNetworks(HttpServletRequest request) {
        return write(request, actor -> dcNetworks.preview(body(request)));
    }

    /** Replaces the table with the file of a dry run. */
    @PostMapping(path = "/api/v2/ipam/dc-networks/commit", consumes = CSV)
    public ResponseEntity<LabelResponse> commitDcNetworks(@RequestParam("sha256") String sha256, HttpServletRequest request) {
        return write(request, actor -> dcNetworks.commit(actor, body(request), sha256));
    }

    @GetMapping("/api/v2/ipam/dc-networks")
    public ResponseEntity<LabelResponse> dcNetworks(@RequestParam Map<String, String> query, HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, dcNetworks.list(number(query.get("page"), 0), number(query.get("size"), 100),
                may(request, ActionRegistry.LABEL_WRITE), masked), masked);
    }

    @GetMapping("/api/v2/ipam/dc-networks/lookup")
    public ResponseEntity<LabelResponse> lookupDcNetwork(@RequestParam("address") String address, HttpServletRequest request) {
        boolean masked = masked(request);
        return guarded(() -> answer(200, dcNetworks.lookupAnswer(address, may(request, ActionRegistry.POLICY_READ), masked), masked),
                masked);
    }

    @GetMapping("/api/v2/ipam/vrf-mapping")
    public ResponseEntity<LabelResponse> vrfMapping(HttpServletRequest request) {
        boolean masked = masked(request);
        return answer(200, dcNetworks.mapping(may(request, ActionRegistry.LABEL_WRITE), may(request, ActionRegistry.POLICY_READ),
                masked), masked);
    }

    @PutMapping("/api/v2/ipam/vrf-mapping")
    public ResponseEntity<LabelResponse> saveVrfMapping(@RequestBody VrfMappingRequest body, HttpServletRequest request) {
        return write(request, actor -> dcNetworks.saveMapping(actor, body.entries()));
    }

    /** At most one byte over the limit is read; the service refuses the longer file. */
    private static byte[] body(HttpServletRequest request) {
        try (InputStream in = request.getInputStream()) {
            return in.readNBytes(IpamCsv.MAX_BYTES + 1);
        } catch (IOException unread) {
            throw new IpamNetworkService.Refusal(400, "BODY_UNREADABLE", "The file could not be read.", Map.of());
        }
    }

    private static int number(String value, int fallback) {
        return value != null && value.matches("[0-9]{1,6}") ? Integer.parseInt(value) : fallback;
    }

    private ResponseEntity<LabelResponse> write(HttpServletRequest request, Function<String, Map<String, Object>> work) {
        String actor = actor(request);
        boolean masked = masked(request);
        if (actor == null || masked || !may(request, ActionRegistry.LABEL_WRITE)) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Changing the network list needs the Security Admin role."),
                    masked);
        }
        return guarded(() -> answer(200, work.apply(actor), false), masked);
    }

    private static ResponseEntity<LabelResponse> guarded(Supplier<ResponseEntity<LabelResponse>> work, boolean masked) {
        try {
            return work.get();
        } catch (IpamNetworkService.Refusal refusal) {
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
