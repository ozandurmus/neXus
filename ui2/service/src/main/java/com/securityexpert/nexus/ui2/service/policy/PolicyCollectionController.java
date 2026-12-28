package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.security.*;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.platform.*;

@RestController
public final class PolicyCollectionController {
    /** {@code policyId}: optional; reads that one stored Check Point policy of {@code domainRef} alone. */
    public record CollectRequest(String domainRef, String mode, String policyId) {
        public CollectRequest(String domainRef) { this(domainRef, null, null); }
        public CollectRequest(String domainRef, String mode) { this(domainRef, mode, null); }
    }
    private final PolicyCollectionService collections;
    private final RbacEvaluator rbac;
    public PolicyCollectionController(PolicyCollectionService collections, RbacEvaluator rbac) {
        this.collections = collections; this.rbac = rbac;
    }
    @GetMapping("/api/v2/policy/sources")
    public ResponseEntity<?> sources(HttpServletRequest request) {
        boolean canCollect = rbac.evaluateAny(actor(request),
            com.securityexpert.nexus.ui2.service.security.ActionRegistry.POLICY_COLLECT_ROLES, Instant.now()).outcome() == AuthzOutcome.PERMITTED;
        // security_admin only, never a replay viewer (cancelling a job). The one-time CONFIG_LOG_BACKFILL has no UI flag (PO 2026-12-16); the collect endpoint refuses it to anyone else.
        boolean securityAdmin = !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor(request), Set.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome() == AuthzOutcome.PERMITTED;
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(Map.of(
                "sources", collections.sources(), "canCollect", canCollect, "canCancel", securityAdmin)));
    }
    @GetMapping("/api/v2/policy/collections/{id}")
    public ResponseEntity<?> status(@PathVariable String id) {
        return collections.status(id).<ResponseEntity<?>>map(body -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body)))
            .orElseGet(() -> ResponseEntity.notFound().build());
    }
    @PostMapping("/api/v2/policy/sources/{id}/collect")
    public ResponseEntity<?> collect(@PathVariable String id, @RequestBody CollectRequest body, HttpServletRequest request) {
        try {
            var mode = body.mode() == null ? com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode.CHANGED_ONLY
                : com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode.valueOf(body.mode());
            if (mode == com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode.CONFIG_LOG_BACKFILL
                    && (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                        || rbac.evaluateAny(actor(request), Set.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome() != AuthzOutcome.PERMITTED))
                return ResponseEntity.status(403).cacheControl(CacheControl.noStore()).body(Map.of("error", "CONFIG_LOG_BACKFILL_SECURITY_ADMIN_ONLY"));
            String domain = body.domainRef() == null ? "" : body.domainRef();
            boolean objectLists = mode == com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode.OBJECTS;
            if (objectLists && body.policyId() != null)
                return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "OBJECT_LISTS_NO_POLICY_ID"));
            var admitted = objectLists ? collections.collectObjectLists(id, domain, actor(request))
                : body.policyId() == null ? collections.collect(id, domain, actor(request), mode)
                : collections.collectPolicy(id, domain, body.policyId(), actor(request), mode);
            return admitted.<ResponseEntity<?>>map(job ->
                ResponseEntity.accepted().cacheControl(CacheControl.noStore()).body(Map.of("jobId", job)))
                .orElseGet(() -> ResponseEntity.status(409).cacheControl(CacheControl.noStore()).body(Map.of("error", "POLICY_SOURCE_BUSY_OR_INELIGIBLE")));
        } catch (PolicyCollectionService.ObjectListsRefused refused) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", refused.code()));
        } catch (PolicyCollectionService.UnknownPolicy unknown) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "POLICY_NOT_IN_SOURCE_DOMAIN"));
        } catch (IllegalArgumentException invalid) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "INVALID_COLLECTION_MODE"));
        } catch (IllegalStateException unavailable) {
            return ResponseEntity.status(409).cacheControl(CacheControl.noStore()).body(Map.of("error", "POLICY_GATE_UNAVAILABLE"));
        }
    }
    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }
}
