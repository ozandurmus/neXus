package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Refusal;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The durable Policy Insights change proposal routes (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4, lane R-4). Reads are
 * {@code policy_read} (aiview included, through {@link PolicyPrivacy}); creating, editing, submitting, withdrawing and cloning are
 * {@code policy_proposal_write} (security_admin and onboarding_admin); approving, rejecting and the one-click Propose &amp; Approve are
 * {@code policy_proposal_approve} (security_admin alone). The gate chain admits the role token; this controller decides again with
 * the same checks, so the break-glass root identity (which holds every role token) and the aiview persona (even when it also holds an
 * admin role) are refused with 403. A proposal id travels as the single path wildcard of a gate route; the policy of a proposal is read
 * from the stored proposal. Nothing here contacts a device. Refusals carry a closed code and a fixed sentence, never the input.
 */
@RestController
public final class PolicyProposalController {
    private final PolicyProposalService service;
    private final PolicyBulkhead heavy;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public PolicyProposalController(PolicyProposalService service, PolicyBulkhead heavy, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.heavy = heavy;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/policy/policies/{policyId}/proposals")
    public ResponseEntity<?> list(@PathVariable String policyId, HttpServletRequest request) {
        return respond(service.list(policyId), request);
    }

    @PostMapping("/api/v2/policy/policies/{policyId}/proposals")
    public ResponseEntity<?> create(@PathVariable String policyId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuse("PROPOSAL_WRITE_NOT_PERMITTED", writeSentence());
        return heavy.run(() -> respond(service.create(actor, policyId, body), request));
    }

    @PostMapping("/api/v2/policy/policies/{policyId}/proposals/propose-and-approve")
    public ResponseEntity<?> proposeAndApprove(@PathVariable String policyId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE)) return refuse("PROPOSAL_APPROVE_NOT_PERMITTED", approveSentence());
        return heavy.run(() -> respond(service.proposeAndApprove(actor, policyId, body), request));
    }

    @GetMapping("/api/v2/policy/proposals/{proposalId}")
    public ResponseEntity<?> one(@PathVariable String proposalId, HttpServletRequest request) {
        return respond(service.get(proposalId), request);
    }

    @PutMapping("/api/v2/policy/proposals/{proposalId}")
    public ResponseEntity<?> update(@PathVariable String proposalId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuse("PROPOSAL_WRITE_NOT_PERMITTED", writeSentence());
        boolean approver = may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE);
        return heavy.run(() -> respond(service.update(actor, approver, proposalId, body), request));
    }

    @PostMapping("/api/v2/policy/proposals/{proposalId}/submit")
    public ResponseEntity<?> submit(@PathVariable String proposalId, HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuse("PROPOSAL_WRITE_NOT_PERMITTED", writeSentence());
        return respond(service.submit(actor, may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE), proposalId), request);
    }

    @PostMapping("/api/v2/policy/proposals/{proposalId}/approve")
    public ResponseEntity<?> approve(@PathVariable String proposalId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE)) return refuse("PROPOSAL_APPROVE_NOT_PERMITTED", approveSentence());
        return heavy.run(() -> respond(service.approve(actor, proposalId, body), request));
    }

    @PostMapping("/api/v2/policy/proposals/{proposalId}/reject")
    public ResponseEntity<?> reject(@PathVariable String proposalId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE)) return refuse("PROPOSAL_APPROVE_NOT_PERMITTED", approveSentence());
        return respond(service.reject(actor, proposalId, body), request);
    }

    @PostMapping("/api/v2/policy/proposals/{proposalId}/withdraw")
    public ResponseEntity<?> withdraw(@PathVariable String proposalId, HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuse("PROPOSAL_WRITE_NOT_PERMITTED", writeSentence());
        return respond(service.withdraw(actor, may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE), proposalId), request);
    }

    @PostMapping("/api/v2/policy/proposals/{proposalId}/clone")
    public ResponseEntity<?> cloneToDraft(@PathVariable String proposalId, HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuse("PROPOSAL_WRITE_NOT_PERMITTED", writeSentence());
        return heavy.run(() -> respond(service.clone(actor, proposalId), request));
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    /**
     * Whether this session holds the action now: never the aiview persona (even with an admin role), never the break-glass root
     * identity (it holds every role token and is excluded like the zone matrix publish), and one of the action's role tokens otherwise.
     */
    private boolean may(HttpServletRequest request, String actor, String actionId) {
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        RbacEvaluator.Decision decision = rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now());
        return decision.outcome() == AuthzOutcome.PERMITTED
                && !RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
    }

    private ResponseEntity<?> respond(Answer answer, HttpServletRequest request) {
        if (!answer.isOk()) return error(answer.refusal());
        Map<String, Object> body = answer.body();
        String actor = actor(request);
        // Whether this session may write or approve is decided here by the same checks the writes make, so a client offers the
        // action only to a session that holds it and never reads a role token.
        body.put("may_write", may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE));
        body.put("may_approve", may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body));
    }

    private static String writeSentence() {
        return "Saving a proposal needs the Security Admin or Onboarding Admin role; the aiview persona and the root identity never do.";
    }

    private static String approveSentence() {
        return "Approving a proposal needs the Security Admin role; the aiview persona and the root identity never do.";
    }

    private static ResponseEntity<Map<String, Object>> refuse(String code, String message) {
        return error(new Refusal(403, code, message));
    }

    private static ResponseEntity<Map<String, Object>> error(Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        List<Map<String, Object>> drifted = refusal.drifted();
        if (!drifted.isEmpty()) body.put("driftedItems", drifted);
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
