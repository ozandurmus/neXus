package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The proposal routes' own checks, behind the gate chain's: security_admin and onboarding_admin save proposals, security_admin alone
 * approves, the aiview persona never writes (even holding an admin role) and the break-glass root identity, which holds every role
 * token, is refused on the write and the approve actions. Refusals carry a closed code only; nothing is stored by a refusal.
 */
class PolicyProposalControllerTest {
    private final InMemoryPolicyProposalRepository repo = new InMemoryPolicyProposalRepository();
    private final PolicyProposalService service = new PolicyProposalService(repo,
            id -> PolicyProposalFixtures.POLICY_ID.equals(id) ? Optional.of(PolicyProposalFixtures.snapshot()) : Optional.empty(),
            Clock.fixed(Instant.parse("2026-12-08T09:00:00Z"), ZoneOffset.UTC));

    private PolicyProposalController controller(String role, boolean root) {
        var rbac = mock(RbacEvaluator.class);
        Optional<String> authority = root ? Optional.of(RbacEvaluator.ROOT_AUTHORITY) : Optional.empty();
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, authority, Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> root || ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        return new PolicyProposalController(service, new PolicyBulkhead(), new ActionRegistry(), rbac);
    }

    private static MockHttpServletRequest request(String actor, boolean aiview) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/pol/proposals");
        if (actor != null) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, actor);
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> response) {
        Object body = response.getBody();
        return body instanceof PolicyResponse policy ? policy.body() : (Map<String, Object>) body;
    }

    private String savedProposal(String role) {
        var response = controller(role, false).create(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), request("actor-po", false));
        assertEquals(200, response.getStatusCode().value());
        return (String) body(response).get("proposalId");
    }

    @Test
    void securityAdminAndOnboardingAdminSaveAndSubmitButOnlySecurityAdminApproves() {
        String id = savedProposal(RoleToken.ONBOARDING_ADMIN);
        var created = body(controller(RoleToken.ONBOARDING_ADMIN, false).one(id, request("actor-po", false)));
        assertEquals(true, created.get("may_write"));
        assertEquals(false, created.get("may_approve"), "the page offers Approve only to a session that holds it");
        assertEquals(200, controller(RoleToken.ONBOARDING_ADMIN, false).submit(id, request("actor-po", false)).getStatusCode().value());
        String digest = (String) body(controller(RoleToken.ONBOARDING_ADMIN, false).one(id, request("actor-po", false))).get("proposalDigest");

        var refused = controller(RoleToken.ONBOARDING_ADMIN, false).approve(id, Map.of("expectedProposalDigest", digest), request("actor-po", false));
        assertEquals(403, refused.getStatusCode().value());
        assertEquals("PROPOSAL_APPROVE_NOT_PERMITTED", body(refused).get("code"));
        assertEquals("SUBMITTED", repo.headers.get(id).state());
        assertEquals(403, controller(RoleToken.ONBOARDING_ADMIN, false).proposeAndApprove(PolicyProposalFixtures.POLICY_ID,
                PolicyProposalFixtures.body(), request("actor-po", false)).getStatusCode().value());
        assertEquals(403, controller(RoleToken.ONBOARDING_ADMIN, false).reject(id, Map.of("reason", "Not in this window, please wait."),
                request("actor-po", false)).getStatusCode().value());

        var approved = controller(RoleToken.SECURITY_ADMIN, false).approve(id, Map.of("expectedProposalDigest", digest), request("actor-sec", false));
        assertEquals(200, approved.getStatusCode().value());
        assertEquals("APPROVED", body(approved).get("proposalState"));
        assertEquals(true, body(approved).get("may_approve"));
        var oneClick = controller(RoleToken.SECURITY_ADMIN, false).proposeAndApprove(PolicyProposalFixtures.POLICY_ID,
                PolicyProposalFixtures.body(), request("actor-sec", false));
        assertEquals(200, oneClick.getStatusCode().value());
        assertEquals("APPROVED", body(oneClick).get("proposalState"));
    }

    @Test
    void otherRolesAreRefusedOnEveryWriteRoute() {
        String id = savedProposal(RoleToken.SECURITY_ADMIN);
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
            var c = controller(role, false);
            var r = request("actor-x", false);
            assertEquals(403, c.create(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), r).getStatusCode().value(), role);
            assertEquals(403, c.update(id, PolicyProposalFixtures.body(), r).getStatusCode().value(), role);
            assertEquals(403, c.submit(id, r).getStatusCode().value(), role);
            assertEquals(403, c.withdraw(id, r).getStatusCode().value(), role);
            assertEquals(403, c.cloneToDraft(id, r).getStatusCode().value(), role);
            assertEquals(403, c.approve(id, Map.of(), r).getStatusCode().value(), role);
            assertEquals(403, c.reject(id, Map.of(), r).getStatusCode().value(), role);
            assertEquals(403, c.proposeAndApprove(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), r).getStatusCode().value(), role);
        }
        assertEquals(403, controller(RoleToken.SECURITY_ADMIN, false).create(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(),
                request(null, false)).getStatusCode().value(), "no authenticated actor");
        assertEquals(1, repo.headers.size(), "no refusal stored anything");
        assertEquals("DRAFT", repo.headers.get(id).state());
    }

    @Test
    void theAiviewPersonaNeverWritesWhateverRoleItAlsoHoldsAndOnlyReads() {
        String id = savedProposal(RoleToken.SECURITY_ADMIN);
        var c = controller(RoleToken.SECURITY_ADMIN, false);
        var aiview = request("actor-aiview", true);
        assertEquals(403, c.create(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), aiview).getStatusCode().value());
        assertEquals(403, c.update(id, PolicyProposalFixtures.body(), aiview).getStatusCode().value());
        assertEquals(403, c.submit(id, aiview).getStatusCode().value());
        assertEquals(403, c.withdraw(id, aiview).getStatusCode().value());
        assertEquals(403, c.cloneToDraft(id, aiview).getStatusCode().value());
        assertEquals(403, c.approve(id, Map.of("expectedProposalDigest", "a".repeat(64)), aiview).getStatusCode().value());
        assertEquals(403, c.reject(id, Map.of("reason", "Not in this window, please wait."), aiview).getStatusCode().value());
        assertEquals(403, c.proposeAndApprove(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), aiview).getStatusCode().value());
        assertEquals("DRAFT", repo.headers.get(id).state());
        var read = c.one(id, aiview);
        assertEquals(200, read.getStatusCode().value(), "the read is allowed (masked by the response advice)");
        assertEquals(false, body(read).get("may_write"));
        assertEquals(false, body(read).get("may_approve"));
        assertEquals(200, c.list(PolicyProposalFixtures.POLICY_ID, aiview).getStatusCode().value());
    }

    @Test
    void theBreakGlassRootIdentityIsRefusedOnWriteAndApproveAlthoughItHoldsEveryRoleToken() {
        String id = savedProposal(RoleToken.SECURITY_ADMIN);
        var root = controller(RoleToken.SECURITY_ADMIN, true);
        var r = request("actor-root", false);
        assertEquals(403, root.create(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), r).getStatusCode().value());
        assertEquals(403, root.submit(id, r).getStatusCode().value());
        assertEquals(403, root.withdraw(id, r).getStatusCode().value());
        assertEquals(403, root.approve(id, Map.of("expectedProposalDigest", "a".repeat(64)), r).getStatusCode().value());
        assertEquals(403, root.reject(id, Map.of("reason", "Not in this window, please wait."), r).getStatusCode().value());
        assertEquals(403, root.proposeAndApprove(PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body(), r).getStatusCode().value());
        assertEquals(1, repo.headers.size());
        assertEquals(200, root.one(id, r).getStatusCode().value(), "root may read, unmasked like any administrator");
        assertFalse((Boolean) body(root.one(id, r)).get("may_write"));
    }

    @Test
    void aRefusalCarriesAClosedCodeAndTheDriftedItemsOfARuleChangedRefusal() {
        var c = controller(RoleToken.SECURITY_ADMIN, false);
        var r = request("actor-sec", false);
        var missing = c.one("00000000-0000-4000-8000-00000000ffff", r);
        assertEquals(404, missing.getStatusCode().value());
        assertEquals("PROPOSAL_NOT_FOUND", body(missing).get("code"));
        Map<String, Object> bad = PolicyProposalFixtures.body();
        bad.put("items", List.of());
        var invalid = c.create(PolicyProposalFixtures.POLICY_ID, bad, r);
        assertEquals(400, invalid.getStatusCode().value());
        assertEquals("PROPOSAL_ITEMS_INVALID", body(invalid).get("code"));
        assertTrue(repo.headers.isEmpty());
    }
}
