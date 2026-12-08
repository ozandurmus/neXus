package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;
import com.securityexpert.nexus.ui2.service.security.LocalRoleTokenResolver;
import com.securityexpert.nexus.ui2.service.security.SessionHasher;

class SessionStatusControllerTest {

    @Test
    void machineSessionDoesNotRequireItsUnusedPasswordToChange() {
        SessionRepository sessions = mock(SessionRepository.class);
        LocalIdentityResolver identities = mock(LocalIdentityResolver.class);
        LocalRoleTokenResolver roles = mock(LocalRoleTokenResolver.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("ui2_session", "synthetic-cookie")});
        Instant now = Instant.now();
        SessionRecord machine = new SessionRecord(SessionHasher.hash("synthetic-cookie"), "synthetic-actor",
                "synthetic-csrf", SessionState.ACTIVE, now.minusSeconds(10), now,
                now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(),
                Optional.empty(), true);
        when(sessions.findBySessionId(machine.sessionId())).thenReturn(Optional.of(machine));
        when(identities.resolve("synthetic-actor")).thenReturn(Optional.of(new LocalCredentialRecord(
                "synthetic-id", "aiview-e2e", null, null, null, 0, 0, 0, 0,
                Optional.empty(), now, now, true, "synthetic-actor", now, true)));
        when(roles.resolve("synthetic-id")).thenReturn(List.of(RoleToken.VIEWER, RoleToken.REPLAY_VIEWER));
        var controller = new SessionStatusController(sessions, identities, roles, true);
        var rbac = mock(com.securityexpert.nexus.ui2.service.security.RbacEvaluator.class);
        controller.setRbacEvaluator(rbac);
        when(rbac.evaluate(org.mockito.ArgumentMatchers.eq("synthetic-actor"),
                org.mockito.ArgumentMatchers.eq(Optional.of(RoleToken.SECURITY_ADMIN)),org.mockito.ArgumentMatchers.any()))
            .thenReturn(new com.securityexpert.nexus.ui2.service.security.RbacEvaluator.Decision(
                com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED,Optional.empty(),Optional.empty(),Optional.empty()));
        var response = controller.status(request);
        assertFalse((Boolean)response.getBody().get("can_read_administration"));
        when(rbac.evaluate(org.mockito.ArgumentMatchers.anyString(),org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any()))
            .thenReturn(new com.securityexpert.nexus.ui2.service.security.RbacEvaluator.Decision(
                com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED,Optional.empty(),Optional.empty(),Optional.empty()));
        assertTrue((Boolean)controller.status(request).getBody().get("can_read_administration"));
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertFalse((Boolean) response.getBody().get("must_change_password"));
        // PO 2026-12-07: the aiview persona alone carries the Engineering plane (CI scan card, Delivery plan, CI/test pods).
        assertTrue(((List<?>) response.getBody().get("permissions")).contains("Engineering"));
    }

    @Test
    void aCustomerRoleNeverCarriesTheEngineeringPlane() {
        SessionRepository sessions = mock(SessionRepository.class);
        LocalIdentityResolver identities = mock(LocalIdentityResolver.class);
        LocalRoleTokenResolver roles = mock(LocalRoleTokenResolver.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("ui2_session", "synthetic-cookie")});
        Instant now = Instant.now();
        SessionRecord session = new SessionRecord(SessionHasher.hash("synthetic-cookie"), "synthetic-actor",
                "synthetic-csrf", SessionState.ACTIVE, now.minusSeconds(10), now,
                now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(),
                Optional.empty(), false);
        when(sessions.findBySessionId(session.sessionId())).thenReturn(Optional.of(session));
        when(identities.resolve("synthetic-actor")).thenReturn(Optional.of(new LocalCredentialRecord(
                "synthetic-id", "synthetic-admin", null, null, null, 0, 0, 0, 0,
                Optional.empty(), now, now, true, "synthetic-actor", now, true)));
        when(roles.resolve("synthetic-id")).thenReturn(List.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN,
                RoleToken.ONBOARDING_ADMIN, RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER));
        var controller = new SessionStatusController(sessions, identities, roles, true);

        var permissions = (List<?>) controller.status(request).getBody().get("permissions");

        assertFalse(permissions.contains("Engineering"));
        assertTrue(permissions.contains("Admin"));
    }

    @Test
    void statusReturnsUnauthenticatedWhenNoCookie() {
        SessionRepository sessionRepo = mock(SessionRepository.class);
        LocalIdentityResolver identityResolver = mock(LocalIdentityResolver.class);
        LocalRoleTokenResolver roleResolver = mock(LocalRoleTokenResolver.class);

        SessionStatusController controller = new SessionStatusController(sessionRepo, identityResolver, roleResolver, false);

        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(null);

        ResponseEntity<Map<String, Object>> response = controller.status(request);

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        assertFalse((Boolean) response.getBody().get("authenticated"));
        assertNull(response.getBody().get("csrf_token"));
    }

    @Test
    void statusReturnsAuthenticatedWithCsrfToken() {
        SessionRepository sessionRepo = mock(SessionRepository.class);
        LocalIdentityResolver identityResolver = mock(LocalIdentityResolver.class);
        LocalRoleTokenResolver roleResolver = mock(LocalRoleTokenResolver.class);

        SessionStatusController controller = new SessionStatusController(sessionRepo, identityResolver, roleResolver, false);

        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("ui2_session", "raw_cookie_value")});

        String sessionId = SessionHasher.hash("raw_cookie_value");
        SessionRecord session = new SessionRecord(sessionId, "actor123", "secret_csrf_token",
                SessionState.ACTIVE, Instant.now().minusSeconds(10), Instant.now(),
                Instant.now().plusSeconds(3600), Instant.now().plusSeconds(7200),
                Optional.empty(), Optional.empty(), Optional.empty());

        when(sessionRepo.findBySessionId(sessionId)).thenReturn(Optional.of(session));

        LocalCredentialRecord identity = new LocalCredentialRecord("id123", "User Name", null, null, null,
                0, 0, 0, 0, Optional.empty(), Instant.now(), Instant.now(), false, "admin", Instant.now(), false);
        when(identityResolver.resolve("actor123")).thenReturn(Optional.of(identity));

        when(roleResolver.resolve("id123")).thenReturn(List.of(RoleToken.SECURITY_ADMIN));

        ResponseEntity<Map<String, Object>> response = controller.status(request);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        assertTrue((Boolean) response.getBody().get("authenticated"));
        assertEquals("secret_csrf_token", response.getBody().get("csrf_token"));
        assertEquals("User Name", response.getBody().get("display_name"));
        assertEquals(List.of("role:security_admin"), response.getBody().get("role_tokens"));
    }

    /** The status answer of a local session holding exactly {@code roles}; the rbac mock permits an action when it admits one. */
    private static Map<String, Object> statusFor(List<String> roles) {
        SessionRepository sessions = mock(SessionRepository.class);
        LocalIdentityResolver identities = mock(LocalIdentityResolver.class);
        LocalRoleTokenResolver resolver = mock(LocalRoleTokenResolver.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("ui2_session", "synthetic-cookie")});
        Instant now = Instant.now();
        SessionRecord session = new SessionRecord(SessionHasher.hash("synthetic-cookie"), "synthetic-actor",
                "synthetic-csrf", SessionState.ACTIVE, now.minusSeconds(10), now,
                now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(),
                Optional.empty(), false);
        when(sessions.findBySessionId(session.sessionId())).thenReturn(Optional.of(session));
        when(identities.resolve("synthetic-actor")).thenReturn(Optional.of(new LocalCredentialRecord(
                "synthetic-id", "synthetic-user", null, null, null, 0, 0, 0, 0,
                Optional.empty(), now, now, true, "synthetic-actor", now, false)));
        when(resolver.resolve("synthetic-id")).thenReturn(roles);
        var controller = new SessionStatusController(sessions, identities, resolver, false);
        var rbac = mock(com.securityexpert.nexus.ui2.service.security.RbacEvaluator.class);
        var permitted = new com.securityexpert.nexus.ui2.service.security.RbacEvaluator.Decision(
                com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new com.securityexpert.nexus.ui2.service.security.RbacEvaluator.Decision(
                com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any())).thenReturn(denied);
        when(rbac.evaluateAny(anyString(), org.mockito.ArgumentMatchers.anySet(), org.mockito.ArgumentMatchers.any()))
                .thenAnswer(call -> ((java.util.Set<?>) call.getArgument(1)).stream().anyMatch(roles::contains) ? permitted : denied);
        controller.setRbacEvaluator(rbac);
        return controller.status(request).getBody();
    }

    @Test
    void entitledModulesAndShellFlagsAreDerivedFromTheActionsNotFromRoleNames() {
        // The ratified matrix (contract section 4.4): backup_admin holds recovery only, policy_engineer policy only.
        assertEquals(List.of("recovery"), statusFor(List.of(RoleToken.BACKUP_ADMIN)).get("entitled_modules"));
        assertEquals(List.of("policy"), statusFor(List.of(RoleToken.POLICY_ENGINEER)).get("entitled_modules"));
        assertEquals(List.of("inventory", "operations"), statusFor(List.of(RoleToken.OPERATOR)).get("entitled_modules"));
        assertEquals(List.of("inventory", "policy", "operations", "recovery"),
                statusFor(List.of(RoleToken.REPLAY_VIEWER)).get("entitled_modules"));
        assertEquals(List.of(), statusFor(List.of()).get("entitled_modules"));
        // Reports are open to every authenticated role; the engineering surfaces are the aiview persona's alone (UD-6).
        assertEquals(true, statusFor(List.of(RoleToken.BACKUP_ADMIN)).get("can_read_reports"));
        assertEquals(false, statusFor(List.of(RoleToken.BACKUP_ADMIN)).get("can_view_engineering_surfaces"));
        assertEquals(false, statusFor(List.of(RoleToken.SECURITY_ADMIN)).get("can_view_engineering_surfaces"));
        assertEquals(true, statusFor(List.of(RoleToken.REPLAY_VIEWER)).get("can_view_engineering_surfaces"));
    }

    @Test
    void thePlaneListIsDerivedFromTheRegistryAndTheRoleSuffixFallbackIsGone() {
        // role:replay_viewer used to match the "viewer" suffix; it now holds exactly the planes its actions admit.
        var aiview = (List<?>) statusFor(List.of(RoleToken.REPLAY_VIEWER)).get("permissions");
        assertTrue(aiview.containsAll(List.of("Devices", "Config", "Compliance", "Policy", "PacketAnalysis", "Engineering")));
        assertFalse(aiview.contains("Admin"));
        assertFalse(aiview.contains("Sanitizer"));
        // operation_admin had no branch in the old fallback and so no Operations plane; it now has one.
        var operationAdmin = (List<?>) statusFor(List.of(RoleToken.OPERATION_ADMIN)).get("permissions");
        assertTrue(operationAdmin.contains("Operations"));
        assertTrue(operationAdmin.contains("Devices"));
        assertFalse(operationAdmin.contains("Admin"));
        // compliance_admin holds the zone matrix and cutover reads: it now gets the Policy plane.
        var compliance = (List<?>) statusFor(List.of(RoleToken.COMPLIANCE_ADMIN)).get("permissions");
        assertTrue(compliance.contains("Policy"));
        assertTrue(compliance.contains("Compliance"));
        assertTrue(compliance.contains("Admin"));
        assertFalse(compliance.contains("Operations"));
        // policy_engineer owns the policy writes onboarding_admin used to hold (Option P1) and no inventory plane.
        var policyEngineer = (List<?>) statusFor(List.of(RoleToken.POLICY_ENGINEER)).get("permissions");
        assertTrue(policyEngineer.contains("Policy"));
        assertTrue(policyEngineer.contains("Admin"));
        assertFalse(policyEngineer.contains("Devices"));
        // backup_admin keeps the Operations and Admin planes the Recovery screens lock their buttons by.
        var backup = (List<?>) statusFor(List.of(RoleToken.BACKUP_ADMIN)).get("permissions");
        assertTrue(backup.containsAll(List.of("Operations", "Admin")));
        assertFalse(backup.contains("Devices"));
        // A token no action admits (an unknown or custom role) holds no plane from the registry.
        assertEquals(List.of(), statusFor(List.of("role:synthetic_custom")).get("permissions"));
    }

    @Test
    void theSessionStatusSourceHoldsNoRoleSuffixFallback() throws Exception {
        String source = java.nio.file.Files.readString(java.nio.file.Path.of(
                "src/main/java/com/securityexpert/nexus/ui2/service/api/SessionStatusController.java"));
        assertFalse(source.contains(".endsWith(\"viewer\")"));
        assertFalse(source.contains("endsWith(\"security_admin\")"));
    }

    private static final String PROFILE = "synthetic-profile";
    private static final String BIND_DN = "CN=Synthetic Person,OU=People,DC=example,DC=local";

    /** A directory session shown through the real status endpoint; {@code displayName} is what V211 stores (null before it). */
    private static Map<String, Object> directoryStatus(String displayName) {
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        var cipher = com.securityexpert.nexus.ui2.platform.GroupReferenceCipher.fromBase64Key(
                java.util.Base64.getEncoder().encodeToString(key), "synthetic-key");
        SessionRepository sessions = mock(SessionRepository.class);
        LocalIdentityResolver identities = mock(LocalIdentityResolver.class);
        var actors = mock(com.securityexpert.nexus.ui2.persistence.identity.ActorAuthzStateRepository.class);
        var bindings = mock(com.securityexpert.nexus.ui2.persistence.identity.RoleBindingRepository.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("ui2_session", "synthetic-cookie")});
        Instant now = Instant.now();
        SessionRecord session = new SessionRecord(SessionHasher.hash("synthetic-cookie"), "synthetic-directory-actor", "synthetic-csrf",
                SessionState.ACTIVE, now.minusSeconds(10), now, now.plusSeconds(600), now.plusSeconds(1800),
                Optional.empty(), Optional.empty(), Optional.empty());
        when(sessions.findBySessionId(session.sessionId())).thenReturn(Optional.of(session));
        when(identities.resolve("synthetic-directory-actor")).thenReturn(Optional.empty());
        when(actors.find("synthetic-directory-actor")).thenReturn(Optional.of(
                new com.securityexpert.nexus.ui2.persistence.identity.ActorAuthzStateRecord("synthetic-directory-actor",
                        java.util.Set.of("synthetic-group"), now, now.plusSeconds(300), PROFILE,
                        cipher.encryptDirectory(BIND_DN, PROFILE, com.securityexpert.nexus.ui2.platform.DirectoryBindingKind.DIRECTORY_PRINCIPAL),
                        cipher.keyId(), displayName)));
        // A role bound to the bind DN: it must still match, whatever name is shown.
        var kind = com.securityexpert.nexus.ui2.platform.DirectoryBindingKind.DIRECTORY_PRINCIPAL;
        when(bindings.findAllActive()).thenReturn(List.of(new com.securityexpert.nexus.ui2.persistence.identity.RoleBindingRecord(
                "synthetic-binding", RoleToken.OPERATOR, cipher.encryptDirectory(BIND_DN, PROFILE, kind), cipher.keyId(),
                "synthetic-admin", now, Optional.empty(), Optional.empty(), kind, PROFILE)));
        var controller = new SessionStatusController(sessions, identities, mock(LocalRoleTokenResolver.class), false, actors, bindings, cipher, null);
        var rbac = mock(com.securityexpert.nexus.ui2.service.security.RbacEvaluator.class);
        controller.setRbacEvaluator(rbac);
        when(rbac.evaluate(anyString(), org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                .thenReturn(new com.securityexpert.nexus.ui2.service.security.RbacEvaluator.Decision(
                        com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty()));
        return controller.status(request).getBody();
    }

    @Test
    void directoryUserIsShownByTheAccountNameNotTheBindDnAndTheDnBindingStillGrantsItsRole() {
        Map<String, Object> body = directoryStatus("jdoe");
        assertEquals("jdoe", body.get("display_name"));
        assertEquals(List.of(RoleToken.OPERATOR), body.get("role_tokens"));
        assertFalse(body.toString().contains("CN="), "the bind DN is not part of the response");
    }

    @Test
    void aDirectoryRowWrittenBeforeTheDisplayNameColumnKeepsTheEarlierValueUntilTheNextSignIn() {
        Map<String, Object> body = directoryStatus(null);
        assertEquals(BIND_DN, body.get("display_name"));
        assertEquals(List.of(RoleToken.OPERATOR), body.get("role_tokens"));
    }
}
