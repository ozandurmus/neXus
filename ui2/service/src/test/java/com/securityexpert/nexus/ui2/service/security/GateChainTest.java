package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.Argon2PasswordHasher;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.GroupReferenceCipher;
import com.securityexpert.nexus.ui2.persistence.identity.ActorAuthzStateRecord;
import com.securityexpert.nexus.ui2.persistence.identity.ActorAuthzStateRepository;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialRecord;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialsRepository;
import com.securityexpert.nexus.ui2.persistence.identity.RoleBindingRecord;
import com.securityexpert.nexus.ui2.persistence.identity.RoleBindingRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionEndReason;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;

/**
 * Contract §8 test 11 ({@code ChainRefusesAtEachLinkInOrder}) and test 12
 * ({@code E3NeverReevaluatedInsideE4}), proved without a database or a
 * directory: {@link GateChain} depends only on interfaces, exercised here
 * with in-memory fakes.
 */
class GateChainTest {

    private static final String ACTOR = "af3a9c1e2b7d";
    private static final Instant NOW = Instant.parse("2026-09-12T10:00:00Z");

    private static final class FakeSessionRepository implements SessionRepository {
        final Map<String, SessionRecord> bySessionId = new HashMap<>();

        void put(SessionRecord record) {
            bySessionId.put(record.sessionId(), record);
        }

        @Override
        public Optional<SessionRecord> findActiveByActor(String actorFingerprint) {
            return bySessionId.values().stream()
                    .filter(r -> r.actorFingerprint().equals(actorFingerprint) && r.state() == SessionState.ACTIVE)
                    .findFirst();
        }

        @Override
        public Optional<SessionRecord> findBySessionId(String sessionId) {
            return Optional.ofNullable(bySessionId.get(sessionId));
        }

        @Override
        public List<SessionRecord> findActivePastDeadline(Instant asOf) {
            return bySessionId.values().stream()
                    .filter(r -> r.state() == SessionState.ACTIVE
                            && (!asOf.isBefore(r.idleDeadlineAt()) || !asOf.isBefore(r.absoluteExpiresAt())))
                    .toList();
        }

        @Override
        public SessionRecord createActive(String sessionId, String actorFingerprint, String csrfSecret, Instant now,
                Duration idleTimeout, Duration absoluteLifetime, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public SessionRecord takeover(String priorSessionId, String newSessionId, String actorFingerprint,
                String csrfSecret, Instant now, Duration idleTimeout, Duration absoluteLifetime, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void heartbeat(String sessionId, Instant now, Duration idleTimeout) {
            SessionRecord r = bySessionId.get(sessionId);
            bySessionId.put(sessionId, new SessionRecord(r.sessionId(), r.actorFingerprint(), r.csrfSecret(), r.state(),
                    r.createdAt(), now, now.plus(idleTimeout), r.absoluteExpiresAt(), r.supersededBySessionId(),
                    r.endedByActorFingerprint(), r.endReason()));
        }

        @Override
        public void expire(String sessionId, SessionEndReason reason, String actionId) {
            SessionRecord r = bySessionId.get(sessionId);
            bySessionId.put(sessionId, new SessionRecord(r.sessionId(), r.actorFingerprint(), r.csrfSecret(),
                    SessionState.EXPIRED, r.createdAt(), r.lastSeenAt(), r.idleDeadlineAt(), r.absoluteExpiresAt(),
                    r.supersededBySessionId(), r.endedByActorFingerprint(), Optional.of(reason)));
        }

        @Override
        public void revoke(String sessionId, String endedByActorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void revokeAccessGroupLost(String sessionId, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }
    }

    private static final class FakeAuthzDecisionRepository implements AuthzDecisionRepository {
        int callCount = 0;

        @Override
        public long insert(String sessionId, String actorFingerprint, String actionId, Optional<String> targetRef,
                AuthzOutcome outcome, Optional<String> authority, Optional<String> reasonCode,
                Optional<String> bindingId) {
            callCount++;
            return callCount;
        }
    }

    private static final class FakeRoleBindingRepository implements RoleBindingRepository {
        final List<RoleBindingRecord> bindings = new ArrayList<>();

        @Override
        public List<RoleBindingRecord> findActiveByToken(String roleToken) {
            return bindings.stream().filter(b -> b.roleToken().equals(roleToken)).toList();
        }

        @Override
        public Optional<RoleBindingRecord> find(String bindingId) {
            return Optional.empty();
        }

        @Override
        public boolean hasAnyActiveBinding(String roleToken) {
            return !findActiveByToken(roleToken).isEmpty();
        }

        @Override
        public String create(String bindingId, String roleToken, byte[] groupReferenceEncrypted,
                String groupReferenceKeyId, String createdByActorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public boolean revoke(String bindingId, String revokedByActorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }
    }

    private static final class FakeActorAuthzStateRepository implements ActorAuthzStateRepository {
        private final Set<String> groups;
        private final GroupReferenceCipher proofCipher;
        FakeActorAuthzStateRepository() { this(Set.of()); }
        FakeActorAuthzStateRepository(Set<String> groups) { this(groups, null); }
        FakeActorAuthzStateRepository(Set<String> groups, GroupReferenceCipher proofCipher) {
            this.groups = groups;
            this.proofCipher = proofCipher;
        }
        @Override
        public Optional<ActorAuthzStateRecord> find(String actorFingerprint) {
            if (proofCipher != null) return Optional.of(new ActorAuthzStateRecord(actorFingerprint, groups,
                    NOW.minusSeconds(10), NOW.plusSeconds(900), "synthetic",
                    proofCipher.encryptDirectory("synthetic-principal", "synthetic",
                        com.securityexpert.nexus.ui2.platform.DirectoryBindingKind.DIRECTORY_PRINCIPAL), "k1"));
            return Optional.of(new ActorAuthzStateRecord(actorFingerprint, groups, NOW.minusSeconds(10),
                    NOW.plusSeconds(900)));
        }

        @Override
        public void upsert(String actorFingerprint, Set<String> groupReferences, Instant resolvedAt,
                Instant validUntil) {
        }

        @Override
        public void delete(String actorFingerprint) {
        }
    }

    /** NXS-LOCAL-0152's must-change-password gate, exercised without a database. */
    private static final class FakeLocalCredentialsRepository implements LocalCredentialsRepository {
        final List<LocalCredentialRecord> rows = new ArrayList<>();

        void seed(String localIdentityId, boolean mustChangePassword) {
            Argon2PasswordHasher.Verifier verifier =
                    Argon2PasswordHasher.hash("irrelevant".toCharArray(), Argon2PasswordHasher.DEFAULT_PARAMETERS);
            rows.add(new LocalCredentialRecord(localIdentityId, localIdentityId, verifier.verifier(), verifier.salt(),
                    verifier.algorithmId(), verifier.parameters().memoryCostKib(), verifier.parameters().timeCost(),
                    verifier.parameters().parallelism(), 0, Optional.empty(), NOW, NOW, true, "system:bootstrap",
                    NOW, mustChangePassword));
        }

        /** 13G LIA-3.5/3.6 and LIA-3.2: not exercised by this gate test. */
        @Override
        public void setEnabled(String localIdentityId, boolean enabled, String actingAdminActorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void adminSetPassword(String localIdentityId, Argon2PasswordHasher.Verifier newVerifier,
                String settingAdminActorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public Optional<LocalCredentialRecord> findByName(String localIdentityName) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public Optional<LocalCredentialRecord> findById(String localIdentityId) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public List<LocalCredentialRecord> findAll() {
            return rows;
        }

        @Override
        public String create(String localIdentityId, String localIdentityName, Argon2PasswordHasher.Verifier verifier,
                String createdByActorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public boolean anyExist() {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void markMustChangePassword(String localIdentityId, String actorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void recordFailedAttempt(String localIdentityId, Instant now, int lockoutThreshold,
                Duration lockoutDuration) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void recordSuccessfulLogin(String localIdentityId, Instant now, String actorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }

        @Override
        public void changePassword(String localIdentityId, Argon2PasswordHasher.Verifier newVerifier,
                String changedByActorFingerprint) {
            throw new UnsupportedOperationException("not used by GateChainTest");
        }
    }

    private static GroupReferenceCipher cipher() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return GroupReferenceCipher.fromBase64Key(Base64.getEncoder().encodeToString(key), "k1");
    }

    private SessionRecord activeSession(String sessionId) {
        return new SessionRecord(sessionId, ACTOR, "csrf-secret", SessionState.ACTIVE,
                NOW.minusSeconds(60), NOW.minusSeconds(10), NOW.plusSeconds(1800), NOW.plusSeconds(36000),
                Optional.empty(), Optional.empty(), Optional.empty());
    }

    private GateChain newChain(FakeSessionRepository sessions, FakeRoleBindingRepository bindings,
            FakeAuthzDecisionRepository decisions) {
        RbacEvaluator evaluator = new RbacEvaluator(bindings, new FakeActorAuthzStateRepository(), cipher());
        return new GateChain(sessions, new ActionRegistry(), evaluator, decisions);
    }

    @Test
    void discoveryTrustPermitsSecurityAdminAndDeniesOnboardingOrViewerWithCsrfEnforced() {
        var groupCipher = cipher();
        FakeRoleBindingRepository bindings = new FakeRoleBindingRepository();
        bindings.bindings.add(new RoleBindingRecord("fixture-security-binding",
                com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN,
                groupCipher.encryptDirectory("fixture-security-group", "synthetic",
                    com.securityexpert.nexus.ui2.platform.DirectoryBindingKind.DIRECTORY_GROUP),
                "k1", "fixture-creator", NOW, Optional.empty(), Optional.empty(),
                com.securityexpert.nexus.ui2.platform.DirectoryBindingKind.DIRECTORY_GROUP, "synthetic"));
        for (String group : List.of("fixture-security-group", "fixture-onboarding-group", "fixture-viewer-group", "fixture-replay-viewer-group")) {
            FakeSessionRepository sessions = new FakeSessionRepository();
            sessions.put(activeSession(SessionHasher.hash("fixture-role-cookie")));
            var evaluator = new RbacEvaluator(bindings, new FakeActorAuthzStateRepository(Set.of(group), groupCipher), groupCipher);
            var chain = new GateChain(sessions, new ActionRegistry(), evaluator, new FakeAuthzDecisionRepository());
            for (String action : List.of(ActionRegistry.DISCOVERY_SSH_TRUST_ENROLL,
                    ActionRegistry.DISCOVERY_SSH_TRUST_RE_ENROLL, ActionRegistry.DISCOVERY_PAN_TRUST_ENROLL,
                    ActionRegistry.DISCOVERY_PAN_TRUST_RE_ENROLL,
                    ActionRegistry.CREDENTIAL_CREATE, ActionRegistry.CREDENTIAL_LIST,
                    ActionRegistry.CREDENTIAL_REPLACE_SECRET, ActionRegistry.CREDENTIAL_DELETE, ActionRegistry.LIFECYCLE_CATALOG_WRITE)) {
                var outcome = chain.evaluate(new GateRequest("POST", Optional.of("fixture-role-cookie"), Optional.of("csrf-secret"),
                        Optional.of("https://ui2.example.com"), action, Optional.empty()), NOW);
                if (group.equals("fixture-security-group")) {
                    assertTrue(outcome instanceof GateOutcome.Proceed, "security-admin should proceed: " + outcome);
                    var noCsrf = chain.evaluate(new GateRequest("POST", Optional.of("fixture-role-cookie"), Optional.empty(),
                            Optional.of("https://ui2.example.com"), action, Optional.empty()), NOW);
                    assertTrue(noCsrf instanceof GateOutcome.Refused);
                } else {
                    assertTrue(outcome instanceof GateOutcome.Refused);
                    assertEquals("E4", ((GateOutcome.Refused) outcome).gate());
                    assertEquals("DENIED", ((GateOutcome.Refused) outcome).body().get("outcome"));
                }
            }
        }
    }

    @Test
    void discoveryTrustActionsRequireSecurityAdminAndRefuseWithoutApplicableAuthority() {
        ActionRegistry registry = new ActionRegistry();
        FakeSessionRepository sessions = new FakeSessionRepository();
        sessions.put(activeSession(SessionHasher.hash("fixture-trust-cookie")));
        for (String action : List.of(ActionRegistry.DISCOVERY_SSH_TRUST_ENROLL,
                ActionRegistry.DISCOVERY_SSH_TRUST_RE_ENROLL, ActionRegistry.DISCOVERY_PAN_TRUST_ENROLL,
                ActionRegistry.DISCOVERY_PAN_TRUST_RE_ENROLL)) {
            assertEquals(Optional.of(com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN),
                    registry.find(action).orElseThrow().requiredRoleToken());
            GateOutcome outcome = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository())
                    .evaluate(new GateRequest("POST", Optional.of("fixture-trust-cookie"), Optional.of("csrf-secret"),
                            Optional.of("https://ui2.example.com"), action, Optional.empty()), NOW);
            assertTrue(outcome instanceof GateOutcome.Refused);
            assertEquals("E4", ((GateOutcome.Refused) outcome).gate());
        }
    }

    @Test
    void e1RefusesWhenNoSessionCookieIsPresented() {
        GateChain chain = newChain(new FakeSessionRepository(), new FakeRoleBindingRepository(),
                new FakeAuthzDecisionRepository());
        GateRequest request = new GateRequest("GET", Optional.empty(), Optional.empty(), Optional.empty(),
                ActionRegistry.ROLE_BINDING_CREATE, Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E1", ((GateOutcome.Refused) outcome).gate());
    }

    @Test
    void e1ExpiresAPastDeadlineSessionInsteadOfServingIt() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("expired-cookie");
        sessions.put(new SessionRecord(sessionId, ACTOR, "csrf-secret", SessionState.ACTIVE,
                NOW.minusSeconds(3600), NOW.minusSeconds(3600), NOW.minusSeconds(1), NOW.plusSeconds(30000),
                Optional.empty(), Optional.empty(), Optional.empty()));
        GateChain chain = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository());

        GateOutcome outcome = chain.evaluate(new GateRequest("GET", Optional.of("expired-cookie"), Optional.empty(),
                Optional.empty(), ActionRegistry.ROLE_BINDING_CREATE, Optional.empty()), NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals(401, ((GateOutcome.Refused) outcome).httpStatus());
        assertEquals(SessionState.EXPIRED, sessions.findBySessionId(sessionId).orElseThrow().state());
        assertEquals(SessionEndReason.IDLE_TIMEOUT,
                sessions.findBySessionId(sessionId).orElseThrow().endReason().orElseThrow());
    }

    @Test
    void e2RefusesOnAnUnknownActionWithAnOtherwiseValidSession() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-1");
        sessions.put(activeSession(sessionId));
        GateChain chain = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository());

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-1"), Optional.empty(), Optional.empty(),
                "no_such_action", Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E2", ((GateOutcome.Refused) outcome).gate());
        assertEquals(404, ((GateOutcome.Refused) outcome).httpStatus());
    }

    @Test
    void e3RefusesAClass1ActionUnconditionally() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-2");
        sessions.put(activeSession(sessionId));
        GateChain chain = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository());

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-2"), Optional.empty(), Optional.empty(),
                ActionRegistry.RECOVERY_WRITE_EXAMPLE, Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E3", ((GateOutcome.Refused) outcome).gate());
    }

    @Test
    void e4RefusesOnAnUnboundRoleTokenWithEveryEarlierGatePassing() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-3");
        sessions.put(activeSession(sessionId));
        // FakeRoleBindingRepository starts empty -- role_binding_create's
        // required token (security_admin) has zero active bindings.
        GateChain chain = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository());

        GateRequest request = new GateRequest("POST", Optional.of("raw-cookie-3"), Optional.of("csrf-secret"),
                Optional.of("https://ui2.example.com"), ActionRegistry.ROLE_BINDING_CREATE, Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E4", ((GateOutcome.Refused) outcome).gate());
        assertEquals("AUTHZ_NOT_EVALUATED", ((GateOutcome.Refused) outcome).body().get("outcome"));
    }

    @Test
    void sessionListActionRefusesACallerWithoutSecurityAdmin() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        sessions.put(activeSession(SessionHasher.hash("session-list-cookie")));

        GateOutcome outcome = newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository())
                .evaluate(new GateRequest("GET", Optional.of("session-list-cookie"), Optional.empty(), Optional.empty(),
                        ActionRegistry.SESSION_REVOKE, Optional.empty()), NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E4", ((GateOutcome.Refused) outcome).gate());
        assertEquals(403, ((GateOutcome.Refused) outcome).httpStatus());
    }

    @Test
    void e3NeverReevaluatedInsideE4() {
        // A class-1 action whose token would ALSO independently fail E4
        // (zero active bindings): the response must name only E3's
        // refusal, and E4 (the authz-decision write) must never run.
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-4");
        sessions.put(activeSession(sessionId));
        FakeAuthzDecisionRepository decisions = new FakeAuthzDecisionRepository();
        GateChain chain = newChain(sessions, new FakeRoleBindingRepository(), decisions);

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-4"), Optional.empty(), Optional.empty(),
                ActionRegistry.RECOVERY_WRITE_EXAMPLE, Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        GateOutcome.Refused refused = (GateOutcome.Refused) outcome;
        assertEquals("E3", refused.gate());
        assertEquals("recovery_write_not_console_submittable", refused.body().get("reason_code"));
        assertEquals(0, decisions.callCount, "E4 must never run once E3 has refused (H5c)");
    }

    @Test
    void aSeededIdentityStillHoldingItsSeededPasswordIsRefusedAGatedActionByADistinctStatus() {
        // NXS-LOCAL-0152 AC-1, THE DECISIVE TEST: observed to FAIL before
        // this movement, since GateChain had no such gate at all -- every
        // registered action would reach E2/E3/E4 regardless of the flag.
        String localIdentityId = "id-must-change";
        String actorFingerprint = LocalMechanism.actorFingerprintFor(localIdentityId);
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-pwd-1");
        sessions.put(new SessionRecord(sessionId, actorFingerprint, "csrf-secret", SessionState.ACTIVE,
                NOW.minusSeconds(60), NOW.minusSeconds(10), NOW.plusSeconds(1800), NOW.plusSeconds(36000),
                Optional.empty(), Optional.empty(), Optional.empty()));
        FakeLocalCredentialsRepository localCredentials = new FakeLocalCredentialsRepository();
        localCredentials.seed(localIdentityId, true);
        RbacEvaluator evaluator = new RbacEvaluator(new FakeRoleBindingRepository(),
                new FakeActorAuthzStateRepository(), cipher());
        GateChain chain = new GateChain(sessions, new ActionRegistry(), evaluator, new FakeAuthzDecisionRepository(),
                localCredentials);

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-pwd-1"), Optional.empty(),
                Optional.empty(), ActionRegistry.ROLE_BINDING_CREATE, Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Refused);
        GateOutcome.Refused refused = (GateOutcome.Refused) outcome;
        assertEquals(403, refused.httpStatus());
        assertEquals("PASSWORD_CHANGE_REQUIRED", refused.body().get("error"));
        assertEquals(1, refused.body().size(), "the refusal body must carry no identity-bearing field");
    }

    @Test
    void onceTheFlagIsClearedTheSameActionReachesTheNormalGateChain() {
        // AC-1's positive half: after the flag clears, the identical
        // request is no longer refused by the PWD gate and proceeds into
        // E2 onward as normal.
        String localIdentityId = "id-must-change";
        String actorFingerprint = LocalMechanism.actorFingerprintFor(localIdentityId);
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-pwd-2");
        sessions.put(new SessionRecord(sessionId, actorFingerprint, "csrf-secret", SessionState.ACTIVE,
                NOW.minusSeconds(60), NOW.minusSeconds(10), NOW.plusSeconds(1800), NOW.plusSeconds(36000),
                Optional.empty(), Optional.empty(), Optional.empty()));
        FakeLocalCredentialsRepository localCredentials = new FakeLocalCredentialsRepository();
        localCredentials.seed(localIdentityId, false);
        ActionRegistry registry = new ActionRegistry();
        registry.register(new ActionDescriptor("open_to_any_session", true, Optional.empty()));
        RbacEvaluator evaluator = new RbacEvaluator(new FakeRoleBindingRepository(),
                new FakeActorAuthzStateRepository(), cipher());
        GateChain chain = new GateChain(sessions, registry, evaluator, new FakeAuthzDecisionRepository(),
                localCredentials);

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-pwd-2"), Optional.empty(),
                Optional.empty(), "open_to_any_session", Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Proceed);
        assertEquals(actorFingerprint, ((GateOutcome.Proceed) outcome).actorFingerprint());
    }

    @Test
    void proceedsWhenEveryGatePasses() {
        FakeSessionRepository sessions = new FakeSessionRepository();
        String sessionId = SessionHasher.hash("raw-cookie-5");
        sessions.put(activeSession(sessionId));

        // An action declaring no required role token: E4 evaluates
        // NO_APPLICABLE_AUTHORITY, which proceeds (C3 §5.1).
        ActionRegistry registry = new ActionRegistry();
        registry.register(new ActionDescriptor("open_to_any_session", true, Optional.empty()));
        RbacEvaluator evaluator = new RbacEvaluator(new FakeRoleBindingRepository(),
                new FakeActorAuthzStateRepository(), cipher());
        GateChain chain = new GateChain(sessions, registry, evaluator, new FakeAuthzDecisionRepository());

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-5"), Optional.empty(), Optional.empty(),
                "open_to_any_session", Optional.empty());

        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Proceed);
        assertEquals(ACTOR, ((GateOutcome.Proceed) outcome).actorFingerprint());
        // Last seen 10 s ago: within the 30 s heartbeat window, the session row is not rewritten.
        assertEquals(NOW.minusSeconds(10), sessions.findBySessionId(sessionId).orElseThrow().lastSeenAt());

        // 31 s after it was last seen, the request refreshes it.
        GateOutcome later = chain.evaluate(request, NOW.plusSeconds(21));
        assertTrue(later instanceof GateOutcome.Proceed);
        assertEquals(NOW.plusSeconds(21), sessions.findBySessionId(sessionId).orElseThrow().lastSeenAt());
    }
    @Test
    void mustChangeGateIsOffByDefaultPosture() {
        // PO directive 2026-09-14: the first-login gate is a production posture, off in development.
        FakeSessionRepository sessions = new FakeSessionRepository();
        String localIdentityId = "id-must-change-off";
        String actorFingerprint = LocalMechanism.actorFingerprintFor(localIdentityId);
        String sessionId = SessionHasher.hash("raw-cookie-pwd-off");
        sessions.put(new SessionRecord(sessionId, actorFingerprint, "csrf-secret", SessionState.ACTIVE,
                NOW.minusSeconds(60), NOW.minusSeconds(10), NOW.plusSeconds(1800), NOW.plusSeconds(36000),
                Optional.empty(), Optional.empty(), Optional.empty()));
        FakeLocalCredentialsRepository localCredentials = new FakeLocalCredentialsRepository();
        localCredentials.seed(localIdentityId, true);
        ActionRegistry registry = new ActionRegistry();
        registry.register(new ActionDescriptor("open_to_any_session", true, Optional.empty()));
        RbacEvaluator evaluator = new RbacEvaluator(new FakeRoleBindingRepository(),
                new FakeActorAuthzStateRepository(), cipher());
        GateChain chain = new GateChain(sessions, registry, evaluator, new FakeAuthzDecisionRepository(),
                localCredentials, false);

        GateRequest request = new GateRequest("GET", Optional.of("raw-cookie-pwd-off"), Optional.empty(),
                Optional.empty(), "open_to_any_session", Optional.empty());
        GateOutcome outcome = chain.evaluate(request, NOW);

        assertTrue(outcome instanceof GateOutcome.Proceed, "with the posture off, a seeded password blocks nothing");
    }

    private GateOutcome roleBindingCreate(GateChain chain, String cookie, Optional<String> csrf, Optional<String> origin) {
        return chain.evaluate(new GateRequest("POST", Optional.of(cookie), csrf, origin,
                ActionRegistry.ROLE_BINDING_CREATE, Optional.empty()), NOW);
    }

    private GateChain chainWithSession(String cookie, String publicOrigin) {
        FakeSessionRepository sessions = new FakeSessionRepository();
        sessions.put(activeSession(SessionHasher.hash(cookie)));
        return newChain(sessions, new FakeRoleBindingRepository(), new FakeAuthzDecisionRepository())
                .withPublicOrigin(publicOrigin);
    }

    @Test
    void csrfTokenIsComparedInConstantTimeAndOnlyAnExactTokenPasses() {
        assertTrue(GateChain.constantTimeEquals("csrf-secret", "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals("csrf-secreT", "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals("csrf-secre", "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals("csrf-secret-longer", "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals("", "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals(null, "csrf-secret"));
        assertTrue(!GateChain.constantTimeEquals("csrf-secret", null));

        GateChain chain = chainWithSession("csrf-cookie", null);
        Optional<String> origin = Optional.of("https://ui2.example.com");
        // The right token passes E1 (this action is then refused at E4: no binding), a wrong or absent one stops at E1.
        assertEquals("E4", ((GateOutcome.Refused) roleBindingCreate(chain, "csrf-cookie", Optional.of("csrf-secret"), origin)).gate());
        for (Optional<String> bad : List.of(Optional.of("csrf-secreT"), Optional.of("csrf"), Optional.of(""), Optional.<String>empty())) {
            assertEquals("E1", ((GateOutcome.Refused) roleBindingCreate(chain, "csrf-cookie", bad, origin)).gate());
        }
    }

    @Test
    void withoutAConfiguredPublicOriginAnyPresentOriginIsStillEnoughAndAnAbsentOneIsRefused() {
        GateChain chain = chainWithSession("origin-cookie-a", "  ");
        assertEquals("E4", ((GateOutcome.Refused) roleBindingCreate(chain, "origin-cookie-a", Optional.of("csrf-secret"),
                Optional.of("https://elsewhere.example.net"))).gate());
        assertEquals("E1", ((GateOutcome.Refused) roleBindingCreate(chain, "origin-cookie-a", Optional.of("csrf-secret"),
                Optional.empty())).gate());
    }

    @Test
    void aConfiguredPublicOriginMustMatchTheOriginHeaderOnAStateChangingRequest() {
        GateChain chain = chainWithSession("origin-cookie-b", "HTTPS://UI2.Example.com:443/");
        Optional<String> csrf = Optional.of("csrf-secret");
        // Equal after normalization (case, default port, trailing slash): E1 passes, E4 then refuses for lack of a binding.
        for (String same : List.of("https://ui2.example.com", "https://UI2.EXAMPLE.COM", "https://ui2.example.com:443",
                "https://ui2.example.com/")) {
            assertEquals("E4", ((GateOutcome.Refused) roleBindingCreate(chain, "origin-cookie-b", csrf, Optional.of(same))).gate(), same);
        }
        for (String other : List.of("https://elsewhere.example.net", "http://ui2.example.com", "https://ui2.example.com:8443",
                "https://ui2.example.com.evil.example.net", "https://evil.example.net/https://ui2.example.com",
                "https://ui2.example.com/path", "null", "", "ui2.example.com")) {
            GateOutcome outcome = roleBindingCreate(chain, "origin-cookie-b", csrf, Optional.of(other));
            assertEquals("E1", ((GateOutcome.Refused) outcome).gate(), other);
            assertEquals("SESSION_INVALID", ((GateOutcome.Refused) outcome).body().get("error"), other);
        }
        assertEquals("E1", ((GateOutcome.Refused) roleBindingCreate(chain, "origin-cookie-b", csrf, Optional.empty())).gate());
    }

    @Test
    void aReadRequestIsNotHeldToTheOriginMatch() {
        GateChain chain = chainWithSession("origin-cookie-c", "https://ui2.example.com");
        GateOutcome outcome = chain.evaluate(new GateRequest("GET", Optional.of("origin-cookie-c"), Optional.empty(),
                Optional.of("https://elsewhere.example.net"), ActionRegistry.SESSION_REVOKE, Optional.empty()), NOW);
        assertTrue(outcome instanceof GateOutcome.Refused);
        assertEquals("E4", ((GateOutcome.Refused) outcome).gate());
    }

    @Test
    void aPublicOriginThatIsNotABareOriginIsAConfigurationError() {
        GateChain chain = chainWithSession("origin-cookie-d", null);
        for (String bad : List.of("ui2.example.com", "https://ui2.example.com/console", "ftp://ui2.example.com",
                "https://user@ui2.example.com", "https://ui2.example.com?x=1")) {
            try {
                chain.withPublicOrigin(bad);
                throw new AssertionError("accepted: " + bad);
            } catch (IllegalArgumentException expected) {
                // fail fast at start-up rather than refusing every write later
            }
        }
    }

}
