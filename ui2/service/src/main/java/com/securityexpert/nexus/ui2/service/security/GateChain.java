package com.securityexpert.nexus.ui2.service.security;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialRecord;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialsRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/**
 * The {@code E1}-{@code E6} chain, run as one ordered pipeline no route can
 * bypass (contract §7, C3 §6.1, AC-4). Each link refuses independently
 * before a later link ever runs; {@code E3} is never re-evaluated inside
 * {@code E4} (test 12, {@code H5c}).
 *
 * <p>{@code E7} is out of scope (composition boundary, C3 §6.2) — this
 * class stops at {@code E6}.</p>
 */
public final class GateChain {

    private final SessionRepository sessionRepository;
    private final ActionRegistry actionRegistry;
    private final RbacEvaluator rbacEvaluator;
    private final AuthzDecisionRepository authzDecisionRepository;
    /**
     * NXS-LOCAL-0152's own must-change-password gate -- not part of the
     * frozen {@code E1}-{@code E6} contract, so it is {@code null} for
     * every caller that predates this movement (the legacy 4-arg
     * constructor below), which disables the gate entirely.
     */
    private final LocalCredentialsRepository localCredentialsRepository;
    /** PO directive 2026-09-14: the first-login password-change gate is a configurable posture, off by default. */
    private final boolean enforcePasswordChangeOnFirstLogin;

    public GateChain(SessionRepository sessionRepository, ActionRegistry actionRegistry,
            RbacEvaluator rbacEvaluator, AuthzDecisionRepository authzDecisionRepository) {
        this(sessionRepository, actionRegistry, rbacEvaluator, authzDecisionRepository, null);
    }

    /**
     * @param localCredentialsRepository resolves whether the session's
     *     local identity still holds its seeded password (WORKER.md
     *     "Server enforcement", NXS-LOCAL-0152) -- {@code null} disables
     *     the check.
     */
    public GateChain(SessionRepository sessionRepository, ActionRegistry actionRegistry,
            RbacEvaluator rbacEvaluator, AuthzDecisionRepository authzDecisionRepository,
            LocalCredentialsRepository localCredentialsRepository) {
        this(sessionRepository, actionRegistry, rbacEvaluator, authzDecisionRepository, localCredentialsRepository, true);
    }

    /** @param enforcePasswordChangeOnFirstLogin {@code false} (the development default) disables the must-change gate entirely. */
    public GateChain(SessionRepository sessionRepository, ActionRegistry actionRegistry,
            RbacEvaluator rbacEvaluator, AuthzDecisionRepository authzDecisionRepository,
            LocalCredentialsRepository localCredentialsRepository, boolean enforcePasswordChangeOnFirstLogin) {
        this.sessionRepository = sessionRepository;
        this.actionRegistry = actionRegistry;
        this.rbacEvaluator = rbacEvaluator;
        this.authzDecisionRepository = authzDecisionRepository;
        this.localCredentialsRepository = localCredentialsRepository;
        this.enforcePasswordChangeOnFirstLogin = enforcePasswordChangeOnFirstLogin;
    }

    private volatile java.util.function.BiPredicate<LocalCredentialRecord, Instant> passwordExpiry = (record, now) -> false;

    /** The normalized public origin ({@code scheme://host[:port]}), or {@code null} when none is configured (Origin presence only). */
    private volatile String publicOrigin;

    /**
     * Optional (M-10, 2026-12-15): the origin the console is served from. When set, a state-changing request whose
     * {@code Origin} header is not this origin is refused at E1. Blank leaves the earlier behaviour (a present Origin is enough),
     * so a deployment that has not named its origin is unchanged. A value that is not a bare origin is a configuration error.
     */
    public GateChain withPublicOrigin(String origin) {
        if (origin == null || origin.isBlank()) {
            this.publicOrigin = null;
            return this;
        }
        String normalized = normalizeOrigin(origin);
        if (normalized == null) {
            throw new IllegalArgumentException("ui2.security.public-origin must be a bare origin: scheme://host[:port]");
        }
        this.publicOrigin = normalized;
        return this;
    }

    /** Constant-time comparison of two secrets (the digests are compared, so unequal lengths leak nothing either). */
    static boolean constantTimeEquals(String presented, String expected) {
        if (presented == null || expected == null) return false;
        return java.security.MessageDigest.isEqual(
                presented.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                expected.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /**
     * {@code scheme://host[:port]} in lower case with the scheme's default port dropped, or {@code null} for anything that is
     * not a bare http(s) origin (a path, query, fragment, user info, a missing host, the literal {@code null} origin).
     */
    static String normalizeOrigin(String value) {
        if (value == null) return null;
        try {
            java.net.URI uri = new java.net.URI(value.strip());
            String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(java.util.Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) return null;
            if (uri.getHost() == null || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null) return null;
            String path = uri.getRawPath();
            if (path != null && !path.isEmpty() && !"/".equals(path)) return null;
            int port = uri.getPort();
            boolean defaultPort = port == -1 || ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
            return scheme + "://" + uri.getHost().toLowerCase(java.util.Locale.ROOT) + (defaultPort ? "" : ":" + port);
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    /** Optional: an over-age password (configurable policy) is held to the same must-change gate; default never. */
    public GateChain withPasswordExpiry(java.util.function.BiPredicate<LocalCredentialRecord, Instant> expiry) {
        this.passwordExpiry = java.util.Objects.requireNonNull(expiry, "expiry");
        return this;
    }

    /**
     * The chain for one request. When the request names a {@link GateRequest#domainModule() domain module}
     * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.3) and E4 refuses an actor that holds no entitlement to it, the refusal is
     * {@code 403 MODULE_ACCESS_DENIED} naming the module instead of the action's own refusal; the {@code authz_decisions} row of
     * the refused decision is written either way. A permitted request is never touched by the module check: the entitlement is
     * derived from the actions of the module's routes, so an actor an action admits is entitled by construction.
     */
    public GateOutcome evaluate(GateRequest request, Instant now) {
        // E1: session authenticity.
        if (request.sessionCookieRawValue().isEmpty()) {
            return refuse("E1", 401, "SESSION_INVALID", "no session cookie presented");
        }
        String sessionId = SessionHasher.hash(request.sessionCookieRawValue().get());
        Optional<SessionRecord> maybeSession = sessionRepository.findBySessionId(sessionId, now);
        if (maybeSession.isEmpty()) {
            return refuse("E1", 401, "SESSION_INVALID", "no matching session row");
        }
        SessionRecord session = maybeSession.get();
        if (session.state() != SessionState.ACTIVE) {
            return refuse("E1", 401, endReasonCode(session), "session is not ACTIVE: " + session.state());
        }
        if (!now.isBefore(session.idleDeadlineAt())) {
            return refuse("E1", 401, "SESSION_EXPIRED", "idle_deadline_at elapsed");
        }
        if (!now.isBefore(session.absoluteExpiresAt())) {
            return refuse("E1", 401, "SESSION_EXPIRED", "absolute_expires_at elapsed");
        }
        if (session.machine() && !isReadMethod(request.method())
                && !isReadOnlyPost(request.method(), request.actionId())) {
            sessionRepository.auditMachineRefusal("machine_session_read_only");
            return refuse("MACHINE", 403, "MACHINE_SESSION_READ_ONLY", "machine session attempted a write");
        }
        if (request.isStateChanging()) {
            if (request.csrfHeader().isEmpty() || !constantTimeEquals(request.csrfHeader().get(), session.csrfSecret())) {
                return refuse("E1", 401, "SESSION_INVALID", "CSRF token missing or mismatched");
            }
            if (request.origin().isEmpty()) {
                return refuse("E1", 401, "SESSION_INVALID", "request origin missing on a state-changing method");
            }
            // M-10 (2026-12-15): when the deployment names its public origin, the presented Origin must be exactly it.
            String expectedOrigin = publicOrigin;
            if (expectedOrigin != null && !expectedOrigin.equals(normalizeOrigin(request.origin().get()))) {
                return refuse("E1", 401, "SESSION_INVALID", "request origin does not match the configured public origin");
            }
        }
        // The idle window is minutes long; writing last-seen on every request (several per screen) was
        // one of the per-request database round trips (2026-09-22). Once per 30 s keeps the window exact
        // to within 30 s.
        if (!now.isBefore(session.lastSeenAt().plusSeconds(30))) {
            sessionRepository.heartbeat(sessionId, now, Duration.between(session.lastSeenAt(), session.idleDeadlineAt()));
        }
        String actorFingerprint = session.actorFingerprint();

        // Must-change-password gate (NXS-LOCAL-0152, WORKER.md "Server
        // enforcement"; not one of the frozen E1-E6 gates, runs immediately
        // after E1 since it is itself a session-validity property). A local
        // identity that still holds its seeded password may reach only the
        // password-change, session-status and sign-out paths -- none of
        // which are registered actions, so they never reach this chain at
        // all; every registered (gated) action is refused here with a
        // distinct, non-identity-bearing status. A non-local actor
        // fingerprint matches no local_credentials row and is never
        // restricted by this gate.
        if (!session.machine() && enforcePasswordChangeOnFirstLogin && localCredentialsRepository != null
                && new LocalIdentityResolver(localCredentialsRepository)
                .resolve(actorFingerprint).map(r -> r.mustChangePassword() || passwordExpiry.test(r, now)).orElse(false)) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", "PASSWORD_CHANGE_REQUIRED");
            return new GateOutcome.Refused("PWD", 403, body);
        }

        // E2 and E3.
        Optional<GateOutcome.Refused> inadmissible = refuseInadmissible(request.actionId());
        if (inadmissible.isPresent()) {
            return inadmissible.get();
        }
        ActionDescriptor action = actionRegistry.find(request.actionId()).orElseThrow();

        // E4: the four D7 outcomes.
        RbacEvaluator.Decision decision = action.alternativeRoleTokens().isEmpty()
                ? rbacEvaluator.evaluate(actorFingerprint, action.requiredRoleToken(), now)
                : rbacEvaluator.evaluateAny(actorFingerprint, action.requiredRoleTokens(), now);
        long decisionId = authzDecisionRepository.insert(sessionId, actorFingerprint, action.actionId(),
                request.targetRef(), decision.outcome(), decision.authority(), decision.reasonCode(),
                decision.bindingId());
        if (!decision.outcome().proceeds()) {
            if (request.domainModule() != null && decision.outcome() == AuthzOutcome.DENIED
                    && moduleDenied(actorFingerprint, request.domainModule(), now)) {
                Map<String, Object> denied = new LinkedHashMap<>();
                denied.put("error", "MODULE_ACCESS_DENIED");
                denied.put("module", request.domainModule().wire());
                return new GateOutcome.Refused("MODULE", 403, denied);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", "ACTION_REFUSED");
            body.put("action_id", action.actionId());
            body.put("outcome", decision.outcome().name());
            decision.authority().ifPresent(a -> body.put("authority", a));
            decision.reasonCode().ifPresent(r -> body.put("reason_code", r));
            body.put("decision_id", decisionId);
            return new GateOutcome.Refused("E4", 403, body);
        }

        // E5/E6: action-specific subject/target integrity and
        // prerequisites (C4's scope). No action this movement registers
        // declares one; a future C4-backed registry entry supplies its own
        // check here without changing this chain's shape.

        return new GateOutcome.Proceed(sessionId, actorFingerprint);
    }

    /**
     * E2 and E3 for one action. {@link #evaluate} runs it after the session; the read-only API port runs it alone (C3 Amendment
     * A-2026-12-30), because a request there has a key instead of a session and the closed route list instead of E4.
     */
    public Optional<GateOutcome.Refused> refuseInadmissible(String actionId) {
        // E2: action identity.
        Optional<ActionDescriptor> maybeAction = actionRegistry.find(actionId);
        if (maybeAction.isEmpty()) {
            return Optional.of(refuse("E2", 404, "ACTION_UNKNOWN", "action_id not present in the registry"));
        }
        ActionDescriptor action = maybeAction.get();

        // E3: taxonomy admissibility -- class 1 refused unconditionally,
        // every role, and this decision is final: E4 never runs for this
        // request (test 12, H5c).
        if (!action.consoleSubmittable()) {
            return Optional.of(refuseAction("E3", 403, "ACTION_REFUSED", action.actionId(),
                    "recovery_write_not_console_submittable"));
        }
        return Optional.empty();
    }

    private volatile Map<ProductModuleId, java.util.Set<String>> rolesByModule;

    /**
     * True when the actor's role bindings positively deny every role entitled to the business module (outcome
     * {@code DENIED}): it holds no entitlement to it. A stale or missing group set ({@code AUTHZ_NOT_EVALUATED}) is not a denial
     * of the module and keeps the action's own refusal. Fails closed to the action refusal when the derivation or the
     * evaluation cannot be made; the caller only asks after E4 has already refused.
     */
    private boolean moduleDenied(String actorFingerprint, ProductModuleId module, Instant now) {
        try {
            Map<ProductModuleId, java.util.Set<String>> roles = rolesByModule;
            if (roles == null) {
                roles = ModuleEntitlements.rolesByModuleId(actionRegistry);
                rolesByModule = roles;
            }
            java.util.Set<String> admitted = roles.get(module);
            return admitted != null && !admitted.isEmpty()
                    && rbacEvaluator.evaluateAny(actorFingerprint, admitted, now).outcome() == AuthzOutcome.DENIED;
        } catch (RuntimeException e) {
            return false;
        }
    }

    public boolean isReplayViewer(String actorFingerprint) {
        RbacEvaluator.Decision decision = rbacEvaluator.evaluate(actorFingerprint,
                Optional.of(com.securityexpert.nexus.ui2.platform.RoleToken.REPLAY_VIEWER), Instant.now());
        return decision.outcome().proceeds() && !RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
    }

    /**
     * True when the actor is the root identity (break-glass {@code nexusadmin}): it holds every role token, including
     * {@code role:replay_viewer} (ROLE-1), yet it is the unmasked administrator and never the masked persona.
     */
    public boolean isRootAuthority(String actorFingerprint) {
        RbacEvaluator.Decision decision = rbacEvaluator.evaluate(actorFingerprint, Optional.empty(), Instant.now());
        return RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
    }

    public Optional<GateOutcome.Refused> machineWriteRefusal(Optional<String> rawCookie, String method, Instant now) {
        return machineWriteRefusal(rawCookie, method, now, null);
    }

    public Optional<GateOutcome.Refused> machineWriteRefusal(Optional<String> rawCookie, String method, Instant now,
            String actionId) {
        if (isReadMethod(method) || isReadOnlyPost(method, actionId) || rawCookie.isEmpty()) return Optional.empty();
        return sessionRepository.findBySessionId(SessionHasher.hash(rawCookie.get()), now)
                .filter(session -> session.machine() && session.isActive(now))
                .map(session -> {
                    sessionRepository.auditMachineRefusal("machine_session_read_only");
                    return refuse("MACHINE", 403, "MACHINE_SESSION_READ_ONLY", "machine session attempted a write");
                });
    }

    /**
     * The POST actions a machine session (aiview) may still send. Packet Analysis run is here (PO 2026-10-18): create a
     * case, upload a capture or telemetry file, request an analysis. Its PUT and DELETE routes stay refused to a machine
     * session, which is read-only for every other method. Reports R1 (REPORTS_R1_CONTRACT.md, FROZEN, amendment A1:
     * replay_viewer holds report_read and report_generate, always masked): the on-screen preview and generating a
     * report file are POSTs; they read stored evidence only, touch no device, and the report service still refuses a
     * RAW projection to a replay viewer.
     */
    private static boolean isReadOnlyPost(String method, String actionId) {
        return "POST".equalsIgnoreCase(method) && (ActionRegistry.FMG_DIAGNOSTIC_RUN.equals(actionId)
                || ActionRegistry.PACKET_ANALYSIS_RUN.equals(actionId)
                || ActionRegistry.CP_READINESS_START.equals(actionId)
                || ActionRegistry.POLICY_COLLECT.equals(actionId)
                || ActionRegistry.DEVICE_INVENTORY_COLLECT.equals(actionId)
                || ActionRegistry.DEVICE_CONFIGURATION_COLLECT.equals(actionId)
                || ActionRegistry.DISCOVERY_RUN_START.equals(actionId)
                || ActionRegistry.GENERIC_DEVICE_READ_RUN.equals(actionId)
                || ActionRegistry.ACCESS_PATH_COMPARISON_RUN.equals(actionId)
                || ActionRegistry.SYSTEM_LOG_MEASURE_START.equals(actionId)
                || ActionRegistry.POLICY_READ.equals(actionId)
                || ActionRegistry.PATH_ANALYSIS_READ.equals(actionId)
                || ActionRegistry.PATH_ANALYSIS_VALIDATE.equals(actionId)
                || ActionRegistry.CHANGE_RULE_LIST_RESOLVE.equals(actionId)
                || ActionRegistry.STATIC_ROUTE_PREVIEW.equals(actionId)
                || ActionRegistry.REPORT_READ.equals(actionId)
                || ActionRegistry.REPORT_GENERATE.equals(actionId));
    }

    private static boolean isReadMethod(String method) {
        return "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method);
    }

    private static String endReasonCode(SessionRecord session) {
        return switch (session.state()) {
            case SUPERSEDED -> "SESSION_SUPERSEDED";
            case EXPIRED -> "SESSION_EXPIRED";
            case REVOKED -> "SESSION_REVOKED";
            case ACTIVE -> "SESSION_INVALID"; // unreachable: guarded by the caller
        };
    }

    private static GateOutcome.Refused refuse(String gate, int status, String errorCode, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", errorCode);
        body.put("reason", reason);
        return new GateOutcome.Refused(gate, status, body);
    }

    private static GateOutcome.Refused refuseAction(String gate, int status, String errorCode, String actionId,
            String reasonCode) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", errorCode);
        body.put("action_id", actionId);
        body.put("reason_code", reasonCode);
        return new GateOutcome.Refused(gate, status, body);
    }
}
