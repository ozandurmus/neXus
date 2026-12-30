package com.securityexpert.nexus.ui2.service.boot;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ActorAuthzStateRepository;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.JooqActorAuthzStateRepository;
import com.securityexpert.nexus.ui2.persistence.identity.JooqAuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.LocalCredentialsRepository;
import com.securityexpert.nexus.ui2.persistence.identity.LocalIdentityAdministration;
import com.securityexpert.nexus.ui2.persistence.identity.RoleBindingRepository;
import com.securityexpert.nexus.ui2.persistence.identity.RootIdentityRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SecurityAdminLockoutGuard;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.platform.GroupReferenceCipher;
import com.securityexpert.nexus.ui2.platform.LocalIdentityAdministrationPort;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChain;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;
import com.securityexpert.nexus.ui2.service.security.LocalRoleTokenResolver;
import com.securityexpert.nexus.ui2.service.security.RoleBindingAdminService;
import com.securityexpert.nexus.ui2.service.security.SecurityWebMvcConfig;

/**
 * Composition root for the {@code E1}-{@code E6} gate chain (C3 §6.1) and
 * the {@code role_bindings}/13G local-identity-administration domain
 * services it protects. Completes the wiring
 * {@link Ui2Application}'s own javadoc names as deferred ("their own
 * collaborators ... are untouched by this movement and remain out of
 * scope") -- this movement is the one that needs
 * {@code POST /role-bindings}/{@code POST /role-bindings/revoke} and its
 * own new {@code /local-identities} resource reachable for real (13G
 * {@code LIA-5}: "through the existing gate chain -- reuse it").
 *
 * <p>{@code SessionAdminController} and {@code DeviceRegistrationController}
 * stay excluded from component scanning (unaffected, out of this
 * movement's scope): their own remaining collaborators (a session-admin
 * service, device registration) are still unwired.</p>
 */
@Configuration
public class RbacConfiguration {

    @Bean
    public ActorAuthzStateRepository actorAuthzStateRepository(TransactionBoundary transactionBoundary) {
        return new JooqActorAuthzStateRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.identity.RbacRoleRepository rbacRoleRepository(TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.identity.JooqRbacRoleRepository(transactionBoundary);
    }

    @Bean
    public ActionRegistry actionRegistry() {
        return new ActionRegistry();
    }

    /** Module structure step 2: the business-module entitlement derived from ActionRegistry and ModuleRoutes. */
    @Bean
    public com.securityexpert.nexus.ui2.service.security.ModuleEntitlements moduleEntitlements(ActionRegistry actionRegistry,
            RbacEvaluator rbacEvaluator) {
        return new com.securityexpert.nexus.ui2.service.security.ModuleEntitlements(actionRegistry, rbacEvaluator);
    }

    @Bean
    public AuthzDecisionRepository authzDecisionRepository(TransactionBoundary transactionBoundary) {
        return new JooqAuthzDecisionRepository(transactionBoundary);
    }

    @Bean
    public RbacEvaluator rbacEvaluator(RoleBindingRepository roleBindingRepository,
            ActorAuthzStateRepository actorAuthzStateRepository, GroupReferenceCipher groupReferenceCipher,
            LocalIdentityResolver localIdentityResolver, LocalRoleTokenResolver localRoleTokenResolver,
            RootIdentityRepository rootIdentityRepository) {
        return new RbacEvaluator(roleBindingRepository, actorAuthzStateRepository, groupReferenceCipher,
                localIdentityResolver, localRoleTokenResolver, rootIdentityRepository);
    }

    @Bean
    public GateChain gateChain(SessionRepository sessionRepository, ActionRegistry actionRegistry,
            RbacEvaluator rbacEvaluator, AuthzDecisionRepository authzDecisionRepository,
            LocalCredentialsRepository localCredentialsRepository,
            com.securityexpert.nexus.ui2.service.security.LocalPasswordPolicyService localPasswordPolicyService,
            @Value("${ui2.local-auth.enforce-password-change-on-first-login:false}") boolean enforcePasswordChangeOnFirstLogin,
            @Value("${ui2.security.public-origin:}") String publicOrigin) {
        // NXS-LOCAL-0152's server-side gate was constructed without its repository in
        // production (the four-argument form), so it never ran; wired here, behind the
        // PO's 2026-09-14 switch (development default: off).
        return new GateChain(sessionRepository, actionRegistry, rbacEvaluator, authzDecisionRepository,
                localCredentialsRepository, enforcePasswordChangeOnFirstLogin)
                .withPasswordExpiry(localPasswordPolicyService::passwordExpired)
                // M-10: blank (the default) keeps "an Origin header is present"; set UI2_PUBLIC_ORIGIN to require an exact match.
                .withPublicOrigin(publicOrigin);
    }

    /** PO 2026-10-20: security_admin / operation_admin manual submissions are not held to the job windows. */
    @Bean
    public com.securityexpert.nexus.ui2.service.security.AdminWindowBypass adminWindowBypass(RbacEvaluator rbacEvaluator) {
        return new com.securityexpert.nexus.ui2.service.security.AdminWindowBypass(rbacEvaluator);
    }

    /**
     * Migration plan Step 5. On by default: the route-to-action decision runs in the Spring Security filter chain and
     * {@code GateChainInterceptor} is not registered. {@code ui2.security.spring-authz-manager.enabled=false} is the rollback:
     * the interceptor decides again and the filter chain permits every request, as in Steps 1 to 4.
     */
    @Bean
    public SecurityWebMvcConfig securityWebMvcConfig(GateChain gateChain,
            LocalIdentityResolver localIdentityResolver, LocalRoleTokenResolver localRoleTokenResolver,
            com.securityexpert.nexus.ui2.service.security.AdminWindowBypass adminWindowBypass,
            @Value("${ui2.security.spring-authz-manager.enabled:true}") boolean springAuthzManagerEnabled,
            @Value("${ui2.read-api.port:0}") int readOnlyApiPort) {
        return new SecurityWebMvcConfig(gateChain, localIdentityResolver, localRoleTokenResolver, adminWindowBypass,
                !springAuthzManagerEnabled).withReadOnlyApiPort(readOnlyApiPort);
    }

    @Bean
    @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
            name = "ui2.security.spring-authz-manager.enabled", havingValue = "true", matchIfMissing = true)
    public com.securityexpert.nexus.ui2.service.security.NexusRouteActionAuthorizationManager nexusRouteActionAuthorizationManager(
            GateChain gateChain, LocalIdentityResolver localIdentityResolver, LocalRoleTokenResolver localRoleTokenResolver,
            org.springframework.beans.factory.ObjectProvider<org.springframework.web.servlet.HandlerMapping> handlerMappings,
            @Value("${ui2.read-api.port:0}") int readOnlyApiPort) {
        return new com.securityexpert.nexus.ui2.service.security.NexusRouteActionAuthorizationManager(
                SecurityWebMvcConfig.routeGate(gateChain, localIdentityResolver, localRoleTokenResolver)
                        .withReadOnlyApiPort(readOnlyApiPort),
                new com.securityexpert.nexus.ui2.service.security.DispatcherHandlerKindResolver(handlerMappings));
    }

    /** 13G LIA-3.5: shared by {@link RoleBindingAdminService#revoke} and {@link LocalIdentityAdministration#disable}. */
    @Bean
    public SecurityAdminLockoutGuard securityAdminLockoutGuard(RoleBindingRepository roleBindingRepository,
            LocalCredentialsRepository localCredentialsRepository, GroupReferenceCipher groupReferenceCipher) {
        return new SecurityAdminLockoutGuard(roleBindingRepository, localCredentialsRepository, groupReferenceCipher);
    }

    @Bean
    public RoleBindingAdminService roleBindingAdminService(RoleBindingRepository roleBindingRepository,
            ActorAuthzStateRepository actorAuthzStateRepository, GroupReferenceCipher groupReferenceCipher,
            SecurityAdminLockoutGuard securityAdminLockoutGuard, RootIdentityRepository rootIdentityRepository,
            SessionRepository sessions, LocalIdentityResolver locals) {
        return new RoleBindingAdminService(roleBindingRepository, actorAuthzStateRepository, groupReferenceCipher,
                securityAdminLockoutGuard, rootIdentityRepository, false, sessions, locals, null);
    }

    /** 13G LIA-2: the exact same class the CLI's own composition (job-engine) constructs. */
    @Bean
    public LocalIdentityAdministrationPort localIdentityAdministrationPort(
            LocalCredentialsRepository localCredentialsRepository, SessionRepository sessionRepository,
            SecurityAdminLockoutGuard securityAdminLockoutGuard, RootIdentityRepository rootIdentityRepository) {
        return new LocalIdentityAdministration(localCredentialsRepository, sessionRepository,
                securityAdminLockoutGuard, rootIdentityRepository);
    }
}
