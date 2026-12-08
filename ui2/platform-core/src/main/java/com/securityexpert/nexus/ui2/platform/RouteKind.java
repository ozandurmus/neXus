package com.securityexpert.nexus.ui2.platform;

/**
 * How a route counts toward module entitlement (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.1 rule 1). Closed set.
 */
public enum RouteKind {
    /**
     * A route of a business module that returns that module's data. Admitting a role on at least one domain route of module
     * {@code M} entitles the role to {@code M}; a role without {@code M} is refused on every domain route of {@code M}.
     */
    DOMAIN,
    /**
     * A zero-entity capability probe, allowlisted one by one: it tells the caller what it may do and returns no entity row, so
     * it never grants module membership.
     */
    CAPABILITY_PROBE,
    /** A route of the platform shell: authorized per action, filtered by the caller's entitled modules, never a module grant. */
    SHELL
}
