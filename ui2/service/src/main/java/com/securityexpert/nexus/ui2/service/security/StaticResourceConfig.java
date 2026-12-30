package com.securityexpert.nexus.ui2.service.security;

import java.io.IOException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.ResourceResolver;
import org.springframework.web.servlet.resource.ResourceResolverChain;

/**
 * Static console assets and canonical Schema v1 SPA entry routes
 * ({@code OVERWATCH_MODULE_STRUCTURE_CONTRACT.md} §6.3, Step 7).
 *
 * <p>Vite names every file under {@code /assets/} by its content hash, so a browser may keep one for a year and a new
 * build is a new name; {@code index.html} (served at {@code /}, {@code /index.html}, and every closed canonical SPA route
 * in {@link #CANONICAL_SPA_ROUTES}) stays on {@code Cache-Control: no-cache, must-revalidate} so a deploy is picked up on
 * the next load. Unmapped non-canonical routes stay 404.</p>
 */
@Configuration
public class StaticResourceConfig implements WebMvcConfigurer {

    /**
     * Closed Schema v1 canonical SPA route table, mirroring {@code ROUTE_SCHEMA_V1} in
     * {@code ui2/frontend/src/contracts/links.ts} 1:1 (enforced by {@code CanonicalSpaRouteSchemaTest}).
     */
    public static final List<String> CANONICAL_SPA_ROUTES = List.of(
            "/home",
            "/reports",
            "/admin/registry",
            "/admin/collection",
            "/admin/access",
            "/admin/platform",
            "/admin/platform-status",
            "/admin/audit",
            "/admin/product",
            "/m/inventory/devices",
            "/m/inventory/devices/:device_id",
            "/m/inventory/lifecycle",
            "/m/inventory/compliance",
            "/m/inventory/labels",
            "/m/policy/rules",
            "/m/policy/trace",
            "/m/policy/changes",
            "/m/policy/rule-usage",
            "/m/policy/rule-activity",
            "/m/policy/zone-matrix",
            "/m/policy/cutover",
            "/m/recovery/fleet",
            "/m/recovery/deviations",
            "/m/recovery/retention",
            "/m/recovery/jobs",
            "/m/operations/ha",
            "/m/operations/jobs",
            "/m/operations/health",
            "/m/operations/automation",
            "/m/operations/diagnostics",
            "/m/operations/forensics",
            "/m/change/rule-jobs",
            "/m/change/rule-jobs/:job_id",
            "/m/change/proposals",
            "/m/change/proposals/:proposal_id");

    /**
     * Spring {@code PathPattern} registrations for {@link #CANONICAL_SPA_ROUTES}. Each pattern includes at least one
     * constrained variable segment so {@code PathPattern.extractPathWithinPattern} yields a non-empty path for
     * {@code ResourceHttpRequestHandler}, while matching strictly the closed Schema v1 route set.
     */
    static final List<String> CANONICAL_SPA_HANDLER_PATTERNS = List.of(
            "/{spaRoot:home|reports}",
            "/admin/{page:registry|collection|access|platform|platform-status|audit|product}",
            "/m/{module:inventory}/{entry:devices|lifecycle|compliance|labels}",
            "/m/{module:inventory}/devices/{deviceId}",
            "/m/{module:policy}/{entry:rules|trace|changes|rule-usage|rule-activity|zone-matrix|cutover}",
            "/m/{module:recovery}/{entry:fleet|deviations|retention|jobs}",
            "/m/{module:operations}/{entry:ha|jobs|health|automation|diagnostics|forensics}",
            "/m/{module:change}/{entry:proposals|rule-jobs}",
            "/m/{module:change}/rule-jobs/{jobId}",
            "/m/{module:change}/proposals/{proposalId}");

    private static final Set<String> EXACT_CANONICAL_SPA_PATHS = Set.copyOf(
            CANONICAL_SPA_ROUTES.stream().filter(route -> !route.contains("/:")).toList());

    /** True when {@code rawPath} matches one of the closed Schema v1 canonical SPA paths. */
    public static boolean isCanonicalSpaPath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return false;
        }
        String clean = rawPath.length() > 1 && rawPath.endsWith("/")
                ? rawPath.substring(0, rawPath.length() - 1)
                : rawPath;
        if (EXACT_CANONICAL_SPA_PATHS.contains(clean)) {
            return true;
        }
        if (clean.startsWith("/m/inventory/devices/")) {
            String rest = clean.substring("/m/inventory/devices/".length());
            return !rest.isEmpty() && !rest.contains("/");
        }
        if (clean.startsWith("/m/change/rule-jobs/")) {
            String rest = clean.substring("/m/change/rule-jobs/".length());
            return !rest.isEmpty() && !rest.contains("/");
        }
        if (clean.startsWith("/m/change/proposals/")) {
            String rest = clean.substring("/m/change/proposals/".length());
            return !rest.isEmpty() && !rest.contains("/");
        }
        return false;
    }

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/assets/**")
                .addResourceLocations("classpath:/static/assets/")
                .setCacheControl(CacheControl.maxAge(365, TimeUnit.DAYS).cachePublic().immutable());

        registry.addResourceHandler(CANONICAL_SPA_HANDLER_PATTERNS.toArray(String[]::new))
                .addResourceLocations("classpath:/static/")
                .setCacheControl(CacheControl.noCache().mustRevalidate())
                .resourceChain(false)
                .addResolver(new SpaIndexResourceResolver());
    }

    private static final class SpaIndexResourceResolver implements ResourceResolver {

        @Override
        public Resource resolveResource(HttpServletRequest request, String requestPath,
                List<? extends Resource> locations, ResourceResolverChain chain) {
            for (Resource location : locations) {
                try {
                    Resource index = location.createRelative("index.html");
                    if (index.exists() && index.isReadable()) {
                        return index;
                    }
                } catch (IOException ignored) {
                    // try next location if any
                }
            }
            return null;
        }

        @Override
        public String resolveUrlPath(String resourcePath, List<? extends Resource> locations,
                ResourceResolverChain chain) {
            return null;
        }
    }
}
