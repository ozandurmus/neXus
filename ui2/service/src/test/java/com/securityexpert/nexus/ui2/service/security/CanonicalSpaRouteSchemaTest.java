package com.securityexpert.nexus.ui2.service.security;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Module structure step 7 ({@code OVERWATCH_MODULE_STRUCTURE_CONTRACT.md} §6.3 &amp; §9 row 7):
 * verifies that {@link StaticResourceConfig#CANONICAL_SPA_ROUTES} mirrors {@code ROUTE_SCHEMA_V1} in
 * {@code ui2/frontend/src/contracts/links.ts} 1:1, and that Spring MVC + {@link NexusSecurityFilterChainConfiguration}
 * serves {@code index.html} with {@code Cache-Control: no-cache, must-revalidate} on every canonical SPA path while
 * leaving unknown routes 404 and {@code /api/*} fail-closed.
 */
class CanonicalSpaRouteSchemaTest {

    private static final String FIXTURE_INDEX_HTML =
            "<!doctype html><html><head><title>Overwatch</title></head><body><div id=\"root\"></div></body></html>\n";

    @Configuration
    @EnableWebMvc
    @Import({StaticResourceConfig.class, IndexHtmlNoCacheFilter.class, NexusSecurityFilterChainConfiguration.class})
    static class TestWebConfig implements WebMvcConfigurer {

        @Override
        public void addResourceHandlers(ResourceHandlerRegistry registry) {
            // Mirror Spring Boot WebMvcAutoConfiguration's default static fallback (`/** -> classpath:/static/`)
            registry.addResourceHandler("/**").addResourceLocations("classpath:/static/");
        }

        @Bean
        NexusRouteActionAuthorizationManager nexusRouteActionAuthorizationManager(
                ObjectProvider<HandlerMapping> mappings) {
            RouteActionGate gate = new RouteActionGate(
                    null,
                    SecurityWebMvcConfig.ACTION_ID_BY_ROUTE,
                    SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES,
                    null,
                    null);
            return new NexusRouteActionAuthorizationManager(gate, new DispatcherHandlerKindResolver(mappings));
        }
    }

    @Test
    void canonicalSpaRoutesMatchFrontendRouteSchemaV1Exactly() throws Exception {
        Path linksTs = locateFrontendLinksTs();
        String source = Files.readString(linksTs);
        int schemaStart = source.indexOf("export const ROUTE_SCHEMA_V1");
        assertTrue(schemaStart >= 0, "ROUTE_SCHEMA_V1 declaration must exist in contracts/links.ts");
        int schemaEnd = source.indexOf("];", schemaStart);
        assertTrue(schemaEnd > schemaStart, "ROUTE_SCHEMA_V1 array terminator must exist");
        String schemaBlock = source.substring(schemaStart, schemaEnd);

        Pattern canonicalBlockPattern = Pattern.compile("canonicalPaths:\\s*\\[([^\\]]*)]", Pattern.DOTALL);
        Pattern stringLiteralPattern = Pattern.compile("\"([^\"]+)\"");
        List<String> frontendRoutes = new ArrayList<>();
        Matcher blockMatcher = canonicalBlockPattern.matcher(schemaBlock);
        while (blockMatcher.find()) {
            Matcher itemMatcher = stringLiteralPattern.matcher(blockMatcher.group(1));
            while (itemMatcher.find()) {
                frontendRoutes.add(itemMatcher.group(1));
            }
        }

        assertFalse(frontendRoutes.isEmpty(), "Parsed canonicalPaths from ROUTE_SCHEMA_V1 must not be empty");
        assertEquals(
                Set.copyOf(frontendRoutes),
                Set.copyOf(StaticResourceConfig.CANONICAL_SPA_ROUTES),
                "StaticResourceConfig.CANONICAL_SPA_ROUTES must match frontend ROUTE_SCHEMA_V1 canonicalPaths 1:1");
        assertEquals(frontendRoutes.size(), StaticResourceConfig.CANONICAL_SPA_ROUTES.size());
    }

    @Test
    void servesIndexHtmlWithNoCacheForEveryCanonicalRouteAnd404ForUnknownPaths(@TempDir Path tempDir) throws Exception {
        Path bundleDir = Files.createDirectories(tempDir.resolve("bundle"));
        Path staticDir = Files.createDirectories(bundleDir.resolve("static/assets"));
        Files.writeString(bundleDir.resolve("static/index.html"), FIXTURE_INDEX_HTML);
        Files.writeString(staticDir.resolve("app-abc123.js"), "console.log('asset');\n");

        try (URLClassLoader loader = new URLClassLoader(
                new URL[] {bundleDir.toUri().toURL()},
                CanonicalSpaRouteSchemaTest.class.getClassLoader());
                AnnotationConfigWebApplicationContext webContext = new AnnotationConfigWebApplicationContext()) {
            webContext.setClassLoader(loader);
            webContext.register(TestWebConfig.class);
            webContext.setServletContext(new org.springframework.mock.web.MockServletContext());
            webContext.refresh();

            IndexHtmlNoCacheFilter noCacheFilter = webContext.getBean(IndexHtmlNoCacheFilter.class);
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(webContext)
                    .addFilters(noCacheFilter)
                    .apply(springSecurity())
                    .build();

            for (String template : StaticResourceConfig.CANONICAL_SPA_ROUTES) {
                String concrete = template
                        .replace(":device_id", "dev-opaque-01")
                        .replace(":proposal_id", "prop-opaque-01")
                        .replace(":job_id", "job-opaque-01");
                assertTrue(StaticResourceConfig.isCanonicalSpaPath(concrete), concrete);
                mvc.perform(get(concrete).servletPath(concrete).queryParam("from", "inventory"))
                        .andExpect(status().isOk())
                        .andExpect(header().string("Cache-Control", "no-cache, must-revalidate"))
                        .andExpect(content().string(containsString("<div id=\"root\"></div>")));
            }

            // Hashed assets keep their 1-year immutable Cache-Control when present
            if (loader.getResource("static/index.html") != null && CanonicalSpaRouteSchemaTest.class.getClassLoader().getResource("static/index.html") == null) {
                mvc.perform(get("/assets/app-abc123.js").servletPath("/assets/app-abc123.js"))
                        .andExpect(status().isOk())
                        .andExpect(header().string("Cache-Control", "max-age=31536000, public, immutable"));
            }

            // Unknown paths and multi-segment suffixes are NOT matched as canonical SPA routes (404 / 403 fail-closed)
            for (String unknown : List.of(
                    "/no-such-route",
                    "/admin/unknown-page",
                    "/m/unknown/devices",
                    "/m/inventory/unknown-entry",
                    "/m/inventory/devices/dev-1/extra")) {
                assertFalse(StaticResourceConfig.isCanonicalSpaPath(unknown), unknown);
                mvc.perform(get(unknown).servletPath(unknown)).andExpect(status().isNotFound());
            }

            mvc.perform(get("/api/v2/unmapped-endpoint").servletPath("/api/v2/unmapped-endpoint"))
                    .andExpect(status().isForbidden());
        }
    }

    private static Path locateFrontendLinksTs() {
        Path cwd = Path.of("").toAbsolutePath();
        for (Path candidate : List.of(
                cwd.resolve("frontend/src/contracts/links.ts"),
                cwd.resolve("../frontend/src/contracts/links.ts"),
                cwd.resolve("ui2/frontend/src/contracts/links.ts"))) {
            if (Files.isRegularFile(candidate)) {
                return candidate.normalize();
            }
        }
        Path found = cwd;
        while (found != null) {
            Path p = found.resolve("ui2/frontend/src/contracts/links.ts");
            if (Files.isRegularFile(p)) {
                return p;
            }
            found = found.getParent();
        }
        assertNotNull(null, "Could not locate ui2/frontend/src/contracts/links.ts from " + cwd);
        return cwd;
    }
}
