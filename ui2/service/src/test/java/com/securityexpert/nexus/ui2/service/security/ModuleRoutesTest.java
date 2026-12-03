package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Module step 3 (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route-to-action map is one map per
 * module in {@code service.security.routes}, merged at startup. These checks hold the split to ui2/MODULE_MAP.yaml and
 * keep the merge honest; {@link RouteAuthorizationDecisionTableTest} proves the decisions themselves did not change.
 */
class ModuleRoutesTest {

    private final ModuleMapFile moduleMap = ModuleMapFile.load();

    @Test
    void theGateUsesTheMergedMap() {
        assertSame(ModuleRoutes.ACTION_ID_BY_ROUTE, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
    }

    @Test
    void noRouteIsDeclaredByTwoModules() {
        int declared = ModuleRoutes.BY_MODULE.values().stream().mapToInt(Map::size).sum();
        assertEquals(declared, ModuleRoutes.ACTION_ID_BY_ROUTE.size(), "a route key appears in more than one module map");
        for (var module : ModuleRoutes.BY_MODULE.entrySet()) {
            for (var route : module.getValue().entrySet()) {
                assertEquals(route.getValue(), ModuleRoutes.ACTION_ID_BY_ROUTE.get(route.getKey()), route.getKey());
                assertEquals(module.getKey(), ModuleRoutes.moduleOf(route.getKey()), route.getKey());
            }
        }
    }

    @Test
    void theMergeRefusesADuplicateRoute() throws Exception {
        var byModule = new LinkedHashMap<String, Map<String, String>>();
        byModule.put("alpha", Map.of("GET /api/v2/synthetic", "action_a"));
        byModule.put("beta", Map.of("GET /api/v2/synthetic", "action_a"));
        var merge = ModuleRoutes.class.getDeclaredMethod("merge", Map.class);
        merge.setAccessible(true);
        var thrown = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> merge.invoke(null, byModule));
        assertTrue(thrown.getCause() instanceof IllegalStateException);
        assertEquals("route GET /api/v2/synthetic is declared by module alpha and by module beta", thrown.getCause().getMessage());
    }

    @Test
    void theModulesAreTheOnesTheModuleMapNames() throws Exception {
        assertEquals(List.copyOf(moduleMap.modules().keySet()), List.copyOf(ModuleRoutes.BY_MODULE.keySet()),
                "ModuleRoutes lists the modules of ui2/MODULE_MAP.yaml in file order");
        for (var module : moduleMap.modules().values()) {
            Class<?> routes = Class.forName(module.routeClass());
            Field name = routes.getField("MODULE");
            Field map = routes.getField("ACTION_ID_BY_ROUTE");
            assertTrue(Modifier.isStatic(name.getModifiers()) && Modifier.isStatic(map.getModifiers()), module.routeClass());
            assertEquals(module.name(), name.get(null), module.routeClass());
            assertSame(map.get(null), ModuleRoutes.BY_MODULE.get(module.name()), module.routeClass());
            assertEquals("ui2/service/src/test/resources/authorization/"
                    + RouteAuthorizationDecisionTableTest.moduleGoldenName(module.name()), module.routeGolden());
            assertTrue(Files.isRegularFile(Path.of("..", module.routeGolden().substring("ui2/".length()))), module.routeGolden());
            assertEquals("ui2/frontend/src/modules/" + module.name() + "/api.ts", module.frontendApi());
        }
    }

    @Test
    void everyRouteSitsInTheModuleThatOwnsItsPath() {
        var misplaced = new ArrayList<String>();
        for (var module : ModuleRoutes.BY_MODULE.entrySet()) {
            for (String route : module.getValue().keySet()) {
                String owner = moduleMap.ownerOfRoute(route);
                if (!owner.equals(module.getKey())) misplaced.add(route + " is in " + module.getKey() + ", MODULE_MAP.yaml gives " + owner);
            }
        }
        assertEquals(List.of(), misplaced);
    }

    @Test
    void noPrefixIsClaimedTwice() {
        var claimed = new HashMap<String, String>();
        for (var module : moduleMap.modules().values()) {
            for (String prefix : module.routePrefixes()) {
                String earlier = claimed.putIfAbsent(prefix, module.name());
                assertEquals(null, earlier, prefix + " is claimed by " + earlier + " and " + module.name());
            }
        }
        assertEquals("platform-shared", moduleMap.ownerOf("/"), "platform-shared takes every route no other module claims");
    }

    @Test
    void ownershipUsesTheLongestPrefix() {
        assertEquals("backup", moduleMap.ownerOf("/devices/synthetic-ref/backups"));
        assertEquals("configuration", moduleMap.ownerOf("/devices/synthetic-ref/configuration/text"));
        assertEquals("devices", moduleMap.ownerOf("/devices/synthetic-ref/inventory"));
        assertEquals("operations", moduleMap.ownerOf("/api/v2/devices/synthetic-ref/support-bundles"));
        assertEquals("policy", moduleMap.ownerOf("/api/v2/operations/policy-install/status"));
        assertEquals("platform-shared", moduleMap.ownerOf("/api/v2/not-a-controller-route"));
    }
}
