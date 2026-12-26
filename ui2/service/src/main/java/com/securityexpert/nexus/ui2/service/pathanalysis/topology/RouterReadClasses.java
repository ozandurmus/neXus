package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;

/**
 * The classes of the regular Cisco IOS XR / IOS router read as the switch read tables hold them (PO 2026-12-26). Unlike a
 * switch, a router stores its routes as two classes: the default table and every other table.
 */
public final class RouterReadClasses {

    public static final String INTERFACES = "N5";
    public static final String DEFAULT_ROUTES = "N6";
    public static final String GATEWAY_GROUPS = "N7";
    public static final String OTHER_ROUTES = "N8";
    public static final List<String> ALL = List.of(INTERFACES, DEFAULT_ROUTES, GATEWAY_GROUPS, OTHER_ROUTES);
    /** The name the read gives the default routing table. */
    private static final String DEFAULT_TABLE = "default";

    private RouterReadClasses() {
    }

    /**
     * The routes of each routing table, one context per table: the default table from the run that read its class, the
     * other tables from the run that read theirs. A class not read gives no route.
     */
    public static List<InventoryContext> routes(Map<String, ClassRead> classes,
            Function<String, Optional<InventoryRun>> findRun) {
        Map<String, InventoryContext> out = new LinkedHashMap<>();
        for (String row : List.of(DEFAULT_ROUTES, OTHER_ROUTES)) {
            boolean defaultTable = DEFAULT_ROUTES.equals(row);
            List<InventoryContext> read = Optional.ofNullable(classes.get(row)).flatMap(ClassRead::inventoryRunId)
                    .flatMap(findRun).map(InventoryRun::contexts).orElse(List.of());
            read.stream().filter(c -> DEFAULT_TABLE.equals(c.context()) == defaultTable)
                    .forEach(c -> out.put(c.context(), new InventoryContext(c.context(), List.of(), c.routes())));
        }
        return new ArrayList<>(out.values());
    }
}
