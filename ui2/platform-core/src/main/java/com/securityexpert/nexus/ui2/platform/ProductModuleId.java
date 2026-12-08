package com.securityexpert.nexus.ui2.platform;

import java.util.List;
import java.util.Optional;

/**
 * The one closed module enum of Overwatch (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 1.1): four active business modules,
 * the reserved write module, and the platform shell. The same six wire values are the frontend {@code ProductModuleId},
 * the {@code &from=} hand-off parameter, and the audit {@code product_module} tag of module step 4.
 *
 * <p>A module is a navigation and RBAC grouping only (PO M3): no licence, no SKU, no per-customer switch.</p>
 */
public enum ProductModuleId {
    INVENTORY("inventory", true),
    POLICY("policy", true),
    OPERATIONS("operations", true),
    RECOVERY("recovery", true),
    /** Reserved (class 3/4 writes, PO M4): it owns no route until its own contract is frozen, so nobody is entitled to it. */
    CHANGE("change", false),
    /** The platform shell is not a module: its surfaces are authorized per action and per shell capability flag. */
    SHELL("shell", false);

    private final String wire;
    private final boolean activeBusinessModule;

    ProductModuleId(String wire, boolean activeBusinessModule) {
        this.wire = wire;
        this.activeBusinessModule = activeBusinessModule;
    }

    /** The lower-case value carried in {@code entitled_modules}, URLs and audit rows. */
    public String wire() {
        return wire;
    }

    /** True for the four modules a session can be entitled to today (inventory, policy, operations, recovery). */
    public boolean isActiveBusinessModule() {
        return activeBusinessModule;
    }

    /** The active business modules in contract order; the order of {@code entitled_modules}. */
    public static List<ProductModuleId> activeBusinessModules() {
        return List.of(INVENTORY, POLICY, OPERATIONS, RECOVERY);
    }

    public static Optional<ProductModuleId> fromWire(String wire) {
        for (ProductModuleId id : values()) {
            if (id.wire.equals(wire)) return Optional.of(id);
        }
        return Optional.empty();
    }
}
