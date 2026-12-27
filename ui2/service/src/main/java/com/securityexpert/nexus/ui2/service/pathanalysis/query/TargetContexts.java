package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.time.Instant;
import java.util.List;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * The inventory contexts of one policy install target, the one rule for Source reach and the policy Excel export: a target
 * that {@link VirtualSystemTie#mayBeVirtualSystem} takes the contexts its gateways hold for the virtual system of exactly its
 * name ({@link VirtualSystemLookup}); else, and when that name is not found, the contexts of the target device's own latest
 * run that are {@link #sameContext}.
 */
public final class TargetContexts {

    /**
     * @param collectedAt   when the run holding this context was collected
     * @param virtualSystem whether the context was found by the virtual system's name
     */
    public record Held(InventoryContext context, Instant collectedAt, boolean virtualSystem) {
    }

    private TargetContexts() {
    }

    /**
     * @param run            the target device's latest run; {@code null}: none
     * @param virtualSystems asked only for a target that may be a virtual system
     * @return empty: no inventory is held for this target
     */
    public static List<Held> of(String vendor, PolicySnapshot.Target target, InventoryRun run,
            Supplier<VirtualSystemLookup> virtualSystems) {
        if (VirtualSystemTie.mayBeVirtualSystem(vendor, run, target)) {
            List<VirtualSystemLookup.Held> held = virtualSystems.get().find(target.name());
            if (!held.isEmpty()) {
                return held.stream().map(member -> new Held(member.context(), member.collectedAt(), true)).toList();
            }
        }
        if (run == null) return List.of();
        return run.contexts().stream()
                .filter(context -> sameContext(vendor, run, context.context(), target.context()))
                .map(context -> new Held(context, run.collectedAt(), false))
                .toList();
    }

    /**
     * An inventory context belongs to a policy target when both name it, when both mean the physical firewall, or -- never
     * for Check Point, whose Virtual Systems are apart -- when the device has only one context.
     */
    public static boolean sameContext(String vendor, InventoryRun run, String inventory, String target) {
        String wanted = target == null ? "" : target;
        if (inventory.equals(wanted)) return true;
        if (InventoryContext.PHYSICAL.equals(inventory) && (wanted.isEmpty() || "FGT".equals(vendor) && "root".equals(wanted))) {
            return true;
        }
        return !"CP".equals(vendor) && run.contexts().size() == 1;
    }
}
