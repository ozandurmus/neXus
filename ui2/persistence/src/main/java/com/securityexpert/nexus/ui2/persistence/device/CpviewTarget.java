package com.securityexpert.nexus.ui2.persistence.device;

import java.util.List;
import java.util.Optional;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/** Same stored context boundary as failover selection, restricted to an enrolled gateway member. */
public final class CpviewTarget {
    public static boolean eligible(DeviceRecord device, Optional<DeviceSummaryRecord> summary, Optional<InventoryRun> run) {
        return device.permitsReadCollection()
            && enrolledGateway(device.enrollmentState(), device.vendorHint(), device.role())
            && summary.filter(CpviewTarget::plainMember).isPresent()
            && run.filter(r -> plainRun(r.virtualSystems(),
                r.contexts().stream().map(InventoryContext::context).toList())).isPresent();
    }

    /**
     * The device half of the same rule, for a list read that already holds the row. The row must come from a list that
     * leaves disabled devices out ({@code listReadCollectionTargets}): a summary row does not say whether it is disabled.
     */
    public static boolean candidate(DeviceSummaryRecord summary) {
        return enrolledGateway(summary.enrollmentState(), summary.vendorHint(), summary.role()) && plainMember(summary);
    }

    /** The run half: the newest run's reported virtual systems and the context names it holds (none without a run). */
    public static boolean plainRun(Optional<String> virtualSystems, List<String> contexts) {
        return !contexts.isEmpty() && virtualSystems.filter(v -> !v.isBlank()).isEmpty()
            && contexts.stream().allMatch(InventoryContext.PHYSICAL::equals);
    }

    private static boolean enrolledGateway(DeviceEnrollmentState state, String vendor, String role) {
        return state == DeviceEnrollmentState.ENROLLED && "check_point".equals(vendor) && "gateway".equals(role);
    }

    private static boolean plainMember(DeviceSummaryRecord s) {
        return s.clusterMemberRef().filter(v -> !v.isBlank()).isPresent()
            && s.observedModel().filter(v -> !v.isBlank()).isPresent()
            && s.virtualSystems().filter(v -> !v.isBlank()).isEmpty();
    }

    private CpviewTarget() {}
}
