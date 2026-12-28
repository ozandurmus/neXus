package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * How a Check Point virtual system is tied to its policy (PO 2026-12-26): by the exact name its gateways report for it
 * ({@link VirtualSystemLookup}: the members of exactly one cluster or standalone gateway, one VSID; no pattern match, no
 * case or space change). The same two tests serve Source reach ({@link #mayBeVirtualSystem}, {@link #carries}) and the
 * path analysis policy binding ({@link #tie}); there is no second rule. Where several policies have a target of the name,
 * the tie takes the one installed ({@link InstalledPolicy}, PO 2026-12-28).
 */
public final class VirtualSystemTie {

    /** A topology context that is a virtual system's VSID; {@code 0} is the gateway itself and is not one. */
    private static final Pattern VSID = Pattern.compile("[1-9][0-9]{0,8}");

    private VirtualSystemTie() {
    }

    /** The stored inventory one query ties names with: the lookup and each device's latest run ({@code null}: none). */
    public record Estate(VirtualSystemLookup virtualSystems, Function<String, InventoryRun> latestRun) {
    }

    /** What the name rule says for one unit. */
    public sealed interface Answer permits Tied, Refused {
    }

    /**
     * The one target of the one policy that carries the virtual system's name; its own device id and context.
     * {@code installed}: several policies carry it and this is the installed one.
     */
    public record Tied(String policyId, String deviceId, String context, Optional<InstalledPolicy.Chosen> installed)
            implements Answer {
    }

    /** {@code reason} is a fixed-vocabulary code of {@link PathReasons}. */
    public record Refused(String reason) implements Answer {
    }

    /**
     * A Check Point target that may stand for a virtual system: it has no inventory run of its own, or it is bound to a
     * virtual system.
     */
    public static boolean mayBeVirtualSystem(String vendor, InventoryRun run, PolicySnapshot.Target target) {
        return "CP".equals(vendor) && target.name() != null && !target.name().isEmpty()
                && (run == null || target.context() != null && !target.context().isEmpty());
    }

    /** Whether this unit is the virtual system a gateway of this id reports with this VSID. */
    public static boolean carries(TopologyGraph.Node node, String deviceId, String vsid) {
        return TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor()) && node.context().equals(vsid)
                && node.members().stream().anyMatch(m -> m.deviceId().equals(deviceId));
    }

    /** Whether the unit is a Check Point virtual system, so only its name can tie it to a policy. */
    static boolean isVirtualSystem(TopologyGraph.Node node) {
        return TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor()) && node.context() != null
                && VSID.matcher(node.context()).matches();
    }

    /** The policy target of a virtual system unit ({@link #isVirtualSystem}), found by the unit's reported name. */
    static Answer tie(TopologyGraph.Node node, List<PolicySnapshot.Metadata> metadata, Estate estate,
            InstalledPolicy.Lists lists) {
        List<String> members = node.members().stream().map(TopologyGraph.Member::deviceId).toList();
        Set<String> names = estate.virtualSystems().namesReportedBy(members, node.context());
        if (names.isEmpty()) {
            return new Refused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_REPORTED);
        }
        if (names.size() > 1) {
            return new Refused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_ONE);
        }
        String name = names.iterator().next();
        var located = estate.virtualSystems().locate(name);
        if (located.isEmpty()
                || located.get().deviceIds().stream().noneMatch(id -> carries(node, id, located.get().vsid()))) {
            return new Refused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_ONE);
        }
        Set<Tied> found = new LinkedHashSet<>();
        Set<PolicySnapshot.Metadata> policies = new LinkedHashSet<>();
        List<PolicySnapshot.Target> targets = new ArrayList<>();
        for (PolicySnapshot.Metadata policy : metadata) {
            for (PolicySnapshot.Target target : policy.targets()) {
                InventoryRun run = target.deviceId() == null ? null : estate.latestRun().apply(target.deviceId());
                if (name.equals(target.name()) && mayBeVirtualSystem(policy.vendor(), run, target)) {
                    found.add(new Tied(policy.id(), target.deviceId(), target.context() == null ? "" : target.context(),
                            Optional.empty()));
                    policies.add(policy);
                    targets.add(target);
                }
            }
        }
        if (found.isEmpty()) {
            return new Refused(PathReasons.VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET);
        }
        Optional<InstalledPolicy.Chosen> installed = InstalledPolicy.among(List.copyOf(policies), targets, lists);
        // Two targets of the installed policy itself stay ambiguous.
        List<Tied> left = found.stream()
                .filter(t -> installed.map(chosen -> chosen.policyId().equals(t.policyId())).orElse(true)).toList();
        if (left.size() != 1) {
            return new Refused(PathReasons.POLICY_BINDING_AMBIGUOUS);
        }
        Tied only = new Tied(left.get(0).policyId(), left.get(0).deviceId(), left.get(0).context(), installed);
        return only.deviceId() == null ? new Refused(PathReasons.POLICY_BINDING_UNPROVEN) : only;
    }
}
