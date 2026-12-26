package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachInput;
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;

/** Source reach's form of {@link ClusterMemberBounds}: the conditions and the one read of the runs are there. */
final class SourceReachClusterBounds {

    private final ClusterMemberBounds bounds;

    SourceReachClusterBounds(Supplier<List<ClusterMemberRun>> read, Instant now) {
        this.bounds = new ClusterMemberBounds(read, now);
    }

    SourceReachInput.Policy input(PolicySnapshot snapshot) {
        return new SourceReachInput.Policy(snapshot, null, null, of(snapshot));
    }

    /** Per object id of the snapshot the bound its members give; objects without one are absent. */
    Map<String, SourceReachInput.MemberBound> of(PolicySnapshot snapshot) {
        Map<String, SourceReachInput.MemberBound> out = new LinkedHashMap<>();
        bounds.of(snapshot).forEach((id, bound) -> out.put(id, new SourceReachInput.MemberBound(bound.addresses(), bound.readOn())));
        return out;
    }
}
