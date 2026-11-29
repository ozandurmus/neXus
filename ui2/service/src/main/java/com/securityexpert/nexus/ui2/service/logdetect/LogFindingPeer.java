package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay;

/**
 * The peer member's own count beside a finding on a cluster member (design section 9, incident card; section 5 card
 * {@code card.ha.flap}). It answers one question: does the other member of the same cluster show lines of the same marker
 * (or template) on the same device-local day, or is that not known and why.
 *
 * <p>It is never corroboration (AGENTS.md evidence laws: a member's report about its peer is not an independent peer
 * observation; pair existence is not pair health): the answer carries that sentence, and nothing here changes the
 * finding's severity, state or incident group. The peer is resolved from the device registry's own cluster membership
 * only, by opaque device id; a hostname, a display name or an ordinal ({@code -1}/{@code -2}) is never a join key. A
 * peer that is not exactly one other member is {@code UNKNOWN}; a device that is not a cluster member gets no answer at
 * all. A peer with no evaluated coverage for the source and day is {@code UNKNOWN}, never 0.</p>
 */
public final class LogFindingPeer {
    public static final String COUNT = "COUNT";
    public static final String UNKNOWN = "UNKNOWN";
    public static final String PEER_NOT_RESOLVED = "PEER_NOT_RESOLVED";
    /** The peer read itself failed (registry or database): a collection failure, not a registry fact. */
    public static final String PEER_READ_FAILED = "PEER_READ_FAILED";
    public static final String PEER_AMBIGUOUS = "PEER_AMBIGUOUS";
    public static final String PEER_COVERAGE_NOT_EVALUATED = "PEER_COVERAGE_NOT_EVALUATED";
    public static final String PEER_NOT_INDEXED = "PEER_NOT_INDEXED";
    /** The closed set of reason words of an UNKNOWN peer. */
    public static final List<String> REASONS = List.of(PEER_NOT_RESOLVED, PEER_AMBIGUOUS, PEER_COVERAGE_NOT_EVALUATED, PEER_NOT_INDEXED,
            PEER_READ_FAILED);
    public static final String NOTE = "the peer's own log count; it is not corroboration of this finding";

    /** One other member of the device's cluster, by opaque device id; {@code label} is the registry's presentation name. */
    public record Member(String deviceId, String label) {
    }

    /** The other members of the device's registry cluster, and the cluster's own reference (opaque; masked for aiview). */
    public record Cluster(String clusterRef, List<Member> others) {
        public Cluster {
            others = List.copyOf(others);
        }
    }

    /** The small port: the registry's cluster membership and the peer's day. */
    public interface Port {
        /** Empty when the device is not a member of a registry cluster (or unknown to the registry). */
        Optional<Cluster> clusterOf(String deviceId);

        PeerDay markerDay(String peerDeviceId, String sourceKey, String markerId, LocalDate day);

        PeerDay templateDay(String peerDeviceId, String sourceKey, String templateId, String catalogVersion, LocalDate day);
    }

    private final Port port;

    public LogFindingPeer(Port port) {
        this.port = Objects.requireNonNull(port, "port");
    }

    /** The {@code peer} object of the finding detail, or empty for a device that is not a cluster member. */
    public Optional<Map<String, Object>> of(FindingRow f) {
        Optional<Cluster> cluster = port.clusterOf(f.deviceId());
        if (cluster.isEmpty()) return Optional.empty();
        Map<String, Member> byId = new LinkedHashMap<>();
        for (Member m : cluster.get().others()) {
            if (!m.deviceId().equals(f.deviceId())) byId.putIfAbsent(m.deviceId(), m);
        }
        List<Member> others = List.copyOf(byId.values());
        if (others.size() != 1) {
            return Optional.of(shape(f, cluster.get().clusterRef(), null, UNKNOWN, null, others.isEmpty() ? PEER_NOT_RESOLVED : PEER_AMBIGUOUS));
        }
        Member peer = others.get(0);
        boolean layerB = f.layerB() != null;
        PeerDay day;
        if (layerB) {
            day = port.templateDay(peer.deviceId(), f.sourceKey(), f.layerB().templateId(), f.layerB().catalogVersion(), f.windowDay());
        } else if (f.markerId() == null || f.markerId().isBlank()) {
            return Optional.of(shape(f, cluster.get().clusterRef(), peer, UNKNOWN, null, PEER_NOT_INDEXED));
        } else {
            day = port.markerDay(peer.deviceId(), f.sourceKey(), f.markerId(), f.windowDay());
        }
        if (layerB && day.countRows() == 0) {
            // A layer-B finding is compared only where the peer has a count row of the same template under the same catalog.
            return Optional.of(shape(f, cluster.get().clusterRef(), peer, UNKNOWN, null, PEER_NOT_INDEXED));
        }
        if (!day.indexed() && day.coverageStates().isEmpty()) {
            return Optional.of(shape(f, cluster.get().clusterRef(), peer, UNKNOWN, null, PEER_NOT_INDEXED));
        }
        boolean evaluated = !day.coverageStates().isEmpty() && day.coverageStates().stream().allMatch(LogCoverage::evaluated);
        if (!evaluated) {
            return Optional.of(shape(f, cluster.get().clusterRef(), peer, UNKNOWN, null, PEER_COVERAGE_NOT_EVALUATED));
        }
        return Optional.of(shape(f, cluster.get().clusterRef(), peer, COUNT, day.lines(), null));
    }

    private static Map<String, Object> shape(FindingRow f, String clusterRef, Member peer, String state, Long lines, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("device_ref", peer == null ? null : peer.deviceId());
        m.put("label", peer == null ? null : peer.label());
        m.put("cluster_member_ref", clusterRef);
        m.put("source", f.sourceKey());
        m.put("marker_id", f.markerId());
        if (f.layerB() != null) m.put("template_id", f.layerB().templateId());
        m.put("day", f.windowDay().toString());
        m.put("state", state);
        if (COUNT.equals(state)) m.put("lines", lines);
        if (UNKNOWN.equals(state)) m.put("reason", reason);
        m.put("note", NOTE);
        return m;
    }
}
