package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;

/**
 * The peer member's own count: resolved from the registry's cluster membership by opaque id only, a count only where the
 * peer's coverage for the source and day was evaluated, UNKNOWN with a closed reason otherwise, never corroboration.
 */
class LogFindingPeerTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);

    private final List<String> asked = new ArrayList<>();
    private Optional<LogFindingPeer.Cluster> cluster = Optional.empty();
    private PeerDay day = PeerDay.NOTHING;

    private final LogFindingPeer peer = new LogFindingPeer(new LogFindingPeer.Port() {
        @Override
        public Optional<LogFindingPeer.Cluster> clusterOf(String deviceId) {
            return cluster;
        }

        @Override
        public PeerDay markerDay(String peerDeviceId, String sourceKey, String markerId, LocalDate d) {
            asked.add("marker:" + peerDeviceId + ":" + sourceKey + ":" + markerId + ":" + d);
            return day;
        }

        @Override
        public PeerDay templateDay(String peerDeviceId, String sourceKey, String templateId, String catalogVersion, LocalDate d) {
            asked.add("template:" + peerDeviceId + ":" + sourceKey + ":" + templateId + ":" + catalogVersion + ":" + d);
            return day;
        }
    });

    private static FindingRow finding(String device, String marker, LayerB layerB) {
        return new FindingRow("a".repeat(32), device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "slot-synthetic", DAY,
                DAY.atTime(1, 0), DAY.atTime(2, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false,
                false, List.of(), "0123456789abcdef", "EVALUATED", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1",
                "p1-config-1", "OPEN", null, null, NOW, NOW, layerB);
    }

    private static LogFindingPeer.Cluster cluster(String... others) {
        List<LogFindingPeer.Member> members = new ArrayList<>();
        for (String id : others) members.add(new LogFindingPeer.Member(id, "FW-TANGO-04-name-of-" + id));
        return new LogFindingPeer.Cluster("CLS-ROMEO-01", members);
    }

    private static PeerDay evaluated(long lines, int rows) {
        return new PeerDay(lines, rows, true, List.of("EVALUATED"));
    }

    @Test
    void aPeerWithAnEvaluatedDayAnswersItsOwnCountAndSaysItIsNotCorroboration() {
        cluster = Optional.of(cluster("dev-peer"));
        day = evaluated(12, 3);
        Map<String, Object> p = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("COUNT", p.get("state"));
        assertEquals(12L, p.get("lines"));
        assertEquals("dev-peer", p.get("device_ref"));
        assertEquals("FW-TANGO-04-name-of-dev-peer", p.get("label"));
        assertEquals("cp_messages", p.get("source"));
        assertEquals("hw.edac.ce", p.get("marker_id"));
        assertEquals("2026-11-24", p.get("day"));
        assertFalse(p.containsKey("reason"));
        assertTrue(p.get("note").toString().contains("not corroboration"));
        assertEquals(List.of("marker:dev-peer:cp_messages:hw.edac.ce:2026-11-24"), asked, "the peer's own device id and day, never the key token");
    }

    @Test
    void zeroLinesIsARealCountOnlyWhenTheCoverageWasEvaluated() {
        cluster = Optional.of(cluster("dev-peer"));
        day = evaluated(0, 0);
        Map<String, Object> zero = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("COUNT", zero.get("state"));
        assertEquals(0L, zero.get("lines"));

        day = new PeerDay(0, 0, true, List.of("GAP"));
        Map<String, Object> gap = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("UNKNOWN", gap.get("state"));
        assertEquals("PEER_COVERAGE_NOT_EVALUATED", gap.get("reason"));
        assertFalse(gap.containsKey("lines"), "an unevaluated peer is never 0");

        day = new PeerDay(7, 2, true, List.of("EVALUATED", "UNSUPPORTED"));
        Map<String, Object> partial = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("UNKNOWN", partial.get("state"), "one window of the day not evaluated: the day is not whole");
        day = new PeerDay(7, 2, true, List.of());
        assertEquals("PEER_COVERAGE_NOT_EVALUATED", peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow().get("reason"),
                "lines without any coverage row prove nothing");
    }

    @Test
    void aPeerThatNothingWasIndexedForIsNotIndexed() {
        cluster = Optional.of(cluster("dev-peer"));
        day = PeerDay.NOTHING;
        Map<String, Object> p = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("UNKNOWN", p.get("state"));
        assertEquals("PEER_NOT_INDEXED", p.get("reason"));
        assertEquals("dev-peer", p.get("device_ref"));
    }

    @Test
    void noOtherMemberAndTwoOtherMembersAreUnknownAndNeverGuessed() {
        cluster = Optional.of(cluster());
        Map<String, Object> none = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("UNKNOWN", none.get("state"));
        assertEquals("PEER_NOT_RESOLVED", none.get("reason"));
        assertNull(none.get("device_ref"));

        cluster = Optional.of(cluster("dev-peer-1", "dev-peer-2"));
        Map<String, Object> two = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("UNKNOWN", two.get("state"));
        assertEquals("PEER_AMBIGUOUS", two.get("reason"));
        assertNull(two.get("device_ref"));
        assertTrue(asked.isEmpty(), "no peer, no read");
    }

    @Test
    void aDeviceThatIsNoClusterMemberGetsNoPeerAtAll() {
        cluster = Optional.empty();
        assertTrue(peer.of(finding("dev-self", "hw.edac.ce", null)).isEmpty());
    }

    @Test
    void theDeviceItselfInTheMemberListIsNotItsOwnPeer() {
        cluster = Optional.of(cluster("dev-self", "dev-peer"));
        day = evaluated(5, 1);
        Map<String, Object> p = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("dev-peer", p.get("device_ref"));
    }

    @Test
    void aNameThatLooksLikeTheDevicesNameWithADigitAppendedIsNotAJoinKey() {
        // The registry names the only other member of the cluster; a device whose name is "<self>-2" in another cluster
        // is never looked at, because the peer is the registry's cluster member by id, not by name.
        cluster = Optional.of(new LogFindingPeer.Cluster("CLS-ROMEO-01", List.of(new LogFindingPeer.Member("dev-peer", "completely-different"))));
        day = evaluated(3, 1);
        Map<String, Object> p = peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow();
        assertEquals("dev-peer", p.get("device_ref"));
        assertEquals(List.of("marker:dev-peer:cp_messages:hw.edac.ce:2026-11-24"), asked);

        // Two members named like "<self>-2" and "<self>-3" do not make the first one the peer.
        cluster = Optional.of(new LogFindingPeer.Cluster("CLS-ROMEO-01", List.of(new LogFindingPeer.Member("dev-x", "dev-self-2"),
                new LogFindingPeer.Member("dev-y", "dev-self-3"))));
        assertEquals("PEER_AMBIGUOUS", peer.of(finding("dev-self", "hw.edac.ce", null)).orElseThrow().get("reason"));
    }

    @Test
    void aLayerBFindingUsesItsTemplateUnderTheSameCatalogAndNeedsACountRow() {
        cluster = Optional.of(cluster("dev-peer"));
        LayerB b = new LayerB("t0123456789abcdef", "ha state changed to <*>", "catalog-1", "norm-1", List.of("RARE"), 0.9, 0.9, 80.0, 4.0, 1.0, 1.0,
                DAY, DAY);
        day = evaluated(0, 0);
        Map<String, Object> missing = peer.of(finding("dev-self", null, b)).orElseThrow();
        assertEquals("UNKNOWN", missing.get("state"));
        assertEquals("PEER_NOT_INDEXED", missing.get("reason"), "no count row of the template under that catalog: not 0");
        assertEquals("t0123456789abcdef", missing.get("template_id"));

        day = evaluated(9, 2);
        Map<String, Object> counted = peer.of(finding("dev-self", null, b)).orElseThrow();
        assertEquals("COUNT", counted.get("state"));
        assertEquals(9L, counted.get("lines"));
        assertTrue(asked.get(asked.size() - 1).startsWith("template:dev-peer:cp_messages:t0123456789abcdef:catalog-1:"));
    }

    @Test
    void aLayerAFindingWithoutAMarkerHasNothingToCompare() {
        cluster = Optional.of(cluster("dev-peer"));
        Map<String, Object> p = peer.of(finding("dev-self", null, null)).orElseThrow();
        assertEquals("UNKNOWN", p.get("state"));
        assertEquals("PEER_NOT_INDEXED", p.get("reason"));
        assertTrue(asked.isEmpty());
    }
}
