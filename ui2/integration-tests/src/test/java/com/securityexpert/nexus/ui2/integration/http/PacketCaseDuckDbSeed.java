package com.securityexpert.nexus.ui2.integration.http;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.packetanalysis.engine.CaseRunner;
import com.securityexpert.nexus.ui2.packetanalysis.engine.Db;
import com.securityexpert.nexus.ui2.packetanalysis.engine.Engine;
import com.securityexpert.nexus.ui2.packetanalysis.engine.report.PyJsonWriter;
import com.securityexpert.nexus.ui2.packetanalysis.store.ProjectStore;
import com.securityexpert.nexus.ui2.packetanalysis.topology.Point;
import com.securityexpert.nexus.ui2.packetanalysis.topology.Py;
import com.securityexpert.nexus.ui2.packetanalysis.topology.Topology;

/**
 * Builds the analysis database ({@code project.duckdb}) of one Packet Analysis case with the real engine
 * ({@code CaseRunner.runEngineOnTopology}) from synthetic packet rows, without a tshark installation, and adds the
 * application sections (an F5-style reset, one finding) in the engine's own shapes. Shared by
 * {@code AiviewPacketCaseViewsSweepTest} (a case the test seeds itself) and {@code AiviewNonGetRoutesSweepTest} (the case
 * aiview creates over HTTP, so the compare success path has a completed analysis behind it). The caller decides which
 * text each planted value carries; this class only places them in the rows the engine reads.
 */
final class PacketCaseDuckDbSeed {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    private PacketCaseDuckDbSeed() {
    }

    /**
     * The planted text of one case. {@code embeddingText} is engine-style text that embeds estate values, as engine
     * reasons and vendor trailer text can; {@code fileName} names the first capture point.
     */
    record Values(String clientV4, String serverV4, String resolverV4, String clientV6, String serverV6, String dnsName,
            String fileName, String embeddingText) {
    }

    private static String tag() {
        byte[] b = new byte[3];
        RANDOM.nextBytes(b);
        return "x" + HexFormat.of().formatHex(b);
    }

    /**
     * The text the planted values live in, read from a finished case database: its stored settings (the saved report),
     * its packets (vendor and path fields, flow tuples) and its capture names. A sweep reads this to prove the seed holds
     * the values it then looks for in a response.
     */
    static String sourceText(Path dbPath) throws Exception {
        StringBuilder source = new StringBuilder();
        try (Connection conn = Engine.openReadOnly(dbPath); var st = conn.createStatement()) {
            for (String sql : List.of("SELECT coalesce(string_agg(value, ' '), '') FROM settings",
                    "SELECT coalesce(string_agg(coalesce(vendor, '') || ' ' || coalesce(path_fields, '') || ' ' || tuple_key, ' '), '') FROM packets",
                    "SELECT coalesce(string_agg(name, ' '), '') FROM captures")) {
                try (var rs = st.executeQuery(sql)) {
                    while (rs.next()) source.append(rs.getString(1)).append('\n');
                }
            }
        }
        return source.toString();
    }

    /** The two-point topology the seed analyses (and a topology save may send again). */
    private static Topology topology(Values p) {
        var top = new Topology();
        top.points.add(Point.of("p1", p.fileName(), p.fileName(), "cap1", Py.i(0), Py.i(0)));
        top.points.add(Point.of("p2", "synthetic-server-edge.pcap", "synthetic-server-edge.pcap", "cap2", Py.i(240), Py.i(0)));
        top.forward = List.of("p1", "p2");
        top.reverse = List.of("p2", "p1");
        top.clientCidrs = List.of(p.clientV4() + "/32", p.clientV6() + "/128");
        return top;
    }

    /**
     * The topology of the seed as the JSON object a topology save takes (the same points, so the engine re-runs on the
     * stored packets): the dump written the way the service writes a state answer, which is what the console sends back.
     */
    static Map<String, Object> topologyBody(Values p) throws Exception {
        return JSON.readValue(PyJsonWriter.dumps(topology(p).dump(), false), new TypeReference<LinkedHashMap<String, Object>>() { });
    }

    private static final String INSERT_PACKET = "INSERT INTO packets (capture_id, frame, ts, iface, src, dst, sport, dport, "
            + "proto, ipid, seq, ack, flags, length, wirelen, caplen, prefix, payload_hash, signature, tuple_key, "
            + "reverse_tuple, stream, ttl, dscp, mss, \"window\", retrans, fast_retrans, spurious, out_of_order, acked_unseen, "
            + "zero_window, rtt, unsupported, frame_hash, icmp_id, icmp_seq, icmp_type, dns_id, dns_response, vendor, "
            + "path_fields) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 1460, 65535, "
            + "false, false, false, false, false, false, NULL, '', ?, NULL, NULL, NULL, ?, ?, ?, ?)";

    private static String tuple(String proto, String a, int pa, String b, int pb) throws Exception {
        return JSON.writeValueAsString(List.of(proto, a, pa, b, pb));
    }

    /**
     * Two capture points seeing the same traffic: an IPv4 TCP flow (handshake, a request, a response), an IPv6 TCP flow
     * and a DNS exchange whose question name is planted. The vendor trailer of the request frames carries text that embeds
     * the estate values; the stored report gets a finding and an F5-style reset in the engine's own shapes (the
     * application sections need tshark, which this build does not require). The database is written to
     * {@code caseDir/project.duckdb}; the answer is the IPv4 flow tuple the reset names.
     */
    static String seed(Path caseDir, Values p) throws Exception {
        var projectStore = ProjectStore.open(caseDir, ProjectStore.Settings.defaults(null));
        String invJson = "{\"packet_count\":12,\"records_read\":12,\"prefilter_excluded\":0,\"prefilter_skipped\":false}";
        String vendor = JSON.writeValueAsString(Map.of("adapter", "f5", "f5ethtrailer.vip", "/Common/vip-" + tag(),
                "f5ethtrailer.rstcausetxt", p.embeddingText(), "f5ethtrailer.peeraddr", p.serverV4(), "f5ethtrailer.flowid",
                "0x1a", "http.request.method", "GET", "http.request.uri", "/pay/" + tag(), "http.request.version", "HTTP/1.1"));
        String fwd4 = tuple("TCP", p.clientV4(), 40000, p.serverV4(), 80);
        String rev4 = tuple("TCP", p.serverV4(), 80, p.clientV4(), 40000);
        String fwd6 = tuple("TCP", p.clientV6(), 41000, p.serverV6(), 80);
        String rev6 = tuple("TCP", p.serverV6(), 80, p.clientV6(), 41000);
        String dnsFwd = tuple("UDP", p.clientV4(), 53000, p.resolverV4(), 53);
        String dnsRev = tuple("UDP", p.resolverV4(), 53, p.clientV4(), 53000);
        String flowTuple = fwd4;
        String plain = "{\"transport_index\":1,\"dns_index\":1}";
        String dnsQuery = "{\"transport_index\":1,\"dns_index\":1,\"dns_name\":\"" + p.dnsName()
                + "\",\"dns_type\":1,\"dns_class\":1,\"dns_questions\":1,\"dns_rcode\":0}";
        // frame, ts at point 1, ts at point 2, src, dst, sport, dport, proto, ipid, seq, ack, flags, length, prefix,
        // payload hash, signature, tuple, reverse tuple, dns id, dns response, vendor, path fields
        Object[][] rows = {
            {1L, 1700000000.100, 1700000000.105, p.clientV4(), p.serverV4(), 40000L, 80L, "TCP", 101L, 1000L, 0L, 2L, 0L, "", "", "sig1", fwd4, rev4, null, false, null, plain},
            {2L, 1700000000.120, 1700000000.115, p.serverV4(), p.clientV4(), 80L, 40000L, "TCP", 201L, 2000L, 1001L, 18L, 0L, "", "", "sig2", rev4, fwd4, null, false, null, plain},
            {3L, 1700000000.130, 1700000000.135, p.clientV4(), p.serverV4(), 40000L, 80L, "TCP", 102L, 1001L, 2001L, 16L, 0L, "", "", "sig3", fwd4, rev4, null, false, null, plain},
            {4L, 1700000001.100, 1700000001.105, p.clientV4(), p.serverV4(), 40000L, 80L, "TCP", 103L, 1001L, 2001L, 24L, 18L, "474554202f", "p1", "sig4", fwd4, rev4, null, false, vendor, plain},
            {5L, 1700000001.150, 1700000001.145, p.serverV4(), p.clientV4(), 80L, 40000L, "TCP", 202L, 2001L, 1019L, 16L, 0L, "", "", "sig5", rev4, fwd4, null, false, null, plain},
            {6L, 1700000001.200, 1700000001.195, p.serverV4(), p.clientV4(), 80L, 40000L, "TCP", 203L, 2001L, 1019L, 24L, 15L, "485454502f", "p2", "sig6", rev4, fwd4, null, false, vendor, plain},
            {7L, 1700000001.300, 1700000001.305, p.clientV4(), p.resolverV4(), 53000L, 53L, "UDP", 104L, 0L, 0L, 0L, 30L, "", "d1", "sig7", dnsFwd, dnsRev, 4660L, false, null, dnsQuery},
            {8L, 1700000001.320, 1700000001.315, p.resolverV4(), p.clientV4(), 53L, 53000L, "UDP", 204L, 0L, 0L, 0L, 46L, "", "d2", "sig8", dnsRev, dnsFwd, 4660L, true, null, dnsQuery},
            {9L, 1700000001.400, 1700000001.405, p.clientV4(), p.serverV4(), 40000L, 80L, "TCP", 105L, 1019L, 2016L, 17L, 0L, "", "", "sig9", fwd4, rev4, null, false, null, plain},
            {10L, 1700000002.100, 1700000002.105, p.clientV6(), p.serverV6(), 41000L, 80L, "TCP", 0L, 5000L, 0L, 2L, 0L, "", "", "sig10", fwd6, rev6, null, false, null, plain},
            {11L, 1700000002.120, 1700000002.115, p.serverV6(), p.clientV6(), 80L, 41000L, "TCP", 0L, 6000L, 5001L, 18L, 0L, "", "", "sig11", rev6, fwd6, null, false, null, plain},
            {12L, 1700000002.130, 1700000002.135, p.clientV6(), p.serverV6(), 41000L, 80L, "TCP", 0L, 5001L, 6001L, 16L, 0L, "", "", "sig12", fwd6, rev6, null, false, null, plain}
        };
        try (var db = projectStore.connect()) {
            for (String cap : List.of("cap1", "cap2")) {
                db.execute("INSERT INTO captures (id, path, name, state, checkpoint, inventory, error) VALUES (?, ?, ?, 'ready', 12, ?, NULL)",
                        cap, "/synthetic/" + cap + ".pcap", cap.equals("cap1") ? p.fileName() : "synthetic-server-edge.pcap", invJson);
            }
            for (Object[] r : rows) {
                long len = (Long) r[12];
                for (String cap : List.of("cap1", "cap2")) {
                    boolean first = cap.equals("cap1");
                    if (!first && ((Long) r[0]) == 4L) continue; // the request frame never reaches the second point: a loss event
                    db.execute(INSERT_PACKET, cap, r[0], first ? r[1] : r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10],
                            r[11], len, 54L + len, 54L + len, r[13], r[14], r[15], r[16], r[17], first ? 64L : 63L, "h" + r[0],
                            r[18], r[19], r[20], r[21]);
                }
            }
        }
        CaseRunner.runEngineOnTopology(projectStore.path(), topology(p).dump());

        Path dbPath = projectStore.path().resolve("project.duckdb");
        try (var conn = Engine.open(dbPath); var db = new Db(conn)) {
            Object[] stored = db.one("SELECT value FROM settings WHERE key='report'");
            Map<String, Object> report = JSON.readValue((String) stored[0], new TypeReference<LinkedHashMap<String, Object>>() { });
            injectApplicationSections(report, p, flowTuple);
            db.exec("INSERT OR REPLACE INTO settings VALUES ('report', ?)", JSON.writeValueAsString(report));
        }
        if (!Files.isRegularFile(dbPath)) throw new IllegalStateException("the engine wrote no case DuckDB");
        return flowTuple;
    }

    @SuppressWarnings("unchecked")
    private static void injectApplicationSections(Map<String, Object> report, Values p, String flowTuple) {
        Map<String, Object> ref = new LinkedHashMap<>();
        ref.put("point", "p1");
        ref.put("file", p.fileName());
        ref.put("capture_id", "cap1");
        ref.put("frame", 4);
        ref.put("display_filter", "frame.number == 4");
        ref.put("observed_time", 1700000001.1);
        ref.put("corrected_time", 1700000001.1);
        ref.put("content_filter", "(ip.src == " + p.clientV4() + " && ip.dst == " + p.serverV4() + " && tcp) && tcp.len == 18");
        ref.put("flow_filter", "((ip.src == " + p.clientV4() + " && ip.dst == " + p.serverV4() + "))");
        ref.put("filter_note", "Content filters survive frame renumbering.");
        ref.put("tunnel", null);
        ref.put("fragment", null);
        Map<String, Object> vendorRef = new LinkedHashMap<>(ref);
        vendorRef.put("vendor", Map.of("adapter", "f5", "f5ethtrailer.rstcausetxt", p.embeddingText(),
                "f5ethtrailer.peeraddr", p.serverV4()));
        Map<String, Object> reset = new LinkedHashMap<>();
        reset.put("device", "synthetic-proxy");
        reset.put("flow", flowTuple);
        reset.put("time", 1700000001.2);
        reset.put("reason", p.embeddingText());
        reset.put("evidence", List.of(vendorRef));
        report.put("f5", new LinkedHashMap<>(Map.of("pairs", List.of(), "requests", List.of(), "resets", List.of(reset),
                "connection_count", 1, "note", "Overview shows up to 100 connection pairs")));
        Map<String, Object> finding = new LinkedHashMap<>();
        finding.put("id", "forward:p1:p2:reset:" + tag());
        finding.put("type", "tcp_reset");
        finding.put("hop", "forward:p1:p2");
        finding.put("device", "synthetic-proxy");
        finding.put("direction", "forward");
        finding.put("severity", "high");
        finding.put("summary", "Reset between p1 and p2: " + p.embeddingText());
        finding.put("evidence", List.of(vendorRef));
        List<Object> findings = new ArrayList<>((List<Object>) report.getOrDefault("findings", List.of()));
        findings.add(finding);
        report.put("findings", findings);
    }


}
