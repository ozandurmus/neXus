package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate.Estate;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate.ValueClass;
import com.securityexpert.nexus.ui2.integration.support.KeepAliveHttp;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.PacketAnalysisPaths;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;

/**
 * The non-GET half of the raw-versus-masked sweep of backlog {@code aiview_masking_leak_audit} (AGENTS.md "Mandatory
 * AIView inspection &amp; post-parsing masking law"). {@code AiviewRawVersusMaskedSweepTest} GETs every aiview-reachable
 * GET route; this test sends a request to every POST, PUT and DELETE route the shared enumeration
 * ({@link AiviewReachableRoutes#reachable()}) says aiview may call and counts the seeded raw values that survive in the
 * <em>response</em> body (a lookup, a preview or a create answer can echo what it was given or what it found).
 *
 * <p>Every such route has one row in {@link #TABLE}, reviewed by hand: {@code FIRE} with a synthetic request built from
 * the seeded raw values (so the response has something to leak), or {@code SKIP} with the reason. The sweep is
 * fail-closed in both directions: a reachable non-GET route without a row fails with its key, and a row without a
 * route fails too, so a new route needs a conscious review. A fired request must answer with one of the row's expected
 * statuses, so a refused request is never mistaken for "no leak"; a row whose only answer is a 4xx is marked
 * {@code NOT COVERED} (the response is still counted, but the success path was not exercised) and says why.</p>
 *
 * <p>No fired request starts work against a device: the environment has no devices, every route that would start a
 * device read, a discovery or a collection is either skipped or sent with identifiers that cannot resolve, so it
 * is refused before anything is queued. Output names route, status and value <em>class</em> with a count, never a value.
 * Seeded values are synthetic and built at runtime ({@link AiviewSweepEstate}).</p>
 *
 * <p>Packet Analysis success paths: the case aiview creates has no analysis, and no aiview route finishes one inside the
 * test. {@code POST .../cases/*}{@code /compare} and {@code PUT .../cases/*}{@code /topology} read a completed analysis
 * database, so their rows place one for that case ({@link PacketCaseDuckDbSeed}, built by the real engine, shared with
 * {@code AiviewPacketCaseViewsSweepTest}; no case row is changed, the file alone is the "ready" state) and remove it again
 * before the next row, so {@code analyze} still starts from a case with none. Both rows are covered success paths
 * (200). What remains {@code NOT COVERED} (12 rows, the runtime summary prints the count): path validate, static-route
 * preview, discovery start, inventory collect, configuration collect, source collect, diagnostics, the system-log
 * layout review, and the four failover readiness routes; every one would reach a device if it succeeded.</p>
 */
class AiviewNonGetRoutesSweepTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Surviving raw values found by this sweep and left for a follow-up lane: {@code "<METHOD> <route> <CLASS>"}. Must
     * equal the findings exactly. Empty means no seeded raw value survives in any fired aiview response.
     */
    static final Set<String> KNOWN_LEAKS = Set.of(
            // reviewed, by design: the lookup answers with the query it was given (PolicyPrivacy: "Lookup addresses are
            // user-entered or bounded subdivisions in the viewer's address space"). A viewer types addresses of its own
            // masked space and gets them back unchanged; masking the echo would turn them into other addresses. The
            // finding is only the caller's own raw input (2 occurrences: source and destination); the seeded rule,
            // object and policy data the lookup found carries none (the masked-space request above counts 0).
            "POST /api/v2/policy/policies/*/lookup (typed raw input) ADDRESS");
    // Closed 2026-11-29 (aiview_packet_compare_topology_masking_defects; production masking changed, these rows prove it):
    // 1. compare HOSTNAME: a difference item whose before or after side is missing carried the whole per-capture map
    //    ($.diff.metrics[*].after for metric "$.prefilter_excluded") keyed by raw capture file names; the advice now masks
    //    that value as if it stood under its own report key, and a capture name in the metric path as a capture name.
    // 2. compare and topology ADDRESS: an IPv6 flow endpoint labelled "<address>:<five-digit port>"
    //    ($.diff.metrics[*].after.connections[*].client, $.report.session_events.connections[*].client,
    //    $.nexus_correlation.flows[*].tuple and its capture_proves.tuple) was no IPv6 literal, so the address stayed raw;
    //    the IP masker now redacts the address part and keeps the port. ipv6EndpointCount still counts that form, which
    //    the shared address counters cannot see (they stop at a following colon).

    private static final String UNKNOWN_ID = "00000000-0000-4000-8000-0000000000aa";

    // ------------------------------------------------------------------ the reviewed table

    /** One request of a row. */
    record Req(String method, String target, String contentType, byte[] body, Map<String, String> headers, String variant,
            Integer expected) {
        Req(String method, String target, String contentType, byte[] body, Map<String, String> headers) {
            this(method, target, contentType, body, headers, null, null);
        }

        /** The same request, which must answer exactly {@code status} (narrower than the statuses of its row). */
        Req expecting(int status) {
            return new Req(method, target, contentType, body, headers, variant, status);
        }

        static Req json(String method, String target, Object body) {
            try {
                return new Req(method, target, "application/json", JSON.writeValueAsBytes(body), Map.of());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        static Req bare(String method, String target) {
            return new Req(method, target, null, null, Map.of());
        }

        /** The same request, labelled as one that carries seeded raw values typed by the caller (its echo is reported apart). */
        Req typedRaw() {
            return new Req(method, target, contentType, body, headers, "typed raw input", expected);
        }
    }

    /**
     * What the sweep does with one route. {@code requests} is empty for a skip. {@code covered} says whether the success
     * path of the route is exercised (then an expected status is 2xx; a request may name its own exact status); a fired
     * route that is only refused is {@code NOT COVERED} and {@code note} says why.
     */
    record Row(String action, String note, boolean covered, Set<Integer> statuses, Function<Ctx, List<Req>> requests) {
        static Row fire(String note, int status, Function<Ctx, List<Req>> requests) {
            return new Row("FIRE", note, status / 100 == 2, Set.of(status), requests);
        }

        static Row fire(String note, Set<Integer> statuses, Function<Ctx, List<Req>> requests) {
            return new Row("FIRE", note, statuses.stream().anyMatch(s -> s / 100 == 2), statuses, requests);
        }

        static Row skip(String reason) {
            return new Row("SKIP", reason, false, Set.of(), c -> List.of());
        }
    }

    /** What a request builder may use: the seeded estate and the ids earlier rows of the run created. */
    static final class Ctx {
        final Estate e;
        final Map<String, String> state = new TreeMap<>();

        Ctx(Estate e) {
            this.e = e;
        }

        String state(String key) {
            return state.getOrDefault(key, UNKNOWN_ID);
        }

        /** A supporting request of the row (counted and reported like any other, status not asserted). */
        Resp setup(String label, Req req) {
            try {
                return setupCall(label, req);
            } catch (Exception e) {
                throw new IllegalStateException("setup request failed: " + label, e);
            }
        }
    }

    private static final String PA = "/api/v2/packet-analysis";

    /** Route key -> reviewed action. Insertion order is the order of the run (the packet-analysis rows depend on it). */
    static final Map<String, Row> TABLE = new LinkedHashMap<>();

    static {
        // ---- (a) read-style routes: a lookup, an evaluation, a preview, a path query
        TABLE.put("POST /api/v2/policy/policies/*/lookup", Row.fire(
                "two lookups of the seeded policy: one typed in the viewer's own address space (a masked address read from "
                        + "the masked object view, which finds the seeded rule), one typed with raw seeded addresses, names "
                        + "and cluster (the response echoes the address the caller typed: PolicyPrivacy keeps 'Lookup "
                        + "addresses are user-entered', see KNOWN_LEAKS)",
                200, c -> {
                    String policy = enc(c.e.policyId());
                    Resp object = c.setup("GET object (setup, masked address)", Req.bare("GET", "/api/v2/policy/objects/"
                            + enc(c.e.objectId()) + "?device=" + enc(c.e.cpMemberA().id()) + "&policy=" + policy));
                    Matcher masked = Pattern.compile("\\b[0-9]{1,3}(?:\\.[0-9]{1,3}){3}\\b").matcher(object.body());
                    String viewerAddress = masked.find() ? masked.group() : "192.0.2.1";
                    return List.of(
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/lookup", Map.of(
                                    "source", viewerAddress, "destination", viewerAddress, "service", "tcp/443",
                                    "target", c.e.cpMemberA().id())),
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/lookup", Map.of(
                                    "source", c.e.objectAddress(), "destination", c.e.panFirewall().managementAddress(),
                                    "service", "tcp/443", "target", c.e.cpMemberA().hostname(), "context", c.e.cluster()))
                                    .typedRaw());
                }));
        TABLE.put("POST /api/v2/change/rule-lists/resolve", Row.fire(
                "the rule list of the seeded policy: its raw rule name and number inside the chosen policy, and raw hostname "
                        + "and address lines that match no rule (a name that matched nothing is never echoed)",
                200, c -> List.of(Req.json("POST", "/api/v2/change/rule-lists/resolve", Map.of(
                        "lines", List.of(c.e.ruleName(), "#1", c.e.cpMemberA().hostname(), c.e.panFirewall().managementAddress()),
                        "candidateId", c.e.policyId())))));
        TABLE.put("POST /api/v2/policy/source-reach", Row.fire(
                "the source reach answer over the seeded policies for one raw seeded address: a masked viewer gets it in "
                        + "the report's pseudonyms, the typed address included",
                200, c -> List.of(Req.json("POST", "/api/v2/policy/source-reach",
                        Map.of("sources", c.e.objectAddress())).typedRaw())));
        TABLE.put("POST /api/v2/policy/policies/*/proposals/preview", Row.fire(
                "stateless interactive subset reorder and merge preview on the seeded policy: one request with the seeded "
                        + "rule id and acrossSections=true, and one carrying raw seeded rule name, hostname and management "
                        + "address in moveRuleIds and mergeSurvivingRuleIds (unknown ids resolve to UNKNOWN, never echoed)",
                200, c -> {
                    String policy = enc(c.e.policyId());
                    return List.of(
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/proposals/preview", Map.of(
                                    "moveRuleIds", List.of(c.e.ruleId()),
                                    "mergeSurvivingRuleIds", List.of(c.e.ruleId()),
                                    "acrossSections", true,
                                    "days", 180)),
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/proposals/preview", Map.of(
                                    "moveRuleIds", List.of(c.e.ruleName(), c.e.cpMemberA().hostname()),
                                    "mergeSurvivingRuleIds", List.of(c.e.panFirewall().managementAddress()),
                                    "acrossSections", false,
                                    "days", 90)));
                }));
        TABLE.put("POST /api/v2/policy/policies/*/what-if", Row.fire(
                "pre-change what-if check of a planned rule on the seeded policy (read-only, nothing stored): one request with "
                        + "documentation addresses and a service literal, one carrying the raw seeded rule name, hostname and "
                        + "management address as cell entries (an entry that is neither a stored object nor a readable literal "
                        + "is an unresolved object, never echoed)",
                200, c -> {
                    String policy = enc(c.e.policyId());
                    return List.of(
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/what-if", Map.of(
                                    "placement", "TOP", "action", "accept",
                                    "source", List.of("192.0.2.0/24"), "destination", List.of("198.51.100.10"),
                                    "service", List.of("tcp/443"))),
                            Req.json("POST", "/api/v2/policy/policies/" + policy + "/what-if", Map.of(
                                    "placement", "BOTTOM", "action", "drop",
                                    "source", List.of(c.e.ruleName(), c.e.cpMemberA().hostname()),
                                    "destination", List.of(c.e.panFirewall().managementAddress()),
                                    "service", List.of("any"))));
                }));
        TABLE.put("POST /compliance/evaluate", Row.fire(
                "device evaluation of the seeded member and the estate overview (empty body)",
                200, c -> List.of(
                        Req.json("POST", "/compliance/evaluate", Map.of("deviceId", c.e.cpMemberA().id())),
                        Req.json("POST", "/compliance/evaluate", Map.of("deviceId", c.e.panFirewall().id())),
                        Req.json("POST", "/compliance/evaluate", Map.of()))));
        TABLE.put("POST /api/v2/reports/preview", Row.fire(
                "the five report templates, masked projection, on the seeded estate",
                200, c -> List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17").stream()
                        .map(t -> Req.json("POST", "/api/v2/reports/preview", reportBody(t, "MASKED", null))).toList()));
        TABLE.put("POST /api/v2/path-analysis/query", Row.fire(
                "reads the masked topology aiview sees (GET /api/v2/topology: the seeded connected estate must build segments "
                        + "and attachments), then asks two masked questions of it (a cluster leaf host to a firewall leaf "
                        + "host, which binds the seeded Check Point rule; the same source to a host inside the cutover "
                        + "segment, which adds the fabric-redirect caveat) and one with raw seeded addresses (422 "
                        + "PSEUDONYM_REFUSED); the audit rows are read back from authz_decisions",
                Set.of(200, 422), c -> pathQueries(c)));
        TABLE.put("POST /api/v2/path-analysis/validate", Row.fire(
                "NOT COVERED: a resolvable path would start device validation jobs, which this sweep never does (and the seed "
                        + "topology resolves none, see the query); the raw seeded addresses are refused (422 PSEUDONYM_REFUSED) "
                        + "before any plan or job exists",
                422, c -> List.of(Req.json("POST", "/api/v2/path-analysis/validate", Map.of(
                        "src", c.e.cpMemberA().managementAddress(), "dst", c.e.panFirewall().managementAddress(),
                        "protocol", "tcp", "port", 443)).typedRaw())));
        TABLE.put("POST /api/v2/operations/static-route/preview", Row.fire(
                "NOT COVERED: a valid preview admits a live device read job, so the body carries an invalid prefix length "
                        + "(400) together with raw unit, next hop and names; the stored preview is covered by the GET sweep",
                400, c -> List.of(new Req("POST", "/api/v2/operations/static-route/preview", "application/json",
                        bytes(Map.of("unit_id", c.e.cluster(), "vendor", "check_point", "routing_context", "default",
                                "operation", "ADD", "destination_prefix", "203.0.113.0/33",
                                "next_hop_ip", c.e.cpMemberB().interfaceAddress(), "interface_name", "eth1",
                                "route_name", "to-" + c.e.panFirewall().hostname(),
                                "device_comment", "for " + c.e.principal(), "reason", "ticket by " + c.e.principal())),
                        Map.of("Idempotency-Key", "sweep-" + RANDOM.nextInt(Integer.MAX_VALUE) + "-" + RANDOM.nextInt(Integer.MAX_VALUE))))));

        // ---- (b) starts and creates that answer with a body
        TABLE.put("POST /discovery/runs", Row.fire(
                "NOT COVERED: a valid start queues a device discovery; the credential reference does not exist, so the "
                        + "start is refused (422) before a run or job is written, the body is sent with the raw management address",
                422, c -> List.of(Req.json("POST", "/discovery/runs", Map.of("management_address",
                        c.e.management().managementAddress(), "vendor", "check_point",
                        "credential_reference_id", "cred-" + UNKNOWN_ID)))));
        TABLE.put("POST /devices/*/inventory/collect", Row.fire(
                "NOT COVERED: collecting a seeded device would queue a device read; an unknown device id is refused (409 "
                        + "DEVICE_NOT_FOUND) before any job",
                409, c -> List.of(Req.bare("POST", "/devices/" + UNKNOWN_ID + "/inventory/collect"))));
        TABLE.put("POST /devices/*/configuration/collect", Row.fire(
                "NOT COVERED: as the inventory collect; an unknown device id is refused (409 DEVICE_NOT_FOUND) before any job",
                409, c -> List.of(Req.bare("POST", "/devices/" + UNKNOWN_ID + "/configuration/collect"))));
        TABLE.put("POST /devices/inventory/collect-all", Row.skip(
                "starts an inventory read job for every enrolled device of the seed (real work against devices); the answer "
                        + "is three counters"));
        TABLE.put("POST /devices/configuration/collect-all", Row.skip(
                "starts a configuration collection job for every enrolled device of the seed (real work against devices)"));
        TABLE.put("POST /api/v2/policy/sources/*/collect", Row.fire(
                "NOT COVERED: collecting the seeded management server would queue a device read; an unknown source id is "
                        + "refused before any job",
                Set.of(404, 409), c -> List.of(Req.json("POST", "/api/v2/policy/sources/" + UNKNOWN_ID + "/collect",
                        Map.of("domainRef", c.e.domainId())))));
        TABLE.put("POST /api/v2/diagnostics", Row.fire(
                "NOT COVERED: a diagnostic read of a seeded device would reach it; an unknown device and gate are refused "
                        + "(409) before any job",
                Set.of(403, 409), c -> List.of(Req.json("POST", "/api/v2/diagnostics",
                        Map.of("device_id", UNKNOWN_ID, "gate_id", "gate-" + UNKNOWN_ID, "parameter", c.e.cpMemberA().hostname())))));
        TABLE.put("POST /api/v2/generic-device-reads/*", Row.fire(
                "NOT COVERED: reading a registered switch or APIC would queue a device read (PO 2026-12-25); an unknown device "
                        + "id is refused (404, a fixed code) before any job",
                404, c -> List.of(Req.bare("POST", "/api/v2/generic-device-reads/" + UNKNOWN_ID))));
        TABLE.put("POST /api/v2/access-path-reports/runs/*/comparisons", Row.fire(
                "NOT COVERED: the seed holds no finished path report run to compare (PO 2026-12-25); an unknown run id is "
                        + "refused. The masked answer of a real comparison is checked by PathComparisonServiceTest",
                404, c -> List.of(Req.bare("POST", "/api/v2/access-path-reports/runs/" + UNKNOWN_ID + "/comparisons"))));
        TABLE.put("POST /api/v2/diagnostics/system-log-measurements/start", Row.skip(
                "starts a system-log measurement on every enrolled firewall of the seed (real work against devices)"));
        TABLE.put("POST /api/v2/diagnostics/system-log-measurements/spike-layout-review", Row.fire(
                "NOT COVERED: a review of a seeded device would reach it; an unknown device id is refused (409) before any job",
                Set.of(409), c -> List.of(Req.json("POST", "/api/v2/diagnostics/system-log-measurements/spike-layout-review",
                        Map.of("device_id", UNKNOWN_ID)))));
        for (String vendorPrefix : List.of("cp", "pan", "asa", "fgt")) {
            TABLE.put("POST /api/v2/" + vendorPrefix + "-failover/units/*/readiness", Row.fire(
                    "NOT COVERED: a readiness run of a seeded unit reads both members; a unit that does not exist is refused "
                            + "(409, a fixed code) before any job, sent with the raw cluster name",
                    Set.of(400, 409), c -> List.of(Req.json("POST",
                            "/api/v2/" + vendorPrefix + "-failover/units/" + UNKNOWN_ID + "/readiness",
                            Map.of("clusterId", c.e.cluster(), "unitId", UNKNOWN_ID)))));
        }
        TABLE.put("POST /api/v2/reports/runs", Row.fire(
                "queues one in-service report build (CSV, masked projection); no device is involved",
                202, c -> List.of(Req.json("POST", "/api/v2/reports/runs", reportBody("RPT-03", "MASKED", "CSV")))));

        // ---- packet analysis: a case aiview creates itself, its captures and telemetry, in dependency order
        TABLE.put("POST " + PA + "/cases", Row.fire(
                "creates a case whose title carries a raw hostname, a raw address and the administrator; the case "
                        + "and the list are read back masked",
                201, c -> List.of(Req.json("POST", PA + "/cases", Map.of("title",
                        "case " + c.e.panFirewall().hostname() + " " + c.e.panFirewall().managementAddress() + " "
                                + c.e.principal())))));
        TABLE.put("POST " + PA + "/cases/*/captures", Row.fire(
                "uploads an empty classic capture whose file name carries a raw hostname and a raw address",
                201, c -> List.of(multipart(PA + "/cases/" + c.state("caseId") + "/captures",
                        "cap-" + c.e.cpMemberA().hostname() + "-" + c.e.cpMemberA().managementAddress() + ".pcap",
                        emptyPcap()))));
        TABLE.put("POST " + PA + "/cases/*/telemetry", Row.fire(
                "uploads a text file whose name carries a raw hostname and a raw address and whose lines name the same",
                201, c -> List.of(multipart(PA + "/cases/" + c.state("caseId") + "/telemetry",
                        "sar-" + c.e.cpMemberB().hostname() + "-" + c.e.cpMemberB().managementAddress() + ".txt",
                        ("Linux 5.14 (" + c.e.cpMemberB().hostname() + ")\t11/20/2026\t_x86_64_\t(4 CPU)\n"
                                + "10:00:01 AM     CPU     %user     %system     %idle\n"
                                + "10:00:02 AM     all      1.00        0.50     98.50\n"
                                + "# peer " + c.e.cpMemberA().managementAddress() + " by " + c.e.principal() + "\n")
                                .getBytes(StandardCharsets.UTF_8)))));
        TABLE.put("PUT " + PA + "/telemetry/*", Row.fire(
                "sets the clock alignment of the telemetry file just uploaded",
                200, c -> List.of(Req.json("PUT", PA + "/telemetry/" + c.state("telemetryId"),
                        Map.of("time_zone", "UTC", "offset_seconds", 0)))));
        TABLE.put("POST " + PA + "/cases/*/compare", Row.fire(
                "the case gets a real analysis database (built by the engine from synthetic packet rows whose addresses, "
                        + "names and serial are the estate's raw values; the only state set is that file, the case row stays "
                        + "as aiview created it). Two comparisons of the saved report: one whose reference and previous "
                        + "export are both typed with raw values (the typed values come back masked), and one with metrics "
                        + "that resolve to engine text and an empty previous export, so every value of the saved report "
                        + "comes back as a difference (nothing typed). No seeded value survives (closed 2026-11-29, see KNOWN_LEAKS)",
                200, c -> {
                    String compare = PA + "/cases/" + c.state("caseId") + "/compare";
                    PacketCaseDuckDbSeed.Values v = placeAnalysis(c);
                    Map<String, Object> reference = Map.of("schema_version", 1, "items", List.of(
                            referenceItem("m-summary", "resolved text of the first finding", "$.findings[0].summary"),
                            referenceItem("m-reset", "resolved text of the first reset", "$.f5.resets[0].reason"),
                            referenceItem("m-peer", "resolved vendor evidence of the first reset", "$.f5.resets[0].evidence[0].vendor"),
                            referenceItem("m-flow", "resolved flow of the first reset", "$.f5.resets[0].flow")));
                    Map<String, Object> typedReference = Map.of("schema_version", 1, "items", List.of(Map.of(
                            "id", "m-typed", "description", "expected at " + c.e.cpMemberA().hostname() + " "
                                    + c.e.cpMemberA().managementAddress() + " by " + c.e.principal(),
                            "metric", "$.finding_count",
                            "expected", c.e.cpMemberA().serial(), "check", Map.of("equals", c.e.cpMemberB().managementAddress()))));
                    return List.of(
                            Req.json("POST", compare, Map.of("reference", reference, "against", Map.of("report", Map.of()))),
                            Req.json("POST", compare, Map.of("reference", typedReference, "against", Map.of("report", Map.of(
                                    "finding_count", c.e.panFirewall().managementAddress(),
                                    "findings", List.of(Map.of("type", "tcp_reset", "hop", "forward:p1:p2",
                                            "direction", "forward", "summary", v.embeddingText())))))));
                }));
        TABLE.put("PUT " + PA + "/cases/*/topology", Row.fire(
                "the same analysis database, the topology the seed analysed sent as saved (its first point is named after a "
                        + "capture file that carries a raw hostname): the finished case is re-run by the engine inside the "
                        + "request (no worker, no background analysis) and the answer is the case state. No seeded value "
                        + "survives (closed 2026-11-29, see KNOWN_LEAKS)",
                200, c -> List.of(Req.json("PUT", PA + "/cases/" + c.state("caseId") + "/topology",
                        analysisTopology(c.e)))));
        TABLE.put("DELETE " + PA + "/telemetry/*", Row.fire(
                "deletes the telemetry file just uploaded",
                200, c -> List.of(Req.bare("DELETE", PA + "/telemetry/" + c.state("telemetryId")))));
        TABLE.put("DELETE " + PA + "/cases/*", Row.fire(
                "deletes a second case aiview created for the purpose (the analysed one stays for the read-back)",
                200, c -> List.of(Req.bare("DELETE", PA + "/cases/" + c.state("caseIdToDelete")))));
        TABLE.put("POST " + PA + "/cases/*/analyze", Row.fire(
                "requests the analysis of the case aiview created; the answer is the queued job (last: the analysis then "
                        + "runs in the background of the test application)",
                202, c -> List.of(Req.bare("POST", PA + "/cases/" + c.state("caseId") + "/analyze"))));
    }

    /**
     * Covered answers that must show seeded data (an opaque id, never a raw value), so a zero count is a count over real
     * rows and not over an empty answer: route label -> what one of its responses must contain.
     */
    static final Map<String, Function<Estate, String>> MARKERS = Map.of(
            "POST /api/v2/policy/policies/*/lookup", Estate::ruleId,
            "POST /api/v2/change/rule-lists/resolve", Estate::policyId,
            "POST /compliance/evaluate", e -> "\"total_firewalls\":",
            "POST /api/v2/reports/preview", e -> "RPT-05",
            "POST /api/v2/path-analysis/query", e -> "\"verdict\":",
            "POST " + PA + "/cases/*/compare", e -> "\"metric_difference_count\":",
            "PUT " + PA + "/cases/*/topology", e -> "\"flow\":\"");

    private static String enc(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static byte[] bytes(Object body) {
        try {
            return JSON.writeValueAsBytes(body);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Object> reportBody(String template, String projection, String format) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("template_id", template);
        body.put("projection", projection);
        if (format != null) body.put("format", format);
        return body;
    }

    /** A classic little-endian capture file header (24 bytes) with no packets. */
    private static byte[] emptyPcap() {
        return new byte[] {(byte) 0xd4, (byte) 0xc3, (byte) 0xb2, (byte) 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                (byte) 0xff, (byte) 0xff, 0, 0, 1, 0, 0, 0};
    }

    // ------------------------------------------------------------------ the analysis database of the case

    /** The planted text of the analysis database: the estate's own raw values, in the places the engine keeps them. */
    private static PacketCaseDuckDbSeed.Values analysisValues(Estate e) {
        String dnsName = "srv." + e.panFirewall().hostname() + ".example.test";
        String embedding = "reset toward " + e.cpMemberA().hostname() + " (serial " + e.cpMemberA().serial() + ") at "
                + e.cpMemberA().managementAddress() + " approved by " + e.principal() + " for " + dnsName + " from "
                + e.cpMemberB().managementAddress();
        return new PacketCaseDuckDbSeed.Values(e.cpMemberB().managementAddress(), e.panFirewall().managementAddress(),
                e.management().managementAddress(), e.ipv6Management(), analysisServerV6, dnsName,
                "cap-" + e.cpMemberA().hostname() + ".pcap", embedding);
    }

    private static Map<String, Object> analysisTopology(Estate e) {
        try {
            return PacketCaseDuckDbSeed.topologyBody(analysisValues(e));
        } catch (Exception failure) {
            throw new IllegalStateException("could not build the topology of the analysis database", failure);
        }
    }

    private static Map<String, Object> referenceItem(String id, String description, String metric) {
        return Map.of("id", id, "description", description, "metric", metric, "expected", 0, "check", Map.of("equals", 0));
    }

    /**
     * Gives the case aiview created its analysis database (the file only; the case row is left as aiview made it) and
     * proves the seed holds estate values of every class a response could leak, so a zero count is over real data.
     */
    private static PacketCaseDuckDbSeed.Values placeAnalysis(Ctx c) {
        PacketCaseDuckDbSeed.Values values = analysisValues(c.e);
        try {
            String caseId = c.state("caseId");
            PacketCaseDuckDbSeed.seed(PacketAnalysisPaths.caseDir(paRoot, caseId), values);
            Map<ValueClass, Integer> present = AiviewSweepEstate.count(
                    PacketCaseDuckDbSeed.sourceText(PacketAnalysisPaths.projectDuckDb(paRoot, caseId)), countedRaw);
            for (ValueClass cls : List.of(ValueClass.HOSTNAME, ValueClass.ADDRESS, ValueClass.SERIAL, ValueClass.PRINCIPAL)) {
                assertTrue(present.getOrDefault(cls, 0) > 0, "the case analysis database holds no estate " + cls + " value: " + present);
            }
            return values;
        } catch (Exception e) {
            throw new IllegalStateException("could not place the case analysis database: " + e.getClass().getSimpleName(), e);
        }
    }

    /** Removes the analysis database again, so the rows after it see a case with no finished analysis, as before. */
    private static void removeAnalysis(Ctx c) throws IOException {
        Path db = PacketAnalysisPaths.projectDuckDb(paRoot, c.state("caseId"));
        Files.deleteIfExists(db);
        Files.deleteIfExists(db.resolveSibling(db.getFileName() + ".wal"));
    }

    // ------------------------------------------------------------------ path analysis query

    private static final String PATH_QUERY = "POST /api/v2/path-analysis/query";
    /** The 200 answers of the path query row (read after the sweep: computed, with hops, nothing raw). */
    private static final List<String> PATH_ANSWERS = new ArrayList<>();

    /**
     * The row's requests. The application builds the topology on a background thread after start, so the row waits for
     * the masked topology read to show it, then derives masked hosts from the attachments the viewer was shown: the host
     * offset inside a {@code /29} is preserved by the masker, so a host next to a firewall address is a host of the
     * same masked leaf network (the PathPseudonymMap rule: "a host offset it picked inside a masked network it was shown").
     */
    private static List<Req> pathQueries(Ctx c) {
        JsonNode topology = awaitBuiltTopology();
        Map<String, String> vendorOfNode = new LinkedHashMap<>();
        for (JsonNode n : topology.path("nodes")) vendorOfNode.put(n.path("node_id").asText(), n.path("vendor").asText());
        Set<String> stubs = new TreeSet<>();
        for (JsonNode seg : topology.path("segments")) {
            if (seg.path("segment_kind").asText().equals("STUB")) stubs.add(seg.path("segment_id").asText());
        }
        var topo = c.e.topo();
        long cpLeaf = -1;
        long panLeaf = -1;
        long panCutover = -1;
        int panLeafOffset = hostOffset(topo.dstLeafMember());
        int panCutoverOffset = hostOffset(topo.cutoverMember());
        for (JsonNode a : topology.path("attachments")) {
            String vendor = vendorOfNode.get(a.path("node_id").asText());
            String address = a.path("address").asText("");
            if (vendor == null || !stubs.contains(a.path("segment_id").asText()) || !address.contains("/")) continue;
            long host = ipValue(address.substring(0, address.indexOf('/')));
            if (vendor.equals("check_point")) {
                cpLeaf = host;
            } else if (vendor.equals("palo_alto")) {
                if (host % 8 == panLeafOffset) panLeaf = host;
                else if (host % 8 == panCutoverOffset) panCutover = host;
            }
        }
        assertTrue(cpLeaf >= 0 && panLeaf >= 0 && panCutover >= 0,
                "the masked topology must show the cluster leaf, the firewall leaf and the cutover attachment on stub segments");
        // the seeded hosts sit one below (source, destination leaf host) or one above (cutover) the attachment address
        String src = ipText(cpLeaf - (hostOffset(topo.srcLeafVip()) - hostOffset(c.e.objectAddress())));
        String dst = ipText(panLeaf - (panLeafOffset - hostOffset(topo.dstHost())));
        String cutoverDst = ipText(panCutover + (hostOffset(c.e.p1().flowSource()) - panCutoverOffset));
        Map<String, Object> plain = Map.of("src", src, "dst", dst, "protocol", "tcp", "port", 443);
        Map<String, Object> cutover = Map.of("src", src, "dst", cutoverDst, "protocol", "tcp", "port", 443);
        return List.of(
                Req.json("POST", "/api/v2/path-analysis/query", plain).expecting(200),
                Req.json("POST", "/api/v2/path-analysis/query", cutover).expecting(200),
                Req.json("POST", "/api/v2/path-analysis/query", Map.of(
                        "src", c.e.cpMemberA().interfaceAddress(), "dst", c.e.panFirewall().interfaceAddress(),
                        "protocol", "tcp", "port", 443)).typedRaw().expecting(422));
    }

    /** {@code GET /api/v2/topology} as aiview until the start-up build shows (counted like any answer, last one only). */
    private static JsonNode awaitBuiltTopology() {
        try {
            long deadline = System.nanoTime() + Duration.ofSeconds(120).toNanos();
            Resp resp;
            JsonNode body;
            do {
                resp = send("GET /api/v2/topology", Req.bare("GET", "/api/v2/topology"), sessionCookie, sessionCsrf);
                body = JSON.readTree(resp.body());
                if (resp.status() == 200 && "BUILT".equals(body.path("status").asText())) break;
                Thread.sleep(500);
            } while (System.nanoTime() < deadline);
            record("GET /api/v2/topology (setup, masked)", resp);
            assertEquals(200, resp.status(), "aiview topology read");
            assertEquals("BUILT", body.path("status").asText(), "the topology the application builds at start");
            assertTrue(body.path("segments").size() >= 3, "seeded estate: transit, leaf and cutover segments, got "
                    + body.path("segments").size());
            assertTrue(body.path("attachments").size() >= 5, "seeded estate: attachments, got " + body.path("attachments").size());
            return body;
        } catch (IOException | InterruptedException failure) {
            throw new IllegalStateException("topology read failed", failure);
        } catch (Exception failure) {
            throw new IllegalStateException("topology read failed: " + failure.getClass().getSimpleName(), failure);
        }
    }

    private static int hostOffset(String address) {
        return (int) (ipValue(address) % 8);
    }

    private static long ipValue(String address) {
        long value = 0;
        for (String octet : address.split("\\.")) value = value * 256 + Integer.parseInt(octet);
        return value;
    }

    private static String ipText(long value) {
        return (value >> 24 & 255) + "." + (value >> 16 & 255) + "." + (value >> 8 & 255) + "." + (value & 255);
    }

    /** What the path query row must show after the sweep: computed answers with hops and caveats, nothing raw in the audit rows. */
    private static void assertPathQueryAnswersAndAudit(List<String> problems) throws Exception {
        if (PATH_ANSWERS.size() != 2) {
            problems.add("path query: " + PATH_ANSWERS.size() + " computed answers, expected 2");
            return;
        }
        boolean cutoverCaveat = false;
        // the seeded Check Point rule decided a hop of the first answer: its id passes (opaque), its name and section are masked
        if (!PATH_ANSWERS.get(0).contains(estate.ruleId())) problems.add("path query: the seeded rule is not bound to a hop");
        for (String body : PATH_ANSWERS) {
            JsonNode answer = JSON.readTree(body);
            if (!"COMPUTED".equals(answer.path("status").asText())) problems.add("path query answer is not COMPUTED");
            JsonNode branches = answer.path("branches");
            if (branches.isEmpty() || branches.get(0).path("hops").isEmpty()) problems.add("path query answer has no hops");
            for (JsonNode caveat : answer.path("caveats")) {
                cutoverCaveat |= "FABRIC_REDIRECT_NOT_MODELLED".equals(caveat.asText());
            }
        }
        if (!cutoverCaveat) problems.add("path query: no answer carries FABRIC_REDIRECT_NOT_MODELLED for the cutover segment");
        int computedRows = 0;
        int refusedRows = 0;
        int rows = 0;
        try (var connection = fixture.migrateConnection();
                var statement = connection.prepareStatement("select coalesce(reason_code, ''), coalesce(target_ref, ''), "
                        + "coalesce(authority, '') from authz_decisions where action_id = 'path_analysis_read' "
                        + "and authority = 'path_analysis_query'");
                var result = statement.executeQuery()) {
            while (result.next()) {
                rows++;
                String evidence = result.getString(1) + "\n" + result.getString(2);
                Map<ValueClass, Integer> found = AiviewSweepEstate.count(evidence, estate.raw());
                if (!found.isEmpty()) problems.add("authz_decisions path query row holds seeded raw values: " + found);
                if (evidence.contains("\"verdict\":\"REFUSED\"")) refusedRows++;
                else if (evidence.contains("\"masked_input\":true")) computedRows++;
            }
        }
        System.out.println("AIVIEW_NONGET path_analysis audit rows=" + rows + " computed=" + computedRows + " refused=" + refusedRows);
        if (rows != 3 || computedRows != 2 || refusedRows != 1) {
            problems.add("authz_decisions path query rows: " + rows + " (computed " + computedRows + ", refused " + refusedRows
                    + "), expected 3 (2, 1)");
        }
    }

    private static final String BOUNDARY = "----aiviewsweep7d2f1c";

    private static Req multipart(String target, String fileName, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String head = "--" + BOUNDARY + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + fileName
                + "\"\r\nContent-Type: application/octet-stream\r\n\r\n";
        out.writeBytes(head.getBytes(StandardCharsets.UTF_8));
        out.writeBytes(content);
        out.writeBytes(("\r\n--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.UTF_8));
        return new Req("POST", target, "multipart/form-data; boundary=" + BOUNDARY, out.toByteArray(), Map.of());
    }

    // ------------------------------------------------------------------ boot

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static int port;
    private static Path work;
    private static Path paRoot;
    /** A second IPv6 host for the analysis database (the estate has one host address, the other v6 values are network ids). */
    private static String analysisServerV6;
    /** Every value the sweep counts in a response: the estate's and the extra ones the analysis database carries. */
    private static Map<String, ValueClass> countedRaw;
    private static ArtefactStore store;
    private static Estate estate;

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("aiview_nonget");
        work = Files.createTempDirectory("ui2-aiview-nonget-");
        byte[] storeKey = new byte[32];
        RANDOM.nextBytes(storeKey);
        Path storeRoot = Files.createDirectory(work.resolve("artefacts"));
        store = new FileArtefactStore(storeRoot,
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(storeKey)));
        paRoot = Files.createDirectory(work.resolve("pa"));
        estate = Estate.generate();
        analysisServerV6 = estate.ipv6Management().substring(0, estate.ipv6Management().lastIndexOf(':') + 1)
                + Integer.toHexString(0x100 + RANDOM.nextInt(0xefff));
        countedRaw = new LinkedHashMap<>(estate.raw());
        countedRaw.put(analysisServerV6, ValueClass.ADDRESS);
        AiviewSweepEstate.seedInto(fixture, store, estate);
        context = new SpringApplicationBuilder(Ui2Application.class)
                .initializers(ctx -> ctx.addBeanFactoryPostProcessor(AiviewNonGetRoutesSweepTest::useTestArtefactStore))
                .run(
                        "--server.port=0",
                        "--spring.main.banner-mode=off",
                        "--ui2.db.url=" + fixture.databaseJdbcUrl(),
                        "--ui2.db.user-file=" + fixture.appUserSecretFile(),
                        "--ui2.db.password-file=" + fixture.appPasswordSecretFile(),
                        "--ui2.db.migrate-user-file=" + fixture.migrateUserSecretFile(),
                        "--ui2.db.migrate-password-file=" + fixture.migratePasswordSecretFile(),
                        "--ui2.role-binding.group-reference-key-file=" + keyFile("group_ref.key"),
                        "--ui2.credential-store.key-file=" + keyFile("credential.key"),
                        "--ui2.failover.master-key-file=" + work.resolve("failover.key"),
                        "--ui2.packet-analysis.root=" + paRoot,
                        "--ui2.sanitizer.work-dir=" + Files.createDirectory(work.resolve("sanitizer")),
                        "--ui2.scheduling.enabled=false");
        port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
    }

    /** The env-configured (here: absent) artefact store is replaced by the test store; the fixed machine port stays closed. */
    private static void useTestArtefactStore(ConfigurableListableBeanFactory beanFactory) {
        BeanDefinitionRegistry registry = (BeanDefinitionRegistry) beanFactory;
        registry.removeBeanDefinition("artefactStoreAccess");
        beanFactory.registerSingleton("artefactStoreAccess", new DeviceCompositionConfiguration.ArtefactStoreAccess(store));
        registry.removeBeanDefinition("machineConnector");
    }

    @AfterAll
    static void shutDown() throws IOException {
        if (context != null) context.close();
        if (fixture != null) fixture.close();
        if (work != null) {
            try (var paths = Files.walk(work)) {
                paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private static Path keyFile(String name) throws IOException {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        Path file = work.resolve(name);
        Files.writeString(file, Base64.getEncoder().encodeToString(key));
        return file;
    }

    // ------------------------------------------------------------------ HTTP

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();

    record Resp(int status, String body) {
    }

    private static String loginAsAiview() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(Duration.ofSeconds(30)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of("username", "aiview", "password", "aiview"))))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "aiview login");
        for (String cookie : response.headers().allValues("set-cookie")) {
            if (cookie.startsWith("ui2_session=")) {
                String value = cookie.substring("ui2_session=".length());
                int end = value.indexOf(';');
                return end < 0 ? value : value.substring(0, end);
            }
        }
        throw new IllegalStateException("no session cookie on the aiview login");
    }

    /** One request on its own connection: the cookie, the CSRF token and the same-origin Origin a browser sends. */
    private static Resp send(String route, Req req, String cookie, String csrf) throws Exception {
        String origin = "http://127.0.0.1:" + port;
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Cookie", "ui2_session=" + cookie);
        headers.put("Accept", "application/json, text/plain, */*");
        if (!req.method().equals("GET")) {
            headers.put("Origin", origin);
            headers.put("X-CSRF-Token", csrf);
        }
        if (req.contentType() != null) headers.put("Content-Type", req.contentType());
        headers.putAll(req.headers());
        long started = System.nanoTime();
        try {
            KeepAliveHttp.Response response = KeepAliveHttp.exchangeRetryingReadTimeout(port, READ_TIMEOUT_MS, req.method(),
                    req.target(), headers, req.body());
            lastElapsedMillis = (System.nanoTime() - started) / 1_000_000;
            return new Resp(response.status(), new String(response.body(), StandardCharsets.UTF_8));
        } catch (KeepAliveHttp.Unfinished e) {
            // the route template of the row (never the request target, which can carry a seeded value) and the reason
            throw new AssertionError("aiview non-GET sweep: " + route + " did not finish: " + e.reason() + " ("
                    + reasonText(e.reason()) + "); " + e.getMessage().split("; received so far", 2)[0], e);
        }
    }

    private static final int READ_TIMEOUT_MS = 60_000;
    /** How long the last answered request took (printed per request, so a slow route shows before it ever times out). */
    private static long lastElapsedMillis;

    private static String reasonText(KeepAliveHttp.Reason reason) {
        return switch (reason) {
            case READ_TIMEOUT -> "did not finish within " + READ_TIMEOUT_MS + " ms, twice";
            case UNFRAMED -> "without Content-Length or chunked framing";
            case CLOSED_EARLY -> "closed before the end of the response";
            case NOT_A_STATUS_LINE -> "the answer was not an HTTP status line";
        };
    }

    private static String csrfToken(String cookie) throws Exception {
        try (KeepAliveHttp http = new KeepAliveHttp(port, 30_000)) {
            KeepAliveHttp.Response response = http.exchange("GET", "/session/status",
                    Map.of("Cookie", "ui2_session=" + cookie), null);
            assertEquals(200, response.status(), "aiview session status");
            return JSON.readTree(response.body()).path("csrf_token").asText("");
        }
    }

    private static String field(String body, String name) {
        try {
            JsonNode node = JSON.readTree(body).path(name);
            return node.isMissingNode() || node.isNull() ? null : node.asText();
        } catch (IOException notJson) {
            return null;
        }
    }

    // ------------------------------------------------------------------ the sweep

    /** The run's state: the session, and what every request (a row's own or a supporting one) found. */
    private static String sessionCookie;
    private static String sessionCsrf;
    private static final List<String> REPORT = new ArrayList<>();
    private static final Map<String, Map<ValueClass, Integer>> LEAKS = new TreeMap<>();
    private static int requestCount;
    private static int occurrenceCount;
    private static final Set<String> MARKERS_SEEN = new TreeSet<>();

    /** A supporting request of a row: counted like any other, its status is not asserted. */
    private static Resp setupCall(String label, Req req) throws Exception {
        Resp resp = send(label, req, sessionCookie, sessionCsrf);
        record(label, resp);
        return resp;
    }

    @Test
    void noSeededRawValueSurvivesInAnyAiviewNonGetResponse() throws Exception {
        List<AiviewReachableRoutes.Endpoint> reachable = AiviewReachableRoutes.reachable();
        assertTrue(reachable.size() > 100, "aiview-reachable routes: " + reachable.size());
        Set<String> nonGet = new TreeSet<>();
        for (var r : reachable) if (!r.method().equals("GET")) nonGet.add(r.key());

        // fail-closed in both directions: every reachable non-GET route has a reviewed row, every row has a route
        Set<String> withoutRow = new TreeSet<>(nonGet);
        withoutRow.removeAll(TABLE.keySet());
        Set<String> withoutRoute = new TreeSet<>(TABLE.keySet());
        withoutRoute.removeAll(nonGet);
        assertEquals(Set.of(), withoutRow, "aiview-reachable non-GET routes without a reviewed row in TABLE");
        assertEquals(Set.of(), withoutRoute, "TABLE rows without an aiview-reachable non-GET route");

        sessionCookie = loginAsAiview();
        assertNotNull(sessionCookie);
        sessionCsrf = csrfToken(sessionCookie);
        assertTrue(!sessionCsrf.isEmpty(), "aiview csrf token");

        Ctx ctx = new Ctx(estate);
        List<String> wrongStatus = new ArrayList<>();
        int fired = 0;
        int skipped = 0;
        int covered = 0;
        int notCovered = 0;

        for (var entry : TABLE.entrySet()) {
            String key = entry.getKey();
            Row row = entry.getValue();
            if (row.action().equals("SKIP")) {
                skipped++;
                REPORT.add(String.format(Locale.ROOT, "AIVIEW_NONGET SKIP  %-70s reason=%s", key, row.note()));
                continue;
            }
            fired++;
            if (row.covered()) covered++; else notCovered++;
            if (key.equals("DELETE " + PA + "/cases/*")) {
                // a second case, created only to be deleted
                Resp made = ctx.setup(key + " (setup create)", Req.json("POST", PA + "/cases",
                        Map.of("title", "throwaway " + estate.cpMemberB().hostname())));
                ctx.state.put("caseIdToDelete", String.valueOf(field(made.body(), "case_id")));
            }
            for (Req req : row.requests().apply(ctx)) {
                Resp resp = send(key + (req.variant() == null ? "" : " (" + req.variant() + ")"), req, sessionCookie, sessionCsrf);
                Set<Integer> allowed = req.expected() == null ? row.statuses() : Set.of(req.expected());
                if (!allowed.contains(resp.status())) {
                    wrongStatus.add(key + " answered " + resp.status() + ", expected " + allowed);
                }
                String variant = req.variant() == null ? "" : " (" + req.variant() + ")";
                record(key + variant + (row.covered() ? "" : " [NOT COVERED]"), resp);
                captureIds(key, resp, ctx);
            }
            if (key.equals("PUT " + PA + "/cases/*/topology")) removeAnalysis(ctx);
            // after the create and the uploads: read the case and the list back, masked, with the raw-named children
            if (key.equals("PUT " + PA + "/telemetry/*")) {
                String caseTarget = PA + "/cases/" + ctx.state("caseId");
                for (String target : List.of(caseTarget, PA + "/cases")) {
                    Resp read = ctx.setup("GET " + (target.equals(caseTarget) ? PA + "/cases/*" : target) + " (read-back)",
                            Req.bare("GET", target));
                    if (read.status() != 200) wrongStatus.add("read-back of " + target.replace(ctx.state("caseId"), "*")
                            + " answered " + read.status());
                }
            }
        }

        assertPathQueryAnswersAndAudit(wrongStatus);

        REPORT.forEach(System.out::println);
        System.out.println("AIVIEW_NONGET_SUMMARY reachable_non_get_routes=" + nonGet.size() + " fired=" + fired
                + " skipped=" + skipped + " success_path_covered=" + covered + " refusal_only_not_covered=" + notCovered
                + " requests=" + requestCount + " seeded_values=" + estate.raw().size()
                + " surviving_raw_occurrences=" + occurrenceCount);

        Set<String> observed = new TreeSet<>();
        LEAKS.forEach((route, found) -> found.keySet().forEach(cls -> observed.add(route + " " + cls)));
        assertEquals(new TreeSet<>(MARKERS.keySet()), MARKERS_SEEN,
                "covered answers that must show seeded rows (by opaque id), or a zero count proves nothing");
        assertEquals(List.of(), wrongStatus, "every fired request must answer with one of its row's expected statuses");
        assertEquals(new TreeSet<>(KNOWN_LEAKS), observed,
                "seeded raw values surviving in aiview non-GET response bodies (route + value class); KNOWN_LEAKS must match exactly");
    }

    /** Counts, prints one line (route, status, value classes with counts, field paths) and remembers a finding. */
    private static void record(String label, Resp resp) {
        Map<String, ValueClass> raw = countedRaw;
        Map<ValueClass, Integer> found = new TreeMap<>(AiviewSweepEstate.count(resp.body(), raw));
        int endpoints = ipv6EndpointCount(resp.body());
        if (endpoints > 0) found.merge(ValueClass.ADDRESS, endpoints, Integer::sum);
        requestCount++;
        occurrenceCount += found.values().stream().mapToInt(Integer::intValue).sum();
        String routeKey = label.replace(" [NOT COVERED]", "").replace(" (setup create)", "").replace(" (read-back)", "");
        Function<Estate, String> marker = MARKERS.get(routeKey.replace(" (typed raw input)", ""));
        if (marker != null && resp.body().contains(marker.apply(estate))) MARKERS_SEEN.add(routeKey.replace(" (typed raw input)", ""));
        if (!found.isEmpty()) LEAKS.merge(routeKey, found, (a, b) -> {
            Map<ValueClass, Integer> merged = new TreeMap<>(a);
            b.forEach((k, v) -> merged.merge(k, v, Integer::sum));
            return merged;
        });
        REPORT.add(String.format(Locale.ROOT, "AIVIEW_NONGET FIRE  %3d %-70s ms=%d raw=%s%s", resp.status(), label,
                lastElapsedMillis, found.isEmpty() ? "0" : found.toString(), found.isEmpty() ? "" : " at=" + fieldsHolding(resp.body(), raw)));
    }

    /**
     * Occurrences of a planted IPv6 host of the analysis database written as {@code address:port}, the way the engine labels
     * a flow endpoint. The shared counter does not count an address followed by a colon (it would take the next group of a
     * longer address for a match), so this counts the endpoint form it leaves out; it is disjoint from the shared count.
     */
    private static int ipv6EndpointCount(String body) {
        int n = 0;
        for (String host : List.of(estate.ipv6Management(), analysisServerV6)) {
            Matcher m = Pattern.compile("(?<![0-9a-f:])" + Pattern.quote(host) + ":[0-9]+(?![0-9a-f:])",
                    Pattern.CASE_INSENSITIVE).matcher(body);
            while (m.find()) n++;
        }
        return n;
    }

    /** The JSON field paths whose text holds a seeded raw value (the path only, never the value; at most 8). */
    static List<String> fieldsHolding(String body, Map<String, ValueClass> raw) {
        List<String> out = new ArrayList<>();
        try {
            walk(JSON.readTree(body), "", raw, out);
        } catch (IOException notJson) {
            out.add("(not JSON)");
        }
        return out.size() > 8 ? out.subList(0, 8) : out;
    }

    private static void walk(JsonNode node, String path, Map<String, ValueClass> raw, List<String> out) {
        if (node.isObject()) {
            node.fields().forEachRemaining(f -> {
                // a raw value used as an object key is reported as the key position, never the key itself
                if (!AiviewSweepEstate.count(f.getKey(), raw).isEmpty() && !out.contains(path + "/{key}")) {
                    out.add(path + "/{key}");
                }
                walk(f.getValue(), path + "/" + f.getKey(), raw, out);
            });
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) walk(node.get(i), path + "/*", raw, out);
        } else if (node.isTextual() && (!AiviewSweepEstate.count(node.asText(), raw).isEmpty()
                || estate != null && ipv6EndpointCount(node.asText()) > 0) && !out.contains(path)) {
            out.add(path);
        }
    }

    /** The ids a later row needs from an earlier answer (never printed). */
    private static void captureIds(String key, Resp resp, Ctx ctx) {
        if (key.equals(PATH_QUERY) && resp.status() == 200) PATH_ANSWERS.add(resp.body());
        if (key.equals("POST " + PA + "/cases")) {
            String id = field(resp.body(), "case_id");
            if (id != null) ctx.state.put("caseId", id);
        } else if (key.equals("POST " + PA + "/cases/*/telemetry")) {
            String id = field(resp.body(), "telemetry_id");
            if (id != null) ctx.state.put("telemetryId", id);
        }
    }

    /** The counter, applied here to this test's own estate: every raw value of the estate is found in a body that holds it. */
    @Test
    void theCounterSeesTheSeededValuesOfThisEstate() {
        Estate e = Estate.generate();
        String body = "{\"a\":\"" + e.cpMemberA().hostname() + "\",\"b\":\"" + e.cpMemberA().managementAddress()
                + "\",\"c\":\"" + e.cpMemberA().serial() + "\",\"d\":\"" + e.principal() + "\",\"e\":\"FW-TANGO-04\"}";
        assertEquals(Map.of(ValueClass.HOSTNAME, 1, ValueClass.ADDRESS, 1, ValueClass.SERIAL, 1, ValueClass.PRINCIPAL, 1),
                AiviewSweepEstate.count(body, e.raw()));
        assertEquals(Map.of(), AiviewSweepEstate.count("{\"hostname\":\"FW-TANGO-04\",\"ip\":\"192.0.2.1\"}",
                Map.of(e.cpMemberA().hostname(), ValueClass.HOSTNAME)));
    }
}
