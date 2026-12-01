package com.securityexpert.nexus.ui2.service.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunNotification;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.device.ActionAffordanceView;
import com.securityexpert.nexus.ui2.service.device.DeviceWorkspaceAffordanceEvaluator;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.ScriptDetails;
import com.securityexpert.nexus.ui2.service.script.ScriptSecretScanner;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Seeded planted-value oracle for the aiview projection of the Script Execution routes (backlog
 * {@code script_execution_module} and {@code aiview_masking_leak_audit}; {@code SCRIPT_EXECUTION_CONTRACT.md};
 * AGENTS.md "Mandatory AIView inspection and post-parsing masking law").
 *
 * <p>The controller maps stored records to JSON and masks only {@code egress}, {@code run_as}, {@code requested_by} and
 * the actor fields itself; everything else rides on {@link PrivacyMaskingResponseBodyAdvice}. This test drives the real
 * {@link ScriptExecutionController} behind a stubbed {@link ScriptExecutionService}, passes each answer through the
 * advice's {@code beforeBodyWrite} exactly as production does, serialises it and searches the text. A fresh
 * pseudonymizer / IP masker / advice stack is built per HTTP answer, so no name registered by an earlier answer can hide
 * a leak of a later one (a cold process answering one request).</p>
 *
 * <p>Method: three fixed seeds each generate {@value #SCRIPTS_PER_SEED} script records (with versions) and up to three
 * run records per script, whose identity and free-text fields carry planted synthetic values (registered hostnames,
 * hostnames the estate does not know, IPv4 192.0.2.x / 198.51.100.x, IPv6 2001:db8::, actor fingerprints, user-shaped
 * run-as values, device ids, store references, output markers, and values no route may ever return). The same records are
 * answered once for an aiview caller and once for an ordinary caller; the second answer must still carry every planted
 * value (the test cannot pass by masking everything or by masking nothing). Failures name the seed, the answer, the
 * kind and the field, never the value.</p>
 *
 * <p>Documented pass-through (not a leak): {@code system:} and {@code migration:} actors, {@code role:} run-as tokens,
 * opaque device ids and the closed vocabularies. Opaque credential-store reference ids are pinned by the
 * {@code OBSERVED_} tests (a PO question).</p>
 */
class ScriptExecutionControllerAiviewProjectionOracleTest {

    private static final byte[] KEY = "script-oracle-key-0123456789abcd".getBytes(StandardCharsets.UTF_8);
    private static final long POOL_SEED = 1105L;
    private static final long[] SEEDS = {20261129L, 20261130L, 20261201L};
    private static final int SCRIPTS_PER_SEED = 300;
    private static final int FLOOR_PER_FIELD_KIND = 20;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String REDACTED_IP = "[REDACTED_IP]";

    enum Kind { HOST, UNENROLLED_HOST, IPV4, IPV6, ACTOR, USER_LIKE, SYSTEM_ACTOR, ROLE, DEVICE_ID, STORE_REF,
        OUTPUT_MARK, HIDDEN_VALUE }

    enum Answer { LIST, DETAIL, RUNS, RUN }

    /** Kinds that must never survive in an aiview answer. */
    private static final Set<Kind> MUST_NOT_SURVIVE = EnumSet.of(Kind.HOST, Kind.UNENROLLED_HOST, Kind.IPV4, Kind.IPV6,
            Kind.ACTOR, Kind.USER_LIKE, Kind.OUTPUT_MARK, Kind.HIDDEN_VALUE);

    private static final Set<Answer> SCRIPT_TOP = EnumSet.of(Answer.LIST, Answer.DETAIL);
    private static final Set<Answer> DETAIL_ONLY = EnumSet.of(Answer.DETAIL);
    private static final Set<Answer> RUN_BOTH = EnumSet.of(Answer.RUNS, Answer.RUN);
    private static final Set<Answer> RUN_ONLY = EnumSet.of(Answer.RUN);
    private static final Set<Answer> NOWHERE = EnumSet.noneOf(Answer.class);

    /** One planted value: where it was put, what it is and which answers of an ordinary caller must carry it. */
    private record Occurrence(String field, Kind kind, String raw, Set<Answer> shownTo, String scriptId, String runId) {
    }

    /** What the oracle knows about one egress list so a masked entry can be checked against its raw entry. */
    private record EgressMeta(List<String> raw, Set<Integer> withPort) {
    }

    private record ScriptCase(ScriptDetails details, List<ScriptRunRecord> runs, EgressMeta scriptEgress,
            Map<String, EgressMeta> runEgress) {
    }

    private static final List<String> HOSTS = hosts();
    private static final List<String> IPV4 = ipv4();
    private static final List<String> IPV6 = ipv6();
    private static final List<String> ACTORS = actors();
    private static final List<String> USERS = users();
    private static final List<String> DEVICE_IDS = ids("device", 200);
    private static final List<String> STORE_REFS = storeRefs();
    private static final List<String> PATTERN_CLASSES = List.of(ScriptSecretScanner.RULE_PRIVATE_KEY_MATERIAL,
            ScriptSecretScanner.RULE_CREDENTIAL_LITERAL);

    private static List<String> hosts() {
        List<String> out = new ArrayList<>();
        String[] prefixes = {"edge-", "fw-tango-", "FW-LAB", "lab-core-"};
        String[] suffixes = {".example.invalid", "", "-A", ".lab.invalid"};
        for (int i = 0; i < 120; i++) {
            out.add(prefixes[i % 4] + String.format("%03d", i) + suffixes[i % 4]);
        }
        return List.copyOf(out);
    }

    private static List<String> ipv4() {
        List<String> out = new ArrayList<>();
        for (int i = 10; i < 100; i++) {
            out.add("192.0.2." + i);
            out.add("198.51.100." + i);
        }
        return List.copyOf(out);
    }

    private static List<String> ipv6() {
        List<String> out = new ArrayList<>();
        for (int i = 1; i <= 100; i++) {
            out.add(String.format("2001:db8:%04x::%04x", i * 7, i));
        }
        return List.copyOf(out);
    }

    private static List<String> actors() {
        Random r = new Random(POOL_SEED);
        Set<String> out = new LinkedHashSet<>();
        while (out.size() < 300) {
            out.add("fp-" + String.format("%08x%08x", r.nextInt(), r.nextInt()));
        }
        return List.copyOf(out);
    }

    private static List<String> users() {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            out.add("svc-ops" + String.format("%02d", i));
        }
        return List.copyOf(out);
    }

    private static List<String> ids(String namespace, int n) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(UUID.nameUUIDFromBytes((namespace + i).getBytes(StandardCharsets.UTF_8)).toString());
        }
        return List.copyOf(out);
    }

    private static List<String> storeRefs() {
        List<String> out = new ArrayList<>();
        for (String id : ids("credref", 100)) {
            out.add("credref-" + id.substring(0, 12).replace("-", ""));
        }
        return List.copyOf(out);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The production stack, one per HTTP answer
    // ---------------------------------------------------------------------------------------------------------------

    private static final class Stack {
        final TopologyNamePseudonymizer names;
        final SubnetPreservingIpMasker ips;
        final PrivacyMaskingResponseBodyAdvice advice;
        final ScriptExecutionController controller;

        Stack(ScriptExecutionService service, DeviceWorkspaceAffordanceEvaluator affordances) {
            ips = new SubnetPreservingIpMasker(KEY);
            names = new TopologyNamePseudonymizer(KEY);
            advice = new PrivacyMaskingResponseBodyAdvice(ips, names);
            // Hostnames register the way a response registers them: through the pseudonymizer, five kinds in turn.
            for (int i = 0; i < HOSTS.size(); i++) {
                String raw = HOSTS.get(i);
                switch (i % 5) {
                    case 0 -> names.maskDeviceName(raw, null);
                    case 1 -> names.maskClusterName(raw);
                    case 2 -> names.maskVirtualSystem(raw, null);
                    case 3 -> names.maskDomainName(raw);
                    default -> names.maskManagedDeviceName(raw);
                }
            }
            controller = new ScriptExecutionController(service, names, ips);
            controller.useAffordances(affordances);
        }

        /** The controller answer passed through the advice as the servlet container does; the body as JSON text. */
        String answer(ResponseEntity<Map<String, Object>> entity, MockHttpServletRequest request, boolean viewer) {
            Object body = entity.getBody();
            MockHttpServletResponse servletResponse = new MockHttpServletResponse();
            Object written = advice.beforeBodyWrite(body, null, null, null, new ServletServerHttpRequest(request),
                    new ServletServerHttpResponse(servletResponse));
            if (viewer) {
                assertThat(servletResponse.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER))
                        .as("masked header").isEqualTo("true");
            }
            try {
                return JSON.writeValueAsString(written);
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static MockHttpServletRequest request(boolean viewer) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-oracle-caller");
        if (viewer) {
            request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        }
        return request;
    }

    private static DeviceWorkspaceAffordanceEvaluator permittingEvaluator() {
        DeviceWorkspaceAffordanceEvaluator evaluator = mock(DeviceWorkspaceAffordanceEvaluator.class);
        ActionAffordanceView permitted = new ActionAffordanceView(AuthzOutcome.PERMITTED, Optional.empty(),
                Optional.empty());
        Map<String, ActionAffordanceView> all = new LinkedHashMap<>();
        all.put(ActionRegistry.SCRIPT_WRITE, permitted);
        all.put(ActionRegistry.SCRIPT_RUN, permitted);
        all.put(ActionRegistry.SCRIPT_OUTPUT_READ, permitted);
        when(evaluator.evaluate(anyList(), any(), anyString(), anyString(), any())).thenReturn(all);
        return evaluator;
    }

    private static ScriptExecutionService stubbedService(List<ScriptCase> cases) {
        ScriptExecutionService service = mock(ScriptExecutionService.class);
        Map<String, ScriptCase> byScript = new HashMap<>();
        Map<String, ScriptRunRecord> byRun = new HashMap<>();
        for (ScriptCase c : cases) {
            byScript.put(c.details().script().scriptId(), c);
            for (ScriptRunRecord run : c.runs()) {
                byRun.put(run.jobId(), run);
            }
        }
        when(service.runnerAvailable()).thenReturn(true);
        when(service.list()).thenReturn(cases.stream().map(ScriptCase::details).toList());
        when(service.findById(anyString())).thenAnswer(inv -> Optional.ofNullable(byScript.get(inv.<String>getArgument(0)))
                .map(ScriptCase::details));
        when(service.listRuns(anyString(), anyInt())).thenAnswer(inv -> {
            ScriptCase c = byScript.get(inv.<String>getArgument(0));
            return c == null ? List.of() : c.runs();
        });
        when(service.findRun(anyString())).thenAnswer(inv -> Optional.ofNullable(byRun.get(inv.<String>getArgument(0))));
        when(service.lastFinishedRun(anyString())).thenAnswer(inv -> {
            ScriptCase c = byScript.get(inv.<String>getArgument(0));
            if (c == null) return Optional.empty();
            return c.runs().stream().filter(r -> r.finishedAt().isPresent()).findFirst();
        });
        when(service.auditOutputRead(anyString(), anyString())).thenReturn(true);
        return service;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Record generator
    // ---------------------------------------------------------------------------------------------------------------

    private static final class Generator {
        final Random r;
        final List<Occurrence> occurrences = new ArrayList<>();
        final List<ScriptCase> cases = new ArrayList<>();
        final Map<String, Integer> counts = new TreeMap<>();
        int unenrolledCounter;
        static final int UNENROLLED_POOL = 60;
        final List<String> unenrolledPool = new ArrayList<>();
        int markCounter;
        int storedTails;
        String curScript;
        String curRun;

        Generator(long seed) {
            this.r = new Random(seed);
        }

        <T> T pick(List<T> list) {
            return list.get(r.nextInt(list.size()));
        }

        String hex(int n) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n; i++) sb.append(Integer.toHexString(r.nextInt(16)));
            return sb.toString();
        }

        String plant(String field, Kind kind, String raw, Set<Answer> shownTo) {
            occurrences.add(new Occurrence(field, kind, raw, shownTo, curScript, curRun));
            counts.merge(field + "/" + kind, 1, Integer::sum);
            return raw;
        }

        /**
         * A host the estate does not know. The registry's per-kind pseudonym pool is finite and an exhausted pool fails
         * closed, so a seed plants at most {@value #UNENROLLED_POOL} distinct hosts and then reuses them.
         */
        String unenrolled() {
            if (unenrolledPool.size() >= UNENROLLED_POOL) return unenrolledPool.get(r.nextInt(unenrolledPool.size()));
            String host = "build-agent-" + (SEEDS.length * 1000 + unenrolledCounter++) + "-" + hex(4) + ".lab.invalid";
            unenrolledPool.add(host);
            return host;
        }

        String mark() {
            return "OUTMARK-" + (markCounter++) + "-" + hex(12);
        }

        /** Free text with a registered hostname, an address and sometimes a host the estate does not know. */
        String text(String field, Set<Answer> shownTo, String declaredUnenrolled) {
            String host = plant(field, Kind.HOST, pick(HOSTS), shownTo);
            String text;
            switch (r.nextInt(4)) {
                case 0 -> text = "connect to " + host + " (" + plant(field, Kind.IPV4, pick(IPV4), shownTo) + ") refused";
                case 1 -> text = host + " answered from " + plant(field, Kind.IPV6, pick(IPV6), shownTo) + " after retry";
                case 2 -> text = "nightly check of " + host + ", fallback " + plant(field, Kind.IPV4, pick(IPV4), shownTo);
                default -> text = "both " + host + " and " + plant(field, Kind.IPV4, pick(IPV4), shownTo) + " timed out";
            }
            if (declaredUnenrolled != null) {
                text = text + "; also " + plant(field, Kind.UNENROLLED_HOST, declaredUnenrolled, shownTo);
            }
            return text;
        }

        /** The egress list of a script or run: nine stored and malformed shapes. Returns raw entries and port checks. */
        EgressMeta egress(String field, Set<Answer> shownTo, String declaredUnenrolled) {
            List<String> raw = new ArrayList<>();
            Set<Integer> withPort = new HashSet<>();
            if (declaredUnenrolled != null) {
                // the host that the record's free text names is declared in its egress list, as a script's own host is
                withPort.add(raw.size());
                raw.add(plant(field, Kind.UNENROLLED_HOST, declaredUnenrolled, shownTo) + ":" + (1 + r.nextInt(65534)));
            }
            int n = 1 + r.nextInt(4);
            for (int i = 0; i < n; i++) {
                int port = 1 + r.nextInt(65534);
                switch (r.nextInt(9)) {
                    case 0 -> {
                        withPort.add(raw.size());
                        raw.add(plant(field, Kind.HOST, pick(HOSTS), shownTo) + ":" + port);
                    }
                    case 1 -> {
                        withPort.add(raw.size());
                        String ip = plant(field, Kind.IPV4, pick(IPV4), shownTo);
                        raw.add(ip + ":" + port);
                    }
                    case 2 -> {
                        withPort.add(raw.size());
                        String ip = plant(field, Kind.IPV6, pick(IPV6), shownTo);
                        raw.add("[" + ip + "]:" + port);
                    }
                    case 3 -> raw.add(plant(field, Kind.HOST, pick(HOSTS), shownTo));
                    case 4 -> raw.add(plant(field, Kind.HOST, pick(HOSTS), shownTo) + ":7:" + port); // one fixed extra segment: each distinct text takes a domain pseudonym, and the pool is finite
                    case 5 -> raw.add(plant(field, Kind.IPV6, pick(IPV6), shownTo));
                    case 6 -> {
                        withPort.add(raw.size());
                        raw.add(plant(field, Kind.UNENROLLED_HOST, unenrolled(), shownTo) + ":" + port);
                    }
                    case 7 -> raw.add(plant(field, Kind.UNENROLLED_HOST, unenrolled(), shownTo));
                    default -> raw.add(plant(field, Kind.IPV4, pick(IPV4), shownTo));
                }
            }
            // the list must be exactly what the stored record holds: a duplicate entry stays (the record is what it is)
            return new EgressMeta(raw, withPort);
        }

        List<String> deviceTargets(String field, Set<Answer> shownTo) {
            List<String> out = new ArrayList<>();
            int n = r.nextInt(4);
            for (int i = 0; i < n; i++) {
                if (r.nextInt(3) == 0) {
                    out.add(plant(field, Kind.HOST, pick(HOSTS), shownTo));
                } else {
                    out.add(plant(field, Kind.DEVICE_ID, pick(DEVICE_IDS), shownTo));
                }
            }
            return out;
        }

        List<String> credentialRefs(String field, Set<Answer> shownTo) {
            List<String> out = new ArrayList<>();
            int n = r.nextInt(4);
            for (int i = 0; i < n; i++) {
                if (r.nextInt(3) == 0) {
                    out.add(plant(field, Kind.HOST, pick(HOSTS), shownTo));
                } else {
                    out.add(plant(field, Kind.STORE_REF, pick(STORE_REFS), shownTo));
                }
            }
            return out;
        }

        /** An actor field: a fingerprint, or a system / migration actor that passes by design. */
        String actor(String field, Set<Answer> shownTo) {
            int m = r.nextInt(10);
            if (m < 6) return plant(field, Kind.ACTOR, pick(ACTORS), shownTo);
            if (m < 8) return plant(field, Kind.SYSTEM_ACTOR, "system:scheduler", shownTo);
            return plant(field, Kind.SYSTEM_ACTOR, "migration:V266", shownTo);
        }

        String runAs(String field, Set<Answer> shownTo) {
            int m = r.nextInt(10);
            if (m < 5) return plant(field, Kind.ROLE, pick(List.of("role:operator", "role:viewer", "role:replay_viewer")), shownTo);
            if (m < 8) return plant(field, Kind.USER_LIKE, pick(USERS), shownTo);
            return plant(field, Kind.ACTOR, pick(ACTORS), shownTo);
        }

        ScriptCase script(int index) {
            String scriptId = "scr-" + UUID.nameUUIDFromBytes(("script" + index + r.nextLong()).getBytes(StandardCharsets.UTF_8));
            curScript = scriptId;
            curRun = null;
            String declared = r.nextInt(3) == 0 ? unenrolled() : null;
            String name = switch (r.nextInt(4)) {
                case 0 -> "weekly-report-" + index;
                default -> text("name", SCRIPT_TOP, declared);
            };
            // a script of the first kind carries no planted name; the egress below still plants its own values
            EgressMeta scriptEgress = egress("egress", SCRIPT_TOP, declared);
            List<String> targets = deviceTargets("egress_device_targets", SCRIPT_TOP);
            List<String> refs = credentialRefs("credential_refs", SCRIPT_TOP);
            int currentVersion = 1 + r.nextInt(3);
            String runAs = runAs("run_as", SCRIPT_TOP);
            String createdBy = actor("created_by_actor_fingerprint", SCRIPT_TOP);
            Instant created = Instant.parse("2026-11-01T03:00:00Z").plusSeconds(r.nextInt(100000));

            List<ScriptVersionRecord> versions = new ArrayList<>();
            for (int v = currentVersion; v >= 1; v--) {
                List<ScriptSecretFinding> findings = new ArrayList<>();
                int nf = r.nextInt(3);
                for (int i = 0; i < nf; i++) {
                    findings.add(new ScriptSecretFinding(1 + r.nextInt(60), pick(PATTERN_CLASSES)));
                    counts.merge("secret_findings/PATTERN_CLASS", 1, Integer::sum);
                }
                String hidden = plant("artefact_ref", Kind.HIDDEN_VALUE, "artefact://HIDDEN-" + hex(16), NOWHERE);
                String hiddenKey = plant("key_id", Kind.HIDDEN_VALUE, "HIDDENKEY-" + hex(12), NOWHERE);
                String hiddenWrapped = "HIDDENWRAP-" + hex(10);
                plant("wrapped_data_key", Kind.HIDDEN_VALUE, hiddenWrapped, NOWHERE);
                versions.add(new ScriptVersionRecord(scriptId, v, hex(64), 10L + r.nextInt(5000), hidden, hiddenKey,
                        hiddenWrapped.getBytes(StandardCharsets.UTF_8), findings,
                        credentialRefs("versions.credential_refs", DETAIL_ONLY),
                        deviceTargets("versions.egress_device_targets", DETAIL_ONLY),
                        actor("versions.created_by", DETAIL_ONLY), created.plusSeconds(v)));
            }
            ScriptRecord script = new ScriptRecord(scriptId, name, "SHELL", currentVersion, r.nextBoolean(),
                    r.nextBoolean() ? Optional.of("0 3 * * *") : Optional.empty(), 30 + r.nextInt(600),
                    scriptEgress.raw(), targets, refs, pick(List.of("none", "syslog", "smtp", "both")), runAs, createdBy,
                    created, created.plusSeconds(60), r.nextBoolean());

            List<String> warnings = new ArrayList<>();
            ScriptVersionRecord latest = versions.get(0);
            if (!latest.secretFindings().isEmpty()) {
                warnings.add(ScriptSecretScanner.formatWarning(latest.secretFindings()));
                counts.merge("warnings/PATTERN_CLASS", 1, Integer::sum);
            }
            if (!targets.isEmpty()) {
                // the same sentence the service builds: the target list is printed into it
                warnings.add("Declared egress targets enrolled device management address(es) " + targets
                        + "; this is a direct path outside Overwatch command gates and will be recorded on each run.");
                for (String target : targets) {
                    Kind kind = DEVICE_IDS.contains(target) ? Kind.DEVICE_ID : Kind.HOST;
                    occurrences.add(new Occurrence("warnings", kind, target, SCRIPT_TOP, curScript, null));
                    counts.merge("warnings/" + kind, 1, Integer::sum);
                }
            }
            if (r.nextInt(3) == 0) {
                warnings.add(text("warnings", SCRIPT_TOP, null));
            }

            List<ScriptRunRecord> runs = new ArrayList<>();
            Map<String, EgressMeta> runEgress = new LinkedHashMap<>();
            int nr = r.nextInt(4);
            for (int i = 0; i < nr; i++) {
                runs.add(run(scriptId, currentVersion, i, runEgress));
            }
            curRun = null;
            return new ScriptCase(new ScriptDetails(script, versions, List.of(created.plusSeconds(86400)),
                    List.copyOf(warnings)), runs, scriptEgress, runEgress);
        }

        ScriptRunRecord run(String scriptId, int version, int i, Map<String, EgressMeta> runEgress) {
            String jobId = "job-" + UUID.nameUUIDFromBytes((scriptId + i + r.nextLong()).getBytes(StandardCharsets.UTF_8));
            curRun = jobId;
            String declared = r.nextInt(3) == 0 ? unenrolled() : null;
            boolean failed = r.nextInt(3) == 0;
            boolean finished = r.nextInt(5) != 0;
            Instant requested = Instant.parse("2026-11-20T03:00:00Z").plusSeconds(r.nextInt(100000));
            String runAs = runAs("run_as", RUN_BOTH);
            String requestedBy = actor("requested_by", RUN_BOTH);
            EgressMeta egress = egress("egress", RUN_BOTH, declared);
            runEgress.put(jobId, egress);
            List<String> targets = deviceTargets("egress_device_targets", RUN_BOTH);
            List<String> used = credentialRefs("credential_refs_used", RUN_BOTH);
            Optional<String> failure = failed ? Optional.of(text("failure_reason", RUN_BOTH, declared)) : Optional.empty();
            Optional<String> tail = Optional.empty();
            if (r.nextInt(4) != 0) {
                String mark = plant("output_tail", Kind.OUTPUT_MARK, mark(), RUN_ONLY);
                String tailHost = plant("output_tail", Kind.HOST, pick(HOSTS), RUN_ONLY);
                String tailIp = plant("output_tail", Kind.IPV4, pick(IPV4), RUN_ONLY);
                tail = Optional.of("stdout " + mark + " reached " + tailHost + " at " + tailIp);
                storedTails++;
            }
            String sessionId = plant("session_id", Kind.HIDDEN_VALUE, "HIDDENSESSION-" + hex(10), NOWHERE);
            String outRef = plant("output_artefact_ref", Kind.HIDDEN_VALUE, "artefact://HIDDENOUT-" + hex(12), NOWHERE);
            String outKey = plant("output_key_id", Kind.HIDDEN_VALUE, "HIDDENOUTKEY-" + hex(8), NOWHERE);
            Optional<ScriptRunNotification> notification = Optional.empty();
            if (finished && r.nextBoolean()) {
                notification = Optional.of(new ScriptRunNotification(ScriptRunNotification.SENT, Optional.empty(),
                        ScriptRunNotification.SKIPPED, Optional.of(ScriptRunNotification.CODE_NO_RECIPIENTS),
                        requested.plusSeconds(90)));
                counts.merge("notification/CODE", 1, Integer::sum);
            }
            return new ScriptRunRecord(jobId, scriptId, version, finished ? (failed ? "FAILED" : "COMPLETED") : "EXECUTING",
                    finished ? Optional.of(failed ? "FAILURE" : "SUCCESS") : Optional.empty(),
                    pick(List.of("MANUAL", "SCHEDULED")), Optional.empty(), runAs, requestedBy, requested,
                    Optional.of(requested.plusSeconds(2)), finished ? Optional.of(requested.plusSeconds(62)) : Optional.empty(),
                    finished ? Optional.of(60000L) : Optional.empty(), finished ? Optional.of(failed ? 1 : 0) : Optional.empty(),
                    r.nextInt(900), r.nextInt(90), false, false, Optional.of(outRef), Optional.of(outKey),
                    "HIDDENWRAP".getBytes(StandardCharsets.UTF_8), Optional.of(hex(64)), Optional.of(1000L + r.nextInt(9000)),
                    tail, egress.raw(), targets, used, Optional.of(sessionId), failure, notification);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Answers
    // ---------------------------------------------------------------------------------------------------------------

    private record Answers(Map<Answer, String> text, Map<Answer, List<JsonNode>> nodes, Map<Answer, Map<String, String>> items) {
    }

    private static Answers answers(List<ScriptCase> cases, boolean viewer) throws Exception {
        ScriptExecutionService service = stubbedService(cases);
        DeviceWorkspaceAffordanceEvaluator evaluator = permittingEvaluator();
        Map<Answer, StringBuilder> text = new EnumMap<>(Answer.class);
        Map<Answer, List<JsonNode>> nodes = new EnumMap<>(Answer.class);
        Map<Answer, Map<String, String>> items = new EnumMap<>(Answer.class);
        for (Answer a : Answer.values()) {
            text.put(a, new StringBuilder());
            nodes.put(a, new ArrayList<>());
            items.put(a, new HashMap<>());
        }
        // An ordinary caller's answer never reads the maskers: one stack serves it. The aiview answers each get a
        // cold stack, so a name registered while answering one request cannot hide a leak in the next.
        Stack shared = viewer ? null : new Stack(service, evaluator);
        Stack list = viewer ? new Stack(service, evaluator) : shared;
        MockHttpServletRequest listRequest = request(viewer);
        JsonNode listNode = record1(text, nodes, Answer.LIST, list.answer(list.controller.list(listRequest), listRequest, viewer));
        for (JsonNode item : listNode.get("scripts")) {
            items.get(Answer.LIST).put(item.get("script_id").asText(), item.toString());
        }
        for (ScriptCase c : cases) {
            String id = c.details().script().scriptId();
            Stack detail = viewer ? new Stack(service, evaluator) : shared;
            MockHttpServletRequest detailRequest = request(viewer);
            JsonNode d = record1(text, nodes, Answer.DETAIL, detail.answer(detail.controller.get(id, detailRequest), detailRequest, viewer));
            items.get(Answer.DETAIL).put(id, d.toString());
            Stack runs = viewer ? new Stack(service, evaluator) : shared;
            MockHttpServletRequest runsRequest = request(viewer);
            JsonNode rs = record1(text, nodes, Answer.RUNS, runs.answer(runs.controller.listRuns(id, runsRequest), runsRequest, viewer));
            items.get(Answer.RUNS).put(id, rs.toString());
            for (ScriptRunRecord run : c.runs()) {
                Stack one = viewer ? new Stack(service, evaluator) : shared;
                MockHttpServletRequest runRequest = request(viewer);
                JsonNode r = record1(text, nodes, Answer.RUN, one.answer(one.controller.getRun(run.jobId(), runRequest), runRequest, viewer));
                items.get(Answer.RUN).put(run.jobId(), r.toString());
            }
        }
        Map<Answer, String> flat = new EnumMap<>(Answer.class);
        text.forEach((k, v) -> flat.put(k, v.toString()));
        return new Answers(flat, nodes, items);
    }

    private static JsonNode record1(Map<Answer, StringBuilder> text, Map<Answer, List<JsonNode>> nodes, Answer a, String json)
            throws Exception {
        text.get(a).append(json).append('\n');
        JsonNode node = JSON.readTree(json);
        nodes.get(a).add(node);
        return node;
    }

    private static final Map<String, Pattern> BOUNDARY = new HashMap<>();

    /** True when {@code raw} stands in {@code haystack} as a whole token (a longer address or name does not count). */
    private static boolean contains(String haystack, String raw, Kind kind) {
        if (haystack.indexOf(raw) < 0) {
            return false;
        }
        Pattern pattern = BOUNDARY.computeIfAbsent(kind + "/" + raw, k -> Pattern.compile(switch (kind) {
            case IPV4 -> "(?<![0-9])" + Pattern.quote(raw) + "(?![0-9])";
            case IPV6 -> "(?<![0-9A-Fa-f:])" + Pattern.quote(raw) + "(?![0-9A-Fa-f:])";
            default -> "(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])";
        }));
        return pattern.matcher(haystack).find();
    }

    private static Generator generate(long seed) {
        Generator g = new Generator(seed);
        for (int i = 0; i < SCRIPTS_PER_SEED; i++) {
            g.cases.add(g.script(i));
        }
        return g;
    }

    /** One seed's records and their two answers, computed once and shared by every test of this class. */
    private record Computed(Generator generator, Answers masked, Answers plain) {
    }

    private static final Map<Long, Computed> COMPUTED = new HashMap<>();

    private static synchronized Computed computed(long seed) throws Exception {
        Computed c = COMPUTED.get(seed);
        if (c == null) {
            Generator g = generate(seed);
            c = new Computed(g, answers(g.cases, true), answers(g.cases, false));
            COMPUTED.put(seed, c);
        }
        return c;
    }

    /** Every planted must-not-survive value that stands in an answer; one line per (answer, field, kind). */
    private static List<String> survivors(long seed, Generator g, Answers answers) {
        Map<String, List<Occurrence>> byRaw = new LinkedHashMap<>();
        for (Occurrence o : g.occurrences) {
            if (MUST_NOT_SURVIVE.contains(o.kind())) {
                byRaw.computeIfAbsent(o.kind() + "/" + o.raw(), k -> new ArrayList<>()).add(o);
            }
        }
        Set<String> out = new LinkedHashSet<>();
        for (List<Occurrence> same : byRaw.values()) {
            Occurrence first = same.get(0);
            for (Answer a : Answer.values()) {
                if (contains(answers.text().get(a), first.raw(), first.kind())) {
                    for (Occurrence o : same) {
                        out.add("seed " + seed + " answer " + a + " field " + o.field() + " kind " + o.kind());
                    }
                }
            }
        }
        return new ArrayList<>(out);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The oracle
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void noPlantedRawValueSurvivesInAnyAiviewAnswerAndTheOrdinaryAnswerStillCarriesEveryValue() throws Exception {
        Set<Kind> canary = EnumSet.noneOf(Kind.class);
        for (long seed : SEEDS) {
            Computed comp = computed(seed);
            Generator g = comp.generator();

            // 1. leak search: every planted value of a must-not-survive kind is absent from every aiview answer
            assertThat(survivors(seed, g, comp.masked())).as("planted values that survive the aiview projection").isEmpty();

            // 2. the ordinary answer carries every planted value in the record and answer it was planted in
            List<String> missing = new ArrayList<>();
            Set<String> seenMissing = new HashSet<>();
            for (Occurrence o : g.occurrences) {
                for (Answer a : o.shownTo()) {
                    String key = a == Answer.RUN ? o.runId() : o.scriptId();
                    String text = comp.plain().items().get(a).get(key);
                    if ((text == null || !text.contains(o.raw())) && seenMissing.add(a + "/" + o.field() + "/" + o.kind())) {
                        missing.add("seed " + seed + " answer " + a + " field " + o.field() + " kind " + o.kind());
                    }
                }
            }
            assertThat(missing).as("planted values missing from the ordinary answer").isEmpty();

            // 3. the same search finds the values in the ordinary answer: the search itself can fail (canary)
            for (Occurrence o : g.occurrences) {
                if (MUST_NOT_SURVIVE.contains(o.kind()) && !o.shownTo().isEmpty()
                        && contains(comp.plain().text().get(o.shownTo().iterator().next()), o.raw(), o.kind())) {
                    canary.add(o.kind());
                }
            }

            // 4. values no route may ever return are absent from the ordinary answer too
            for (Occurrence o : g.occurrences) {
                if (o.kind() != Kind.HIDDEN_VALUE) continue;
                for (Answer a : Answer.values()) {
                    assertThat(comp.plain().text().get(a).contains(o.raw()))
                            .as("seed %d answer %s field %s is a stored-only value", seed, a, o.field()).isFalse();
                }
            }

            // 5. the masked projection is not the unmasked one for the same records
            for (Answer a : Answer.values()) {
                assertThat(comp.masked().text().get(a)).as("answer %s differs for aiview", a).isNotEqualTo(comp.plain().text().get(a));
            }
        }
        assertThat(canary).as("the leak search found a value of every kind in the ordinary answer")
                .containsExactlyInAnyOrder(Kind.HOST, Kind.UNENROLLED_HOST, Kind.IPV4, Kind.IPV6, Kind.ACTOR,
                        Kind.USER_LIKE, Kind.OUTPUT_MARK);
    }

    @Test
    void outputTailIsNullForAiviewEvenWhenStoredAndPresentForAnOrdinaryCallerWithTheRight() throws Exception {
        for (long seed : SEEDS) {
            Computed comp = computed(seed);
            Generator g = comp.generator();
            Answers masked = comp.masked();
            Answers plain = comp.plain();
            int stored = 0;
            int visibleToPlain = 0;
            List<ScriptRunRecord> runs = g.cases.stream().flatMap(c -> c.runs().stream()).toList();
            for (int i = 0; i < runs.size(); i++) {
                JsonNode m = masked.nodes().get(Answer.RUN).get(i);
                JsonNode p = plain.nodes().get(Answer.RUN).get(i);
                assertThat(m.get("job_id").asText()).isEqualTo(runs.get(i).jobId());
                assertThat(m.has("output_tail")).as("seed %d run %d carries the key", seed, i).isTrue();
                assertThat(m.get("output_tail").isNull()).as("seed %d run %d masked output_tail is null", seed, i).isTrue();
                if (runs.get(i).outputTail().isPresent()) {
                    stored++;
                    if (!p.get("output_tail").isNull()) visibleToPlain++;
                }
            }
            for (JsonNode run : masked.nodes().get(Answer.RUNS)) {
                for (JsonNode item : run.get("runs")) {
                    assertThat(item.get("output_tail").isNull()).isTrue();
                }
            }
            assertThat(stored).as("seed %d floor: stored tails", seed).isGreaterThanOrEqualTo(100);
            assertThat(visibleToPlain).as("the ordinary answer does carry the stored tail").isEqualTo(stored);
        }
    }

    @Test
    void aMaskedEgressEntryKeepsItsPortAndTheListKeepsItsLength() throws Exception {
        int checkedPorts = 0;
        for (long seed : SEEDS) {
            Computed comp = computed(seed);
            Generator g = comp.generator();
            Answers masked = comp.masked();
            JsonNode list = masked.nodes().get(Answer.LIST).get(0).get("scripts");
            JsonNode runsAll = null;
            for (int i = 0; i < g.cases.size(); i++) {
                ScriptCase c = g.cases.get(i);
                checkedPorts += checkEgress(seed, "script list", list.get(i).get("egress"), c.scriptEgress());
                checkedPorts += checkEgress(seed, "script detail", masked.nodes().get(Answer.DETAIL).get(i).get("egress"),
                        c.scriptEgress());
                JsonNode runs = masked.nodes().get(Answer.RUNS).get(i).get("runs");
                assertThat(runs.size()).isEqualTo(c.runs().size());
                for (int j = 0; j < c.runs().size(); j++) {
                    checkedPorts += checkEgress(seed, "runs list", runs.get(j).get("egress"),
                            c.runEgress().get(c.runs().get(j).jobId()));
                }
            }
        }
        assertThat(checkedPorts).as("floor: masked entries whose port was checked").isGreaterThanOrEqualTo(1000);
    }

    private static int checkEgress(long seed, String where, JsonNode maskedList, EgressMeta meta) {
        assertThat(maskedList.size()).as("seed %d %s egress length", seed, where).isEqualTo(meta.raw().size());
        int checked = 0;
        for (int i = 0; i < meta.raw().size(); i++) {
            if (!meta.withPort().contains(i)) continue;
            String raw = meta.raw().get(i);
            String port = raw.substring(raw.lastIndexOf(':') + 1);
            assertThat(maskedList.get(i).asText()).as("seed %d %s egress entry %d keeps its port", seed, where, i)
                    .endsWith(":" + port);
            checked++;
        }
        return checked;
    }

    @Test
    void systemAndMigrationActorsAndRoleTokensPassUnchangedAndOtherActorsBecomeTokens() throws Exception {
        int systemChecked = 0;
        int roleChecked = 0;
        int tokenChecked = 0;
        for (long seed : SEEDS) {
            Computed comp = computed(seed);
            Generator g = comp.generator();
            Answers masked = comp.masked();
            JsonNode list = masked.nodes().get(Answer.LIST).get(0).get("scripts");
            List<ScriptRunRecord> runs = g.cases.stream().flatMap(c -> c.runs().stream()).toList();
            for (int i = 0; i < g.cases.size(); i++) {
                ScriptRecord s = g.cases.get(i).details().script();
                for (JsonNode item : List.of(list.get(i), masked.nodes().get(Answer.DETAIL).get(i))) {
                    String actor = item.get("created_by_actor_fingerprint").asText();
                    String runAs = item.get("run_as").asText();
                    if (s.createdByActorFingerprint().startsWith("system:") || s.createdByActorFingerprint().startsWith("migration:")) {
                        assertThat(actor).isEqualTo(s.createdByActorFingerprint());
                        systemChecked++;
                    } else {
                        assertThat(actor).startsWith("USR-");
                        tokenChecked++;
                    }
                    if (s.runAs().startsWith("role:")) {
                        assertThat(runAs).isEqualTo(s.runAs());
                        roleChecked++;
                    } else {
                        assertThat(runAs).startsWith("USR-");
                        tokenChecked++;
                    }
                }
                for (JsonNode v : masked.nodes().get(Answer.DETAIL).get(i).get("versions")) {
                    String by = v.get("created_by").asText();
                    if (by.startsWith("system:") || by.startsWith("migration:")) {
                        systemChecked++;
                    } else {
                        assertThat(by).startsWith("USR-");
                        tokenChecked++;
                    }
                }
            }
            for (int i = 0; i < runs.size(); i++) {
                ScriptRunRecord r = runs.get(i);
                JsonNode m = masked.nodes().get(Answer.RUN).get(i);
                if (r.requestedBy().startsWith("system:") || r.requestedBy().startsWith("migration:")) {
                    assertThat(m.get("requested_by").asText()).isEqualTo(r.requestedBy());
                    systemChecked++;
                } else {
                    assertThat(m.get("requested_by").asText()).startsWith("USR-");
                    tokenChecked++;
                }
                if (r.runAs().startsWith("role:")) {
                    assertThat(m.get("run_as").asText()).isEqualTo(r.runAs());
                    roleChecked++;
                } else {
                    assertThat(m.get("run_as").asText()).startsWith("USR-");
                    tokenChecked++;
                }
            }
        }
        assertThat(systemChecked).as("floor: system / migration actors").isGreaterThanOrEqualTo(FLOOR_PER_FIELD_KIND);
        assertThat(roleChecked).as("floor: role tokens").isGreaterThanOrEqualTo(FLOOR_PER_FIELD_KIND);
        assertThat(tokenChecked).as("floor: actor tokens").isGreaterThanOrEqualTo(FLOOR_PER_FIELD_KIND);
    }

    @Test
    void closedVocabulariesAndCountsAreIdenticalForAiviewAndTheOrdinaryCaller() throws Exception {
        Set<String> scriptKeys = Set.of("script_id", "kind", "current_version", "sha256", "size_bytes", "secret_findings",
                "enabled", "schedule", "next_five_fires", "timeout_s", "notify", "notify_mail_on_failure_only", "created_at",
                "updated_at", "last_run_outcome", "last_run_at", "runner_available");
        Set<String> runKeys = Set.of("job_id", "run_id", "script_id", "version", "state", "outcome", "trigger_kind",
                "scheduled_slot", "requested_at", "started_at", "finished_at", "duration_ms", "exit_code", "stdout_bytes",
                "stderr_bytes", "stdout_truncated", "stderr_truncated", "has_output", "output_sha256", "output_size_bytes",
                "notification");
        int compared = 0;
        for (long seed : SEEDS) {
            Computed comp = computed(seed);
            Generator g = comp.generator();
            Answers masked = comp.masked();
            Answers plain = comp.plain();
            JsonNode mList = masked.nodes().get(Answer.LIST).get(0);
            JsonNode pList = plain.nodes().get(Answer.LIST).get(0);
            assertThat(mList.get("masked").asBoolean()).as("masked flag, aiview list").isTrue();
            assertThat(pList.get("masked").asBoolean()).as("masked flag, ordinary list").isFalse();
            assertThat(mList.get("can_write").asBoolean()).isFalse();
            assertThat(mList.get("can_run").asBoolean()).isFalse();
            assertThat(mList.get("can_read_output").asBoolean()).isFalse();
            assertThat(pList.get("can_read_output").asBoolean()).isTrue();
            for (int i = 0; i < g.cases.size(); i++) {
                compared += sameKeys(seed, "list", mList.get("scripts").get(i), pList.get("scripts").get(i), scriptKeys);
                compared += sameKeys(seed, "detail", masked.nodes().get(Answer.DETAIL).get(i),
                        plain.nodes().get(Answer.DETAIL).get(i), scriptKeys);
                JsonNode mv = masked.nodes().get(Answer.DETAIL).get(i).get("versions");
                JsonNode pv = plain.nodes().get(Answer.DETAIL).get(i).get("versions");
                for (int v = 0; v < mv.size(); v++) {
                    compared += sameKeys(seed, "version", mv.get(v), pv.get(v),
                            Set.of("version", "sha256", "size_bytes", "secret_findings", "created_at"));
                }
            }
            List<ScriptRunRecord> runs = g.cases.stream().flatMap(c -> c.runs().stream()).toList();
            for (int i = 0; i < runs.size(); i++) {
                compared += sameKeys(seed, "run", masked.nodes().get(Answer.RUN).get(i), plain.nodes().get(Answer.RUN).get(i),
                        runKeys);
            }
        }
        assertThat(compared).as("floor: compared closed fields").isGreaterThanOrEqualTo(10000);
    }

    private static int sameKeys(long seed, String where, JsonNode masked, JsonNode plain, Set<String> keys) {
        int n = 0;
        for (String key : keys) {
            assertThat(masked.has(key)).as("seed %d %s key %s present", seed, where, key).isTrue();
            assertThat(masked.get(key)).as("seed %d %s key %s identical", seed, where, key).isEqualTo(plain.get(key));
            n++;
        }
        return n;
    }

    @Test
    void floorEveryPlantedFieldAndKindWasExercised() throws Exception {
        Map<String, Integer> total = new TreeMap<>();
        for (long seed : SEEDS) {
            Generator g = computed(seed).generator();
            g.counts.forEach((k, v) -> total.merge(k, v, Integer::sum));
        }
        List<String> required = List.of(
                "name/HOST", "name/IPV4", "name/IPV6",
                "egress/HOST", "egress/IPV4", "egress/IPV6", "egress/UNENROLLED_HOST",
                "egress_device_targets/HOST", "egress_device_targets/DEVICE_ID",
                "credential_refs/HOST", "credential_refs/STORE_REF",
                "run_as/ROLE", "run_as/USER_LIKE", "run_as/ACTOR",
                "created_by_actor_fingerprint/ACTOR", "created_by_actor_fingerprint/SYSTEM_ACTOR",
                "warnings/HOST", "warnings/IPV4", "warnings/DEVICE_ID", "warnings/PATTERN_CLASS",
                "secret_findings/PATTERN_CLASS",
                "versions.credential_refs/HOST", "versions.credential_refs/STORE_REF",
                "versions.egress_device_targets/HOST", "versions.egress_device_targets/DEVICE_ID",
                "versions.created_by/ACTOR", "versions.created_by/SYSTEM_ACTOR",
                "requested_by/ACTOR", "requested_by/SYSTEM_ACTOR",
                "failure_reason/HOST", "failure_reason/IPV4", "failure_reason/IPV6", "failure_reason/UNENROLLED_HOST",
                "credential_refs_used/HOST", "credential_refs_used/STORE_REF",
                "output_tail/OUTPUT_MARK", "output_tail/HOST", "output_tail/IPV4",
                "artefact_ref/HIDDEN_VALUE", "key_id/HIDDEN_VALUE", "wrapped_data_key/HIDDEN_VALUE",
                "session_id/HIDDEN_VALUE", "output_artefact_ref/HIDDEN_VALUE", "output_key_id/HIDDEN_VALUE",
                "notification/CODE");
        for (String key : required) {
            assertThat(total.getOrDefault(key, 0)).as("floor for %s", key).isGreaterThanOrEqualTo(FLOOR_PER_FIELD_KIND);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Hand-built records: the fixes and the pinned observations
    // ---------------------------------------------------------------------------------------------------------------

    private static final String UNKNOWN_HOST = "build-agent-7.lab.invalid";
    private static final String OTHER_UNKNOWN_HOST = "build-agent-8.lab.invalid";
    private static final String WITHHELD = ScriptExecutionController.WITHHELD;

    /** One script with one version and one run; every identity field is the caller's. */
    private static ScriptCase fixedCase(String name, List<String> egress, List<String> targets, List<String> refs,
            String failure) {
        String scriptId = "scr-fixed-0001";
        Instant at = Instant.parse("2026-11-20T03:00:00Z");
        ScriptVersionRecord version = new ScriptVersionRecord(scriptId, 1, "0".repeat(64), 100L, "artefact://hidden", "hidden-key",
                "hidden".getBytes(StandardCharsets.UTF_8), List.of(), refs, targets, "system:scheduler", at);
        ScriptRecord script = new ScriptRecord(scriptId, name, "SHELL", 1, true, Optional.empty(), 60, egress, targets, refs,
                "none", "role:operator", "system:scheduler", at, at, false);
        ScriptRunRecord run = new ScriptRunRecord("job-fixed-0001", scriptId, 1, "FAILED", Optional.of("FAILURE"), "MANUAL",
                Optional.empty(), "role:operator", "system:scheduler", at, Optional.of(at), Optional.of(at.plusSeconds(5)),
                Optional.of(5000L), Optional.of(1), 1, 1, false, false, Optional.empty(), Optional.empty(), null,
                Optional.empty(), Optional.empty(), Optional.empty(), egress, targets, refs, Optional.empty(),
                Optional.ofNullable(failure));
        return new ScriptCase(new ScriptDetails(script, List.of(version), List.of(), List.of()), List.of(run), null, Map.of());
    }

    private static JsonNode oneRun(ScriptCase c, boolean viewer) throws Exception {
        return answers(List.of(c), viewer).nodes().get(Answer.RUN).get(0);
    }

    private static JsonNode oneScript(ScriptCase c, boolean viewer) throws Exception {
        return answers(List.of(c), viewer).nodes().get(Answer.DETAIL).get(0);
    }

    private static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(n -> out.add(n.asText()));
        return out;
    }

    @Test
    void aFailureReasonThatIsNotAClosedTokenIsWithheldForAiviewAndUnchangedForAnOrdinaryCaller() throws Exception {
        for (String token : List.of("TIMED_OUT", "INTERRUPTED", "START_REFUSED:SCRIPT_RUN_NOT_FOUND",
                "EXECUTION_ERROR:IOException", "INTERRUPTED; OUTPUT_NOT_STORED")) {
            ScriptCase c = fixedCase("report", List.of(), List.of(), List.of(), token);
            assertThat(oneRun(c, true).get("failure_reason").asText()).as("closed token %s", token).isEqualTo(token);
            assertThat(oneRun(c, false).get("failure_reason").asText()).isEqualTo(token);
        }
        for (String text : List.of("connect to " + UNKNOWN_HOST + " refused", "timed out talking to 192.0.2.44",
                "FAILED connecting to " + HOSTS.get(0), "EXECUTION_ERROR:" + UNKNOWN_HOST, "start " + UNKNOWN_HOST + ".")) {
            ScriptCase c = fixedCase("report", List.of(), List.of(), List.of(), text);
            JsonNode masked = oneRun(c, true).get("failure_reason");
            assertThat(masked.asText()).as("free-text failure reason is withheld").isEqualTo(WITHHELD);
            assertThat(oneRun(c, false).get("failure_reason").asText()).isEqualTo(text);
        }
        ScriptCase none = fixedCase("report", List.of(), List.of(), List.of(), null);
        assertThat(oneRun(none, true).get("failure_reason").isNull()).isTrue();
    }

    @Test
    void anEgressEntryWithoutAPortIsMaskedAsAHostAndAMaskedEntryKeepsItsPort() throws Exception {
        List<String> egress = List.of(UNKNOWN_HOST, HOSTS.get(0), IPV4.get(0), OTHER_UNKNOWN_HOST + ":8443", "[" + IPV6.get(0) + "]:9443");
        ScriptCase c = fixedCase("report", egress, List.of(), List.of(), null);
        List<String> masked = texts(oneScript(c, true).get("egress"));
        assertThat(masked).hasSize(5);
        assertThat(String.join(" ", masked)).doesNotContain(UNKNOWN_HOST).doesNotContain(OTHER_UNKNOWN_HOST)
                .doesNotContain(HOSTS.get(0)).doesNotContain(IPV4.get(0)).doesNotContain(IPV6.get(0));
        assertThat(masked.get(3)).endsWith(":8443");
        assertThat(masked.get(4)).endsWith(":9443");
        assertThat(texts(oneScript(c, false).get("egress"))).isEqualTo(egress);
        assertThat(texts(oneRun(c, true).get("egress"))).doesNotContain(UNKNOWN_HOST);
    }

    @Test
    void aRegisteredDeviceNameInDeviceTargetsAndCredentialRefsIsMaskedWhileOpaqueIdsPass() throws Exception {
        String deviceId = DEVICE_IDS.get(0);
        ScriptCase c = fixedCase("report", List.of(), List.of(HOSTS.get(0), deviceId), List.of(HOSTS.get(1)), null);
        JsonNode detail = oneScript(c, true);
        assertThat(texts(detail.get("egress_device_targets"))).doesNotContain(HOSTS.get(0)).contains(deviceId);
        assertThat(texts(detail.get("credential_refs"))).doesNotContain(HOSTS.get(1));
        JsonNode run = oneRun(c, true);
        assertThat(texts(run.get("egress_device_targets"))).doesNotContain(HOSTS.get(0)).contains(deviceId);
        assertThat(texts(run.get("credential_refs_used"))).doesNotContain(HOSTS.get(1));
        assertThat(texts(oneScript(c, false).get("egress_device_targets"))).containsExactly(HOSTS.get(0), deviceId);
    }

    /**
     * PO question: a credential-store reference id is an opaque id by contract (section 3.6), and a value of that shape
     * reaches the aiview persona unchanged, like a device id. Pinned as observed; whether aiview may see store reference
     * ids is not decided here.
     */
    @Test
    void OBSERVED_credentialStoreReferenceIdsOfOpaqueShapePassToAiview() throws Exception {
        String ref = STORE_REFS.get(0);
        ScriptCase c = fixedCase("report", List.of(), List.of(), List.of(ref), null);
        assertThat(texts(oneScript(c, true).get("credential_refs"))).containsExactly(ref);
        assertThat(texts(oneRun(c, true).get("credential_refs_used"))).containsExactly(ref);
    }

    /**
     * PO question: a script name and a warning are operator text. A registered device name or an address in it is masked
     * (the oracle proves it); a hostname the estate does not know cannot be recognised and passes. Pinned as observed.
     */
    @Test
    void OBSERVED_anUnenrolledHostnameInAScriptNamePassesBecauseNothingCanRecogniseIt() throws Exception {
        ScriptCase c = fixedCase("check of " + UNKNOWN_HOST + " and " + IPV4.get(0), List.of(), List.of(), List.of(), null);
        String name = oneScript(c, true).get("name").asText();
        assertThat(name).contains(UNKNOWN_HOST).doesNotContain(IPV4.get(0));
    }
}
