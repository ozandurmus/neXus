package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.service.failover.FailoverVendor;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverExecutionJobExecutor;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverJobExecutor;

/**
 * FortiGate failover readiness stays readiness only (PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md): its
 * executor never reaches a device write. The switch (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md, FROZEN, PO
 * 2026-12-02) is one exact write row, diagnose sys ha reset-uptime, sent only by {@link FgtFailoverExecutionJobExecutor}
 * behind the global mutation switch and the FortiGate execution switch; no other FortiGate write literal exists.
 */
class FgtFailoverReadinessFenceTest {
    private static final Set<String> WRITE_PATH = Set.of("prepareDispatch", "dispatch", "confirmDispatch", "mutationAdmission",
        "prepareResumeDispatch", "dispatchResume", "requestBound", "createRequestApproval", "approveRequest", "workerState");

    @Test void theOnlyFortigateFailoverWriteRowIsTheExactResetUptime() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(getClass().getClassLoader()
            .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        int writes = 0;
        for (GateRow row : rows) {
            if (row.gateId().equals(GateRow.FGT_RESET_UPTIME_GATE)) {
                writes++;
                assertEquals(GateRow.FGT_RESET_UPTIME_COMMAND, row.canonicalCommandKey());
                assertEquals(ActionClass.CLASS_2_OPERATIONAL_STATE_CHANGE, row.actionClass());
                assertEquals("none", row.retryRule());
                assertFalse(row.violatesWriteMarkerDenylist());
                continue;
            }
            if (row.gateId().startsWith("fgt_failover_")) assertEquals(ActionClass.CLASS_0_READ, row.actionClass(), row.gateId());
            if ("fortinet".equals(row.vendor())) {
                String key = row.canonicalCommandKey().toLowerCase(java.util.Locale.ROOT);
                assertFalse(key.contains("reset-uptime") || key.contains("failover set") || key.contains("failover unset")
                    || key.contains("session stat"), row.gateId());
            }
        }
        assertEquals(1, writes);
        // The denylist exception is the exact form only: a neighbour literal or another gate id stays refused.
        GateRow write = rows.stream().filter(r -> r.gateId().equals(GateRow.FGT_RESET_UPTIME_GATE)).findFirst().orElseThrow();
        assertTrue(new GateRow("fgt_failover_other", write.vendor(), write.platformRoleScope(), write.shellContext(), write.transportKind(),
            "diagnose sys ha reset-uptime-primary-only", write.actionClass(), write.signOffState(), write.timeoutS(), write.retryRule(),
            write.maxFrequency(), write.sessionReuseRule(), write.unsupportedBehaviorRef(), write.secretOutputRisk(),
            write.safeTelemetryFields(), write.sourceDocumentPointer()).violatesWriteMarkerDenylist());
    }

    @Test void v247InsertsOnlyThreeSignedOffReadRowsAndDoesNotOpenApprovalsForFortigate() throws IOException {
        String sql;
        try (var in = getClass().getClassLoader().getResourceAsStream("db/migration/V247__fgt_failover_readiness.sql")) {
            assertNotNull(in);
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        String body = sql.lines().filter(l -> !l.strip().startsWith("--")).collect(java.util.stream.Collectors.joining("\n"));
        assertEquals(3, body.split("'SIGNED_OFF'", -1).length - 1);
        assertEquals(3, body.split("'fortinet', 'fortigate'", -1).length - 1);
        assertEquals(3, body.split("'SSH_EXEC'", -1).length - 1);
        assertFalse(body.contains("failover_approval"), "approvals stay impossible for a FortiGate cluster");
        assertFalse(body.contains("operational-state-change") || body.contains("'write'"));
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        assertFalse(lower.contains("reset-uptime") || lower.contains("session stat") || lower.contains("failover set"));
    }

    @Test void theWorkerExecutorHasNoWritePathAndTheSwitchNeverEnablesExecution() {
        var classes = Ui2ArchitectureTest.productionClasses();
        for (var type : classes) {
            if (type.getName().equals(FgtFailoverJobExecutor.class.getName()) || type.getName().startsWith(FgtFailoverJobExecutor.class.getName() + "$")) {
                for (var method : type.getMethods())
                    for (var call : method.getMethodCallsFromSelf())
                        assertFalse(call.getTargetOwner().getName().contains("JooqCpFailoverRepository") && WRITE_PATH.contains(call.getName()),
                            method.getName() + " -> " + call.getName());
                assertTrue(type.getAllRawInterfaces().stream().noneMatch(i -> i.getName().contains("FailoverDeviceExecutor")));
                assertTrue(type.getDirectDependenciesFromSelf().stream().noneMatch(d ->
                    d.getTargetClass().getName().contains("FailoverMutationSwitch")));
            }
        }
        // The execution executor is the only FortiGate class that reaches the write path, and it reads both switches.
        for (var type : classes) {
            if (!type.getName().equals(FgtFailoverExecutionJobExecutor.class.getName())) continue;
            assertTrue(type.getDirectDependenciesFromSelf().stream().anyMatch(d -> d.getTargetClass().getName().contains("FailoverMutationSwitch")));
            assertTrue(type.getDirectDependenciesFromSelf().stream().anyMatch(d -> d.getTargetClass().getName().contains("FgtFailoverExecutionSwitch")));
        }
        assertFalse(FailoverVendor.FORTINET.executionAvailable(), "the vendor descriptor stays off: execution opens only by the switch");
        assertFalse(FailoverVendor.FORTINET.readinessAvailable());
        assertTrue(FgtFailoverReadinessSwitch.fromValue("on").enabled());
        assertFalse(FgtFailoverReadinessSwitch.fromValue("true").enabled());
    }

    @Test @SuppressWarnings("unchecked")
    void theFortigateRoutePrefixMapsReadsTheReadinessRequestAndThePaloAltoWriteFlow() throws Exception {
        var field = com.securityexpert.nexus.ui2.service.security.SecurityWebMvcConfig.class.getDeclaredField("ACTION_ID_BY_ROUTE");
        field.setAccessible(true);
        var routes = (java.util.Map<String, String>) field.get(null);
        Set<String> fgt = routes.keySet().stream().filter(r -> r.contains("/api/v2/fgt-failover")).collect(java.util.stream.Collectors.toSet());
        Set<String> reads = Set.of("GET /api/v2/fgt-failover/units", "GET /api/v2/fgt-failover/units/*", "GET /api/v2/fgt-failover/summary",
            "GET /api/v2/fgt-failover/runs", "GET /api/v2/fgt-failover/runs/*", "POST /api/v2/fgt-failover/units/*/readiness");
        Set<String> execution = Set.of("GET /api/v2/fgt-failover/approvals", "POST /api/v2/fgt-failover/approvals",
            "POST /api/v2/fgt-failover/approvals/*/approve", "POST /api/v2/fgt-failover/approvals/*/revoke", "POST /api/v2/fgt-failover/runs",
            "GET /api/v2/fgt-failover/incidents", "POST /api/v2/fgt-failover/runs/*/incident/release");
        Set<String> all = new java.util.HashSet<>(reads);
        all.addAll(execution);
        all.add("GET /api/v2/fgt-failover/execution-switch");
        all.add("POST /api/v2/fgt-failover/execution-switch");
        assertEquals(all, fgt);
        for (String route : reads) assertEquals(routes.get(route.replace("fgt-failover", "asa-failover")), routes.get(route), route);
        for (String route : execution) assertEquals(routes.get(route.replace("fgt-failover", "pan-failover")), routes.get(route), route);
        assertEquals("fgt_failover_execution_switch", routes.get("POST /api/v2/fgt-failover/execution-switch"));
    }

    // ---- Amendment A1 (FROZEN, PO 2026-12-03 00:11): the two-member pair on per-unit addresses --------------------

    /** The shared reader and the pure pair rules never reach the write path; only the execution executor does. */
    @Test void theReaderAndThePairRulesHaveNoWritePath() {
        String pkg = FgtFailoverJobExecutor.class.getPackageName();
        Set<String> readOnly = Set.of(pkg + ".FgtReader", pkg + ".FgtPairChecks");
        int seen = 0;
        for (var type : Ui2ArchitectureTest.productionClasses()) {
            String name = type.getName();
            if (readOnly.stream().noneMatch(n -> name.equals(n) || name.startsWith(n + "$"))) continue;
            seen++;
            for (var method : type.getMethods())
                for (var call : method.getMethodCallsFromSelf())
                    assertFalse(call.getTargetOwner().getName().contains("JooqCpFailoverRepository") && WRITE_PATH.contains(call.getName()),
                        name + "." + method.getName() + " -> " + call.getName());
            assertTrue(type.getDirectDependenciesFromSelf().stream().noneMatch(d ->
                d.getTargetClass().getName().contains("FailoverMutationSwitch") || d.getTargetClass().getName().contains("FgtFailoverExecutionSwitch")),
                name);
        }
        assertTrue(seen >= 2, "FgtReader and FgtPairChecks are on the production class path");
    }

    /** V299 is text only: it appends words to rows the run already uses; no row, command, class, sign-off or schema change. */
    @Test void v299OnlyAppendsGateTextAndChangesNothingElse() throws IOException {
        String sql;
        try (var in = getClass().getClassLoader().getResourceAsStream("db/migration/V299__fgt_failover_pair_gate_texts.sql")) {
            assertNotNull(in);
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        String body = sql.lines().filter(l -> !l.strip().startsWith("--")).collect(java.util.stream.Collectors.joining("\n"));
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        for (String forbidden : List.of("insert ", "delete ", "alter ", "create ", "drop ", "grant ", "sign_off_state", "action_class",
                "canonical_command_key", "timeout_s", "retry_rule", "failover_approval", "failover_run"))
            assertFalse(lower.contains(forbidden), forbidden);
        assertEquals(3, occurrences(lower, "update gate_registry"));
        assertEquals(2, occurrences(lower, "set max_frequency = max_frequency ||"));
        assertEquals(1, occurrences(lower, "set session_reuse_rule = session_reuse_rule ||"));
        assertFalse(lower.contains("reset-uptime"), "no command literal is named");
    }

    /** Literal (not regex) occurrences: {@code ||} must not be read as an empty alternation. */
    private static int occurrences(String text, String literal) {
        int count = 0;
        for (int at = text.indexOf(literal); at >= 0; at = text.indexOf(literal, at + literal.length())) count++;
        return count;
    }
}
