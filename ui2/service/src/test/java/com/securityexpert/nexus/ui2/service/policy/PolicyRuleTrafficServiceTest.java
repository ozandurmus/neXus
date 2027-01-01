package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.splunk.SplunkRuleSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.splunk.SplunkConnection;
import com.securityexpert.nexus.ui2.service.splunk.SplunkRunSlots;
import com.securityexpert.nexus.ui2.service.splunk.SplunkSearchJob;

/** The traffic of one rule since its last install, against a fake Splunk. Synthetic data only. */
class PolicyRuleTrafficServiceTest {

    private static final String UID = "0f0f0f0f-1111-2222-3333-444444444444";
    /** What the per-day search returns for a Check Point rule. */
    private static final String HEADER = "day,src,dest,dest_port,proto,rule_uid,action,count,first,last\n";
    /** What the search without days returns. */
    private static final String PLAIN_HEADER = "src,dest,dest_port,proto,count,first,last\n";
    private static final Instant NOW = Instant.parse("2026-12-20T13:30:00Z");
    private static final long END = NOW.getEpochSecond();
    private static final long DAY = 86_400;

    /** One part: the count the finished job reports and its CSV. */
    private record Part(int reported, String csv) {
    }

    private static final class Splunk {
        final List<String> forms = new CopyOnWriteArrayList<>();
        final Map<Integer, Part> parts = new ConcurrentHashMap<>();
        volatile String jobContent;
        final SplunkConnection connection = mock(SplunkConnection.class);

        Splunk() throws Exception {
            when(connection.ready()).thenReturn(true);
            when(connection.settings()).thenReturn(Optional.of(new SplunkSettingsStore.Settings("splunk.example.invalid",
                    8089, true, "svc-synthetic", "checkpoint", "cp_log", "reference")));
            when(connection.send(anyString(), anyString(), any(), any(), anyInt())).thenAnswer(call -> {
                String path = call.getArgument(1);
                byte[] form = call.getArgument(2);
                if (form != null) {
                    forms.add(URLDecoder.decode(new String(form, StandardCharsets.UTF_8), StandardCharsets.UTF_8));
                    return answer(201, "{\"sid\":\"job." + forms.size() + "\"}");
                }
                Matcher job = Pattern.compile("job\\.(\\d+)").matcher(path);
                assertTrue(job.find(), path);
                Part part = parts.getOrDefault(Integer.parseInt(job.group(1)), new Part(0, ""));
                if (path.contains("/results")) return answer(200, path.endsWith("offset=0") ? part.csv() : "");
                String content = jobContent != null ? jobContent
                        : "{\"isDone\":true,\"dispatchState\":\"DONE\",\"resultCount\":" + part.reported() + "}";
                return answer(200, "{\"entry\":[{\"content\":" + content + "}]}");
            });
            when(connection.delete(anyString(), anyString(), any())).thenAnswer(call -> answer(200, "{}"));
        }

        private static SplunkConnection.Answer answer(int httpStatus, String body) {
            return new SplunkConnection.Answer(SplunkConnection.Status.ANSWERED, httpStatus, true,
                    body.getBytes(StandardCharsets.UTF_8), false, true);
        }
    }

    private final List<String> audit = new CopyOnWriteArrayList<>();
    private final SplunkRuleSearchLog log = (actor, result, uid, period, rows) ->
            audit.add(actor + " " + result + " " + uid + " " + period + " " + rows);
    private final SplunkRunSlots slots = new SplunkRunSlots();
    private volatile Instant install = NOW.minusSeconds(40 * DAY);

    /** One row of the per-day search; {@code flow} is source, destination, port and protocol. */
    private static String day(long day, String flow, int count, String first, String last) {
        return day + "," + flow + "," + UID + ",allowed," + count + "," + first + "," + last + "\n";
    }

    private PolicyRuleTrafficService service(Splunk splunk) {
        return service(splunk, 5_000, 5_000);
    }

    private PolicyRuleTrafficService service(Splunk splunk, int jobRows, int maxRows) {
        var limits = new SplunkSearchJob.Limits(Duration.ofSeconds(60), jobRows, 1024 * 1024, Duration.ofMillis(10),
                Duration.ofMillis(20));
        return new PolicyRuleTrafficService(splunk.connection, log, slots, id -> Optional.ofNullable(install), limits,
                maxRows, Duration.ofMinutes(10), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static PolicySnapshot snapshot(String vendor, String uid, String name) {
        var rule = new PolicySnapshot.Rule("r1", uid, 7, name, true, null, null, null, null, "Accept", "Log", "", Map.of());
        return new PolicySnapshot(new PolicySnapshot.Metadata("p1", "s1", "DOM-ALPHA", vendor, "c1", "DOM-ALPHA",
                "POLICY-ALPHA", "2026-12-01T00:00:00Z", "ref", List.of()),
                List.of(new PolicySnapshot.Section("sec", "Section", "local", null, List.of(rule))), Map.of(), List.of());
    }

    private static PolicySnapshot checkPoint() {
        return snapshot("CP", UID, "RULE-TANGO 04");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> finished(PolicyRuleTrafficService service, String actor)
            throws InterruptedException {
        for (int i = 0; i < 600; i++) {
            var run = (Map<String, Object>) service.current(actor, checkPoint(), "r1").get("run");
            if (!"RUNNING".equals(run.get("state"))) return run;
            Thread.sleep(10);
        }
        throw new AssertionError("the question did not end");
    }

    private void awaitAudit(int rows) throws InterruptedException {
        for (int i = 0; i < 600 && audit.size() < rows; i++) Thread.sleep(10);
        assertEquals(rows, audit.size(), audit.toString());
    }

    private static String refused(Runnable ask) {
        return String.valueOf(assertThrows(PolicySplunkLogService.Refusal.class, ask::run).body().get("error"));
    }

    @Test
    void askedFromTheLastInstallAndThePartsAreMerged() throws Exception {
        var splunk = new Splunk();
        // The one flow is on three days, two of them in the first part.
        splunk.parts.put(1, new Part(3, HEADER
                + day(END - 39 * DAY, "192.0.2.1,192.0.2.10,443,6", 1, (END - 39 * DAY) + ".250", "" + (END - 39 * DAY))
                + day(END - 20 * DAY, "192.0.2.1,192.0.2.10,443,6", 2, "" + (END - 20 * DAY), "" + (END - 20 * DAY))
                + day(END - 30 * DAY, "192.0.2.2,192.0.2.10,-,1", 9, "" + (END - 30 * DAY), "" + (END - 30 * DAY))));
        splunk.parts.put(2, new Part(1, HEADER
                + day(END - 5 * DAY, "192.0.2.1,192.0.2.10,443,6", 7, "" + (END - 5 * DAY), (END - DAY) + ".9")));
        try (var service = service(splunk)) {
            // An entered start before the known install does not count.
            var started = service.start("actor", checkPoint(), "r1", "2026-10-19T00:00:00Z");
            assertEquals(2, started.get("parts"));
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertNull(run.get("message"));
            assertEquals("LAST_INSTALL", run.get("fromSource"));
            assertEquals(false, run.get("shortened"));
            assertEquals("2026-11-10T13:30:00Z", run.get("from"));
            assertEquals("2026-12-20T13:30:00Z", run.get("to"));
            assertEquals(2, run.get("total"));
            String search = "search=search index=checkpoint sourcetype=cp_log rule_uid=\"" + UID + "\" action=allowed "
                    + "| fillnull value=\"-\" src dest dest_port proto | bin span=1d _time as day | stats count min(_time) as first "
                    + "max(_time) as last by day src dest dest_port proto rule_uid action | eval day=floor(day) "
                    + "| table day src dest dest_port proto rule_uid action count first last";
            long start = END - 40 * DAY;
            long[] bounds = {start, start + 31 * DAY, END};
            for (int i = 0; i < 2; i++) {
                assertTrue(splunk.forms.get(i).startsWith(search + "&earliest_time=" + bounds[i] + "&latest_time="
                        + bounds[i + 1] + "&"), splunk.forms.get(i));
            }
            assertEquals(List.of(
                    Map.of("src", "192.0.2.1", "dest", "192.0.2.10", "port", "443", "proto", "6", "count", 10L,
                            "first", "2026-11-11T13:30:00Z", "last", "2026-12-19T13:30:00Z"),
                    Map.of("src", "192.0.2.2", "dest", "192.0.2.10", "port", "", "proto", "1", "count", 9L,
                            "first", "2026-11-20T13:30:00Z", "last", "2026-11-20T13:30:00Z")), run.get("rows"));

            var download = service.download("actor", (String) run.get("runId"), null);
            assertEquals("splunk_RULE-TANGO_04_2026-11-10_2026-12-20.csv", download.fileName());
            assertEquals("src,dest,port,proto,count,first,last\r\n"
                    + "192.0.2.1,192.0.2.10,443,6,10,2026-11-11T13:30:00Z,2026-12-19T13:30:00Z\r\n"
                    + "192.0.2.2,192.0.2.10,,1,9,2026-11-20T13:30:00Z,2026-11-20T13:30:00Z\r\n",
                    new String(download.content(), StandardCharsets.UTF_8));
            // The ICMP row is in the accesses and not in the log file.
            assertEquals(3L, run.get("logRows"));
            assertNull(run.get("logNote"));
            String tail = "," + UID + ",allowed,";
            assertEquals(String.join(",", PolicySplunkLogService.COLUMNS) + "\r\n"
                    + (END - 39 * DAY) + ",192.0.2.1,192.0.2.10,443,6" + tail + "1\r\n"
                    + (END - 20 * DAY) + ",192.0.2.1,192.0.2.10,443,6" + tail + "2\r\n"
                    + (END - 5 * DAY) + ",192.0.2.1,192.0.2.10,443,6" + tail + "7\r\n",
                    new String(service.download("actor", (String) run.get("runId"), "log").content(), StandardCharsets.UTF_8));
            assertEquals("KIND_INVALID", refused(() -> service.download("actor", (String) run.get("runId"), "all")));
            assertEquals("RESULT_GONE", refused(() -> service.download("other", (String) run.get("runId"), "log")));
            // Still held after the download, and only for its own person.
            service.download("actor", (String) run.get("runId"), null);
            assertEquals("RESULT_GONE", refused(() -> service.download("other", (String) run.get("runId"), null)));
            awaitAudit(2);
            assertEquals("actor DONE " + UID + " 2026-11-10T13:30:00Z_to_2026-12-20T13:30:00Z 2", audit.get(1));
        }
    }

    @Test
    void aPaloAltoRuleIsAskedByItsName() throws Exception {
        var splunk = new Splunk();
        String rows = "day,src,dest,dest_port,transport,rule,action,count,first,last\n";
        for (String flow : new String[] {"0,icmp", "443,tcp", "53,udp"}) {
            rows += (END - DAY) + ",192.0.2.1,192.0.2.10," + flow + ",RULE-TANGO 04,allow,2," + (END - 100) + "," + (END - 100) + "\n";
        }
        // A day before the start of the period is stamped with the start.
        splunk.parts.put(1, new Part(3, rows.replace("\n" + (END - DAY) + ",192.0.2.1,192.0.2.10,53",
                "\n" + (END - 2 * DAY) + ",192.0.2.1,192.0.2.10,53")));
        install = NOW.minusSeconds(DAY);
        try (var service = service(splunk)) {
            service.start("actor", snapshot("PAN", UID, "RULE-TANGO 04"), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals(3, run.get("total"), run.toString());
            assertEquals(String.join(",", PolicySplunkLogService.PALO_ALTO_COLUMNS) + "\r\n"
                    + (END - DAY) + ",192.0.2.1,192.0.2.10,443,tcp,RULE-TANGO 04,allow,2\r\n"
                    + (END - DAY) + ",192.0.2.1,192.0.2.10,53,udp,RULE-TANGO 04,allow,2\r\n",
                    new String(service.download("actor", (String) run.get("runId"), "log").content(), StandardCharsets.UTF_8));
            assertTrue(splunk.forms.get(0).startsWith("search=search index=paloalto_fw sourcetype=pan:traffic "
                    + "rule=\"RULE-TANGO 04\" action=allowed | fillnull value=\"-\" src dest dest_port transport "
                    + "| bin span=1d _time as day | stats count min(_time) as first max(_time) as last "
                    + "by day src dest dest_port transport rule action | eval day=floor(day) "
                    + "| table day src dest dest_port transport rule action count first last&earliest_time="),
                    splunk.forms.get(0));
        }
    }

    @Test
    void anEventWithoutASourceIsCountedAndShownAsADash() throws Exception {
        var splunk = new Splunk();
        splunk.parts.put(1, new Part(1, HEADER
                + day(END - DAY, "-,192.0.2.10,443,6", 4, "" + (END - DAY), "" + (END - DAY))));
        install = NOW.minusSeconds(2 * DAY);
        try (var service = service(splunk)) {
            service.start("actor", checkPoint(), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("-", ((Map<?, ?>) ((List<?>) run.get("rows")).get(0)).get("src"), run.toString());
            var file = service.download("actor", (String) run.get("runId"), null);
            assertTrue(new String(file.content(), StandardCharsets.UTF_8).contains("\r\n-,192.0.2.10,443,6,4,"));
            // A row without a source is not in the log file, as the search of that file leaves it out.
            assertEquals(0L, run.get("logRows"));
            assertEquals("NO_FILE", refused(() -> service.download("actor", (String) run.get("runId"), "log")));
        }
    }

    @Test
    void anEnteredStartLaterThanTheKnownInstallCounts() throws Exception {
        var splunk = new Splunk();
        try (var service = service(splunk)) {
            assertEquals("FROM_IN_FUTURE",
                    refused(() -> service.start("actor", checkPoint(), "r1", "2026-12-21T00:00:00Z")));
            assertTrue(splunk.forms.isEmpty());

            service.start("actor", checkPoint(), "r1", "2026-12-19T13:30:00Z");
            Map<String, Object> run = finished(service, "actor");
            assertEquals("ENTERED", run.get("fromSource"));
            assertEquals("2026-12-19T13:30:00Z", run.get("from"));
        }
    }

    @Test
    void theEnteredStartCountsWhenTheInstallIsUnknown() throws Exception {
        var splunk = new Splunk();
        install = null;
        try (var service = service(splunk)) {
            assertEquals("INSTALL_TIME_UNKNOWN", refused(() -> service.start("actor", checkPoint(), "r1", null)));
            assertEquals("FROM_INVALID", refused(() -> service.start("actor", checkPoint(), "r1", "yesterday")));
            assertEquals("FROM_IN_FUTURE",
                    refused(() -> service.start("actor", checkPoint(), "r1", "2026-12-21T00:00:00Z")));
            assertTrue(splunk.forms.isEmpty());

            service.start("actor", checkPoint(), "r1", "2026-12-19T13:30:00Z");
            Map<String, Object> run = finished(service, "actor");
            assertEquals("ENTERED", run.get("fromSource"));
            assertEquals("2026-12-19T13:30:00Z", run.get("from"));
            assertEquals(false, run.get("shortened"));
            assertTrue(run.get("message").toString().contains("does not prove the rule is unused"), run.toString());
            assertEquals(0, run.get("total"));
        }
    }

    @Test
    void moreThan93DaysIsShortened() throws Exception {
        var splunk = new Splunk();
        install = NOW.minusSeconds(200 * DAY);
        try (var service = service(splunk)) {
            assertEquals(3, service.start("actor", checkPoint(), "r1", null).get("parts"));
            Map<String, Object> run = finished(service, "actor");
            assertEquals(true, run.get("shortened"));
            assertEquals(Instant.ofEpochSecond(END - 93 * DAY).toString(), run.get("from"));
        }
    }

    @Test
    void theViewHoldsAThousandRowsAndTheFileAll() throws Exception {
        var splunk = new Splunk();
        var csv = new StringBuilder(HEADER);
        for (int i = 1; i <= 1_200; i++) {
            csv.append(day(END - DAY, "192.0.2.1,192.0.2.10," + i + ",6", i, "" + (END - DAY), "" + (END - DAY)));
        }
        splunk.parts.put(1, new Part(1_200, csv.toString()));
        install = NOW.minusSeconds(2 * DAY);
        try (var service = service(splunk)) {
            service.start("actor", checkPoint(), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals(1_200, run.get("total"), run.toString());
            List<?> rows = (List<?>) run.get("rows");
            assertEquals(1_000, rows.size());
            assertEquals(1_200L, ((Map<?, ?>) rows.get(0)).get("count"));
            var file = service.download("actor", (String) run.get("runId"), null);
            assertEquals(1_201, new String(file.content(), StandardCharsets.UTF_8).split("\r\n").length);
        }
    }

    @Test
    void anUnreadableRowOrACutPartGivesNoAnswer() throws Exception {
        var splunk = new Splunk();
        splunk.parts.put(1, new Part(1, PLAIN_HEADER + "192.0.2.1,192.0.2.10,443,6,many,1,2\n"));
        splunk.parts.put(2, new Part(5, HEADER + day(1, "192.0.2.1,192.0.2.10,443,6", 1, "1", "2")));
        install = NOW.minusSeconds(DAY);
        try (var service = service(splunk)) {
            service.start("actor", checkPoint(), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("FAILED", run.get("state"));
            assertEquals("Part 1 of 1: Splunk returned a row that cannot be read.", run.get("message"));
            assertEquals("NO_FILE", refused(() -> service.download("actor", (String) run.get("runId"), null)));

            service.start("actor", checkPoint(), "r1", null);
            assertEquals("Part 1 of 1: The result is cut: 1 of 5 rows were read.",
                    finished(service, "actor").get("message"));
        }
    }

    @Test
    void whenThePerDayAnswerIsTooLargeTheAccessesStillComeAsBefore() throws Exception {
        var splunk = new Splunk();
        String row = day(END - DAY, "192.0.2.1,192.0.2.10,443,6", 1, "" + (END - DAY), "" + (END - DAY));
        // The job reads two rows at most and reports three: the per-day answer is cut.
        splunk.parts.put(1, new Part(3, HEADER + row + row));
        splunk.parts.put(2, new Part(1, PLAIN_HEADER + "192.0.2.1,192.0.2.10,443,6,3," + (END - DAY) + "," + (END - DAY) + "\n"));
        install = NOW.minusSeconds(2 * DAY);
        try (var service = service(splunk, 2, 5_000)) {
            service.start("actor", checkPoint(), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertEquals(1, run.get("total"));
            assertEquals(3L, ((Map<?, ?>) ((List<?>) run.get("rows")).get(0)).get("count"));
            assertNull(run.get("logRows"));
            assertTrue(run.get("logNote").toString().startsWith("The traffic per day is more than"), run.toString());
            assertEquals("NO_FILE", refused(() -> service.download("actor", (String) run.get("runId"), "log")));
            assertTrue(splunk.forms.get(0).contains("bin span=1d"), splunk.forms.get(0));
            assertTrue(!splunk.forms.get(1).contains("bin span=1d"), splunk.forms.get(1));
        }
    }

    @Test
    void moreDayRowsThanOneFileHoldsDropTheLogAndKeepTheAccesses() throws Exception {
        var splunk = new Splunk();
        var csv = new StringBuilder(HEADER);
        for (int i = 1; i <= 3; i++) {
            csv.append(day(END - i * DAY, "192.0.2.1,192.0.2.10,443,6", 1, "" + (END - i * DAY), "" + (END - i * DAY)));
        }
        splunk.parts.put(1, new Part(3, csv.toString()));
        install = NOW.minusSeconds(4 * DAY);
        try (var service = service(splunk, 5_000, 2)) {
            service.start("actor", checkPoint(), "r1", null);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertEquals(1, run.get("total"));
            assertNull(run.get("logRows"));
            assertEquals(1, splunk.forms.size());
        }
    }

    @Test
    void aNewQuestionReplacesTheOwnRunAndCancelFreesThePlace() throws Exception {
        var splunk = new Splunk();
        splunk.jobContent = "{\"isDone\":false,\"dispatchState\":\"RUNNING\"}";
        try (var service = service(splunk)) {
            String first = (String) service.start("actor", checkPoint(), "r1", null).get("runId");
            String second = (String) service.start("actor", checkPoint(), "r1", null).get("runId");
            assertEquals("RESULT_GONE", refused(() -> service.cancel("actor", first)));
            // The replaced run's end changes nothing about its successor.
            awaitAudit(3);
            assertEquals(1, audit.stream().filter(line -> line.startsWith("actor CANCELLED ")).count());
            @SuppressWarnings("unchecked")
            var run = (Map<String, Object>) service.current("actor", checkPoint(), "r1").get("run");
            assertEquals(second, run.get("runId"));
            assertEquals("RUNNING", run.get("state"));
            // The person holds exactly one of the two places.
            var other = slots.take("second");
            assertEquals("BUSY", refused(() -> service.start("third", checkPoint(), "r1", null)));
            assertEquals("CANCELLED", service.cancel("actor", second).get("state"));
            awaitAudit(4);
            var free = slots.take("third");
            slots.release(free);
            slots.release(other);
            // A question of the other screen is not replaced.
            var upload = slots.take("actor");
            assertEquals("ALREADY_RUNNING", refused(() -> service.start("actor", checkPoint(), "r1", null)));
            slots.release(upload);
        }
    }

    @Test
    void nothingIsSentForAMissingUidOrName() throws Exception {
        var splunk = new Splunk();
        try (var service = service(splunk)) {
            for (String uid : new String[] {null, "", "x\" | delete"}) {
                assertEquals("NO_RULE_UID",
                        refused(() -> service.start("actor", snapshot("CP", uid, "RULE-A"), "r1", null)));
            }
            assertEquals("NO_RULE_NAME",
                    refused(() -> service.start("actor", snapshot("PAN", UID, "RULE*"), "r1", null)));
            assertEquals("RULE_NOT_FOUND", refused(() -> service.start("actor", checkPoint(), "r9", null)));
            assertEquals("UNSUPPORTED_VENDOR",
                    refused(() -> service.start("actor", snapshot("ASA", UID, "RULE-A"), "r1", null)));
            assertTrue(splunk.forms.isEmpty());
        }
    }

    @Test
    void theReplayViewerAndAMissingRoleAreRefusedOnEveryRoute() {
        var service = mock(PolicyRuleTrafficService.class);
        var policies = mock(PolicyQueryService.class);
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluateAny(anyString(), any(), any(Instant.class)))
                .thenReturn(new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(),
                        Optional.empty()));
        var controller = new PolicyRuleTrafficController(policies, service, rbac);
        var viewer = new MockHttpServletRequest("GET", "/api/v2/policy/policies/p1/rule-activity");
        viewer.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        viewer.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        assertEquals(List.of(403, 403, 403, 403), statuses(controller, viewer));
        verifyNoInteractions(service, policies, rbac);

        var noRole = new MockHttpServletRequest("GET", "/api/v2/policy/policies/p1/rule-activity");
        noRole.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        assertEquals(List.of(403, 403, 403, 403), statuses(controller, noRole));
        verifyNoInteractions(service, policies);
    }

    private static List<Integer> statuses(PolicyRuleTrafficController controller, MockHttpServletRequest request) {
        var statuses = new ArrayList<Integer>();
        statuses.add(controller.current("p1", "r1", request).getStatusCode().value());
        statuses.add(controller.ask("p1", new PolicyRuleTrafficController.AskRequest("r1", null), request)
                .getStatusCode().value());
        statuses.add(controller.cancel("p1", new PolicyRuleTrafficController.CancelRequest("run"), request)
                .getStatusCode().value());
        statuses.add(controller.file("p1", "run", null, request).getStatusCode().value());
        return statuses;
    }
}
