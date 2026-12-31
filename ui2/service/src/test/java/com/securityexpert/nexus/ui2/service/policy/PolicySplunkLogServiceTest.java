package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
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

/** "Ask Splunk for this rule" against a fake Splunk behind the one connection class. Synthetic data only. */
class PolicySplunkLogServiceTest {

    private static final String UID = "0f0f0f0f-1111-2222-3333-444444444444";
    private static final String HEADER = "time,src,dest,dest_port,proto,rule_uid,action,count\n";
    private static final long END = LocalDate.of(2026, 12, 20).atStartOfDay(ZoneOffset.UTC).toEpochSecond();
    private static final long DAY = 86_400;

    /** One part: the count the finished job reports and its CSV pages by offset. */
    private record Part(int reported, Map<Integer, String> pages) {
    }

    private static final class Splunk {
        final List<String> forms = new CopyOnWriteArrayList<>();
        final List<String> requests = new CopyOnWriteArrayList<>();
        final Map<Integer, Part> parts = new ConcurrentHashMap<>();
        volatile String jobContent;
        volatile SplunkConnection.Status status = SplunkConnection.Status.ANSWERED;
        volatile boolean ready = true;
        final SplunkConnection connection = mock(SplunkConnection.class);

        Splunk() throws Exception {
            when(connection.ready()).thenAnswer(call -> ready);
            when(connection.settings()).thenReturn(Optional.of(new SplunkSettingsStore.Settings("splunk.example.invalid",
                    8089, true, "svc-synthetic", "checkpoint", "cp_log", "reference")));
            when(connection.send(anyString(), anyString(), any(), any(), anyInt())).thenAnswer(call -> {
                String path = call.getArgument(1);
                byte[] form = call.getArgument(2);
                requests.add((form == null ? "GET " : "POST ") + path);
                if (status != SplunkConnection.Status.ANSWERED) return answer(0, "");
                if (form != null) {
                    forms.add(URLDecoder.decode(new String(form, StandardCharsets.UTF_8), StandardCharsets.UTF_8));
                    return answer(201, "{\"sid\":\"job." + forms.size() + "\"}");
                }
                Matcher job = Pattern.compile("job\\.(\\d+)").matcher(path);
                assertTrue(job.find(), path);
                Part part = parts.getOrDefault(Integer.parseInt(job.group(1)), new Part(0, Map.of()));
                if (path.contains("/results")) {
                    int offset = Integer.parseInt(path.replaceAll(".*offset=(\\d+).*", "$1"));
                    return answer(200, part.pages().getOrDefault(offset, ""));
                }
                String content = jobContent != null ? jobContent
                        : "{\"isDone\":true,\"dispatchState\":\"DONE\",\"resultCount\":" + part.reported() + "}";
                return answer(200, "{\"entry\":[{\"content\":" + content + "}]}");
            });
            when(connection.delete(anyString(), anyString(), any())).thenAnswer(call -> {
                requests.add("DELETE " + call.getArgument(1));
                return answer(200, "{}");
            });
        }

        private SplunkConnection.Answer answer(int httpStatus, String body) {
            return new SplunkConnection.Answer(status, httpStatus, true, body.getBytes(StandardCharsets.UTF_8), false, true);
        }
    }

    private final List<String> audit = new CopyOnWriteArrayList<>();
    private final SplunkRuleSearchLog log = (actor, result, uid, period, rows) ->
            audit.add(actor + " " + result + " " + uid + " " + period + " " + rows);
    private final SplunkRunSlots slots = new SplunkRunSlots();

    private PolicySplunkLogService service(Splunk splunk, int maxRows) {
        var limits = new SplunkSearchJob.Limits(Duration.ofSeconds(60), maxRows, 1024 * 1024, Duration.ofMillis(10),
                Duration.ofMillis(20));
        return new PolicySplunkLogService(splunk.connection, log, slots, limits, maxRows, Duration.ofMinutes(10));
    }

    private static PolicySnapshot snapshot(String vendor, String uid, String name) {
        var rule = new PolicySnapshot.Rule("r1", uid, 7, name, true, null, null, null, null, "Accept", "Log", "", Map.of());
        return new PolicySnapshot(new PolicySnapshot.Metadata("p1", "s1", "DOM-ALPHA", vendor, "c1", "DOM-ALPHA",
                "POLICY-ALPHA", "2026-12-20T13:30:00Z", "ref", List.of()),
                List.of(new PolicySnapshot.Section("sec", "Section", "local", null, List.of(rule))), Map.of(), List.of());
    }

    private static PolicySnapshot checkPoint() {
        return snapshot("CP", UID, "RULE-TANGO 04");
    }

    private static String row(int n) {
        return (END - n * DAY) + ",192.0.2." + n + ",198.51.100.10,443,6," + UID + ",allowed," + n + "\n";
    }

    private static Map<String, Object> finished(PolicySplunkLogService service, String actor) throws InterruptedException {
        for (int i = 0; i < 600; i++) {
            @SuppressWarnings("unchecked")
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
    void threePartsAndSeveralPagesBecomeOneFileUnderOneHeader() throws Exception {
        var splunk = new Splunk();
        // Part 1 gives fewer rows per page than asked for; part 2 orders its columns differently; part 3 has no traffic.
        splunk.parts.put(1, new Part(3, Map.of(0, HEADER + row(1) + row(2), 2, HEADER + row(3))));
        splunk.parts.put(2, new Part(1, Map.of(0, "count,action,rule_uid,proto,dest_port,dest,src,time\n5,allowed," + UID
                + ",17,53,198.51.100.20,192.0.2.40," + (END - 40 * DAY) + "\n")));
        try (var service = service(splunk, 100)) {
            var started = service.start("actor", checkPoint(), "r1", 93);
            assertEquals(3, started.get("parts"));
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertNull(run.get("message"));
            assertEquals(4L, run.get("rows"));
            assertEquals("splunk_RULE-TANGO_04_2026-09-18_2026-12-20.csv", run.get("fileName"));

            assertEquals(3, splunk.forms.size());
            long[] starts = {END - 93 * DAY, END - 62 * DAY, END - 31 * DAY, END};
            String search = "search=search index=checkpoint sourcetype=cp_log rule_uid=\"" + UID + "\" action=allowed "
                    + "(proto=6 OR proto=17) | bin _time span=1d | stats count by _time src dest dest_port proto rule_uid "
                    + "action | eval time=floor(_time) | table time src dest dest_port proto rule_uid action count";
            for (int i = 0; i < 3; i++) {
                assertTrue(splunk.forms.get(i).startsWith(search + "&earliest_time=" + starts[i] + "&latest_time="
                        + starts[i + 1] + "&"), splunk.forms.get(i));
            }
            assertEquals(3, splunk.requests.stream().filter(r -> r.startsWith("DELETE ")).count());

            var download = service.download("actor", (String) run.get("runId"));
            assertEquals(HEADER.trim() + "\r\n" + (row(1) + row(2) + row(3)).replace("\n", "\r\n")
                    + (END - 40 * DAY) + ",192.0.2.40,198.51.100.20,53,17," + UID + ",allowed,5\r\n",
                    new String(download.content(), StandardCharsets.UTF_8));
            assertThrows(PolicySplunkLogService.Refusal.class,
                    () -> service.download("other", (String) run.get("runId")));
            download.fetched().run();
            assertEquals("RESULT_GONE", refused(() -> service.download("actor", (String) run.get("runId"))));
            awaitAudit(2);
            assertEquals(List.of("actor STARTED " + UID + " 93d_to_2026-12-20 null",
                    "actor DONE " + UID + " 93d_to_2026-12-20 4"), audit);
        }
    }

    @Test
    void aPaloAltoRuleIsAskedByItsName() throws Exception {
        var splunk = new Splunk();
        String row = (END - DAY) + ",192.0.2.1,198.51.100.10,443,tcp,RULE-TANGO 04,allowed,3";
        splunk.parts.put(1, new Part(1, Map.of(0, "time,src,dest,dest_port,transport,rule,action,count\n" + row + "\n")));
        var policy = snapshot("PAN", UID, "RULE-TANGO 04");
        try (var service = service(splunk, 100)) {
            assertEquals("READY", service.current("actor", policy, "r1").get("availability"));
            assertEquals("NAME", service.current("actor", policy, "r1").get("ruleKey"));
            assertEquals("UID", service.current("actor", checkPoint(), "r1").get("ruleKey"));
            service.start("actor", policy, "r1", 31);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertTrue(splunk.forms.get(0).startsWith("search=search index=paloalto_fw sourcetype=pan:traffic "
                    + "rule=\"RULE-TANGO 04\" action=allowed (transport=tcp OR transport=udp) | bin _time span=1d "
                    + "| stats count by _time src dest dest_port transport rule action | eval time=floor(_time) "
                    + "| table time src dest dest_port transport rule action count&earliest_time="), splunk.forms.get(0));
            assertEquals("time,src,dest,dest_port,transport,rule,action,count\r\n" + row + "\r\n",
                    new String(service.download("actor", (String) run.get("runId")).content(), StandardCharsets.UTF_8));
            awaitAudit(2);
            assertEquals("actor STARTED " + UID + " 31d_to_2026-12-20 null", audit.get(0));
        }
    }

    @Test
    void aPartThatIsNotWholeGivesNoFile() throws Exception {
        var splunk = new Splunk();
        splunk.parts.put(1, new Part(5, Map.of(0, HEADER + row(1))));
        try (var service = service(splunk, 100)) {
            service.start("actor", checkPoint(), "r1", 93);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("FAILED", run.get("state"));
            assertEquals("Part 1 of 3: The result is cut: 1 of 5 rows were read.", run.get("message"));
            assertNull(run.get("fileName"));
            assertEquals("NO_FILE", refused(() -> service.download("actor", (String) run.get("runId"))));
            assertEquals(1, splunk.forms.size());

            splunk.jobContent = "{\"isDone\":true,\"isFailed\":true,\"messages\":[{\"type\":\"ERROR\",\"text\":\"disk full\"}]}";
            splunk.requests.clear();
            service.start("actor", checkPoint(), "r1", 31);
            assertEquals("Splunk: disk full", finished(service, "actor").get("message"));
            assertTrue(splunk.requests.stream().anyMatch(r -> r.startsWith("DELETE ")), splunk.requests.toString());
        }
    }

    @Test
    void theRowBoundHoldsAcrossTheParts() throws Exception {
        var splunk = new Splunk();
        splunk.parts.put(1, new Part(1, Map.of(0, HEADER + row(1))));
        splunk.parts.put(2, new Part(1, Map.of(0, HEADER + row(40))));
        splunk.parts.put(3, new Part(1, Map.of(0, HEADER + row(70))));
        try (var service = service(splunk, 2)) {
            service.start("actor", checkPoint(), "r1", 93);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("FAILED", run.get("state"));
            assertNull(run.get("fileName"));
            assertEquals("The rule has more traffic than one file holds (500,000 rows or 100 MB). "
                    + "Ask for a shorter period: 62 days.", run.get("message"));
        }
    }

    @Test
    void aPartThatAlonePassesTheRowBoundNamesTheNextShorterPeriod() throws Exception {
        var splunk = new Splunk();
        for (int job = 1; job <= 3; job++) splunk.parts.put(job, new Part(3, Map.of(0, HEADER + row(1) + row(2) + row(3))));
        try (var service = service(splunk, 2)) {
            for (var expected : Map.of(31, "Ask for a shorter period: 7 days.", 7, "Ask for a shorter period: 1 day.",
                    1, "There is no shorter period to ask for;").entrySet()) {
                service.start("actor", checkPoint(), "r1", expected.getKey());
                String message = finished(service, "actor").get("message").toString();
                assertTrue(message.startsWith("Part 1 of 1: Only the first 2 rows are kept"), message);
                assertTrue(message.contains(expected.getValue()), message);
            }
        }
    }

    @Test
    void oneDayAndSevenDaysAreOnePartUpToTheCollection() throws Exception {
        for (int days : new int[] {1, 7}) {
            var splunk = new Splunk();
            splunk.parts.put(1, new Part(1, Map.of(0, HEADER + row(1))));
            try (var service = service(splunk, 100)) {
                assertEquals(1, service.start("actor", checkPoint(), "r1", days).get("parts"));
                assertEquals("DONE", finished(service, "actor").get("state"));
                assertEquals(1, splunk.forms.size());
                assertTrue(splunk.forms.get(0).contains("&earliest_time=" + (END - days * DAY) + "&latest_time=" + END + "&"),
                        splunk.forms.get(0));
            }
        }
    }

    @Test
    void aRefusedTokenIsAskedOnceAndSaid() throws Exception {
        var splunk = new Splunk();
        splunk.status = SplunkConnection.Status.LOGIN_REFUSED;
        try (var service = service(splunk, 100)) {
            service.start("actor", checkPoint(), "r1", 93);
            Map<String, Object> run = finished(service, "actor");
            assertEquals("FAILED", run.get("state"));
            assertTrue(run.get("message").toString().contains("did not accept the token"), run.toString());
            assertEquals(List.of("POST /services/search/jobs"), splunk.requests);
        }
    }

    @Test
    void cancelAndThePlacesSharedWithTheFreeSearch() throws Exception {
        var splunk = new Splunk();
        splunk.jobContent = "{\"isDone\":false,\"dispatchState\":\"RUNNING\"}";
        try (var service = service(splunk, 100)) {
            String first = (String) service.start("actor", checkPoint(), "r1", 93).get("runId");
            assertEquals("ALREADY_RUNNING", refused(() -> service.start("actor", checkPoint(), "r1", 31)));
            // The second place is taken by the free search.
            var free = slots.take("second");
            assertEquals("BUSY", refused(() -> service.start("third", checkPoint(), "r1", 31)));
            slots.release(free);
            assertEquals("RESULT_GONE", refused(() -> service.cancel("second", first)));
            assertEquals("CANCELLED", service.cancel("actor", first).get("state"));
            for (int i = 0; i < 600 && audit.size() < 2; i++) Thread.sleep(10);
            assertEquals("actor CANCELLED " + UID + " 93d_to_2026-12-20 null", audit.get(1));
            assertTrue(splunk.requests.stream().anyMatch(r -> r.startsWith("DELETE ")), splunk.requests.toString());
            // The place is free again.
            String again = (String) service.start("third", checkPoint(), "r1", 31).get("runId");
            service.cancel("third", again);
        }
    }

    @Test
    void nothingFromARuleBecomesSearchText() throws Exception {
        var splunk = new Splunk();
        try (var service = service(splunk, 100)) {
            for (String uid : new String[] {null, "", "x\" | delete", UID + "\" OR rule_uid=\"*"}) {
                assertEquals("NO_RULE_UID",
                        refused(() -> service.start("actor", snapshot("CP", uid, "RULE-A"), "r1", 93)));
            }
            assertEquals("RULE_NOT_FOUND", refused(() -> service.start("actor", checkPoint(), "r9", 93)));
            assertEquals("PERIOD_INVALID", refused(() -> service.start("actor", checkPoint(), "r1", 365)));
            assertEquals("UNSUPPORTED_VENDOR",
                    refused(() -> service.start("actor", snapshot("ASA", UID, "RULE-A"), "r1", 93)));
            assertTrue(audit.stream().allMatch(line -> line.startsWith("actor REFUSED - ")), audit.toString());
            for (String name : new String[] {null, "", "*", "RULE*", "a\" | delete", "a\\", "a\nb", "x".repeat(64)}) {
                assertEquals("NO_RULE_NAME",
                        refused(() -> service.start("actor", snapshot("PAN", UID, name), "r1", 93)));
            }
            assertTrue(splunk.requests.isEmpty(), splunk.requests.toString());

            service.start("actor", snapshot("CP", UID, "a\" | delete ../x"), "r1", 31);
            finished(service, "actor");
            assertFalse(splunk.forms.get(0).contains("delete"), splunk.forms.get(0));
            assertEquals("splunk_a_delete_.._x_2026-11-19_2026-12-20.csv", PolicySplunkLogService.fileName(
                    snapshot("CP", UID, "a\" | delete ../x").sections().get(0).rules().get(0),
                    LocalDate.of(2026, 11, 19), LocalDate.of(2026, 12, 20)));

            assertEquals("UNSUPPORTED", service.current("actor", snapshot("ASA", UID, "RULE-A"), "r1").get("availability"));
            splunk.ready = false;
            assertEquals("NOT_SET_UP", service.current("actor", checkPoint(), "r1").get("availability"));
            assertEquals("NOT_SET_UP", refused(() -> service.start("actor", checkPoint(), "r1", 93)));
        }
    }

    @Test
    void aTooLargeAnswerSinceTheInstallNamesThePeriodChoiceOfTheRuleDetail() throws Exception {
        var splunk = new Splunk();
        splunk.parts.put(1, new Part(3, Map.of(0, HEADER + row(1) + row(2) + row(3))));
        try (var service = sinceInstall(splunk, 2)) {
            service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-28T00:00:00Z");
            String message = finished(service, "actor").get("message").toString();
            assertTrue(message.endsWith("Use the period choice of the rule detail to ask for a shorter period."), message);
        }
    }

    private static final Instant NOW = Instant.parse("2026-12-29T09:15:30Z");
    private volatile Instant install;

    private PolicySplunkLogService sinceInstall(Splunk splunk) {
        return sinceInstall(splunk, 100);
    }

    private PolicySplunkLogService sinceInstall(Splunk splunk, int maxRows) {
        var limits = new SplunkSearchJob.Limits(Duration.ofSeconds(60), maxRows, 1024 * 1024, Duration.ofMillis(10),
                Duration.ofMillis(20));
        return new PolicySplunkLogService(splunk.connection, log, slots, id -> Optional.ofNullable(install), limits, maxRows,
                Duration.ofMinutes(10), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static String window(long start, long end) {
        return "&earliest_time=" + start + "&latest_time=" + end + "&";
    }

    @Test
    void sinceTheInstallItRunsUntilNowAndNoRowIsStampedBeforeTheStart() throws Exception {
        var splunk = new Splunk();
        install = Instant.parse("2026-12-27T14:00:00.750Z");
        long start = Instant.parse("2026-12-27T14:00:00Z").getEpochSecond();
        long installDay = Instant.parse("2026-12-27T00:00:00Z").getEpochSecond();
        String tail = ",192.0.2.1,198.51.100.10,443,6," + UID + ",allowed,3";
        splunk.parts.put(1, new Part(3, Map.of(0, HEADER + installDay + tail + "\n" + (installDay + DAY) + tail
                + "\nunreadable" + tail + "\n")));
        try (var service = sinceInstall(splunk)) {
            // The policy of the snapshot was collected on 2026-12-20: the period does not end there, and an entered start is not used.
            var started = service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-01T00:00:00Z");
            assertEquals("2026-12-27T14:00:00Z", started.get("from"));
            assertEquals(NOW.toString(), started.get("to"));
            assertEquals("LAST_INSTALL", started.get("fromSource"));
            assertEquals(false, started.get("shortened"));
            Map<String, Object> run = finished(service, "actor");
            assertEquals("DONE", run.get("state"), run.toString());
            assertEquals("splunk_RULE-TANGO_04_2026-12-27_2026-12-29.csv", run.get("fileName"));
            assertTrue(splunk.forms.get(0).contains("| bin _time span=1d | stats count by _time"), splunk.forms.get(0));
            assertTrue(splunk.forms.get(0).contains(window(start, NOW.getEpochSecond())), splunk.forms.get(0));
            assertEquals(HEADER.trim() + "\r\n" + start + tail + "\r\n" + (installDay + DAY) + tail + "\r\nunreadable" + tail
                    + "\r\n", new String(service.download("actor", (String) run.get("runId")).content(), StandardCharsets.UTF_8));
            awaitAudit(2);
            assertEquals("actor STARTED " + UID + " 2026-12-27T14:00:00Z_to_" + NOW + " null", audit.get(0));
        }
    }

    @Test
    void anEnteredStartCountsOnlyWhenItIsLaterThanTheKnownInstall() throws Exception {
        var splunk = new Splunk();
        install = Instant.parse("2026-12-27T14:00:00Z");
        try (var service = sinceInstall(splunk)) {
            assertEquals("FROM_IN_FUTURE",
                    refused(() -> service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-30T00:00:00Z")));
            assertTrue(splunk.requests.isEmpty(), splunk.requests.toString());
            for (String ignored : new String[] {"2026-12-27T14:00:00Z", "yesterday"}) {
                var started = service.startSinceInstall("actor", checkPoint(), "r1", ignored);
                assertEquals("LAST_INSTALL", started.get("fromSource"));
                assertEquals("2026-12-27T14:00:00Z", started.get("from"));
                finished(service, "actor");
            }
            var started = service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-28T00:00:00Z");
            assertEquals("ENTERED", started.get("fromSource"));
            assertEquals("2026-12-28T00:00:00Z", started.get("from"));
            finished(service, "actor");
        }
    }

    @Test
    void anUnknownInstallNeedsAnEnteredStartInThePast() throws Exception {
        var splunk = new Splunk();
        try (var service = sinceInstall(splunk)) {
            assertEquals("INSTALL_TIME_UNKNOWN", refused(() -> service.startSinceInstall("actor", checkPoint(), "r1", null)));
            assertEquals("FROM_INVALID", refused(() -> service.startSinceInstall("actor", checkPoint(), "r1", "yesterday")));
            assertEquals("FROM_IN_FUTURE",
                    refused(() -> service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-30T00:00:00Z")));
            assertTrue(splunk.requests.isEmpty(), splunk.requests.toString());
            var started = service.startSinceInstall("actor", checkPoint(), "r1", "2026-12-28T00:00:00Z");
            assertEquals("ENTERED", started.get("fromSource"));
            assertEquals("2026-12-28T00:00:00Z", started.get("from"));
            finished(service, "actor");
        }
    }

    @Test
    void moreThanNinetyThreeDaysSinceTheInstallIsShortenedToTheLastOnes() throws Exception {
        var splunk = new Splunk();
        install = NOW.minusSeconds(200 * DAY);
        long start = NOW.getEpochSecond() - 93 * DAY;
        try (var service = sinceInstall(splunk)) {
            var started = service.startSinceInstall("actor", checkPoint(), "r1", null);
            assertEquals(true, started.get("shortened"));
            assertEquals(3, started.get("parts"));
            finished(service, "actor");
            for (int i = 0; i < 3; i++) {
                assertTrue(splunk.forms.get(i).contains(window(start + i * 31 * DAY, start + (i + 1) * 31 * DAY)),
                        splunk.forms.get(i));
            }
            // A number of days is asked and answered as before, and says nothing of an install.
            var days = service.start("actor", checkPoint(), "r1", 31);
            assertNull(days.get("fromSource"));
            assertNull(days.get("from"));
            assertNull(days.get("to"));
            assertNull(days.get("shortened"));
            finished(service, "actor");
            assertTrue(splunk.forms.get(3).contains(window(END - 31 * DAY, END)), splunk.forms.get(3));
        }
    }

    private static RbacEvaluator.Decision decision(AuthzOutcome outcome) {
        return new RbacEvaluator.Decision(outcome, Optional.empty(), Optional.empty(), Optional.empty());
    }

    @Test
    void theControllerPassesThePeriodOnUnderTheSamePermission() {
        var service = mock(PolicySplunkLogService.class);
        var policies = mock(PolicyQueryService.class);
        var rbac = mock(RbacEvaluator.class);
        var controller = new PolicySplunkLogController(policies, service, rbac);
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/splunk-log");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        var since = new PolicySplunkLogController.AskRequest("r1", null, true, "2026-12-28T00:00:00Z");
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.ask("p1", since, request).getStatusCode().value());
        verifyNoInteractions(service, policies);

        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        var snapshot = checkPoint();
        when(policies.find("p1")).thenReturn(Optional.of(snapshot));
        assertEquals(400, controller.ask("p1", new PolicySplunkLogController.AskRequest("r1", 93, true, null), request)
                .getStatusCode().value());
        verifyNoInteractions(service);
        assertEquals(200, controller.ask("p1", since, request).getStatusCode().value());
        verify(service).startSinceInstall("actor", snapshot, "r1", "2026-12-28T00:00:00Z");
        controller.ask("p1", new PolicySplunkLogController.AskRequest("r1", 62, null, null), request);
        verify(service).start("actor", snapshot, "r1", 62);
    }

    @Test
    void theReplayViewerIsRefusedOnEveryRoute() {
        var service = mock(PolicySplunkLogService.class);
        var policies = mock(PolicyQueryService.class);
        var rbac = mock(RbacEvaluator.class);
        var controller = new PolicySplunkLogController(policies, service, rbac);
        var request = new MockHttpServletRequest("GET", "/api/v2/policy/policies/p1/splunk-log");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        var statuses = new ArrayList<Integer>();
        statuses.add(controller.current("p1", "r1", request).getStatusCode().value());
        statuses.add(controller.ask("p1", new PolicySplunkLogController.AskRequest("r1", 93, null, null), request)
                .getStatusCode().value());
        statuses.add(controller.cancel("p1", new PolicySplunkLogController.CancelRequest("run"), request)
                .getStatusCode().value());
        statuses.add(controller.file("p1", "run", request).getStatusCode().value());
        assertEquals(List.of(403, 403, 403, 403), statuses);
        verifyNoInteractions(service, policies, rbac);
    }
}
