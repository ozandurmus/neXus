package com.securityexpert.nexus.ui2.worker.transcript;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class JobLiveRecorderTest {

    /** Secret-shaped values are built at run time, never written as literals. */
    private static String planted() {
        return "Zq7" + UUID.randomUUID().toString().replace("-", "");
    }

    @Test
    void plantedSecretsNeverReachTheSink() {
        List<JobLiveRecorder.Event> stored = new ArrayList<>();
        var recorder = new JobLiveRecorder(stored::add);
        List<String> secrets = new ArrayList<>();
        List<String> forms = List.of(
                "login answer {\"sid\" : \"%s\", \"uid\" : \"x\"}",
                "mgmt_cli --session-id %s show-domains",
                "X-chkp-sid: %s",
                "request sid=%s accepted",
                "session sid %s expired",
                "login -u admin -p %s",
                "password %s",
                "password=%s",
                "/api/?type=op&key=%s&cmd=x",
                "X-PAN-KEY: %s",
                "Authorization: Basic %s",
                "<key>%s</key>",
                "\"api-key\":\"%s\"",
                "answered with %s");
        for (String form : forms) {
            // A short value too: the labelled forms must not depend on the long opaque shape.
            String secret = form.startsWith("answered") ? planted() : "s" + Math.abs(UUID.randomUUID().hashCode());
            secrets.add(secret);
            recorder.note(String.format(form, secret));
            recorder.sent(String.format(form, secret), String.format(form, secret));
            recorder.warning(String.format(form, secret));
        }
        String everything = stored.toString();
        for (String secret : secrets) assertFalse(everything.contains(secret), "a planted secret was stored: form index " + secrets.indexOf(secret));
        assertEquals(forms.size() * 3, stored.size());
    }

    @Test
    void ordinaryCommandTemplatesAndReferencesStayReadable() {
        String command = "mgmt_cli -r true -f json show-access-rulebase uid <layer> limit 500 offset 500";
        assertEquals(command, JobLiveRecorder.clean(command));
        String reference = "cp-policy-read-0123456789abcdef0123456789abcdef";
        assertEquals("target=" + reference, JobLiveRecorder.clean("target=" + reference));
        assertEquals("two lines", JobLiveRecorder.clean("two\nlines"));
        assertEquals(JobLiveRecorder.MAX_TEXT, JobLiveRecorder.clean("a ".repeat(2000)).length());
    }

    @Test
    void aFailedWriteNeverThrowsAndTheMissingLinesAreCounted() {
        List<String> stored = new ArrayList<>();
        AtomicLong now = new AtomicLong();
        boolean[] broken = {true};
        var recorder = new JobLiveRecorder(event -> {
            if (broken[0]) throw new IllegalStateException("database down");
            stored.add(event.detail());
        }, now::get);
        recorder.note("first");
        broken[0] = false;
        recorder.note("second");
        now.addAndGet(JobLiveRecorder.RETRY_AFTER_NANOS);
        recorder.note("third");
        assertEquals(List.of("2 lines could not be recorded", "third"), stored);
    }

    @Test
    void theLineLimitSaysSoAndTheLastLineIsStillWritten() {
        List<JobLiveRecorder.Event> stored = new ArrayList<>();
        var recorder = new JobLiveRecorder(stored::add);
        for (int i = 0; i < JobLiveRecorder.MAX_EVENTS + 50; i++) recorder.note("line " + i);
        recorder.closing(JobLiveRecorder.Kind.NOTE, "finished");
        assertEquals(JobLiveRecorder.MAX_EVENTS + 2, stored.size());
        assertTrue(stored.get(JobLiveRecorder.MAX_EVENTS).detail().contains("the job continues"));
        assertEquals("finished", stored.get(stored.size() - 1).detail());
    }

    @Test
    void theLineLimitOfAListJobGrowsWithItsList() {
        List<String> stored = new ArrayList<>();
        var recorder = JobLiveRecorder.forItems(event -> stored.add(event.detail()), 20_000);
        for (int i = 0; i < 20_000 * JobLiveRecorder.EVENTS_PER_ITEM; i++) recorder.note("x");
        assertEquals(20_000 * JobLiveRecorder.EVENTS_PER_ITEM, stored.size(), "no line of 20,000 rules is cut off");
    }

    @Test
    void progressIsWrittenAtMostEveryFiveSecondsAndTheSameWarningOnce() {
        List<String> stored = new ArrayList<>();
        AtomicLong now = new AtomicLong();
        var recorder = new JobLiveRecorder(event -> stored.add(event.detail()), now::get);
        recorder.progress("packages 0/2");
        recorder.progress("packages 1/2");
        now.addAndGet(JobLiveRecorder.PROGRESS_EVERY_NANOS);
        recorder.progress("packages 0/2");
        recorder.progress("packages 1/2");
        recorder.warning("same");
        recorder.warning("same");
        assertEquals(List.of("packages 0/2", "packages 1/2", "same"), stored);
    }

    @Test
    void theScopeIsEmptyWithoutARecorderAndRestoredOnClose() {
        JobLiveScope.record(live -> live.note("nobody listens"));
        List<JobLiveRecorder.Event> stored = new ArrayList<>();
        try (var scope = JobLiveScope.open(new JobLiveRecorder(stored::add))) {
            JobLiveScope.record(live -> live.note("heard"));
        }
        JobLiveScope.record(live -> live.note("closed"));
        assertEquals(1, stored.size());
    }
}
