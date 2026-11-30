package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunNotification;
import com.securityexpert.nexus.ui2.service.notification.ScriptRunNotifier.FinishedRun;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Seeded decision oracle for the Script Execution run-end notifier (SCRIPT_EXECUTION_CONTRACT.md section 3.5 and the
 * {@code ScriptRunNotifier} class javadoc): which channel a stored notify mode requests, what each requested channel
 * ends as, and the text safety of the syslog line, the mail subject and the mail output.
 *
 * <p>The oracle below is an independent table written from the contract and the javadoc, not read back from the code:
 * the six stored notify spellings ({@code V266} CHECK), the closed outcome set and the channel rules. Where the code
 * does something the contract does not say, the test is named {@code OBSERVED_...} and states what is pinned. Three
 * fixed seeds; synthetic names and RFC 5737 addresses only.</p>
 */
class ScriptRunNotifierDecisionOracleTest {

    private static final long[] SEEDS = {0x5C21A07L, 0xD0C0FFEEL, 20261129L};
    private static final int COMBINATIONS_PER_SEED = 500;

    private static final String DEVICE = "fw-oracle-host-07";
    private static final String DEVICE_ID = "dev-oracle-id-1";
    private static final String DEVICE_IP = "192.0.2.77";
    private static final String MARK = "TAILMARK";
    private static final String MAIL_OUTPUT_MARKER = "the full output is on the Jobs screen):\n";
    private static final int MAX_BYTES = 4096;
    private static final Instant FINISHED = Instant.parse("2026-11-29T10:00:00Z");

    private static final TopologyNamePseudonymizer NAMES = new TopologyNamePseudonymizer(new byte[32]);
    private static final SubnetPreservingIpMasker IPS = new SubnetPreservingIpMasker(new byte[32]);
    private static final TransactionBoundary TX = mock(TransactionBoundary.class);

    static {
        // The pseudonymizer is taught the hostname the way the fleet warm-up teaches it in production.
        NAMES.maskDeviceName(DEVICE, null, DEVICE_ID);
    }

    // ------------------------------------------------------------------------------------------------ generators

    private static final List<String> STORED_MODES = List.of("none", "syslog", "smtp", "both", "smtp_mail_on_failure",
            "both_mail_on_failure");
    /** Not a stored spelling and not caught by the prefix rules of the code either: no channel under any reading. */
    private static final List<String> JUNK_MODES = java.util.Arrays.asList(null, "", " ", "NONE", "Syslog", "SYSLOG",
            "SMTP", "Both", "BOTH_MAIL_ON_FAILURE", "syslog_mail_on_failure", "none_mail_on_failure", "email", "mail",
            "mail_on_failure", "_mail_on_failure", " syslog", "unknown", "0", "syslog,smtp");
    private static final List<String> OUTCOMES = java.util.Arrays.asList("SUCCESS", "FAILURE", "TIMED_OUT", "CANCELLED",
            "SUCCESS", "FAILURE", null, "", "  ", "success", " SUCCESS", "SUCCESS ", "Failure", "UNKNOWN", "ABORTED");
    private static final String[] ATOMS = {"a", "B", "z", "7", "0", " ", " ", ":", "=", ",", "-", "_", "/", "\t", "\r",
            "\n", "\"", "é", "€", "😀", " ", "ok", "x"};
    private static final String[] PLANT_GLUE = {" ", "\n", "\"", ":", "(", "\r\n", "="};

    private enum Throw { NONE, IO, RUNTIME }

    private enum Kind { RAW, MASKED_REAL, MASKED_WITHHELD }

    private record Combo(String id, FinishedRun run, NotificationSettings settings, Throw syslogThrow, Throw mailThrow,
            Kind kind) {
        NotificationIdentity identity() {
            return switch (kind) {
                case RAW -> NotificationIdentity.raw();
                case MASKED_REAL -> NotificationIdentity.masked(NAMES, IPS);
                case MASKED_WITHHELD -> NotificationIdentity.masked(null, null);
            };
        }

        @Override
        public String toString() {
            return id + " mode=" + run.notifyMode() + " outcome=" + run.outcome() + " kind=" + kind + " syslogThrow="
                    + syslogThrow + " mailThrow=" + mailThrow;
        }
    }

    private static <T> T pick(Random r, List<T> list) {
        return list.get(r.nextInt(list.size()));
    }

    private static String junkText(Random r, int maxAtoms, boolean plant) {
        StringBuilder sb = new StringBuilder();
        int n = r.nextInt(maxAtoms + 1);
        for (int i = 0; i < n; i++) sb.append(ATOMS[r.nextInt(ATOMS.length)]);
        if (plant) {
            // Planted identities always stand between separators: masking works on whole tokens by contract.
            String glue = PLANT_GLUE[r.nextInt(PLANT_GLUE.length)];
            int at = sb.length() == 0 ? 0 : r.nextInt(sb.length() + 1);
            if (r.nextBoolean()) sb.insert(at, glue + DEVICE + glue);
            if (r.nextBoolean()) sb.insert(r.nextInt(sb.length() + 1), glue + DEVICE_IP + glue);
        }
        return sb.toString();
    }

    private static String genName(Random r) {
        return switch (r.nextInt(8)) {
            case 0 -> null;
            case 1 -> "";
            case 2 -> "  ";
            case 3 -> "\r\n\"";
            case 4 -> "nightly-export";
            default -> junkText(r, 14, true);
        };
    }

    private static String genTail(Random r, int index) {
        String mark = MARK + index + " ";
        switch (r.nextInt(9)) {
            case 0:
                return null;
            case 1:
                return "";
            case 2:
                return mark + junkText(r, 60, r.nextBoolean());
            case 3:
                return mark + junkText(r, 600, true);
            case 4: {
                StringBuilder sb = new StringBuilder(mark);
                int target = MAX_BYTES + r.nextInt(60);
                while (sb.toString().getBytes(StandardCharsets.UTF_8).length < target) {
                    sb.append(ATOMS[r.nextInt(ATOMS.length)]);
                    if (sb.length() % 97 == 0) sb.append(" ").append(DEVICE).append(" ").append(DEVICE_IP).append(" ");
                }
                return sb.toString();
            }
            case 5: {
                String pad = "a".repeat(MAX_BYTES - mark.length() - r.nextInt(6));
                return mark + pad + pick(r, List.of("é", "€", "😀", "ab")).repeat(3);
            }
            case 6:
                return "  \n";
            case 7:
                return mark + "é".repeat(2049);
            default:
                return mark + junkText(r, 30, true);
        }
    }

    private static NotificationSettings genSettings(Random r) {
        boolean syslogOn = r.nextInt(4) != 0;
        boolean smtpOn = r.nextInt(4) != 0;
        String syslogHost = pick(r, java.util.Arrays.asList(null, "", "  ", "\t", "192.0.2.50", "192.0.2.50", "192.0.2.50"));
        String smtpHost = pick(r, java.util.Arrays.asList(null, "", " ", "198.51.100.25", "198.51.100.25", "198.51.100.25"));
        String from = pick(r, java.util.Arrays.asList(null, "", " ", "overwatch@example.invalid",
                "overwatch@example.invalid", "overwatch@example.invalid"));
        String to = pick(r, java.util.Arrays.asList(null, "", "  ", ",;", "ops@example.invalid", "ops@example.invalid",
                "a@example.invalid; b@example.invalid", "a@example.invalid,b@example.invalid  c@example.invalid"));
        return new NotificationSettings(syslogOn, syslogHost, 514, "udp", 16, smtpOn, smtpHost, 25, false, from, to,
                false, false, Instant.EPOCH, List.of(), NotificationSettings.IDENTITY_RAW);
    }

    private static List<Combo> combos(long seed) {
        Random r = new Random(seed);
        List<Combo> out = new ArrayList<>();
        for (int i = 0; i < COMBINATIONS_PER_SEED; i++) {
            String mode = r.nextInt(3) == 0 ? pick(r, JUNK_MODES) : pick(r, STORED_MODES);
            String outcome = pick(r, OUTCOMES);
            Integer exit = r.nextBoolean() ? null : r.nextInt(300) - 20;
            Long duration = r.nextBoolean() ? null : (long) r.nextInt(10_000_000);
            Instant finished = r.nextInt(5) == 0 ? null : FINISHED.plusSeconds(r.nextInt(100_000));
            String id = "job-oracle-" + Long.toHexString(seed) + "-" + i;
            FinishedRun run = new FinishedRun(id, genName(r), r.nextInt(50) + 1, "COMPLETED", outcome, exit, duration,
                    finished, genTail(r, i), mode);
            Kind kind = Kind.values()[r.nextInt(Kind.values().length)];
            out.add(new Combo("s" + Long.toHexString(seed) + "#" + i, run, genSettings(r),
                    Throw.values()[r.nextInt(3)], Throw.values()[r.nextInt(3)], kind));
        }
        return out;
    }

    // ------------------------------------------------------------------------------------------------ recording sinks

    private record SyslogCall(NotificationSettings settings, SyslogSender.Severity severity, String tag, String message) {}

    private record MailCall(NotificationSettings settings, List<String> recipients, String subject, String body) {}

    private static final class Rig {
        final List<SyslogCall> syslog = new ArrayList<>();
        final List<MailCall> mails = new ArrayList<>();
        final Throw syslogThrow;
        final Throw mailThrow;

        Rig(Throw syslogThrow, Throw mailThrow) {
            this.syslogThrow = syslogThrow;
            this.mailThrow = mailThrow;
        }

        void syslog(NotificationSettings s, SyslogSender.Severity severity, String tag, String message)
                throws IOException {
            syslog.add(new SyslogCall(s, severity, tag, message)); // an attempt is recorded before it can fail
            raise(syslogThrow);
        }

        void mail(NotificationSettings s, List<String> recipients, String subject, String body) throws IOException {
            mails.add(new MailCall(s, recipients, subject, body));
            raise(mailThrow);
        }

        private static void raise(Throw t) throws IOException {
            if (t == Throw.IO) throw new IOException("sink down");
            if (t == Throw.RUNTIME) throw new IllegalStateException("sink broke");
        }
    }

    private record Result(Rig rig, ScriptRunNotification out) {}

    private static Result run(Combo c, Throw syslogThrow, Throw mailThrow) {
        Rig rig = new Rig(syslogThrow, mailThrow);
        ScriptRunNotifier notifier = new ScriptRunNotifier(TX, rig::syslog, rig::mail);
        ScriptRunNotification out = assertDoesNotThrow(() -> notifier.notify(c.run(), c.settings(), c.identity()),
                "notify never throws: " + c);
        return new Result(rig, out);
    }

    // ------------------------------------------------------------------------------------------------ the oracle table

    private record Want(boolean syslog, boolean mail, boolean failureOnly) {}

    /** Contract section 3.5 and the V266 CHECK: the six stored spellings; null is "none"; anything else asks for nothing. */
    private static Want want(String mode) {
        if (mode == null) return new Want(false, false, false);
        return switch (mode) {
            case "syslog" -> new Want(true, false, false);
            case "smtp" -> new Want(false, true, false);
            case "both" -> new Want(true, true, false);
            case "smtp_mail_on_failure" -> new Want(false, true, true);
            case "both_mail_on_failure" -> new Want(true, true, true);
            default -> new Want(false, false, false); // "none" and every unknown spelling
        };
    }

    private record Expect(String syslog, String syslogCode, String smtp, String smtpCode, boolean syslogAttempt,
            boolean mailAttempt, List<String> recipients) {}

    private static boolean filled(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static List<String> recipientsOf(String to) {
        List<String> out = new ArrayList<>();
        if (to == null) return out;
        StringBuilder cur = new StringBuilder();
        for (char ch : (to + " ").toCharArray()) {
            if (ch == ',' || ch == ';' || Character.isWhitespace(ch)) {
                if (cur.length() > 0) out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(ch);
            }
        }
        return out;
    }

    private static Expect expect(Combo c, Throw syslogThrow, Throw mailThrow, Want want) {
        NotificationSettings s = c.settings();
        String syslog;
        String syslogCode = null;
        boolean syslogAttempt = false;
        if (!want.syslog()) {
            syslog = ScriptRunNotification.NOT_REQUESTED;
        } else if (!s.syslogEnabled() || !filled(s.syslogHost())) {
            syslog = ScriptRunNotification.SKIPPED;
            syslogCode = ScriptRunNotification.CODE_SYSLOG_NOT_CONFIGURED;
        } else {
            syslogAttempt = true;
            syslog = syslogThrow == Throw.NONE ? ScriptRunNotification.SENT : ScriptRunNotification.FAILED;
            syslogCode = syslogThrow == Throw.NONE ? null : ScriptRunNotification.CODE_SEND_FAILED;
        }
        List<String> recipients = recipientsOf(s.smtpTo());
        String smtp;
        String smtpCode = null;
        boolean mailAttempt = false;
        if (!want.mail()) {
            smtp = ScriptRunNotification.NOT_REQUESTED;
        } else if (want.failureOnly() && "SUCCESS".equals(c.run().outcome())) {
            smtp = ScriptRunNotification.SKIPPED;
            smtpCode = ScriptRunNotification.CODE_FAILURE_ONLY;
        } else if (!s.smtpEnabled() || !filled(s.smtpHost()) || !filled(s.smtpFrom())) {
            smtp = ScriptRunNotification.SKIPPED;
            smtpCode = ScriptRunNotification.CODE_SMTP_NOT_CONFIGURED;
        } else if (recipients.isEmpty()) {
            smtp = ScriptRunNotification.SKIPPED;
            smtpCode = ScriptRunNotification.CODE_NO_RECIPIENTS;
        } else {
            mailAttempt = true;
            smtp = mailThrow == Throw.NONE ? ScriptRunNotification.SENT : ScriptRunNotification.FAILED;
            smtpCode = mailThrow == Throw.NONE ? null : ScriptRunNotification.CODE_SEND_FAILED;
        }
        return new Expect(syslog, syslogCode, smtp, smtpCode, syslogAttempt, mailAttempt, recipients);
    }

    // ------------------------------------------------------------------------------------------------ text model

    private static String identityText(Kind kind, String text) {
        return switch (kind) {
            case RAW -> text;
            case MASKED_WITHHELD -> text == null || text.isBlank() ? text : NotificationIdentity.TEXT_UNAVAILABLE;
            case MASKED_REAL -> text == null || text.isBlank() ? text : NAMES.maskText(IPS.maskText(text));
        };
    }

    private static String flatName(Kind kind, String raw) {
        String masked = identityText(kind, raw);
        if (masked == null) return "-";
        StringBuilder sb = new StringBuilder();
        for (char ch : masked.toCharArray()) sb.append(ch == '\r' || ch == '\n' || ch == '"' ? ' ' : ch);
        String flat = sb.toString().strip();
        return flat.isEmpty() ? "-" : flat;
    }

    private static String label(String outcome) {
        return outcome == null || outcome.isBlank() ? "UNKNOWN" : outcome;
    }

    private static int utf8Length(int codePoint) {
        return codePoint < 0x80 ? 1 : codePoint < 0x800 ? 2 : codePoint < 0x10000 ? 3 : 4;
    }

    /** The longest whole-code-point suffix within the byte budget (the last bytes of the tail). */
    private static String modelClamp(String text, int maxBytes) {
        int used = 0;
        int i = text.length();
        while (i > 0) {
            int cp = text.codePointBefore(i);
            int b = utf8Length(cp);
            if (used + b > maxBytes) break;
            used += b;
            i -= Character.charCount(cp);
        }
        return text.substring(i);
    }

    private static String expectedOutput(Kind kind, String tail) {
        if (tail == null || tail.isEmpty()) return null;
        String masked = identityText(kind, tail);
        return masked == null ? null : modelClamp(masked, MAX_BYTES);
    }

    private static SyslogSender.Severity expectedSeverity(String outcome) {
        if ("SUCCESS".equals(outcome)) return SyslogSender.Severity.INFORMATIONAL;
        if ("CANCELLED".equals(outcome)) return SyslogSender.Severity.NOTICE;
        return SyslogSender.Severity.ERROR;
    }

    private static String expectedLine(Combo c) {
        FinishedRun run = c.run();
        return "script run finished script=\"" + flatName(c.kind(), run.scriptName()) + "\" version=" + run.version()
                + " outcome=" + label(run.outcome()) + " exit_code=" + (run.exitCode() == null ? "-" : run.exitCode())
                + " duration_ms=" + (run.durationMs() == null ? "-" : run.durationMs()) + " run_id=" + run.jobId();
    }

    // ------------------------------------------------------------------------------------------------ 1. decision matrix

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void theDecisionMatrixMatchesTheContractTableForEveryCombination(long seed) {
        Set<String> seen = new LinkedHashSet<>();
        for (Combo c : combos(seed)) {
            Want want = want(c.run().notifyMode());
            Result actual = run(c, c.syslogThrow(), c.mailThrow());
            Expect e = expect(c, c.syslogThrow(), c.mailThrow(), want);

            assertEquals(e.syslog(), actual.out().syslog(), "syslog state: " + c);
            assertEquals(e.syslogCode(), actual.out().syslogCode().orElse(null), "syslog code: " + c);
            assertEquals(e.smtp(), actual.out().smtp(), "smtp state: " + c);
            assertEquals(e.smtpCode(), actual.out().smtpCode().orElse(null), "smtp code: " + c);
            assertEquals(e.syslogAttempt() ? 1 : 0, actual.rig().syslog.size(), "syslog attempts: " + c);
            assertEquals(e.mailAttempt() ? 1 : 0, actual.rig().mails.size(), "mail attempts: " + c);
            if (e.mailAttempt()) {
                assertEquals(e.recipients(), actual.rig().mails.get(0).recipients(), "recipients: " + c);
                assertSame(c.settings(), actual.rig().mails.get(0).settings());
            }
            if (e.syslogAttempt()) {
                assertSame(c.settings(), actual.rig().syslog.get(0).settings());
                assertEquals(ScriptRunNotifier.SYSLOG_TAG, actual.rig().syslog.get(0).tag());
            }
            seen.add("syslog:" + e.syslog() + "/" + e.syslogCode());
            seen.add("smtp:" + e.smtp() + "/" + e.smtpCode());

            // A failure on one channel never changes the other channel's outcome or message.
            Result baseline = run(c, Throw.NONE, Throw.NONE);
            Result syslogBroken = run(c, c.syslogThrow(), Throw.NONE);
            Result mailBroken = run(c, Throw.NONE, c.mailThrow());
            assertEquals(baseline.out().smtp(), syslogBroken.out().smtp(), "syslog failure moved smtp: " + c);
            assertEquals(baseline.out().smtpCode(), syslogBroken.out().smtpCode(), "syslog failure moved smtp code: " + c);
            assertEquals(baseline.rig().mails, syslogBroken.rig().mails, "syslog failure changed the mail: " + c);
            assertEquals(baseline.out().syslog(), mailBroken.out().syslog(), "mail failure moved syslog: " + c);
            assertEquals(baseline.out().syslogCode(), mailBroken.out().syslogCode(), "mail failure moved syslog code: " + c);
            assertEquals(baseline.rig().syslog, mailBroken.rig().syslog, "mail failure changed the line: " + c);
        }
        // The generator is not vacuous: every end state of both channels is reached.
        for (String state : List.of("syslog:NOT_REQUESTED/null", "syslog:SENT/null", "syslog:FAILED/send_failed",
                "syslog:SKIPPED/syslog_not_configured", "smtp:NOT_REQUESTED/null", "smtp:SENT/null",
                "smtp:FAILED/send_failed", "smtp:SKIPPED/smtp_not_configured", "smtp:SKIPPED/no_recipients",
                "smtp:SKIPPED/failure_only")) {
            assertTrue(seen.contains(state), "seed " + seed + " never reached " + state + "; saw " + seen);
        }
        verifyNoInteractions(TX); // the run row and the database are never touched by the send decision
    }

    @Test
    void junkNotifyModesRequestNoChannelAndSendNothing() {
        for (String mode : JUNK_MODES) {
            FinishedRun run = new FinishedRun("job-junk", "nightly-export", 1, "FAILED", "FAILURE", 2, 10L, FINISHED,
                    "tail", mode);
            Rig rig = new Rig(Throw.NONE, Throw.NONE);
            ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run, allConfigured(),
                    NotificationIdentity.raw());
            assertEquals(ScriptRunNotification.NOT_REQUESTED, out.syslog(), String.valueOf(mode));
            assertEquals(ScriptRunNotification.NOT_REQUESTED, out.smtp(), String.valueOf(mode));
            assertTrue(rig.syslog.isEmpty() && rig.mails.isEmpty(), String.valueOf(mode));
        }
    }

    @Test
    void mailOnFailureOnlySkipsExactlyTheSuccessOutcomeAndNeverAnUnrecordedOne() {
        for (String mode : List.of("smtp_mail_on_failure", "both_mail_on_failure")) {
            for (String outcome : OUTCOMES) {
                FinishedRun run = new FinishedRun("job-fo", "nightly-export", 1, "FAILED", outcome, null, null, FINISHED,
                        "tail", mode);
                Rig rig = new Rig(Throw.NONE, Throw.NONE);
                ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run,
                        allConfigured(), NotificationIdentity.raw());
                if ("SUCCESS".equals(outcome)) {
                    assertEquals(ScriptRunNotification.SKIPPED, out.smtp(), mode);
                    assertEquals(ScriptRunNotification.CODE_FAILURE_ONLY, out.smtpCode().orElse(null), mode);
                    assertTrue(rig.mails.isEmpty());
                } else {
                    assertEquals(ScriptRunNotification.SENT, out.smtp(), mode + "/" + outcome);
                    assertEquals(1, rig.mails.size());
                    String body = rig.mails.get(0).body();
                    assertTrue(body.contains("Outcome:   " + label(outcome) + "\n"), body);
                    if (outcome == null || outcome.isBlank()) {
                        assertTrue(body.contains("Outcome:   UNKNOWN\n"), "an unrecorded outcome is UNKNOWN: " + body);
                        assertFalse(rig.mails.get(0).subject().contains("SUCCESS"), rig.mails.get(0).subject());
                    }
                }
                // The syslog line of a both_* mode is sent on every run end whatever the mail option says.
                assertEquals(mode.startsWith("both") ? 1 : 0, rig.syslog.size(), mode);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------ 2. text safety

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void theSyslogLineCarriesTheFieldsAndRunIdAndNeverAByteOfTheOutput(long seed) {
        int lines = 0;
        for (Combo c : combos(seed)) {
            Want want = want(c.run().notifyMode());
            if (!want.syslog()) continue;
            Result actual = run(c, Throw.NONE, Throw.NONE);
            if (actual.rig().syslog.isEmpty()) continue; // not configured: nothing was sent
            lines++;
            SyslogCall call = actual.rig().syslog.get(0);
            String line = call.message();
            assertEquals(expectedLine(c), line, "the line is exactly the fields: " + c);
            assertEquals(expectedSeverity(c.run().outcome()), call.severity(), "severity: " + c);
            assertFalse(line.contains(MARK), "no output marker in the line: " + c);
            assertFalse(line.contains("\r") || line.contains("\n"), "one line: " + c);
            assertTrue(line.contains("run_id=" + c.run().jobId()), c.toString());
            assertTrue(line.contains("version=" + c.run().version()), c.toString());
            if (c.kind() != Kind.RAW) assertMasked(line, c);
            // Exactly one quoted field: the name is flattened and has no quote of its own.
            int quotes = line.length() - line.replace("\"", "").length();
            assertEquals(2, quotes, "name is quote-free: " + c);
        }
        assertTrue(lines > 5, "seed " + seed + " produced only " + lines + " syslog lines");
    }

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void theMailSubjectIsOneLineAndTheBodyCarriesExactlyTheMaskedClampedTail(long seed) {
        int mails = 0;
        for (Combo c : combos(seed)) {
            if (!want(c.run().notifyMode()).mail()) continue;
            Result actual = run(c, Throw.NONE, Throw.NONE);
            if (actual.rig().mails.isEmpty()) continue;
            mails++;
            MailCall mail = actual.rig().mails.get(0);
            FinishedRun run = c.run();
            String name = flatName(c.kind(), run.scriptName());
            String output = expectedOutput(c.kind(), run.outputTail());

            String subject = mail.subject();
            assertFalse(subject.contains("\r") || subject.contains("\n"), "subject is one line: " + c);
            assertFalse(subject.contains("\""), "subject has no quote: " + c);
            assertTrue(subject.endsWith("Script run " + label(run.outcome()) + ": " + name + " v" + run.version()),
                    "subject fields: " + c + " -> " + subject);
            if (!"SUCCESS".equals(run.outcome())) {
                assertFalse(subject.contains("Script run SUCCESS: "), "never shown as success: " + c);
                assertFalse(mail.body().contains("Outcome:   SUCCESS\n"), "never shown as success: " + c);
            }

            // The whole message equals the template rendered from the independent model values.
            NotificationMailTemplate.ScriptRunMail expected = NotificationMailTemplate.renderScriptRun(MailBrand.name(),
                    MailBrand.environment(), name, run.version(), label(run.outcome()), run.exitCode(),
                    run.durationMs(), run.jobId(), run.finishedAt(), output);
            assertEquals(expected.subject(), subject, c.toString());
            assertEquals(expected.text(), mail.body(), c.toString());

            String body = mail.body();
            assertTrue(body.contains("Run id:    " + run.jobId() + "\n"), c.toString());
            assertTrue(body.contains("Exit code: " + (run.exitCode() == null ? "not reported" : run.exitCode()) + "\n"),
                    c.toString());
            if (output == null || output.isEmpty()) {
                assertTrue(body.contains("No output tail is stored for this run."), c.toString());
                assertFalse(body.contains(MAIL_OUTPUT_MARKER), c.toString());
            } else {
                int start = body.indexOf(MAIL_OUTPUT_MARKER);
                assertTrue(start >= 0, c.toString());
                assertTrue(body.substring(start + MAIL_OUTPUT_MARKER.length()).startsWith(output),
                        "the output follows the marker verbatim: " + c);
                assertTrue(output.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES, c.toString());
            }
            if (c.kind() != Kind.RAW) assertMasked(subject + "\n" + body, c);
        }
        assertTrue(mails > 5, "seed " + seed + " produced only " + mails + " mails");
    }

    /** A registered device name and a planted address are never in what leaves in a masked identity mode. */
    private static void assertMasked(String sent, Combo c) {
        assertFalse(sent.contains(DEVICE), "registered device name leaked in " + c.kind() + ": " + c);
        assertFalse(sent.contains(DEVICE_IP), "planted address leaked in " + c.kind() + ": " + c);
    }

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void scriptNameIsOneLineQuoteFreeNonEmptyAndMasked(long seed) {
        Random r = new Random(seed ^ 0x77);
        for (int i = 0; i < 400; i++) {
            String raw = genName(r);
            for (Kind kind : Kind.values()) {
                FinishedRun run = new FinishedRun("job-n", raw, 1, "COMPLETED", "SUCCESS", 0, 1L, FINISHED, null, "none");
                NotificationIdentity identity = new Combo("x", run, allConfigured(), Throw.NONE, Throw.NONE, kind)
                        .identity();
                String name = ScriptRunNotifier.scriptName(run, identity);
                assertEquals(flatName(kind, raw), name, kind + " " + i);
                assertFalse(name.contains("\r") || name.contains("\n") || name.contains("\""), name);
                assertFalse(name.isEmpty());
                assertEquals(name.strip(), name);
                if (kind != Kind.RAW) {
                    assertFalse(name.contains(DEVICE), name);
                    assertFalse(name.contains(DEVICE_IP), name);
                }
            }
        }
        // A device name planted between a quote and a line break is masked, then flattened.
        FinishedRun planted = new FinishedRun("job-n", "\"" + DEVICE + "\"\r\nnext", 1, "COMPLETED", "SUCCESS", 0, 1L,
                FINISHED, null, "none");
        String masked = ScriptRunNotifier.scriptName(planted, NotificationIdentity.masked(NAMES, IPS));
        assertFalse(masked.contains(DEVICE), masked);
        assertFalse(masked.contains("\r") || masked.contains("\n") || masked.contains("\""), masked);
        assertTrue(masked.endsWith("next"), masked);
        String raw = ScriptRunNotifier.scriptName(planted, NotificationIdentity.raw());
        assertEquals(DEVICE + "   next", raw);
    }

    // ------------------------------------------------------------------------------------------------ 3. mail output

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void mailOutputIsAMaskedWellFormedSuffixOfAtMost4096Bytes(long seed) {
        Random r = new Random(seed ^ 0x99);
        for (int i = 0; i < 400; i++) {
            String tail = genTail(r, i);
            for (Kind kind : Kind.values()) {
                FinishedRun run = new FinishedRun("job-o", "n", 1, "COMPLETED", "SUCCESS", 0, 1L, FINISHED, tail, "smtp");
                NotificationIdentity identity = new Combo("x", run, allConfigured(), Throw.NONE, Throw.NONE, kind)
                        .identity();
                String out = ScriptRunNotifier.mailOutput(run, identity);
                String where = kind + " #" + i;
                if (tail == null || tail.isEmpty()) {
                    assertNull(out, where);
                    continue;
                }
                String masked = identityText(kind, tail);
                assertTrue(out.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES, "too long: " + where);
                assertTrue(masked.endsWith(out), "not a suffix of the masked tail: " + where);
                assertEquals(expectedOutput(kind, tail), out, where);
                assertFalse(out.contains("�") && !masked.contains("�"), "a cut character: " + where);
                if (!out.isEmpty()) {
                    assertFalse(Character.isLowSurrogate(out.charAt(0)), "starts inside a pair: " + where);
                    assertFalse(((out.getBytes(StandardCharsets.UTF_8)[0]) & 0xC0) == 0x80,
                            "starts with a continuation byte: " + where);
                }
                if (masked.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES) {
                    assertEquals(masked, out, "a short tail is sent whole: " + where);
                } else {
                    // Maximal: one more code point before the cut would not fit.
                    String rest = masked.substring(0, masked.length() - out.length());
                    int prev = rest.codePointBefore(rest.length());
                    assertTrue(out.getBytes(StandardCharsets.UTF_8).length + utf8Length(prev) > MAX_BYTES, where);
                }
                if (kind != Kind.RAW) {
                    assertFalse(out.contains(DEVICE), where);
                    assertFalse(out.contains(DEVICE_IP), where);
                }
            }
        }
    }

    @Test
    void mailOutputIsNullForANullOrEmptyTailInEveryIdentityMode() {
        for (Kind kind : Kind.values()) {
            for (String tail : java.util.Arrays.asList(null, "")) {
                FinishedRun run = new FinishedRun("job-o", "n", 1, "COMPLETED", "SUCCESS", 0, 1L, FINISHED, tail, "smtp");
                NotificationIdentity identity = new Combo("x", run, allConfigured(), Throw.NONE, Throw.NONE, kind)
                        .identity();
                assertNull(ScriptRunNotifier.mailOutput(run, identity), kind + "/" + tail);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(longs = {0x5C21A07L, 0xD0C0FFEEL, 20261129L})
    void clampUtf8TailKeepsAWholeSuffixOnRandomStrings(long seed) {
        Random r = new Random(seed ^ 0x1234);
        for (int i = 0; i < 1500; i++) {
            StringBuilder sb = new StringBuilder();
            int n = r.nextInt(40);
            for (int k = 0; k < n; k++) sb.append(ATOMS[r.nextInt(ATOMS.length)]);
            String text = sb.toString();
            int max = r.nextInt(80);
            String clamped = ScriptRunNotifier.clampUtf8Tail(text, max);
            String where = "#" + i + " max=" + max;
            assertEquals(modelClamp(text, max), clamped, where);
            assertTrue(text.endsWith(clamped), where);
            assertTrue(clamped.getBytes(StandardCharsets.UTF_8).length <= max, where);
            if (!clamped.isEmpty()) assertFalse(Character.isLowSurrogate(clamped.charAt(0)), where);
            if (text.getBytes(StandardCharsets.UTF_8).length <= max) assertEquals(text, clamped, where);
        }
    }

    @Test
    void clampUtf8IsExactAtEveryBoundaryPositionOfEveryCharacterWidth() {
        for (String ch : List.of("a", "é", "€", "😀")) {
            int width = ch.getBytes(StandardCharsets.UTF_8).length;
            for (int pad = MAX_BYTES - 2 * width - 2; pad <= MAX_BYTES + 2; pad++) {
                if (pad < 0) continue;
                String text = "a".repeat(pad) + ch.repeat(3) + "z";
                String clamped = ScriptRunNotifier.clampUtf8Tail(text, MAX_BYTES);
                String where = "width " + width + " pad " + pad;
                assertEquals(modelClamp(text, MAX_BYTES), clamped, where);
                assertTrue(clamped.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES, where);
                assertTrue(text.endsWith(clamped), where);
                if (!clamped.isEmpty()) {
                    assertFalse(Character.isLowSurrogate(clamped.charAt(0)), where);
                    assertFalse(clamped.contains("�"), where);
                }
            }
        }
        assertEquals("", ScriptRunNotifier.clampUtf8Tail("é", 1));
        assertEquals("", ScriptRunNotifier.clampUtf8Tail("😀", 3));
        assertEquals("😀", ScriptRunNotifier.clampUtf8Tail("😀", 4));
    }

    // ------------------------------------------------------------------------------------------------ 4. severity and label

    @Test
    void severityMapsSuccessToInformationalCancelledToNoticeAndEverythingElseToError() {
        for (String outcome : OUTCOMES) {
            FinishedRun run = new FinishedRun("job-s", "n", 1, "COMPLETED", outcome, 0, 1L, FINISHED, null, "syslog");
            assertEquals(expectedSeverity(outcome), ScriptRunNotifier.severity(run), String.valueOf(outcome));
            assertEquals(label(outcome), ScriptRunNotifier.outcomeLabel(run), String.valueOf(outcome));
        }
        assertEquals(SyslogSender.Severity.INFORMATIONAL, ScriptRunNotifier.severity(runWith("SUCCESS")));
        assertEquals(SyslogSender.Severity.NOTICE, ScriptRunNotifier.severity(runWith("CANCELLED")));
        assertEquals(SyslogSender.Severity.ERROR, ScriptRunNotifier.severity(runWith("FAILURE")));
        assertEquals(SyslogSender.Severity.ERROR, ScriptRunNotifier.severity(runWith("TIMED_OUT")));
        assertEquals(SyslogSender.Severity.ERROR, ScriptRunNotifier.severity(runWith(null)));
        assertEquals(SyslogSender.Severity.ERROR, ScriptRunNotifier.severity(runWith("")));
        assertEquals("UNKNOWN", ScriptRunNotifier.outcomeLabel(runWith(null)));
        assertEquals("UNKNOWN", ScriptRunNotifier.outcomeLabel(runWith("   ")));
    }

    private static FinishedRun runWith(String outcome) {
        return new FinishedRun("job-s", "n", 1, "COMPLETED", outcome, null, null, FINISHED, null, "syslog");
    }

    // ------------------------------------------------------------------------------------------------ 5. OBSERVED pins

    /**
     * OBSERVED, contract question: the contract and the V266 CHECK close the notify set to six spellings, but the code
     * decides by prefix ({@code startsWith("both")}, {@code startsWith("smtp")}) and suffix, so a spelling outside the
     * set that begins with "both" or "smtp" does request channels. The database CHECK keeps such a value from being
     * stored, so this is unreachable today; pinned as it is, not as the contract's "unknown requests no channel".
     */
    @Test
    void OBSERVED_aNotifyModeBeginningWithBothOrSmtpRequestsChannelsByPrefix() {
        // mode -> {syslog requested, mail requested, failure-only}
        Object[][] observed = {
                {"bothx", true, true, false},
                {"both_x", true, true, false},
                {"both ", true, true, false},
                {"smtpx", false, true, false},
                {"smtp,syslog", false, true, false},
                {"smtp_mail_on_failure ", false, true, false},
                {"smtp_mail_on_failure_mail_on_failure", false, true, true},
                {"smtp_x_mail_on_failure", false, true, true},
                {"both_x_mail_on_failure", true, true, true},
        };
        for (Object[] row : observed) {
            String mode = (String) row[0];
            FinishedRun run = new FinishedRun("job-p", "nightly-export", 1, "COMPLETED", "SUCCESS", 0, 1L, FINISHED,
                    "tail", mode);
            Rig rig = new Rig(Throw.NONE, Throw.NONE);
            ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run, allConfigured(),
                    NotificationIdentity.raw());
            assertEquals((boolean) row[1] ? ScriptRunNotification.SENT : ScriptRunNotification.NOT_REQUESTED,
                    out.syslog(), mode);
            boolean mail = (boolean) row[2];
            boolean failureOnly = (boolean) row[3];
            String expectedSmtp = !mail ? ScriptRunNotification.NOT_REQUESTED
                    : failureOnly ? ScriptRunNotification.SKIPPED : ScriptRunNotification.SENT;
            assertEquals(expectedSmtp, out.smtp(), mode);
        }
        // And "syslog" followed by anything is not a syslog request: that branch is an exact match.
        FinishedRun run = new FinishedRun("job-p", "n", 1, "COMPLETED", "FAILURE", 0, 1L, FINISHED, "t", "syslogx");
        Rig rig = new Rig(Throw.NONE, Throw.NONE);
        ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run, allConfigured(),
                NotificationIdentity.raw());
        assertEquals(ScriptRunNotification.NOT_REQUESTED, out.syslog());
    }

    /**
     * OBSERVED: the "mail on failure only" skip is decided before the SMTP configuration check, so a successful run of
     * such a script on an unconfigured relay is recorded SKIPPED/failure_only, not SKIPPED/smtp_not_configured. The
     * contract does not order the two reasons.
     */
    @Test
    void OBSERVED_theFailureOnlySkipOutranksAnUnconfiguredRelayOnASuccessfulRun() {
        FinishedRun ok = new FinishedRun("job-f", "n", 1, "COMPLETED", "SUCCESS", 0, 1L, FINISHED, "t",
                "smtp_mail_on_failure");
        NotificationSettings unconfigured = new NotificationSettings(false, null, 514, "udp", 16, false, null, 25,
                false, null, null, false, false, Instant.EPOCH, List.of(), NotificationSettings.IDENTITY_RAW);
        Rig rig = new Rig(Throw.NONE, Throw.NONE);
        ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(ok, unconfigured,
                NotificationIdentity.raw());
        assertEquals(ScriptRunNotification.SKIPPED, out.smtp());
        assertEquals(ScriptRunNotification.CODE_FAILURE_ONLY, out.smtpCode().orElse(null));
        // A failed run of the same script on the same relay is the configuration reason.
        FinishedRun bad = new FinishedRun("job-f", "n", 1, "FAILED", "FAILURE", 1, 1L, FINISHED, "t",
                "smtp_mail_on_failure");
        ScriptRunNotification outBad = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(bad, unconfigured,
                NotificationIdentity.raw());
        assertEquals(ScriptRunNotification.CODE_SMTP_NOT_CONFIGURED, outBad.smtpCode().orElse(null));
    }

    /**
     * OBSERVED: the outcome is the one field of the line and the subject that is not flattened. The stored outcome is
     * a closed set (V258 CHECK), so a CR, LF or quote cannot reach it today; if the CHECK were ever loosened the word
     * would go into the syslog line and the mail subject as it is. Pinned, reported as a hardening question.
     */
    @Test
    void OBSERVED_anOutcomeWordIsNotFlattenedBecauseTheStoredSetIsClosed() {
        String hostile = "FAIL\r\nBcc: x@example.invalid";
        FinishedRun run = new FinishedRun("job-h", "n", 1, "FAILED", hostile, 1, 1L, FINISHED, null, "both");
        Rig rig = new Rig(Throw.NONE, Throw.NONE);
        new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run, allConfigured(), NotificationIdentity.raw());
        assertTrue(rig.syslog.get(0).message().contains("outcome=" + hostile));
        assertTrue(rig.mails.get(0).subject().contains(hostile));
    }

    /** OBSERVED: only the exact word SUCCESS is a success; another spelling is an unknown word, sent as a failure. */
    @Test
    void OBSERVED_aLowercaseSuccessWordIsNotSuccess() {
        FinishedRun run = new FinishedRun("job-l", "n", 1, "COMPLETED", "success", 0, 1L, FINISHED, null,
                "both_mail_on_failure");
        Rig rig = new Rig(Throw.NONE, Throw.NONE);
        ScriptRunNotification out = new ScriptRunNotifier(TX, rig::syslog, rig::mail).notify(run, allConfigured(),
                NotificationIdentity.raw());
        assertEquals(ScriptRunNotification.SENT, out.smtp());
        assertEquals(SyslogSender.Severity.ERROR, rig.syslog.get(0).severity());
    }

    private static NotificationSettings allConfigured() {
        return new NotificationSettings(true, "192.0.2.50", 514, "udp", 16, true, "198.51.100.25", 25, false,
                "overwatch@example.invalid", "ops@example.invalid", false, false, Instant.EPOCH, List.of(),
                NotificationSettings.IDENTITY_RAW);
    }
}
