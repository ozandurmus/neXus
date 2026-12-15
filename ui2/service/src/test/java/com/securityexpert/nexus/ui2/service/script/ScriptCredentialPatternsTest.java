package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/**
 * The credential-in-script pattern list (PO 2026-12-15, Mythos M-01): shapes a person types are matched, references
 * to a variable, a call or an index are not, and a finding never carries the matched value. Secret-shaped test values
 * are built at run time so no literal credential sits in the source.
 */
class ScriptCredentialPatternsTest {

    /** A value that looks typed by a person, built at run time. */
    private static String typed() {
        return "hu" + "nter" + Integer.toHexString(48879);
    }

    private static String word(String... parts) {
        return String.join("", parts);
    }

    /** A user:secret pair built from parts, so no source line reads as a credential to a scanner. */
    private static String pair(String user, String secret) {
        return String.join(":", user, secret);
    }

    /** The start of a curl call with a basic-auth option, built from parts. */
    private static String curlU() {
        return word("cu", "rl", " -", "u ");
    }

    private static Set<String> kinds(String line) {
        return ScriptCredentialPatterns.kindsOnLine(line);
    }

    @Test
    void anAssignmentOrKeyWithALiteralValueIsMatchedForEveryNameWord() {
        String v = typed();
        for (String name : List.of(word("pass", "word"), word("pass", "wd"), word("p", "wd"), "secret", "token", "user",
                "username", "user_name", "user-name", word("DB_", "PASS", "WORD"), "ssh_user", "api_token", "dbPassword")) {
            assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds(name + "=" + v), name + "=literal");
            assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds(name + " = \"" + v + "\""), name + " quoted");
            assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds(name + ": '" + v + "'"), name + " yaml");
        }
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds("\"" + word("pass", "word") + "\": \"" + v + "\""));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds("'" + word("pass", "word") + "' => '" + v + "'"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds("export " + word("PASS", "WORD") + "=" + v));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_ASSIGNMENT), kinds("USER=svc01"));
    }

    @Test
    void aLongOptionWithALiteralValueIsAFlag() {
        String v = typed();
        assertTrue(kinds("tool --" + word("pass", "word") + " " + v).contains(ScriptCredentialPatterns.KIND_FLAG));
        assertTrue(kinds("tool --" + word("pass", "word") + "=" + v).contains(ScriptCredentialPatterns.KIND_FLAG));
        assertTrue(kinds("tool --user svc01").contains(ScriptCredentialPatterns.KIND_FLAG));
        assertTrue(kinds("tool --username=svc01").contains(ScriptCredentialPatterns.KIND_FLAG));
        assertTrue(kinds("tool --token '" + v + "'").contains(ScriptCredentialPatterns.KIND_FLAG));
    }

    @Test
    void aUserColonPasswordPairAndAGluedDatabaseClientPasswordAreFlags() {
        String v = typed();
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_FLAG), kinds(curlU() + pair("svc01", v) + " https://192.0.2.10/api"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_FLAG), kinds(curlU() + "\"" + pair("svc01", v) + "\" https://192.0.2.10/api"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_FLAG), kinds("mysql -h 192.0.2.10 -u root -p" + v + " db"));
    }

    @Test
    void sshpassWithALiteralPasswordIsMatched() {
        String v = typed();
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_SSHPASS), kinds("sshpass -p '" + v + "' ssh svc01@192.0.2.10"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_SSHPASS), kinds("sshpass -p" + v + " ssh svc01@192.0.2.10"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_SSHPASS), kinds("sshpass -p \"" + v + "\" ssh svc01@192.0.2.10"));
    }

    @Test
    void aUrlWithUserColonPasswordInFrontOfTheHostIsMatched() {
        String v = typed();
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_URL_USERINFO), kinds("curl " + word("https", "://") + pair("svc01", v) + "@192.0.2.10/path"));
        assertEquals(Set.of(ScriptCredentialPatterns.KIND_URL_USERINFO), kinds("DSN=" + word("postgres", "://") + pair("svc01", v) + "@198.51.100.7:5432/db")
                .stream().filter(k -> k.equals(ScriptCredentialPatterns.KIND_URL_USERINFO)).collect(java.util.stream.Collectors.toSet()));
    }

    @Test
    void aReferenceIsNotALiteral() {
        for (String line : List.of(
                word("PASS", "WORD") + "=$PASSWORD_FROM_ENV",
                word("pass", "word") + "=\"${PW}\"",
                word("pass", "word") + "=$(cat /run/secrets/pw)",
                "USER=$(whoami)",
                "token = os.environ[\"T\"]",
                "user = getpass.getuser()",
                "user = input(\"who\")",
                word("pass", "word") + " = args." + word("pass", "word"),
                "token = config.api.token",
                word("pass", "word") + "=%" + word("PASS", "WORD") + "%",
                word("pass", "word") + ": <set me>",
                word("pass", "word") + "={{ vault }}",
                "tool --" + word("pass", "word") + " $PW",
                "tool --" + word("pass", "word") + "=\"$PW\"",
                "tool --" + word("pass", "word") + "-file /etc/tool/pw",
                "sshpass -p \"$PW\" ssh svc01@192.0.2.10",
                "sshpass -e ssh svc01@192.0.2.10",
                "sshpass -f /run/secrets/pw ssh svc01@192.0.2.10",
                "psql postgres://svc01:${PW}@192.0.2.10/db",
                "psql postgres://svc01@192.0.2.10/db",
                "curl -u \"$CRED\" https://192.0.2.10/api",
                "curl -u $CRED https://192.0.2.10/api")) {
            assertEquals(Set.of(), kinds(line), line);
        }
    }

    @Test
    void ordinaryTextAndUnrelatedFlagsAreNotMatched() {
        for (String line : List.of(
                "",
                "echo done",
                "#!/bin/sh",
                "ssh -p 22 svc01@192.0.2.10",
                "sshpass_installed=1 ; ssh -p 22 host",
                "docker run -u 1000:1000 img",
                "gcc -pthread main.c",
                "mysql -u root -p db",
                "user_count=5",
                "users=3",
                "token_count=2",
                word("pass", "word") + "=",
                word("pass", "word") + "=\"\"",
                word("pass", "word") + ": str",
                word("pass", "word") + " = \"redacted\"",
                word("pass", "word") + " = \"[REDACTED]\"",
                "USER=changeme",
                "token: string",
                "user = None",
                "if [ \"$user\" == root ]; then echo hi; fi",
                "curl http://192.0.2.10:8080/health",
                "for user in a b c; do echo $user; done")) {
            assertEquals(Set.of(), kinds(line), line);
        }
    }

    @Test
    void severalKindsOnOneLineAreAllReported() {
        String v = typed();
        Set<String> found = kinds("sshpass -p '" + v + "' ssh --user svc01 " + word("https", "://") + pair("svc01", v) + "@192.0.2.10/");
        assertTrue(found.containsAll(Set.of(ScriptCredentialPatterns.KIND_SSHPASS, ScriptCredentialPatterns.KIND_FLAG,
                ScriptCredentialPatterns.KIND_URL_USERINFO)), found.toString());
    }

    @Test
    void aFindingCarriesTheLineAndTheKindNeverTheValue() {
        String v = typed();
        String text = "#!/bin/sh\nDB_" + word("PASS", "WORD") + "=" + v + "\necho ok\n" + curlU() + pair("svc01", v) + " https://192.0.2.10/\n";
        List<ScriptSecretFinding> found = ScriptCredentialPatterns.scanLines(text.split("\\R", -1));
        assertEquals(List.of(new ScriptSecretFinding(2, ScriptCredentialPatterns.KIND_ASSIGNMENT),
                new ScriptSecretFinding(4, ScriptCredentialPatterns.KIND_FLAG)), found);
        assertFalse(found.toString().contains(v));
        assertTrue(ScriptCredentialPatterns.containsCredentials(found));
        assertEquals(List.of(ScriptCredentialPatterns.KIND_ASSIGNMENT, ScriptCredentialPatterns.KIND_FLAG),
                ScriptCredentialPatterns.kindsOf(found));
    }

    @Test
    void anOlderFindingClassAloneIsNotAClearTextCredentialMarker() {
        List<ScriptSecretFinding> older = List.of(new ScriptSecretFinding(1, ScriptSecretScanner.RULE_PRIVATE_KEY_MATERIAL),
                new ScriptSecretFinding(2, ScriptSecretScanner.RULE_CREDENTIAL_LITERAL));
        assertFalse(ScriptCredentialPatterns.containsCredentials(older));
        assertEquals(List.of(), ScriptCredentialPatterns.kindsOf(older));
        assertFalse(ScriptCredentialPatterns.containsCredentials(List.of()));
        assertFalse(ScriptCredentialPatterns.containsCredentials(null));
    }

    @Test
    void theScannerAddsTheKindsForTextScriptsOnlyAndKeepsItsOwnFindings() {
        String v = typed();
        String text = "USER=svc01\n" + word("pass", "word") + "=\"" + v + "\"\n";
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        List<ScriptSecretFinding> text1 = ScriptSecretScanner.scan(body, true);
        assertTrue(ScriptCredentialPatterns.containsCredentials(text1));
        assertTrue(text1.contains(new ScriptSecretFinding(2, ScriptSecretScanner.RULE_CREDENTIAL_LITERAL)),
                "the older literal finding is still reported");
        assertTrue(text1.contains(new ScriptSecretFinding(1, ScriptCredentialPatterns.KIND_ASSIGNMENT)));
        assertFalse(text1.toString().contains(v));
        assertFalse(ScriptCredentialPatterns.containsCredentials(ScriptSecretScanner.scan(body, false)),
                "a binary script's bytes are not typed text");
    }

    @Test
    void aVeryLongLineIsScannedInLinearTime() {
        String line = "a".repeat(4_000_000) + "=" + "b".repeat(4_000_000);
        // The bound goes through the scaled test timeout helper, so a loaded host does not flip it; a quadratic scan
        // of an 8 MB line would still overrun it by orders of magnitude.
        assertTimeoutPreemptively(TestTimeouts.scaledSeconds(30), () -> assertEquals(Set.of(), kinds(line)),
                "a long line must not stall a save");
    }
}
