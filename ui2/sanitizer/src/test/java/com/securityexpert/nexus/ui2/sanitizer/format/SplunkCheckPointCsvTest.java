package com.securityexpert.nexus.ui2.sanitizer.format;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.sanitizer.Sanitizer;
import com.securityexpert.nexus.ui2.sanitizer.TestVault;
import com.securityexpert.nexus.ui2.sanitizer.core.KnownNames;

/**
 * A Splunk export of Check Point logs (sourcetype {@code cp_log}): server-name columns, a SIC distinguished name,
 * policy / layer names and a {@code _raw} cell of {@code key=value} pairs. Every identity-shaped value is built at
 * run time from fragments (no realistic name is a literal in the repository).
 */
class SplunkCheckPointCsvTest {

    @TempDir Path dir;

    private final String org = String.join("", "Zy", "mor", "ka");
    private final String layer = org + " Access Network";
    private final String policy = org + "-Standard-Policy";
    private final String rule = "Allow " + org + " Backup";
    private final String fwdHost = "fwd" + String.join("", "q", "ux", "7");
    private final String indexer = "idx" + String.join("", "w", "ob", "3");
    private final String sicObject = "gw" + String.join("", "p", "ax", "2");
    private final String sicMgmt = "mg" + String.join("", "v", "ek", "5");
    private final String sicSuffix = String.join("", "k4", "x9", "d3");
    private final String sic = "CN=" + sicObject + ",O=" + sicMgmt + "." + sicSuffix;
    private final String machine = "pc" + String.join("", "z", "il", "8");
    private final String user = "usr" + String.join("", "n", "ev", "6");
    private final String admin = "adm" + String.join("", "r", "ok", "4");
    private final String ruleUid = "{" + String.join("-", "5b1c9a10", "72e4", "4d3f", "9a6e", "c01d8e2f7a44") + "}";

    private Sanitizer sanitizer(Map<String, String> known) {
        return new Sanitizer(TestVault.key(), KnownNames.of(known));
    }

    private String raw() {
        return "time=1700000000 hostname=" + fwdHost + " fwd_host=\"" + fwdHost + "\" origin_sic_name=\"" + sic + "\" "
                + "originsicname=" + sic + " layer_name=\"" + layer + "\" policy_name=\"" + policy + "\" "
                + "rule=12 rule_name=\"" + rule + "\" rule_uid=\"" + ruleUid + "\" src=192.0.2.5 service=443 s_port=51515 "
                + "src_machine_name=\"" + machine + "\" dst_machine_name=" + machine + ".example.com src_user_name=\"" + user
                + "\" user=" + user + " administrator=" + admin + " bytes=1024";
    }

    private String csv() {
        String header = "_time,_raw,Note,fwd_host,splunk_server,tag::host,tag::splunk_server,splunk_server_group,originsicname,"
                + "layer_name,policy_name,rule_name,rule,rule_uid,src_machine_name,src_user_name,service,bytes";
        String row = "2026-11-30T09:41:00.000+00:00,\"" + raw().replace("\"", "\"\"") + "\"," + "\"Layer " + layer + " installed\","
                + String.join(",", fwdHost, indexer, fwdHost, indexer, indexer, "\"" + sic + "\"", "\"" + layer + "\"", policy,
                        "\"" + rule + "\"", "12", ruleUid, machine, user, "443", "1024");
        return header + "\n" + row + "\n" + row + "\n";
    }

    @Test
    void everyIdentityIsReplacedTheSameWayInColumnsAndRawAndRevertsByteForByte() throws IOException {
        Sanitizer sanitizer = sanitizer(Map.of());
        TestVault vault = new TestVault();
        byte[] original = csv().getBytes(StandardCharsets.UTF_8);
        byte[] sanitized = run(sanitizer, vault, original, true);
        String text = new String(sanitized, StandardCharsets.UTF_8);

        for (String secret : List.of(org, fwdHost, indexer, sicObject, sicMgmt, sicSuffix, machine, user, admin)) {
            assertFalse(text.contains(secret), "a value survived: " + secret.length() + " chars");
        }
        // Untouched: numbers, ports, UIDs, the header row.
        assertTrue(text.startsWith("_time,_raw,Note,fwd_host,splunk_server,tag::host,"), "header kept");
        assertTrue(text.contains("rule=12 ") && text.contains("service=443") && text.contains("s_port=51515")
                && text.contains("bytes=1024"), "numbers and ports kept");
        assertEquals(4, count(text, ruleUid), "the rule UID stays in the column and in _raw of both rows");

        // The same name has the same token in the structured column and in _raw.
        String layerToken = first(text, "layer_name=\"\"(h-[0-9a-f]{10})\"\"");
        assertTrue(text.contains(",\"" + layerToken + "\",") || text.contains("," + layerToken + ","), "layer column carries the same token");
        String policyToken = first(text, "policy_name=\"\"(h-[0-9a-f]{10})\"\"");
        assertTrue(text.contains("," + policyToken + ","), "policy column carries the same token");
        String fwdToken = first(text, "fwd_host=\"\"(h-[0-9a-f]{10})\"\"");
        assertTrue(text.contains("," + fwdToken + ","), "fwd_host column carries the same token");
        String userToken = first(text, "src_user_name=\"\"(h-[0-9a-f]{10})\"\"");
        assertTrue(text.contains("," + userToken + ","), "user column carries the same token");
        assertTrue(text.contains("\"Layer " + layerToken + " installed\""), "the layer name inside free text follows");

        // The SIC DN keeps its structure: CN=<token>,O=<token>.<token>.
        Matcher dn = Pattern.compile("originsicname=CN=(h-[0-9a-f]{10}),O=(h-[0-9a-f]{10})\\.(h-[0-9a-f]{10})").matcher(text);
        assertTrue(dn.find(), "SIC DN in _raw is replaced label by label");
        assertTrue(text.contains("\"CN=" + dn.group(1) + ",O=" + dn.group(2) + "." + dn.group(3) + "\""), "SIC column identical");

        assertArrayEquals(original, run(sanitizer, vault, sanitized, false));
    }

    @Test
    void anInventoryKnownPolicyNameKeepsItsPseudonym() throws IOException {
        Sanitizer sanitizer = sanitizer(Map.of(policy, "FW-JULIET-06"));
        TestVault vault = new TestVault();
        byte[] original = csv().getBytes(StandardCharsets.UTF_8);
        byte[] sanitized = run(sanitizer, vault, original, true);
        String text = new String(sanitized, StandardCharsets.UTF_8);
        assertFalse(text.contains(policy));
        assertTrue(text.contains("policy_name=\"\"FW-JULIET-06\"\"") && text.contains(",FW-JULIET-06,"), text);
        assertArrayEquals(original, run(sanitizer, vault, sanitized, false));
    }

    @Test
    void aLoneRawLineInATextLogGetsTheSameKeyRules() throws IOException {
        Sanitizer sanitizer = sanitizer(Map.of());
        TestVault vault = new TestVault();
        byte[] original = (raw() + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] sanitized = run(sanitizer, vault, original, true);
        String text = new String(sanitized, StandardCharsets.UTF_8);
        for (String secret : List.of(org, fwdHost, sicObject, sicMgmt, sicSuffix, machine, user, admin)) {
            assertFalse(text.contains(secret), "a value survived: " + secret.length() + " chars");
        }
        assertTrue(text.contains("rule_uid=\"" + ruleUid + "\""));
        assertArrayEquals(original, run(sanitizer, vault, sanitized, false));
    }

    private byte[] run(Sanitizer sanitizer, TestVault vault, byte[] input, boolean sanitize) throws IOException {
        Path in = dir.resolve("in-" + System.nanoTime() + ".data");
        Files.write(in, input);
        Path out = dir.resolve(in.getFileName() + ".out");
        if (sanitize) sanitizer.sanitize(in, out, vault);
        else sanitizer.revert(in, out, vault);
        return Files.readAllBytes(out);
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) n++;
        return n;
    }

    private static String first(String text, String regex) {
        Matcher m = Pattern.compile(regex).matcher(text);
        assertTrue(m.find(), "pattern not found: " + regex);
        return m.group(1);
    }
}
