package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seeded oracle for {@link PanPredefinedApplications}, written from the PO decision record 2026-11-14 (the catalogue is
 * reduced to default ports and identification fields; anything else is skipped and never retained), the class javadoc and
 * the AGENTS.md "Raw-evidence", "UNKNOWN / fail-closed" and "Vendor semantics" laws, not from the parser code.
 * <p>The model: an application is {@code response/result/application/entry} with a {@code name} attribute of 1 to 63
 * characters, first {@code [A-Za-z0-9]}, rest {@code [A-Za-z0-9._+-]}. Its kept values are, in document order, one
 * {@code default/port: <text>} per {@code default/port/member} and one {@code default/ident-by-ip-protocol: <n>} per such
 * element, then the icmp pair and the icmp6 pair ({@code type X[ code Y]}, a missing type reads UNPARSED). A text outside
 * its closed shape (a port list {@code tcp|udp/N[-N][,N[-N]]...}, N one to five digits; a number of one to three digits)
 * reads {@code UNPARSED}. Fail closed: a root that is not {@code response}, a status that is not {@code success}, a bad,
 * missing or repeated name, malformed XML or a truncated reply gives no catalogue.
 * <p>By design, shown by the oracle and not a gap: a text is checked for shape only (port 99999, a reversed range and icmp
 * type 999 are kept); a long text stays whole when it arrives in one piece, and only a text that lost characters to the 512
 * character accumulation limit reads UNPARSED (so a long valid list split by comments is conservative, never wrong).
 * <p>Gaps the oracle proved and that are fixed (regression tests below): a text longer than 512 characters whose tail was
 * dropped was read as its valid prefix; a port or number element with a child element was read from the text after the
 * last child; a repeated {@code type} or {@code code} element inside one ICMP or ICMPv6 entry silently kept the last
 * value. All three now read UNPARSED. Seeds are fixed, data synthetic, automated validation only: no device, no real reply.
 */
class PanPredefinedApplicationsOracleTest {
    static final long[] SEEDS = {20261129L, 7L};
    static final int DOCS_PER_SEED = 1500;
    static final String MARK = "PLANTED-MARKER";
    static final List<String> CODES = List.of("NOT_A_RESPONSE", "STATUS_NOT_SUCCESS", "APPLICATION_NAME", "DUPLICATE_APPLICATION");

    // ------------------------------------------------------------------ the model

    record Leaf(boolean port, String text) {}
    record Icmp(String family, String type, String code, boolean codeFirst) {}
    record Entry(String name, List<Leaf> leaves, Icmp icmp, Icmp icmp6) {}
    record Doc(String root, String status, List<Entry> entries) {}
    /** Either a refusal code or the catalogue. */
    record Expect(String code, Map<String, List<String>> map) {}

    static String xmlTrim(String s) {
        int a = 0, b = s.length();
        while (a < b && " \t\r\n".indexOf(s.charAt(a)) >= 0) a++;
        while (b > a && " \t\r\n".indexOf(s.charAt(b - 1)) >= 0) b--;
        return s.substring(a, b);
    }
    static boolean digits(String s, int min, int max) {
        if (s.length() < min || s.length() > max) return false;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) < '0' || s.charAt(i) > '9') return false;
        return true;
    }
    static boolean validNumber(String trimmed) { return digits(trimmed, 1, 3); }
    static boolean validPort(String trimmed) {
        int slash = trimmed.indexOf('/');
        if (slash < 0) return false;
        String proto = trimmed.substring(0, slash);
        if (!proto.equals("tcp") && !proto.equals("udp")) return false;
        for (String item : trimmed.substring(slash + 1).split(",", -1)) {
            String[] ends = item.split("-", -1);
            if (ends.length > 2) return false;
            for (String end : ends) if (!digits(end, 1, 5)) return false;
        }
        return true;
    }
    static boolean validName(String name) {
        if (name == null || name.isEmpty() || name.length() > 63) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
            if (i == 0 ? !alnum : !(alnum || c == '.' || c == '_' || c == '+' || c == '-')) return false;
        }
        return true;
    }
    static String number(String raw) { String v = xmlTrim(raw); return validNumber(v) ? v : "UNPARSED"; }
    static String icmpLine(Icmp i) {
        if (i == null || (i.type() == null && i.code() == null)) return null;
        return "default/ident-by-" + i.family() + "-type: type " + (i.type() == null ? "UNPARSED" : number(i.type()))
            + (i.code() == null ? "" : " code " + number(i.code()));
    }
    static List<String> expectedValues(Entry e) {
        List<String> out = new ArrayList<>();
        for (Leaf l : e.leaves()) {
            String v = xmlTrim(l.text());
            out.add(l.port() ? "default/port: " + (validPort(v) ? v : "UNPARSED") : "default/ident-by-ip-protocol: " + number(l.text()));
        }
        for (Icmp i : Arrays.asList(e.icmp(), e.icmp6())) { String line = icmpLine(i); if (line != null) out.add(line); }
        return out;
    }
    static Expect expect(Doc d) {
        if (!d.root().equals("response")) return new Expect("NOT_A_RESPONSE", null);
        if (!"success".equals(d.status())) return new Expect("STATUS_NOT_SUCCESS", null);
        Map<String, List<String>> map = new LinkedHashMap<>();
        for (Entry e : d.entries()) {
            if (!validName(e.name())) return new Expect("APPLICATION_NAME", null);
            if (map.containsKey(e.name())) return new Expect("DUPLICATE_APPLICATION", null);
            map.put(e.name(), expectedValues(e));
        }
        return new Expect(null, map);
    }

    // ------------------------------------------------------------------ generators

    static String num(Random r, int digits) { StringBuilder b = new StringBuilder(); for (int i = 0; i < digits; i++) b.append((char) ('0' + r.nextInt(10))); return b.toString(); }
    static String validPortText(Random r) {
        StringBuilder b = new StringBuilder(r.nextBoolean() ? "tcp/" : "udp/");
        int items = 1 + r.nextInt(3);
        for (int i = 0; i < items; i++) {
            if (i > 0) b.append(',');
            b.append(num(r, 1 + r.nextInt(5)));
            if (r.nextInt(3) == 0) b.append('-').append(num(r, 1 + r.nextInt(5)));
        }
        return b.toString();
    }
    static String invalidPortText(Random r) {
        return switch (r.nextInt(22)) {
            case 0 -> "tcp/dynamic"; case 1 -> "icmp/8"; case 2 -> "tcp/"; case 3 -> "tcp/80-"; case 4 -> "tcp/" + num(r, 6);
            case 5 -> "TCP/80"; case 6 -> "tcp/80,"; case 7 -> "tcp /80"; case 8 -> "tcp/80;x"; case 9 -> "tcp/8 0"; case 10 -> "";
            case 11 -> "tcp/80,tcp/443"; case 12 -> MARK + "-" + num(r, 4); case 13 -> "tcp/٨٠"; case 14 -> "tcp/80-90-100";
            case 15 -> "80"; case 16 -> "tcp/,80"; case 17 -> "tcp/-80"; case 18 -> validPortText(r) + "x"; case 19 -> "tcp/８０";
            case 20 -> "tcp/80 "; default -> "udp/" + num(r, 5) + "-" + num(r, 6);
        };
    }
    static String numberText(Random r) {
        if (r.nextInt(10) < 7) return num(r, 1 + r.nextInt(3));
        return switch (r.nextInt(10)) {
            case 0 -> ""; case 1 -> num(r, 4); case 2 -> "-1"; case 3 -> "a"; case 4 -> num(r, 1) + "a"; case 5 -> "1.5";
            case 6 -> "1 2"; case 7 -> "١"; case 8 -> "+5"; default -> MARK;
        };
    }
    static String portText(Random r) { return r.nextInt(10) < 7 ? validPortText(r) : invalidPortText(r); }
    static String newName(Random r, Set<String> used) {
        String name;
        do {
            name = switch (r.nextInt(6)) {
                case 0 -> "APP-" + List.of("ALPHA", "BRAVO", "CHARLIE", "DELTA").get(r.nextInt(4)) + "-" + num(r, 2);
                case 1 -> String.valueOf((char) ('a' + r.nextInt(26)));
                case 2 -> "x." + num(r, 3) + "+y_z-w";
                case 3 -> "N" + num(r, 1) + "z".repeat(61);
                case 4 -> num(r, 1) + "lead" + num(r, 1);
                default -> "App" + r.nextInt(50);
            };
        } while (!used.add(name));
        return name;
    }
    static String invalidName(Random r) {
        List<String> pool = List.of("", " ", "bad name", ".lead", "-lead", "_lead", "+lead", "a/b", "a:b", "näme", "名前", "a ",
            "N" + "z".repeat(63), "a&b", "a<b", "a\"b", "a'b", "a,b", "a;b", "a*", "PLANTED MARKER");
        return pool.get(r.nextInt(pool.size()));
    }
    static Icmp icmp(Random r, String family) {
        if (r.nextInt(10) >= 3) return null;
        int kind = r.nextInt(4);
        return new Icmp(family, kind == 2 ? null : numberText(r), kind == 1 ? null : numberText(r), r.nextBoolean());
    }
    static Entry entry(Random r, String name) {
        List<Leaf> leaves = new ArrayList<>();
        int n = r.nextInt(5);
        for (int i = 0; i < n; i++) { boolean port = r.nextInt(10) < 7; leaves.add(new Leaf(port, port ? portText(r) : numberText(r))); }
        return new Entry(name, leaves, icmp(r, "icmp"), icmp(r, "icmp6"));
    }
    static Doc doc(Random r) {
        int n = r.nextInt(8) == 0 ? 0 : 1 + r.nextInt(6);
        Set<String> used = new HashSet<>();
        List<Entry> entries = new ArrayList<>();
        for (int i = 0; i < n; i++) entries.add(entry(r, newName(r, used)));
        String root = "response", status = "success";
        int mode = r.nextInt(100);
        if (mode >= 70) {
            switch (r.nextInt(7)) {
                case 0 -> root = List.of("Response", "responses", "result", "config", "xresponse", "response2").get(r.nextInt(6));
                case 1 -> status = List.of("error", "", "SUCCESS", "success ", " success", "successful", "fail").get(r.nextInt(7));
                case 2 -> status = null;
                case 3 -> entries.add(r.nextInt(entries.size() + 1), entry(r, invalidName(r)));
                case 4 -> entries.add(r.nextInt(entries.size() + 1), entry(r, null));
                case 5 -> { if (!entries.isEmpty()) entries.add(r.nextInt(entries.size() + 1), entry(r, entries.get(r.nextInt(entries.size())).name())); else entries.add(entry(r, invalidName(r))); }
                default -> { entries.add(r.nextInt(entries.size() + 1), entry(r, invalidName(r))); if (!entries.isEmpty()) entries.add(entry(r, entries.get(0).name())); status = r.nextBoolean() ? "success" : "error"; }
            }
        }
        return new Doc(root, status, entries);
    }

    // ------------------------------------------------------------------ rendering (the encoding noise)

    static String esc(String s) { return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"); }
    static String ws(Random r) { return " \t\n\r".substring(0, 1 + r.nextInt(4)).repeat(1 + r.nextInt(2)); }
    /** XML content that parses back to exactly {@code v} (plus optional surrounding whitespace), in mixed encodings. */
    static String enc(Random r, String v) {
        StringBuilder sb = new StringBuilder();
        if (r.nextInt(4) == 0) sb.append(ws(r));
        int i = 0;
        while (i < v.length()) {
            int n = 1 + r.nextInt(Math.max(1, Math.min(8, v.length() - i)));
            String chunk = v.substring(i, i + n);
            i += n;
            switch (r.nextInt(6)) {
                case 1 -> { for (char c : chunk.toCharArray()) sb.append("&#").append((int) c).append(';'); }
                case 2 -> { for (char c : chunk.toCharArray()) sb.append("&#x").append(Integer.toHexString(c)).append(';'); }
                case 3 -> { if (chunk.indexOf(']') < 0 && chunk.indexOf('>') < 0) sb.append("<![CDATA[").append(chunk).append("]]>"); else sb.append(esc(chunk)); }
                default -> sb.append(esc(chunk));
            }
            int extra = r.nextInt(14);
            if (extra == 0) sb.append("<!--").append(MARK).append("-->");
            else if (extra == 1) sb.append("<?pi ").append(MARK).append("?>");
        }
        if (r.nextInt(4) == 0) sb.append(ws(r));
        return sb.toString();
    }
    static String attrValue(Random r, String v) {
        StringBuilder b = new StringBuilder();
        for (char c : v.toCharArray()) {
            if (c == '&') b.append("&amp;"); else if (c == '<') b.append("&lt;"); else if (c == '"') b.append("&quot;"); else if (c == '\'') b.append("&apos;");
            else if (r.nextInt(8) == 0 && c >= 0x20 && c != 0x7f && (c < 0xD800 || c > 0xDFFF)) b.append("&#").append((int) c).append(';');
            else b.append(c);
        }
        return b.toString();
    }
    static String leaf(Random r, String tag, String text) {
        String attrs = r.nextInt(6) == 0 ? " ext=\"" + MARK + "\"" : "";
        if (text.isEmpty() && r.nextBoolean()) return "<" + tag + attrs + "/>";
        return "<" + tag + attrs + ">" + enc(r, text) + "</" + tag + ">";
    }
    static final List<String> ENTRY_NOISE = List.of(
        "<category>" + MARK + "</category>",
        "<description>" + MARK + " <![CDATA[" + MARK + " <member>tcp/1</member>]]> &lt;member&gt;tcp/2&lt;/member&gt;</description>",
        "<risk>4</risk>",
        "<signature><entry name=\"sig " + MARK + "\"><default><port><member>tcp/9</member></port><ident-by-ip-protocol>7</ident-by-ip-protocol></default></entry></signature>",
        "<port><member>tcp/" + MARK + "</member></port>",
        "<Default><port><member>tcp/5</member></port></Default>",
        "<ident-by-ip-protocol>99</ident-by-ip-protocol>",
        "<entry name=\"inner\"><default><port><member>tcp/6</member></port></default></entry>",
        "<default-ports><port><member>tcp/7</member></port></default-ports>",
        "<other><default><port><member>tcp/8</member></port></default></other>",
        "<ident-by-icmp-type><type>1</type></ident-by-icmp-type>",
        "<!-- " + MARK + " -->");
    static final List<String> DEFAULT_NOISE = List.of(
        "<x>" + MARK + "</x>", "<port><note>" + MARK + "</note></port>", "<port>" + MARK + "</port>",
        "<ident-by-icmp-type>" + MARK + "</ident-by-icmp-type>",
        "<ident-by-icmp-type><reserved>" + MARK + "</reserved><type2>5</type2></ident-by-icmp-type>",
        "<other><port><member>tcp/4</member></port></other>", "<port><sub><member>tcp/4</member></sub></port>",
        "<ident-by-ip-protocol-ext>3</ident-by-ip-protocol-ext>", "<ident-by-icmpv6-type><type>4</type></ident-by-icmpv6-type>",
        "<port><note>" + MARK + "</note><sub/></port>");

    static String icmpXml(Random r, Icmp i) {
        String tag = "ident-by-" + i.family() + "-type";
        List<String> parts = new ArrayList<>();
        if (i.type() != null) parts.add(leaf(r, "type", i.type()));
        if (i.code() != null) parts.add(leaf(r, "code", i.code()));
        if (i.codeFirst()) Collections.reverse(parts);
        if (r.nextInt(5) == 0) parts.add(r.nextInt(parts.size() + 1), "<reserved>" + MARK + "</reserved>");
        return "<" + tag + ">" + String.join(r.nextBoolean() ? "" : "\n  ", parts) + "</" + tag + ">";
    }
    static String entryXml(Random r, Entry e) {
        // Items in document order: leaves keep their order, icmp blocks and noise are woven in.
        List<Object> items = new ArrayList<>(e.leaves());
        for (Icmp i : Arrays.asList(e.icmp(), e.icmp6())) if (i != null) items.add(r.nextInt(items.size() + 1), i);
        for (int k = r.nextInt(4); k > 0; k--) items.add(r.nextInt(items.size() + 1), r.nextBoolean() ? "E" + r.nextInt(ENTRY_NOISE.size()) : "D" + r.nextInt(DEFAULT_NOISE.size()));
        StringBuilder out = new StringBuilder();
        boolean inDefault = false, inPort = false;
        for (Object item : items) {
            if (inPort && r.nextInt(6) == 0) { out.append("</port>"); inPort = false; }
            if (inDefault && !inPort && r.nextInt(8) == 0) { out.append("</default>"); inDefault = false; }
            if (item instanceof String s && s.startsWith("E")) {
                if (inPort) { out.append("</port>"); inPort = false; }
                if (inDefault) { out.append("</default>"); inDefault = false; }
                out.append(ENTRY_NOISE.get(Integer.parseInt(s.substring(1))));
            } else {
                if (!inDefault) { out.append("<default>"); inDefault = true; }
                if (item instanceof Leaf l && l.port()) {
                    if (!inPort) { out.append("<port>"); inPort = true; }
                    out.append(leaf(r, "member", l.text()));
                } else {
                    if (inPort) { out.append("</port>"); inPort = false; }
                    if (item instanceof Leaf l) out.append(leaf(r, "ident-by-ip-protocol", l.text()));
                    else if (item instanceof Icmp i) out.append(icmpXml(r, i));
                    else out.append(DEFAULT_NOISE.get(Integer.parseInt(((String) item).substring(1))));
                }
            }
            if (r.nextInt(5) == 0) out.append(ws(r));
        }
        if (inPort) out.append("</port>");
        if (inDefault) out.append("</default>");
        List<String> attrs = new ArrayList<>();
        if (e.name() != null) attrs.add("name=" + quote(r, attrValue(r, e.name())));
        if (r.nextBoolean()) attrs.add("id=\"" + r.nextInt(1000) + "\"");
        if (r.nextInt(5) == 0) attrs.add("ext=\"" + MARK + "\"");
        Collections.shuffle(attrs, r);
        String open = "<entry" + (attrs.isEmpty() ? "" : " " + String.join(" ", attrs));
        return out.length() == 0 && r.nextBoolean() ? open + "/>" : open + ">" + out + "</entry>";
    }
    static String quote(Random r, String attrXml) { return r.nextBoolean() || attrXml.contains("'") ? "\"" + attrXml.replace("\"", "&quot;") + "\"" : "'" + attrXml + "'"; }
    static String render(Doc d, Random r) {
        StringBuilder sb = new StringBuilder();
        if (r.nextBoolean()) sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>").append(ws(r));
        if (r.nextInt(4) == 0) sb.append("<!-- ").append(MARK).append(" -->");
        List<String> attrs = new ArrayList<>();
        if (d.status() != null) attrs.add("status=" + quote(r, attrValue(r, d.status())));
        if (r.nextBoolean()) attrs.add("code=\"19\"");
        Collections.shuffle(attrs, r);
        sb.append('<').append(d.root()).append(attrs.isEmpty() ? "" : " " + String.join(" ", attrs)).append('>').append(ws(r));
        if (r.nextInt(5) == 0) sb.append("<msg>").append(MARK).append("</msg>");
        sb.append("<result total-count=\"").append(d.entries().size()).append("\" count=\"").append(d.entries().size()).append("\">");
        if (r.nextInt(4) == 0) sb.append("<other><entry name=\"bad name\"/><entry name=\"bad name\"/><entry/></other>");
        if (r.nextInt(6) == 0) sb.append("<config><application><entry name=\"bad name\"><default><port><member>tcp/").append(MARK).append("</member></port></default></entry></application></config>");
        int split = d.entries().isEmpty() || r.nextInt(4) != 0 ? d.entries().size() : r.nextInt(d.entries().size() + 1);
        sb.append("<application>");
        for (int i = 0; i < d.entries().size(); i++) {
            if (i == split && split < d.entries().size()) sb.append("</application><application>");
            sb.append(entryXml(r, d.entries().get(i)));
            if (r.nextInt(3) == 0) sb.append(ws(r));
            if (r.nextInt(10) == 0) sb.append("<!-- ").append(MARK).append(" -->");
        }
        sb.append("</application>");
        if (r.nextInt(6) == 0) sb.append("<application/>");
        sb.append("</result></").append(d.root()).append('>');
        if (r.nextInt(4) == 0) sb.append(ws(r)).append("<!-- ").append(MARK).append(" -->").append(ws(r));
        return sb.toString();
    }

    // ------------------------------------------------------------------ helpers

    static Map<String, List<String>> parse(String xml) { return parse(xml.getBytes(StandardCharsets.UTF_8)); }
    static Map<String, List<String>> parse(byte[] xml) { return PanPredefinedApplications.parse(new ByteArrayInputStream(xml)); }
    static String codeOf(byte[] xml) {
        try { parse(xml); return null; } catch (PanPredefinedApplications.Unreadable u) { return u.getMessage(); }
    }
    static String entryWith(String inner) {
        return "<response status=\"success\"><result><application><entry name=\"APP-ALPHA-01\"><default>" + inner
            + "</default></entry></application></result></response>";
    }
    static List<String> valuesOf(String inner) { return parse(entryWith(inner)).get("APP-ALPHA-01"); }
    static void assertNoMarker(Map<String, List<String>> map) {
        for (var e : map.entrySet()) {
            assertFalse(e.getKey().contains("PLANTED"), e.getKey());
            for (String v : e.getValue()) assertFalse(v.contains("PLANTED"), v);
        }
    }

    // ------------------------------------------------------------------ the generated oracle

    @Test void everyGeneratedReplyEqualsTheModelOrTheExactRefusal() {
        for (long seed : SEEDS) {
            Random r = new Random(seed);
            Map<String, Integer> seen = new TreeMap<>();
            int kept = 0, unparsed = 0, icmpBoth = 0, icmpOne = 0, mixedOrder = 0;
            for (int n = 0; n < DOCS_PER_SEED; n++) {
                Doc d = doc(r);
                byte[] xml = render(d, r).getBytes(StandardCharsets.UTF_8);
                Expect want = expect(d);
                String context = "seed " + seed + " doc " + n + ": " + new String(xml, StandardCharsets.UTF_8);
                if (want.code() != null) {
                    var u = assertThrows(PanPredefinedApplications.Unreadable.class, () -> parse(xml), context);
                    assertEquals(want.code(), u.getMessage(), context);
                    assertNull(u.getCause(), context);
                    assertFalse(u.getMessage().contains("PLANTED"), context);
                    seen.merge(want.code(), 1, Integer::sum);
                    continue;
                }
                var got = parse(xml);
                assertEquals(new ArrayList<>(want.map().keySet()), new ArrayList<>(got.keySet()), context);
                assertEquals(want.map(), got, context);
                assertNoMarker(got);
                assertEquals(got, parse(xml), context);                       // repeating gives the same result
                assertThrows(UnsupportedOperationException.class, () -> got.put("X", List.of()), context);
                assertThrows(UnsupportedOperationException.class, () -> got.remove(got.keySet().stream().findFirst().orElse("X")), context);
                if (!got.isEmpty()) assertThrows(UnsupportedOperationException.class, () -> got.values().iterator().next().add("x"), context);
                seen.merge("MAP", 1, Integer::sum);
                for (var values : got.values()) for (String v : values) {
                    if (v.endsWith("UNPARSED") || v.contains("UNPARSED")) unparsed++; else kept++;
                    if (v.contains(" code ")) icmpBoth++; else if (v.contains("-type:")) icmpOne++;
                }
                for (Entry e : d.entries()) if (e.leaves().stream().anyMatch(Leaf::port) && e.leaves().stream().anyMatch(l -> !l.port())) mixedOrder++;
            }
            // The generator is not vacuous: every refusal code, clean catalogues, kept and unparsed values, both icmp shapes.
            for (String code : CODES) assertTrue(seen.getOrDefault(code, 0) >= 20, seed + " " + code + " " + seen);
            assertTrue(seen.getOrDefault("MAP", 0) >= 800, seen.toString());
            assertTrue(kept >= 1000 && unparsed >= 300 && icmpBoth >= 50 && icmpOne >= 50 && mixedOrder >= 50,
                seed + " kept " + kept + " unparsed " + unparsed + " icmpBoth " + icmpBoth + " icmpOne " + icmpOne + " mixed " + mixedOrder);
        }
    }

    @Test void aTruncatedReplyNeverYieldsAPartialCatalogue() {
        Random r = new Random(SEEDS[0]);
        int checked = 0;
        while (checked < 4) {
            Doc d = doc(r);
            if (expect(d).code() != null || d.entries().size() < 2) continue;
            byte[] xml = render(d, r).getBytes(StandardCharsets.UTF_8);
            if (xml.length > 3000) continue;
            int close = new String(xml, StandardCharsets.ISO_8859_1).lastIndexOf("</response>") + "</response>".length();
            assertTrue(close > 10);
            for (int cut = 0; cut < close; cut++) {
                String code = codeOf(Arrays.copyOf(xml, cut));
                assertNotNull(code, "a prefix of " + cut + " of " + xml.length + " bytes gave a catalogue");
                assertTrue(code.equals("MALFORMED_XML") || code.equals("EMPTY_REPLY"), cut + " " + code);
            }
            assertNotNull(parse(xml));
            checked++;
        }
    }

    @Test void contentAfterTheRootClosesIsNotACatalogue() {
        String whole = "<response status=\"success\"><result><application><entry name=\"A\"/></application></result></response>";
        assertEquals(Set.of("A"), parse(whole + " <!-- x --> \n").keySet());
        for (String tail : List.of("<extra/>", "x", "<response status=\"success\"/>")) assertEquals("MALFORMED_XML", codeOf((whole + tail).getBytes(StandardCharsets.UTF_8)), tail);
        assertEquals("MALFORMED_XML", codeOf(new byte[0]));
        assertEquals("MALFORMED_XML", codeOf("   ".getBytes(StandardCharsets.UTF_8)));
    }

    @Test void theApplicationCountCapIsExact() {
        for (int count : new int[] {PanPredefinedApplications.MAX_APPLICATIONS, PanPredefinedApplications.MAX_APPLICATIONS + 1}) {
            StringBuilder sb = new StringBuilder("<response status=\"success\"><result><application>");
            for (int i = 0; i < count; i++) sb.append("<entry name=\"a").append(i).append("\"/>");
            sb.append("</application></result></response>");
            if (count == PanPredefinedApplications.MAX_APPLICATIONS) assertEquals(count, parse(sb.toString()).size());
            else assertEquals("TOO_MANY_APPLICATIONS", codeOf(sb.toString().getBytes(StandardCharsets.UTF_8)));
        }
    }

    // ------------------------------------------------------------------ entities, markers

    @Test void anExternalEntityNeverPutsTheFileIntoAnyValue(@TempDir Path dir) throws IOException {
        Path secret = dir.resolve("planted.txt");
        String planted = "PLANTED-ENTITY-FILE-CONTENT";
        Files.writeString(secret, planted);
        String uri = secret.toUri().toString();
        List<String> docs = List.of(
            "<?xml version=\"1.0\"?><!DOCTYPE response [<!ENTITY xxe SYSTEM \"" + uri + "\">]><response status=\"success\"><result><application>"
                + "<entry name=\"APP-ALPHA-01\"><default><port><member>&xxe;</member></port><ident-by-ip-protocol>&xxe;</ident-by-ip-protocol></default>"
                + "<description>&xxe;</description></entry></application></result></response>",
            "<!DOCTYPE response [<!ENTITY xxe SYSTEM \"" + uri + "\">]><response status=\"success\"><result><application>"
                + "<entry name=\"&xxe;\"/></application></result></response>",
            "<!DOCTYPE response [<!ENTITY % p SYSTEM \"" + uri + "\"> %p;]><response status=\"success\"><result><application>"
                + "<entry name=\"APP-ALPHA-01\"/></application></result></response>",
            "<!DOCTYPE response [<!ENTITY xxe SYSTEM \"" + uri + "\">]><response status=\"success\"><result><application>"
                + "<entry name=\"APP-ALPHA-01\"><description>&xxe;</description></entry></application></result></response>",
            "<!DOCTYPE response [<!ENTITY lol \"" + MARK + "\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;\">]><response status=\"success\"><result><application>"
                + "<entry name=\"APP-ALPHA-01\"><default><port><member>&lol2;</member></port></default></entry></application></result></response>");
        for (String xml : docs) {
            try {
                var map = parse(xml);
                assertNoMarker(map);
                assertFalse(map.toString().contains("PLANTED"), map.toString());
                for (var values : map.values()) for (String v : values) assertTrue(v.endsWith("UNPARSED") || v.matches("default/[a-z-]+: [0-9a-z/,-]+"), v);
            } catch (PanPredefinedApplications.Unreadable u) {
                assertFalse(u.getMessage().contains("PLANTED"), u.getMessage());
                assertTrue(CODES.contains(u.getMessage()) || u.getMessage().equals("MALFORMED_XML") || u.getMessage().equals("EMPTY_REPLY"), u.getMessage());
            }
        }
    }

    // ------------------------------------------------------------------ the 512 character accumulation limit

    static String longPort(int length) {
        StringBuilder s = new StringBuilder("tcp/1");
        while (s.length() + 2 <= length) s.append(",1");
        if (s.length() < length) s.append('1');
        assertEquals(length, s.length());
        assertTrue(validPort(s.toString()));
        return s.toString();
    }
    /** The text split into pieces of at most {@code size} characters separated by comments (a comment ends a text event). */
    static String pieces(String text, int size) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < text.length(); i += size) { if (i > 0) sb.append("<!--c-->"); sb.append(text, i, Math.min(text.length(), i + size)); }
        return sb.toString();
    }

    /** Regression: the tail of a text longer than 512 characters was dropped and its valid prefix was read as the value. */
    @Test void aMemberLongerThan512CharactersIsNeverReadAsItsValidPrefix() {
        // The real text is a valid prefix, 520 blanks, then more; it is not a port list.
        assertEquals(List.of("default/port: UNPARSED"), valuesOf("<port><member>tcp/80" + " ".repeat(520) + "<!--c-->999</member></port>"));
        assertEquals(List.of("default/ident-by-ip-protocol: UNPARSED"), valuesOf("<ident-by-ip-protocol>6" + " ".repeat(520) + "<!--c-->9</ident-by-ip-protocol>"));
        assertEquals(List.of("default/ident-by-icmp-type: type UNPARSED code 1"),
            valuesOf("<ident-by-icmp-type><type>8" + " ".repeat(520) + "<!--c-->x</type><code>1</code></ident-by-icmp-type>"));
        // A valid list cut by the limit mid-number: never a shorter list than the real one.
        for (int size = 100; size <= 260; size += 7) {
            String real = longPort(700);
            var values = valuesOf("<port><member>" + pieces(real, size) + "</member></port>");
            assertEquals(1, values.size());
            assertTrue(values.get(0).equals("default/port: " + real) || values.get(0).equals("default/port: UNPARSED"), size + " " + values.get(0));
        }
    }
    @Test void theLimitIsExactAtFiveHundredAndTwelveCharacters() {
        for (int length = 505; length <= 520; length++) {
            String real = longPort(length);
            String got = valuesOf("<port><member>" + real.substring(0, 300) + "<!--c-->" + real.substring(300, Math.min(length, 512)) + "<!--c-->"
                + real.substring(Math.min(length, 512)) + "</member></port>").get(0);
            if (length <= 512) assertEquals("default/port: " + real, got, "length " + length);
            else assertEquals("default/port: UNPARSED", got, "length " + length);
        }
        // One text event is kept whole however long it is (the limit only stops a later event).
        String real = longPort(900);
        assertEquals("default/port: " + real, valuesOf("<port><member>" + real + "</member></port>").get(0));
    }
    @Test void aLongTextOfBlanksAfterTheValueIsStillTheValue() {
        assertEquals(List.of("default/port: tcp/80"), valuesOf("<port><member>tcp/80" + " ".repeat(600) + "</member></port>"));
    }

    /** Regression: a port or number element with a child element was read from the text after its last child. */
    @Test void aLeafWithAChildElementReadsUnparsed() {
        assertEquals(List.of("default/port: UNPARSED"), valuesOf("<port><member>tcp/80<x/></member></port>"));
        assertEquals(List.of("default/port: UNPARSED"), valuesOf("<port><member><x/>tcp/80</member></port>"));
        assertEquals(List.of("default/port: UNPARSED"), valuesOf("<port><member>tcp/<x>80</x></member></port>"));
        assertEquals(List.of("default/port: UNPARSED"), valuesOf("<port><member>udp/53<x>tcp/80</x>tcp/81</member></port>"));
        assertEquals(List.of("default/ident-by-ip-protocol: UNPARSED"), valuesOf("<ident-by-ip-protocol>9<x>99</x>6</ident-by-ip-protocol>"));
        assertEquals(List.of("default/ident-by-icmp-type: type UNPARSED code UNPARSED"),
            valuesOf("<ident-by-icmp-type><type>1<y/>2</type><code>3<z/>4</code></ident-by-icmp-type>"));
        // A comment or a processing instruction inside is not a child element.
        assertEquals(List.of("default/port: tcp/80"), valuesOf("<port><member>tcp/<!--c-->80<?pi x?></member></port>"));
        // The sibling after a mixed leaf is not affected.
        assertEquals(List.of("default/port: UNPARSED", "default/port: udp/53"), valuesOf("<port><member>tcp/80<x/></member><member>udp/53</member></port>"));
    }

    // ------------------------------------------------------------------ the cap stream

    @Test void theByteCapThrowsExactlyBeyondTheLimit() throws IOException {
        for (int limit : new int[] {0, 1, 2, 10, 4096}) {
            byte[] atLimit = new byte[limit], over = new byte[limit + 1];
            // byte-wise
            try (InputStream in = PanPredefinedApplications.capped(new ByteArrayInputStream(atLimit), limit)) {
                for (int i = 0; i < limit; i++) assertEquals(0, in.read());
                assertEquals(-1, in.read());
                assertEquals(-1, in.read());
            }
            try (InputStream in = PanPredefinedApplications.capped(new ByteArrayInputStream(over), limit)) {
                for (int i = 0; i < limit; i++) assertEquals(0, in.read());
                assertThrows(IOException.class, in::read);
            }
            // bulk
            assertEquals(limit, PanPredefinedApplications.capped(new ByteArrayInputStream(atLimit), limit).readAllBytes().length);
            assertThrows(IOException.class, () -> PanPredefinedApplications.capped(new ByteArrayInputStream(over), limit).readAllBytes());
            assertThrows(IOException.class, () -> PanPredefinedApplications.capped(new ByteArrayInputStream(over), limit).transferTo(new ByteArrayOutputStream()));
            try (InputStream in = PanPredefinedApplications.capped(new ByteArrayInputStream(over), limit)) {   // asks for exactly the limit, then one more
                byte[] buffer = new byte[Math.max(1, limit)];
                if (limit > 0) assertEquals(limit, in.readNBytes(buffer, 0, limit));
                assertThrows(IOException.class, () -> in.read(new byte[8], 0, 8));
            }
            try (InputStream in = PanPredefinedApplications.capped(new ByteArrayInputStream(atLimit), limit)) {
                byte[] buffer = new byte[3];
                int total = 0, n;
                while ((n = in.read(buffer, 0, 3)) > 0) total += n;
                assertEquals(limit, total);
                assertEquals(-1, n);
            }
            // a bulk read larger than what is left that returns more than the limit
            assertThrows(IOException.class, () -> PanPredefinedApplications.capped(new ByteArrayInputStream(over), limit).read(new byte[limit + 50], 0, limit + 50));
        }
    }
    @Test void aParseOfAnOversizeReplyIsRefusedNotTruncated() {
        String xml = "<response status=\"success\"><result><application><entry name=\"A\"/><entry name=\"B\"/></application></result></response>";
        byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
        assertEquals(2, PanPredefinedApplications.parse(PanPredefinedApplications.capped(new ByteArrayInputStream(bytes), bytes.length)).size());
        assertEquals("MALFORMED_XML", codeOfStream(PanPredefinedApplications.capped(new ByteArrayInputStream(bytes), bytes.length - 1)));
    }
    static String codeOfStream(InputStream in) {
        try { PanPredefinedApplications.parse(in); return null; } catch (PanPredefinedApplications.Unreadable u) { return u.getMessage(); }
    }

    // ------------------------------------------------------------------ OBSERVED_: the texts are silent, today's behaviour is pinned

    /** Question for the PO: the closed shape is digits only, so a port above 65535, a reversed range and icmp type 999 are kept as read. */
    @Test void OBSERVED_theShapeIsCheckedButNotTheRange() {
        assertEquals(List.of("default/port: tcp/99999", "default/port: tcp/90-80", "default/port: tcp/0", "default/ident-by-ip-protocol: 999"),
            valuesOf("<port><member>tcp/99999</member><member>tcp/90-80</member><member>tcp/0</member></port><ident-by-ip-protocol>999</ident-by-ip-protocol>"));
    }
    /** Regression (P-05 fail-closed): a repeated type or code element in one ICMP/ICMPv6 entry marks that entry UNPARSED. */
    @Test void aRepeatedIcmpTypeOrCodeReadsUnparsed() {
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED"),
            valuesOf("<ident-by-icmp-type><type>8</type><type>0</type><code>1</code></ident-by-icmp-type>"));
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED"),
            valuesOf("<ident-by-icmp-type><type>8</type><type>8</type></ident-by-icmp-type>"));
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED"),
            valuesOf("<ident-by-icmp-type><type>8</type><code>0</code><code>1</code></ident-by-icmp-type>"));
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED"),
            valuesOf("<ident-by-icmp-type><type>8</type></ident-by-icmp-type><ident-by-icmp-type><type>0</type></ident-by-icmp-type>"));
        assertEquals(List.of("default/ident-by-icmp6-type: UNPARSED"),
            valuesOf("<ident-by-icmp6-type><type>128</type><type>129</type><code>0</code></ident-by-icmp6-type>"));
        assertEquals(List.of("default/ident-by-icmp6-type: UNPARSED"),
            valuesOf("<ident-by-icmp6-type><type>128</type><code>0</code><code>1</code></ident-by-icmp6-type>"));
        // Malformed icmp does not taint icmp6 in the same entry, nor other entries in the catalogue.
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED", "default/ident-by-icmp6-type: type 128 code 0"),
            valuesOf("<ident-by-icmp-type><type>8</type><type>0</type></ident-by-icmp-type><ident-by-icmp6-type><type>128</type><code>0</code></ident-by-icmp6-type>"));
        var catalogue = parse("<response status=\"success\"><result><application>"
            + "<entry name=\"APP-ALPHA-01\"><default><ident-by-icmp-type><type>8</type><type>0</type><code>1</code></ident-by-icmp-type></default></entry>"
            + "<entry name=\"APP-BRAVO-02\"><default><ident-by-icmp-type><type>8</type><code>0</code></ident-by-icmp-type></default></entry>"
            + "</application></result></response>");
        assertEquals(List.of("default/ident-by-icmp-type: UNPARSED"), catalogue.get("APP-ALPHA-01"));
        assertEquals(List.of("default/ident-by-icmp-type: type 8 code 0"), catalogue.get("APP-BRAVO-02"));
    }
    /** Question for the PO: the elements are matched by local name, so a namespace prefix on the root and entries is accepted. */
    @Test void OBSERVED_aNamespacePrefixIsIgnored() {
        var map = parse("<p:response xmlns:p=\"urn:example:x\" status=\"success\"><p:result><p:application><p:entry name=\"A\"><p:default><p:port><p:member>tcp/80</p:member></p:port></p:default></p:entry></p:application></p:result></p:response>");
        assertEquals(Map.of("A", List.of("default/port: tcp/80")), map);
    }
    /** Question for the PO: two application elements under result are read as one catalogue (a repeated name across them is still a duplicate). */
    @Test void OBSERVED_twoApplicationElementsAreOneCatalogue() {
        var map = parse("<response status=\"success\"><result><application><entry name=\"A\"/></application><application><entry name=\"B\"/></application></result></response>");
        assertEquals(List.of("A", "B"), new ArrayList<>(map.keySet()));
        assertEquals("DUPLICATE_APPLICATION", codeOf("<response status=\"success\"><result><application><entry name=\"A\"/></application><application><entry name=\"A\"/></application></result></response>".getBytes(StandardCharsets.UTF_8)));
    }
    /** Question for the PO: capped() counts bytes read, not bytes skipped, so skip(n) is a way past the cap; the XML reader does not call skip (checked below). */
    @Test void OBSERVED_skipBypassesTheCapButTheParserNeverSkips() throws IOException {
        assertEquals(100, PanPredefinedApplications.capped(new ByteArrayInputStream(new byte[100]), 10).skip(100));
        int[] skips = {0};
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><response status=\"success\"><result><application><entry name=\"A\"><default><port><member>tcp/80</member></port></default><description>" + "x".repeat(20000) + "</description></entry></application></result></response>";
        InputStream counting = new java.io.FilterInputStream(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))) {
            @Override public long skip(long n) throws IOException { skips[0]++; return super.skip(n); }
        };
        assertEquals(1, PanPredefinedApplications.parse(counting).size());
        assertEquals(0, skips[0]);
    }
}
