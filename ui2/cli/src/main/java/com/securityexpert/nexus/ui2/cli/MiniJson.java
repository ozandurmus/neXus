package com.securityexpert.nexus.ui2.cli;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small strict JSON reader for the read verbs that must show what the server sent (the cli module carries no JSON library).
 * Objects become {@link LinkedHashMap}, arrays {@link List}, numbers {@link Number}; anything not valid JSON throws
 * {@link IllegalArgumentException}, so an unreadable answer is never mistaken for an empty one.
 */
final class MiniJson {

    private final String text;
    private int pos;

    private MiniJson(String text) {
        this.text = text;
    }

    static Object parse(String text) {
        MiniJson reader = new MiniJson(text);
        reader.skip();
        Object value = reader.value(0);
        reader.skip();
        if (reader.pos != text.length()) throw reader.fail("trailing characters");
        return value;
    }

    private IllegalArgumentException fail(String why) {
        return new IllegalArgumentException("not valid JSON at offset " + pos + ": " + why);
    }

    private void skip() {
        while (pos < text.length() && " \t\r\n".indexOf(text.charAt(pos)) >= 0) pos++;
    }

    private Object value(int depth) {
        if (depth > 64) throw fail("nesting too deep");
        if (pos >= text.length()) throw fail("unexpected end");
        char c = text.charAt(pos);
        if (c == '{') return object(depth);
        if (c == '[') return array(depth);
        if (c == '"') return string();
        if (text.startsWith("true", pos)) {
            pos += 4;
            return Boolean.TRUE;
        }
        if (text.startsWith("false", pos)) {
            pos += 5;
            return Boolean.FALSE;
        }
        if (text.startsWith("null", pos)) {
            pos += 4;
            return null;
        }
        return number();
    }

    private Map<String, Object> object(int depth) {
        Map<String, Object> out = new LinkedHashMap<>();
        pos++;
        skip();
        if (pos < text.length() && text.charAt(pos) == '}') {
            pos++;
            return out;
        }
        while (true) {
            skip();
            if (pos >= text.length() || text.charAt(pos) != '"') throw fail("object key expected");
            String key = string();
            skip();
            if (pos >= text.length() || text.charAt(pos) != ':') throw fail("':' expected");
            pos++;
            skip();
            out.put(key, value(depth + 1));
            skip();
            if (pos >= text.length()) throw fail("unexpected end");
            char c = text.charAt(pos++);
            if (c == '}') return out;
            if (c != ',') throw fail("',' or '}' expected");
        }
    }

    private List<Object> array(int depth) {
        List<Object> out = new ArrayList<>();
        pos++;
        skip();
        if (pos < text.length() && text.charAt(pos) == ']') {
            pos++;
            return out;
        }
        while (true) {
            skip();
            out.add(value(depth + 1));
            skip();
            if (pos >= text.length()) throw fail("unexpected end");
            char c = text.charAt(pos++);
            if (c == ']') return out;
            if (c != ',') throw fail("',' or ']' expected");
        }
    }

    private String string() {
        StringBuilder sb = new StringBuilder();
        pos++;
        while (pos < text.length()) {
            char c = text.charAt(pos++);
            if (c == '"') return sb.toString();
            if (c < 0x20) throw fail("control character in string");
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (pos >= text.length()) break;
            char e = text.charAt(pos++);
            switch (e) {
                case '"', '\\', '/' -> sb.append(e);
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> {
                    if (pos + 4 > text.length()) throw fail("short unicode escape");
                    try {
                        sb.append((char) Integer.parseInt(text.substring(pos, pos + 4), 16));
                    } catch (NumberFormatException ex) {
                        throw fail("bad unicode escape");
                    }
                    pos += 4;
                }
                default -> throw fail("bad escape");
            }
        }
        throw fail("unterminated string");
    }

    private Number number() {
        int start = pos;
        while (pos < text.length() && "+-0123456789.eE".indexOf(text.charAt(pos)) >= 0) pos++;
        if (start == pos) throw fail("value expected");
        try {
            return new java.math.BigDecimal(text.substring(start, pos));
        } catch (NumberFormatException ex) {
            pos = start;
            throw fail("bad number");
        }
    }
}
