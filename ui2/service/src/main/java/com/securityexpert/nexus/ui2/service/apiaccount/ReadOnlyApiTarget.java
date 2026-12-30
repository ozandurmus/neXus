package com.securityexpert.nexus.ui2.service.apiaccount;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/**
 * Reads the request target of the API port (contract section 3, items 1 and 4) before anything else of the service does. A path
 * that two readers could understand differently is not plain and is refused.
 */
final class ReadOnlyApiTarget {

    /** {@code raw}: as sent, without the prefix; {@code decoded}: what the route is looked up with. */
    record Path(String raw, String decoded) {
    }

    /** {@code limitCutTo} null: the caller's row limit stays as it is. */
    record Query(Map<String, String> sent, Integer limitCutTo) {
    }

    private ReadOnlyApiTarget() {
    }

    /** Null for a path that is outside the prefix or not plain. */
    static Path path(String requestUri) {
        if (requestUri == null || !requestUri.startsWith(ReadOnlyApiRoutes.PREFIX + "/")) return null;
        String raw = requestUri.substring(ReadOnlyApiRoutes.PREFIX.length());
        if (raw.length() < 2 || raw.endsWith("/") || raw.contains("//") || raw.indexOf(';') >= 0 || raw.indexOf('\\') >= 0) {
            return null;
        }
        String decoded = decode(raw, false);
        if (decoded == null || decoded.chars().filter(c -> c == '/').count() != raw.chars().filter(c -> c == '/').count()) {
            return null;
        }
        for (String segment : decoded.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) return null;
        }
        return new Path(raw, decoded);
    }

    /**
     * The listed parameters, or null: a name that is not listed, a name sent twice, or a text that cannot be read. Names are
     * compared exactly, after decoding. {@code limit} above {@code mostRows} is cut.
     */
    static Query query(String rawQuery, List<String> listed, int mostRows) {
        Map<String, String> sent = new LinkedHashMap<>();
        Integer cut = null;
        for (String part : rawQuery == null || rawQuery.isEmpty() ? new String[0] : rawQuery.split("&", -1)) {
            if (part.isEmpty()) continue;
            int equals = part.indexOf('=');
            String name = decode(equals < 0 ? part : part.substring(0, equals), true);
            String value = equals < 0 ? "" : decode(part.substring(equals + 1), true);
            if (name == null || value == null || !listed.contains(name) || sent.putIfAbsent(name, value) != null) return null;
            if ("limit".equals(name)) {
                String number = value.strip();
                if (!number.matches("-?\\d{1,18}")) return null;
                if (Long.parseLong(number) > mostRows) cut = mostRows;
            }
        }
        return new Query(sent, cut);
    }

    /**
     * Percent decoding, once and strict. In a path the characters that change its structure may not be encoded, nor may control
     * characters; in a query only the null character is refused.
     */
    private static String decode(String raw, boolean query) {
        ByteBuffer bytes = ByteBuffer.allocate(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            int value = c;
            if (c <= 0x20 || c >= 0x7f) return null;
            if (c == '%') {
                if (i + 2 >= raw.length()) return null;
                int high = Character.digit(raw.charAt(i + 1), 16);
                int low = Character.digit(raw.charAt(i + 2), 16);
                if (high < 0 || low < 0) return null;
                value = high * 16 + low;
                i += 2;
                if (value == 0 || !query && (value < 0x20 || value == 0x7f || "/\\.;%".indexOf(value) >= 0)) return null;
            } else if (query && c == '+') {
                value = ' ';
            }
            bytes.put((byte) value);
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(bytes.flip()).toString();
        } catch (CharacterCodingException notUtf8) {
            return null;
        }
    }
}
