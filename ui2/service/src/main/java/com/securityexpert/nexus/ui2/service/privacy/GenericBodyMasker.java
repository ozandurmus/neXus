package com.securityexpert.nexus.ui2.service.privacy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.POJONode;
import com.securityexpert.nexus.ui2.sanitizer.core.SerialRule;

/**
 * The generic pass for a response body whose type the masking advice does not list (PO decision 2026-12-15, Mythos M-04):
 * an unlisted body is neither returned as it is nor refused. It is serialized to a JSON tree ({@link #toPlain}), the advice
 * runs its ordinary key-aware masking over that tree (addresses, names, serials by field name), and this class then walks
 * the result once more ({@link #maskShapes}) for the value shapes the ordinary pass does not know on an unknown field:
 * <ul>
 *   <li>a hostname or FQDN anywhere in a string keeps the pseudonym of a device, cluster or domain the product holds, and
 *       any other becomes a keyed {@code UNKNOWN-HOST-} token ({@link TopologyNamePseudonymizer#maskFreeTextHost}); it
 *       never claims a registry name (PO decision 2026-12-17);</li>
 *   <li>a value under a serial-like field name ({@link SerialRule#isSerialKey}), and a whole value shaped like a device
 *       serial, becomes the inventory's {@code SN-} token ({@link TopologyNamePseudonymizer#maskSerial});</li>
 *   <li>a map key shaped like an address or a hostname is masked the same way.</li>
 * </ul>
 * No second pseudonym scheme exists here: every replacement comes from the pseudonymizer. The pass fails closed: a body that
 * cannot be serialized yields {@code null} from {@link #toPlain}, and the caller answers an empty object.
 */
final class GenericBodyMasker {

    private static final String LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
    /** Two or more dot-separated labels ending in an alphabetic label; an address or a version string never matches. */
    private static final Pattern FQDN = Pattern.compile(
            "(?<![A-Za-z0-9_.-])(?:" + LABEL + "\\.)+[A-Za-z][A-Za-z0-9-]{1,23}(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])");
    /** A whole value shaped like a vendor serial: twelve digits, or upper-case letters and digits (both present). */
    private static final Pattern SERIAL_VALUE = Pattern.compile(
            "\\d{12}|(?=[A-Z0-9]*[0-9])(?=[A-Z0-9]*[A-Z])[A-Z0-9]{10,20}");
    /** Last labels that make a dotted token a hostname; a dotted identifier such as a permission or event name has none. */
    private static final java.util.Set<String> HOST_SUFFIXES = java.util.Set.of("com", "net", "org", "io", "int", "edu", "gov",
            "mil", "local", "lan", "internal", "corp", "home", "intra", "localdomain", "test", "example", "invalid", "domain");
    private static final Pattern SERIAL_TOKEN = Pattern.compile("SN-[0-9A-F]{10}");

    private final TopologyNamePseudonymizer pseudonymizer;
    private final ObjectMapper mapper;

    GenericBodyMasker(TopologyNamePseudonymizer pseudonymizer, ObjectMapper mapper) {
        this.pseudonymizer = Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        this.mapper = Objects.requireNonNull(mapper, "mapper");
    }

    /** The body as plain maps, lists and scalars; {@code null} when it cannot be serialized (the caller fails closed). */
    Object toPlain(Object body) {
        try {
            return plain(mapper.valueToTree(body));
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Object plain(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isObject()) {
            Map<String, Object> out = new LinkedHashMap<>();
            node.properties().forEach(entry -> out.put(entry.getKey(), plain(entry.getValue())));
            return out;
        }
        if (node.isArray()) {
            List<Object> out = new ArrayList<>(node.size());
            node.forEach(item -> out.add(plain(item)));
            return out;
        }
        if (node instanceof POJONode pojo) {
            return plain(mapper.valueToTree(pojo.getPojo()));
        }
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isNumber()) {
            return node.numberValue();
        }
        return node.asText();
    }

    /** The second pass over an already key-masked tree of maps, lists and scalars. */
    Object maskShapes(Object value) {
        return walk(null, value);
    }

    private Object walk(String key, Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String name = String.valueOf(entry.getKey());
                out.put(uniqueKey(maskKey(name), out), walk(name, entry.getValue()));
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) {
                out.add(walk(key, item));
            }
            return out;
        }
        if (value instanceof String text) {
            return maskString(key, text);
        }
        if (value instanceof Number number && key != null && SerialRule.isSerialKey(key)) {
            return pseudonymizer.maskSerial(number.toString());
        }
        return value;
    }

    private String maskString(String key, String text) {
        if (text.isBlank() || SERIAL_TOKEN.matcher(text.strip()).matches()) {
            return text;
        }
        if (key != null && SerialRule.isSerialKey(key)) {
            return pseudonymizer.maskSerial(text.strip());
        }
        if (SERIAL_VALUE.matcher(text.strip()).matches()) {
            return pseudonymizer.maskSerial(text.strip());
        }
        return maskHostnames(text);
    }

    /** Every FQDN token of a text is masked ({@link TopologyNamePseudonymizer#maskFreeTextHost}); the rest is kept. */
    String maskHostnames(String text) {
        Matcher matcher = FQDN.matcher(text);
        if (!matcher.find()) {
            return text;
        }
        StringBuilder out = new StringBuilder();
        do {
            String token = matcher.group();
            String pseudonym = looksLikeHost(token) ? pseudonymizer.maskFreeTextHost(token) : token;
            matcher.appendReplacement(out, Matcher.quoteReplacement(pseudonym == null ? "" : pseudonym));
        } while (matcher.find());
        matcher.appendTail(out);
        return out.toString();
    }

    /** A known host suffix, or three or more labels with a digit or hyphen; "devices.read" and "job.failed" are not hosts. */
    private static boolean looksLikeHost(String token) {
        String[] labels = token.split("\\.");
        if (HOST_SUFFIXES.contains(labels[labels.length - 1].toLowerCase(java.util.Locale.ROOT))) {
            return true;
        }
        return labels.length >= 3 && (token.indexOf('-') >= 0 || token.chars().anyMatch(Character::isDigit));
    }

    private String maskKey(String key) {
        // A field name has no dot and no colon; a key that does is a value (a map keyed by an address or a hostname).
        if (key.indexOf('.') < 0 && key.indexOf(':') < 0) {
            return key;
        }
        return maskHostnames(key);
    }

    private static String uniqueKey(String masked, Map<String, Object> taken) {
        if (!taken.containsKey(masked)) {
            return masked;
        }
        int n = 2;
        while (taken.containsKey(masked + "#" + n)) {
            n++;
        }
        return masked + "#" + n;
    }
}
