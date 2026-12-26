package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The shape of a pool, source address pool or translation answer (S8, S9, S10; PO 2026-12-25 D-5, lane V1 of
 * docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md): for every level below an object, at most {@value #MAX_DEPTH}, the
 * path of property words ({@code members > <item> > address}), how often it occurs, how many brace blocks open at it and, for a
 * property with a value, how often each closed {@link #CLASSES value class} occurs.
 *
 * <p>Nothing else leaves this class. An object, pool, member or node name is {@code <item>}; a word that is not a plain
 * lower-case tmsh property word is {@code <other>}; a value is only its class. Which block is an item and which a property
 * comes from the structure, not from the word, because a name can look like a property word: a block below a property block
 * is an item, a block below an object or below an item whose name no property word can be is a property, and below an item
 * whose name could also be a property word it is taken as an item again. A list line is a property only below an object or
 * an item; the content of a block on one line, or of a block opened by several words ({@code monitor min 1 of}), is a
 * list of names.</p>
 */
final class F5TmshShape {

    static final int MAX_DEPTH = 6;
    static final int MAX_PATHS = 400;
    static final String ITEM = "<item>";
    static final String OTHER = "<other>";
    static final String SEPARATOR = " > ";
    static final List<String> CLASSES = List.of("address", "address%number", "port word", "number", "yes/no word",
            "enabled/disabled word", "none", "other");

    private static final Pattern NUMBER = Pattern.compile("[0-9]+");
    private static final String IPV4 = "(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])";
    private static final String IPV6 = "(?=(?:[^:]*:){2})[0-9a-fA-F:]+(?:" + IPV4 + ")?";
    private static final Pattern ADDRESS = Pattern.compile("(?:" + IPV4 + "|" + IPV6 + ")(?:/[0-9]{1,3})?");
    private static final Pattern ROUTE_DOMAIN_ADDRESS =
            Pattern.compile("(?:" + IPV4 + "|" + IPV6 + ")%[0-9]+(?:/[0-9]{1,3})?");
    /** The service names a port may be printed as; any other word is {@code other}. */
    private static final Set<String> PORT_WORDS = Set.of("any", "domain", "echo", "ftp", "http", "https", "imap", "kerberos",
            "ldap", "ldaps", "ms-wbt-server", "ntp", "pop3", "radius", "sip", "smtp", "snmp", "ssh", "syslog", "telnet", "tftp");

    private enum Kind { OBJECT, PROPERTY, ITEM_NAMED, ITEM_AMBIGUOUS }

    /** One open block: its path below the object, what it is, whether it lists names and the line it was opened on. */
    private record Frame(Kind kind, List<String> path, boolean list, int line) {
    }

    private static final class Node {
        long count;
        long blocks;
        final Map<String, Long> values = new TreeMap<>();
    }

    private final Map<String, Node> paths = new TreeMap<>();
    private final Set<String> words = new TreeSet<>();
    private final Deque<Frame> stack = new ArrayDeque<>();
    private long deeper;
    private boolean overLimit;
    private boolean quoted;
    private int lineNumber;

    static F5TmshShape read(String text) {
        F5TmshShape shape = new F5TmshShape();
        for (String line : text.split("\n", -1)) shape.line(line.strip());
        return shape;
    }

    /** The property words the paths name (no item, no {@code <other>}). */
    Set<String> words() {
        return words;
    }

    Map<String, Object> projection() {
        List<Map<String, Object>> listed = new ArrayList<>();
        paths.forEach((path, node) -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("path", path);
            entry.put("count", node.count);
            entry.put("blocks", node.blocks);
            entry.put("values", node.values);
            listed.add(entry);
        });
        Map<String, Object> projection = new LinkedHashMap<>();
        projection.put("state", overLimit ? "OVER_LIMIT" : "LISTED");
        projection.put("paths", listed);
        projection.put("deeperNotListed", deeper);
        return projection;
    }

    private void line(String line) {
        lineNumber++;
        List<String> words = new ArrayList<>();
        StringBuilder word = new StringBuilder();
        // The rest of a quoted text that began on an earlier line is part of that value, not a statement.
        boolean continuation = quoted;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\') {
                word.append(c);
                if (i + 1 < line.length()) word.append(line.charAt(++i));
            } else if (quoted) {
                word.append(c);
                if (c == '"') quoted = false;
            } else if (c == '"') {
                word.append(c);
                quoted = true;
            } else if (c == '{' || c == '}' || Character.isWhitespace(c)) {
                flush(words, word);
                if (c == '{') {
                    open(words);
                    words.clear();
                    continuation = false;
                } else if (c == '}') {
                    close(continuation ? List.of() : words);
                    words.clear();
                    continuation = false;
                }
            } else {
                word.append(c);
            }
        }
        flush(words, word);
        if (!words.isEmpty() && !continuation) statement(words);
    }

    private static void flush(List<String> words, StringBuilder word) {
        if (word.length() > 0) words.add(word.toString());
        word.setLength(0);
    }

    private void open(List<String> head) {
        Frame parent = stack.peek();
        if (parent == null) {
            stack.push(new Frame(Kind.OBJECT, List.of(), false, lineNumber));
            return;
        }
        Kind kind;
        String segment;
        if (parent.kind() == Kind.OBJECT || parent.kind() == Kind.ITEM_NAMED) {
            kind = Kind.PROPERTY;
            segment = head.isEmpty() ? OTHER : propertyWord(head.get(0));
        } else {
            boolean named = !head.isEmpty() && !F5TmshMeasurementProjection.NAME.matcher(head.get(0)).matches();
            kind = named ? Kind.ITEM_NAMED : Kind.ITEM_AMBIGUOUS;
            segment = ITEM;
        }
        List<String> path = below(parent, segment);
        Node node = node(path);
        if (node != null) node.blocks++;
        stack.push(new Frame(kind, path, kind == Kind.PROPERTY && head.size() > 1, lineNumber));
    }

    private void close(List<String> rest) {
        Frame frame = stack.peek();
        if (frame == null) return;
        if (!rest.isEmpty()) {
            // Content on the line that opened the block is a list: every word is a name.
            if (frame.line() == lineNumber) rest.forEach(name -> node(below(frame, ITEM)));
            else statement(rest);
        }
        stack.pop();
    }

    /** One line inside a block: {@code name value...}, or one word standing alone. */
    private void statement(List<String> words) {
        Frame parent = stack.peek();
        if (parent == null) return;
        if (parent.list()) {
            words.forEach(name -> node(below(parent, ITEM)));
            return;
        }
        if (words.size() > 1) {
            Node node = node(below(parent, propertyWord(words.get(0))));
            if (node != null) node.values.merge(valueClass(words.subList(1, words.size())), 1L, Long::sum);
            return;
        }
        if (parent.kind() == Kind.OBJECT || parent.kind() == Kind.ITEM_NAMED) {
            Node node = node(below(parent, propertyWord(words.get(0))));
            if (node != null) node.values.merge("none", 1L, Long::sum);
        } else {
            node(below(parent, ITEM));
        }
    }

    private static List<String> below(Frame parent, String segment) {
        List<String> path = new ArrayList<>(parent.path());
        path.add(segment);
        return path;
    }

    private static String propertyWord(String word) {
        return F5TmshMeasurementProjection.NAME.matcher(word).matches() ? word : OTHER;
    }

    /** Counts one occurrence of a path; null when it is too deep or the limit of paths is reached. */
    private Node node(List<String> path) {
        if (path.size() > MAX_DEPTH) {
            deeper++;
            return null;
        }
        String key = String.join(SEPARATOR, path);
        Node node = paths.get(key);
        if (node == null) {
            if (paths.size() >= MAX_PATHS) {
                overLimit = true;
                return null;
            }
            node = new Node();
            paths.put(key, node);
            for (String segment : path) if (!ITEM.equals(segment) && !OTHER.equals(segment)) words.add(segment);
        }
        node.count++;
        return node;
    }

    static String valueClass(List<String> value) {
        if (value.size() != 1) return "other";
        String word = value.get(0);
        if ("none".equals(word)) return "none";
        if ("yes".equals(word) || "no".equals(word)) return "yes/no word";
        if ("enabled".equals(word) || "disabled".equals(word)) return "enabled/disabled word";
        if (NUMBER.matcher(word).matches()) return "number";
        if (ADDRESS.matcher(word).matches()) return "address";
        if (ROUTE_DOMAIN_ADDRESS.matcher(word).matches()) return "address%number";
        return PORT_WORDS.contains(word) ? "port word" : "other";
    }
}
