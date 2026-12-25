package com.securityexpert.nexus.ui2.worker.inventory.f5;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/**
 * The strict, bounded tmsh block reader ({@code component name { property value }}) of F5_REGULAR_READ_CONTRACT_2026_12_25.md
 * section 5 and the property access of the parsers. Nothing here keeps, logs or throws the answer text: a failure leaves this
 * class as a closed state only.
 */
final class F5Answer {
    private F5Answer() {}

    /** Contract 4.2: 16 MiB per answer (the shell holds one char per byte). */
    static final int MAX_CHARS = 16 * 1024 * 1024;
    static final int MAX_DEPTH = 16;
    static final int MAX_OBJECTS = 100_000;
    static final int MAX_TEXT = 512;

    private static final List<String> SECRET_TERMS = List.of("pass", "secret", "key", "cert", "community", "token");
    private static final Pattern ERROR_LINE = Pattern.compile(
            "(?i)[ \\t]*(?:(?:syntax error|data input error|unexpected error|error):|[0-9a-f]{8}:[0-9]:)");

    /** One line of a block: its words, and the lines of the block it opens ({@code null} when it opens none). */
    record Entry(List<String> words, List<Entry> block) {
        @Override public String toString() {
            return "Entry[redacted]";
        }
    }

    static boolean errorLine(String text, int from) {
        return ERROR_LINE.matcher(text).region(from, text.length()).lookingAt();
    }

    /**
     * The top level objects of an answer. Every object must start with the words of {@code component} followed by one name;
     * no words accepts any header (the layout of a {@code show ... field-fmt} header is not established).
     */
    static F5Read<List<Entry>> objects(String text, String... component) {
        if (text == null || text.isBlank()) return F5Read.notRead(State.NO_OBJECTS_RETURNED);
        if (text.length() > MAX_CHARS) return F5Read.notRead(State.OVER_LIMIT);
        List<Entry> top = new ArrayList<>();
        Deque<List<Entry>> open = new ArrayDeque<>();
        open.push(top);
        List<String> words = new ArrayList<>();
        StringBuilder word = null;
        boolean quoted = false;
        boolean lineStart = true;
        for (int i = 0; i <= text.length(); i++) {
            boolean end = i == text.length();
            if (!end && lineStart && !quoted && open.size() == 1 && errorLine(text, i)) return F5Read.notRead(State.REFUSED);
            char c = end ? '\n' : text.charAt(i);
            lineStart = c == '\n';
            if (c == '\\' && i + 1 < text.length()) {
                if (word == null) word = new StringBuilder();
                word.append(text.charAt(++i));
            } else if (c == '"') {
                if (word == null) word = new StringBuilder();
                quoted = !quoted;
            } else if (quoted && !end) {
                word.append(c);
            } else if (c == '{' || c == '}' || Character.isWhitespace(c)) {
                if (word != null) words.add(word.toString());
                word = null;
                if (c == '{') {
                    if (open.size() > MAX_DEPTH || open.size() == 1 && top.size() >= MAX_OBJECTS) {
                        return F5Read.notRead(State.OVER_LIMIT);
                    }
                    List<Entry> block = new ArrayList<>();
                    open.peek().add(new Entry(List.copyOf(words), block));
                    words.clear();
                    open.push(block);
                } else if (c == '}' || c == '\n') {
                    if (!words.isEmpty()) {
                        open.peek().add(new Entry(List.copyOf(words), null));
                        words.clear();
                    }
                    if (c == '}') {
                        if (open.size() == 1) return F5Read.notRead(State.NOT_COMPLETE);
                        open.pop();
                    }
                }
            } else {
                if (word == null) word = new StringBuilder();
                word.append(c);
            }
        }
        if (quoted || open.size() != 1) return F5Read.notRead(State.NOT_COMPLETE);
        for (Entry object : top) {
            if (object.block() != null && secretShaped(object.block(), 1)) return F5Read.notRead(State.SECRET_SHAPED);
        }
        for (Entry object : top) {
            if (object.block() == null || !headed(object.words(), component)) return F5Read.notRead(State.MALFORMED);
        }
        return F5Read.of(List.copyOf(top));
    }

    /**
     * Property names are the lines directly in an object and, deeper, the {@code name value} lines: a deeper line that opens a
     * block or stands alone may be the name of an object (a profile, a rule, a VLAN).
     */
    private static boolean secretShaped(List<Entry> block, int depth) {
        for (Entry entry : block) {
            boolean property = !entry.words().isEmpty()
                    && (depth == 1 || entry.block() == null && entry.words().size() > 1);
            if (property) {
                String name = entry.words().get(0).toLowerCase(Locale.ROOT);
                if (SECRET_TERMS.stream().anyMatch(name::contains)) return true;
            }
            if (entry.block() != null && secretShaped(entry.block(), depth + 1)) return true;
        }
        return false;
    }

    private static boolean headed(List<String> words, String[] component) {
        if (component.length == 0) return !words.isEmpty();
        return words.size() == component.length + 1 && words.subList(0, component.length).equals(List.of(component));
    }

    /** The object's name: the last header word. */
    static NitroName name(Entry object) {
        String last = object.words().get(object.words().size() - 1);
        return last.isEmpty() ? null : new NitroName(last);
    }

    /** The one value of a property, exactly as written (quotes removed). Absent stays unknown: {@code list} omits defaults. */
    static NitroValue<String> text(Entry object, String property) {
        List<Entry> found = property(object, property);
        if (found.isEmpty()) return NitroValue.unknown(Unknown.MISSING);
        if (found.size() > 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        Entry entry = found.get(0);
        if (entry.block() != null) return NitroValue.unknown(Unknown.WRONG_TYPE);
        if (entry.words().size() < 2) return NitroValue.unknown(Unknown.MISSING);
        if (entry.words().size() > 2) return NitroValue.unknown(Unknown.BAD_VALUE);
        String value = entry.words().get(1);
        if (value.isBlank()) return NitroValue.unknown(Unknown.MISSING);
        return usable(value) ? NitroValue.of(value) : NitroValue.unknown(Unknown.BAD_VALUE);
    }

    /** A name another row is joined by; the word {@code none} is not a name. */
    static NitroValue<NitroName> reference(Entry object, String property) {
        NitroValue<String> text = text(object, property);
        if (!text.known()) return NitroValue.unknown(text.reason());
        return text.value().equals("none") ? NitroValue.unknown(Unknown.NOT_LISTED)
                : NitroValue.of(new NitroName(text.value()));
    }

    /** A listed word, mapped by exact match only. */
    static <E> NitroValue<E> word(Entry object, String property, Map<String, E> vocabulary) {
        NitroValue<String> text = text(object, property);
        if (!text.known()) return NitroValue.unknown(text.reason());
        E value = vocabulary.get(text.value());
        return value == null ? NitroValue.unknown(Unknown.UNKNOWN_WORD) : NitroValue.of(value);
    }

    /** The names listed in a property's block ({@code vlans { a b }}). */
    static NitroValue<List<NitroName>> names(Entry object, String property) {
        List<Entry> found = property(object, property);
        if (found.isEmpty()) return NitroValue.unknown(Unknown.MISSING);
        if (found.size() > 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        List<Entry> block = found.get(0).block();
        if (block == null) return NitroValue.unknown(Unknown.WRONG_TYPE);
        List<NitroName> names = new ArrayList<>();
        for (Entry line : block) {
            for (String word : line.words()) {
                if (!usable(word) || word.isEmpty()) return NitroValue.unknown(Unknown.BAD_VALUE);
                names.add(new NitroName(word));
            }
        }
        return NitroValue.of(List.copyOf(names));
    }

    private static boolean usable(String value) {
        return value.length() <= MAX_TEXT && value.chars().noneMatch(Character::isISOControl);
    }

    /** The lines of an object (or of a property's block) that start with this property name. */
    static List<Entry> property(Entry object, String property) {
        return object.block().stream()
                .filter(e -> !e.words().isEmpty() && e.words().get(0).equals(property)).toList();
    }
}
