package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Kind;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;

/**
 * The strict, bounded reader of one APIC class read and its page loop (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md 3.2,
 * 5.2; ACI gate proposal section 1). Give it each page with {@link #page} while it returns {@code true}, then {@link #finish}.
 * Only the properties of the row's parse scope are kept; the answer text is neither kept nor quoted by any exception.
 */
public final class AciAnswer {

    static final int MAX_DEPTH = 32;
    static final int MAX_TEXT = 4096;
    static final int MAX_OBJECTS = 100_000;
    static final int MAX_NODES = 500_000;
    static final int MAX_ATTRIBUTES = 256;

    private static final JsonFactory JSON = JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_DEPTH).maxStringLength(1 << 20).build())
            .build();

    private static final List<String> SECRET_TERMS = List.of("p" + "wd", "pass" + "word", "pass" + "wd", "sec" + "ret", "key");
    /** The one documented property that carries a guard word and no secret, exempt by exact name. */
    private static final String OWNER_TAG_PROPERTY = "ownerKey";

    /** One managed object: its class, the in-scope attributes ({@code null} value = not a string) and its children. */
    record Node(String cls, Map<String, AciValue<String>> attributes, List<Node> children) {
        AciValue<String> text(String name) {
            AciValue<String> value = attributes.get(name);
            return value != null ? value : AciValue.unknown(AciValue.Unknown.MISSING);
        }

        List<Node> children(String childClass) {
            return children.stream().filter(c -> c.cls().equals(childClass)).toList();
        }

        @Override public String toString() { return "Node[" + cls + "]"; }
    }

    /** Thrown inside one parse only; carries a state, never answer text, and no stack trace. */
    private static final class Refused extends RuntimeException {
        private final transient AciRead.State state;

        Refused(AciRead.State state) {
            super(state.name(), null, false, false);
            this.state = state;
        }
    }

    private final Row row;
    private final Set<String> scope;
    private final List<Node> objects = new ArrayList<>();
    private final Set<String> seenClasses = new HashSet<>();
    private final Set<String> dns = new HashSet<>();
    private Long totalCount;
    private int pages;
    private int nodes;
    private AciRead.State failed;
    private boolean complete;

    AciAnswer(Row row, Set<String> scope) {
        if (row.kind() != Kind.READ) throw new IllegalArgumentException(row.name());
        this.row = row;
        this.scope = scope;
    }

    Row row() { return row; }

    /** Reads the next page ({@code page=<N>}, in order). {@code true}: ask for the following page. */
    public boolean page(byte[] body) {
        if (failed != null) return false;
        if (complete) return refuse(AciRead.State.INCONSISTENT);
        if (pages >= ApicCommandMeasurement.MAX_PAGES) return refuse(AciRead.State.TRUNCATED);
        if (body == null || body.length == 0) return refuse(AciRead.State.NOT_JSON);
        if (body.length > ApicCommandMeasurement.RESPONSE_CAP_BYTES) return refuse(AciRead.State.OVER_LIMIT);
        boolean first = pages == 0;
        pages++;
        int before = objects.size();
        try (JsonParser p = JSON.createParser(body)) {
            Long total = document(p);
            if (first) totalCount = total;
            else if (!totalCount.equals(total)) return refuse(AciRead.State.INCONSISTENT);
        } catch (Refused refused) {
            return refuse(refused.state);
        } catch (StreamConstraintsException over) {
            return refuse(AciRead.State.OVER_LIMIT);
        } catch (IOException | RuntimeException notJson) {
            // The cause is dropped on purpose: a parser message may quote the answer.
            return refuse(AciRead.State.NOT_JSON);
        }
        if (objects.size() > totalCount) return refuse(AciRead.State.INCONSISTENT);
        if (objects.size() == totalCount) {
            complete = true;
            return false;
        }
        if (objects.size() - before < ApicCommandMeasurement.PAGE_SIZE) return false;
        if (pages >= ApicCommandMeasurement.MAX_PAGES) return refuse(AciRead.State.TRUNCATED);
        return true;
    }

    private boolean refuse(AciRead.State state) {
        failed = state;
        objects.clear();
        return false;
    }

    /** The row's state and, only when usable, its objects. */
    <T> AciRead<T> finish(java.util.function.BiFunction<Node, Set<String>, T> map) {
        AciRead.State state = failed != null ? failed
                : !complete ? AciRead.State.INCOMPLETE
                : objects.isEmpty() ? AciRead.State.EMPTY : AciRead.State.COMPLETE;
        if (state != AciRead.State.COMPLETE && state != AciRead.State.EMPTY) return new AciRead<>(state, List.of(), Set.of());
        Set<String> notSeen = new HashSet<>(row.subtreeClasses());
        notSeen.removeAll(seenClasses);
        return new AciRead<>(state, objects.stream().map(n -> map.apply(n, seenClasses)).toList(), notSeen);
    }

    /** One page: {@code {"totalCount": "n", "imdata": [ {"<class>": {...}} ]}}. Returns the total. */
    private Long document(JsonParser p) throws IOException {
        if (p.nextToken() != JsonToken.START_OBJECT) throw new Refused(AciRead.State.NOT_JSON);
        Long total = null;
        boolean data = false;
        boolean error = false;
        while (next(p) == JsonToken.FIELD_NAME) {
            String name = p.currentName();
            guard(name);
            JsonToken value = next(p);
            if (name.equals("totalCount")) {
                total = count(p, value);
                skip(p);
            } else if (name.equals("imdata") && value == JsonToken.START_ARRAY) {
                data = true;
                while (next(p) != JsonToken.END_ARRAY) {
                    Node node = managedObject(p, true);
                    if (node == null) error = true;
                    else add(node);
                }
            } else {
                skip(p);
            }
        }
        if (p.nextToken() != null) throw new Refused(AciRead.State.NOT_JSON);
        if (error) throw new Refused(AciRead.State.ERROR_ANSWER);
        if (!data || total == null) throw new Refused(AciRead.State.MALFORMED);
        return total;
    }

    private void add(Node node) {
        if (objects.size() >= MAX_OBJECTS) throw new Refused(AciRead.State.OVER_LIMIT);
        AciValue<String> dn = node.text("dn");
        if (dn.known() && !dns.add(dn.value())) throw new Refused(AciRead.State.INCONSISTENT);
        objects.add(node);
    }

    /** {@code {"<class>": {"attributes": {...}, "children": [...]}}}; {@code null} for a top-level {@code error} object. */
    private Node managedObject(JsonParser p, boolean top) throws IOException {
        if (p.currentToken() != JsonToken.START_OBJECT || next(p) != JsonToken.FIELD_NAME) {
            throw new Refused(AciRead.State.MALFORMED);
        }
        String cls = p.currentName();
        guard(cls);
        if (top && cls.equals("error")) {
            next(p);
            skip(p);
            if (next(p) != JsonToken.END_OBJECT) throw new Refused(AciRead.State.MALFORMED);
            return null;
        }
        boolean allowed = top ? cls.equals(row.mainClass()) : row.subtreeClasses().contains(cls);
        if (!allowed) throw new Refused(AciRead.State.UNEXPECTED_CONTENT);
        if (++nodes > MAX_NODES) throw new Refused(AciRead.State.OVER_LIMIT);
        if (!top) seenClasses.add(cls);
        if (next(p) != JsonToken.START_OBJECT) throw new Refused(AciRead.State.MALFORMED);
        Map<String, AciValue<String>> attributes = new LinkedHashMap<>();
        List<Node> children = new ArrayList<>();
        while (next(p) == JsonToken.FIELD_NAME) {
            String key = p.currentName();
            guard(key);
            JsonToken value = next(p);
            if (key.equals("attributes") && value == JsonToken.START_OBJECT) {
                attributes(p, cls, attributes);
            } else if (key.equals("children") && value == JsonToken.START_ARRAY) {
                while (next(p) != JsonToken.END_ARRAY) children.add(managedObject(p, false));
            } else {
                skip(p);
            }
        }
        if (next(p) != JsonToken.END_OBJECT) throw new Refused(AciRead.State.MALFORMED);
        return new Node(cls, attributes, children);
    }

    private void attributes(JsonParser p, String cls, Map<String, AciValue<String>> into) throws IOException {
        int count = 0;
        while (next(p) == JsonToken.FIELD_NAME) {
            String name = p.currentName();
            guard(name);
            if (++count > MAX_ATTRIBUTES) throw new Refused(AciRead.State.OVER_LIMIT);
            JsonToken value = next(p);
            if (!scope.contains(cls + "." + name)) {
                skip(p);
            } else if (value != JsonToken.VALUE_STRING) {
                into.put(name, AciValue.unknown(AciValue.Unknown.NOT_TEXT));
                skip(p);
            } else if (p.getTextLength() == 0) {
                into.put(name, AciValue.unknown(AciValue.Unknown.MISSING));
            } else if (p.getTextLength() > MAX_TEXT) {
                into.put(name, AciValue.unknown(AciValue.Unknown.TOO_LONG));
            } else {
                into.put(name, AciValue.of(p.getText()));
            }
        }
    }

    /** Skips the current value; the key names inside it are still checked for secret shape. */
    private static void skip(JsonParser p) throws IOException {
        JsonToken current = p.currentToken();
        if (current != JsonToken.START_OBJECT && current != JsonToken.START_ARRAY) return;
        int depth = 1;
        while (depth > 0) {
            JsonToken token = next(p);
            if (token.isStructStart()) depth++;
            else if (token.isStructEnd()) depth--;
            else if (token == JsonToken.FIELD_NAME) guard(p.currentName());
        }
    }

    private static void guard(String name) {
        if (OWNER_TAG_PROPERTY.equals(name)) return;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String term : SECRET_TERMS) if (lower.contains(term)) throw new Refused(AciRead.State.SECRET_SHAPED);
    }

    private static JsonToken next(JsonParser p) throws IOException {
        JsonToken token = p.nextToken();
        if (token == null) throw new Refused(AciRead.State.NOT_JSON);
        return token;
    }

    private static Long count(JsonParser p, JsonToken value) throws IOException {
        if (value != JsonToken.VALUE_STRING && value != JsonToken.VALUE_NUMBER_INT) return null;
        String text = p.getText();
        return text.matches("[0-9]{1,9}") ? Long.valueOf(text) : null;
    }
}
