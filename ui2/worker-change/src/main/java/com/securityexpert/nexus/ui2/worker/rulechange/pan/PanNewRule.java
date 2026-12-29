package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.w3c.dom.Element;

/**
 * A new rule of line A4: the narrowed rule's own content as the manager gave it, with the source, destination and service
 * lists replaced where the order replaces them, the description replaced by the request number, a new name and no UUID. It
 * is made from a rule that was read and from nothing else, so no hand-written XML reaches the request.
 */
public final class PanNewRule {

    private final String name;
    private final String content;

    private PanNewRule(String name, String content) {
        this.name = name;
        this.content = content;
    }

    /**
     * @param source      the object names of the new source list; empty: the narrowed rule's own list
     * @param destination the same for the destination
     * @param service     the same for the service
     */
    static PanNewRule of(PanRule narrowed, String name, Optional<List<String>> source,
            Optional<List<String>> destination, Optional<List<String>> service, String description) {
        Objects.requireNonNull(narrowed, "narrowed");
        if (name == null || !PanObject.NAME.matcher(name).matches() || description == null
                || !PanXml.sendable(description)) {
            throw new IllegalArgumentException("not a name or description of a rule");
        }
        Element entry = PanXml.parse(narrowed.xml());
        StringBuilder content = new StringBuilder();
        boolean described = false;
        for (Element child : PanXml.children(entry)) {
            Optional<List<String>> replaced = switch (child.getTagName()) {
                case "source" -> source;
                case "destination" -> destination;
                case "service" -> service;
                default -> Optional.empty();
            };
            if (replaced.isPresent()) {
                content.append(list(child.getTagName(), replaced.get()));
            } else if ("description".equals(child.getTagName())) {
                content.append(text(description));
                described = true;
            } else {
                content.append(PanXml.canonical(child));
            }
        }
        if (!described) {
            content.append(text(description));
        }
        return new PanNewRule(name, content.toString());
    }

    private static String list(String field, List<String> members) {
        if (members.isEmpty() || !members.stream().allMatch(member -> member != null && !member.isEmpty()
                && PanXml.sendable(member))) {
            throw new IllegalArgumentException("not the members of a list");
        }
        StringBuilder out = new StringBuilder("<").append(field).append('>');
        members.forEach(member -> out.append("<member>").append(PanXml.escape(member)).append("</member>"));
        return out.append("</").append(field).append('>').toString();
    }

    private static String text(String description) {
        return "<description>" + PanXml.escape(description) + "</description>";
    }

    String name() {
        return name;
    }

    /** The element of the create. */
    String content() {
        return content;
    }

    @Override
    public String toString() {
        return "PanNewRule";
    }
}
