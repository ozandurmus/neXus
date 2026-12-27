package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * One rule as the manager gave it. It is made only by parsing: from an answer of the manager, or from the stored copy of
 * such an answer ({@link #fromStoredCopy}), so no caller can hand hand-written XML to a create.
 *
 * <p>{@code xml} is the whole entry, without the change marks ({@code admin}, {@code dirtyId}, {@code time}) Panorama puts
 * on a changed candidate, so an unchanged rule compares equal byte for byte. {@code contentDigest} is the SHA-256 of what
 * is inside the entry, without name and UUID.</p>
 */
public final class PanRule {

    private final String name;
    private final String uuid;
    private final String contentDigest;
    private final String xml;
    private final String content;
    private final int order;

    private PanRule(String name, String uuid, String content, String xml, int order) {
        this.name = name;
        this.uuid = uuid;
        this.content = content;
        this.contentDigest = sha256(content);
        this.xml = xml;
        this.order = order;
    }

    static PanRule of(Element entry, int order) {
        if (!"entry".equals(entry.getTagName())) {
            throw new PanXml.Unreadable();
        }
        String name = entry.getAttribute("name");
        String uuid = entry.getAttribute("uuid");
        if (name.isEmpty() || uuid.isEmpty()) {
            throw new PanXml.Unreadable();
        }
        return new PanRule(name, uuid, PanXml.canonicalContent(entry), PanXml.canonical(entry), order);
    }

    /** The rule of a stored copy: exactly what {@link #xml()} gave, at its stored place. */
    public static PanRule fromStoredCopy(String xml, int order) {
        Objects.requireNonNull(xml, "xml");
        try {
            return of(PanXml.parse(xml), order);
        } catch (PanXml.Unreadable unreadable) {
            throw new IllegalArgumentException("the stored copy is not a rule");
        }
    }

    public String name() {
        return name;
    }

    public String uuid() {
        return uuid;
    }

    public String contentDigest() {
        return contentDigest;
    }

    /**
     * The digest an approval binds ({@link RuleComparison}), from the manager's answer; empty when the rule's state cannot
     * be told. {@link #contentDigest()} is for what a run compares with its own earlier read.
     */
    public Optional<String> comparisonDigest() {
        Element entry = PanXml.parse(xml);
        String disabled = text(entry, "disabled");
        if (!disabled.isEmpty() && !"yes".equals(disabled) && !"no".equals(disabled)) {
            return Optional.empty();
        }
        String action = text(entry, "action");
        if (action.isEmpty()) {
            return Optional.empty();
        }
        Map<String, List<String>> placement = PanoramaPolicyMapper.placementExtras(entry);
        Optional<List<String>> target = StoredRuleContent.panAppliesTo(placement);
        if (target.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(RuleComparison.digest(new RuleComparison.Content(uuid, name, !"yes".equals(disabled),
                action, cell(entry, "source"), cell(entry, "destination"),
                cell(entry, "service"), cell(entry, "application"), members(entry, "from"), members(entry, "to"),
                text(entry, "description"), StoredRuleContent.panLog(PanoramaPolicyMapper.logText(entry), placement),
                target.get(), placement.getOrDefault("schedule", List.of()))));
    }

    private static RuleComparison.Cell cell(Element entry, String field) {
        return new RuleComparison.Cell("yes".equals(text(entry, "negate-" + field)), members(entry, field));
    }

    private static List<String> members(Element entry, String field) {
        return PanXml.child(entry, field).map(list -> {
            List<Element> children = PanXml.children(list);
            if (children.isEmpty()) {
                String scalar = list.getTextContent().trim();
                return scalar.isEmpty() ? List.<String>of() : List.of(scalar);
            }
            return children.stream().filter(c -> "member".equals(c.getTagName())).map(Element::getTextContent).toList();
        }).orElse(List.of());
    }

    private static String text(Element entry, String field) {
        return PanXml.child(entry, field).map(e -> e.getTextContent().trim()).orElse("");
    }

    public String xml() {
        return xml;
    }

    /** The place in its rulebase, from 0. */
    public int order() {
        return order;
    }

    /** What is inside the entry: the element of a create. */
    String content() {
        return content;
    }

    @Override
    public String toString() {
        return "PanRule[order=" + order + "]";
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
