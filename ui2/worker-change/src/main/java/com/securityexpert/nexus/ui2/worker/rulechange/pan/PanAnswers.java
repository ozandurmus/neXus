package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * The parsers of the successful answers. Each takes the {@code response} element and throws {@link PanXml.Unreadable} for
 * any shape it does not know, so an unknown answer is never read as "nothing there". The lock lists are not confirmed by a
 * recorded answer of a real Panorama (contract section 10 item 4). Of the change summary, one plain-text form with pending
 * changes is recorded (2026-12-28); a real Panorama has at least one more form that is not (2026-12-29). The element form
 * and the answer with nothing pending are not recorded either. An unreadable change summary or lock list therefore carries
 * its shape ({@link PanAnswerShape}), never its content.
 */
final class PanAnswers {

    private static final String DEVICE_GROUPS = "device groups";
    /** As {@link #headingKey} writes them. */
    static final Set<String> SUMMARY_HEADINGS = Set.of(DEVICE_GROUPS, "shared configuration",
            "device and network configuration", "other configuration", "templates", "template stacks",
            "log collector groups", "collector groups", "wildfire appliance clusters");

    private PanAnswers() {
    }

    static String key(Element response) {
        return required(result(response), "key");
    }

    static PanSystemInfo systemInfo(Element response) {
        Element system = element(result(response), "system");
        return new PanSystemInfo(required(system, "model"), required(system, "sw-version"),
                PanXml.child(system, "hostname").map(Element::getTextContent));
    }

    static Boolean pendingChanges(Element response) {
        return switch (result(response).getTextContent().strip()) {
            case "yes" -> true;
            case "no" -> false;
            default -> throw new PanXml.Unreadable();
        };
    }

    /**
     * A blank result (no elements and only white space, or no {@code result} at all in an otherwise empty answer) alone does
     * not mean that nothing is pending (seat's answer, 2026-12-28). It does when {@code check pending-changes} of the same
     * run, read just before, said "no" too: two answers of the manager then say the same. With "yes" it stays unreadable.
     *
     * @param pendingChanges the answer of {@code check pending-changes} read just before
     */
    static PanChangeSummary changeSummary(Element response, boolean pendingChanges) {
        try {
            if (!pendingChanges && blankResult(response)) {
                return new PanChangeSummary(List.of(), Optional.of(List.of()));
            }
            return namedChanges(result(response));
        } catch (PanXml.Unreadable unreadable) {
            throw new PanXml.Unreadable(PanAnswerShape.of(response));
        }
    }

    private static boolean blankResult(Element response) {
        Element holder = PanXml.child(response, "result").orElse(response);
        return PanXml.children(holder).isEmpty() && holder.getTextContent().isBlank();
    }

    private static PanChangeSummary namedChanges(Element result) {
        if (PanXml.children(result).isEmpty()) {
            return textSummary(result.getTextContent());
        }
        requireNoText(result);
        Element summary = element(result, "summary");
        List<String> groups = new ArrayList<>();
        List<String> administrators = null;
        for (Element child : PanXml.children(summary)) {
            if ("device-group".equals(child.getTagName())) {
                groups.addAll(members(child));
            } else if ("admins".equals(child.getTagName())) {
                administrators = members(child);
            } else {
                throw new PanXml.Unreadable();
            }
        }
        boolean nothingPending = PanXml.children(summary).isEmpty() && summary.getTextContent().isBlank();
        if (nothingPending) {
            administrators = List.of();
        }
        return new PanChangeSummary(groups, Optional.ofNullable(administrators));
    }

    /**
     * The summary as plain text: known headings for the places with pending changes, each with an optional list of one name
     * per line up to a blank line. Only the names under {@code Device groups} are device groups; names under another heading
     * are ignored. It names no administrator. A blank text is unreadable here (see {@link #changeSummary}).
     */
    private static PanChangeSummary textSummary(String text) {
        List<String> groups = new ArrayList<>();
        Set<String> headings = new HashSet<>();
        String list = null;
        boolean named = false;
        for (String raw : text.split("\\R")) {
            String line = raw.strip();
            if (line.isEmpty()) {
                list = null;
            } else if (SUMMARY_HEADINGS.contains(headingKey(line))) {
                // A heading inside a name list is a layout we do not know.
                if (list != null && (named || DEVICE_GROUPS.equals(list)) || !headings.add(headingKey(line))) {
                    throw new PanXml.Unreadable();
                }
                list = headingKey(line);
                named = false;
            } else if (list != null && !line.endsWith(":")) {
                // A line that ends with a colon is a heading we do not know: no name has a colon.
                named = true;
                if (DEVICE_GROUPS.equals(list)) {
                    groups.add(line);
                }
            } else {
                throw new PanXml.Unreadable();
            }
        }
        if (headings.isEmpty() || headings.contains(DEVICE_GROUPS) && groups.isEmpty()) {
            throw new PanXml.Unreadable();
        }
        return new PanChangeSummary(groups, Optional.empty());
    }

    /** A line as a heading is compared: without case, closing colon and surrounding white space. */
    static String headingKey(String line) {
        String key = line.strip();
        if (key.endsWith(":")) {
            key = key.substring(0, key.length() - 1).strip();
        }
        return key.toLowerCase(Locale.ROOT);
    }

    private static void requireNoText(Element parent) {
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if ((node.getNodeType() == Node.TEXT_NODE || node.getNodeType() == Node.CDATA_SECTION_NODE)
                    && !node.getNodeValue().isBlank()) {
                throw new PanXml.Unreadable();
            }
        }
    }

    static List<PanLock> locks(Element response, String list) {
        try {
            return lockList(response, list);
        } catch (PanXml.Unreadable unreadable) {
            throw new PanXml.Unreadable(PanAnswerShape.of(response));
        }
    }

    private static List<PanLock> lockList(Element response, String list) {
        Element locks = element(result(response), list);
        List<PanLock> found = new ArrayList<>();
        for (Element entry : PanXml.children(locks)) {
            if (!"entry".equals(entry.getTagName()) || entry.getAttribute("name").isEmpty()) {
                throw new PanXml.Unreadable();
            }
            found.add(new PanLock(entry.getAttribute("name"),
                    PanXml.child(entry, "vsys").or(() -> PanXml.child(entry, "loc")).map(Element::getTextContent)
                            .filter(text -> !text.isBlank()),
                    PanXml.child(entry, "comment").map(Element::getTextContent), PanAnswerShape.elements(entry)));
        }
        if (found.isEmpty() && !locks.getTextContent().isBlank()) {
            throw new PanXml.Unreadable();
        }
        return List.copyOf(found);
    }

    static Function<Element, PanJob> job(PanJobId id) {
        return response -> {
            Element job = element(result(response), "job");
            if (!id.value().equals(required(job, "id"))) {
                throw new PanXml.Unreadable();
            }
            return new PanJob(id, required(job, "status"), required(job, "result"), lines(job, "details"),
                    lines(job, "warnings"), lines(job, "errors"));
        };
    }

    static PanJobId commitJob(Element response) {
        String job = PanXml.child(result(response), "job").map(Element::getTextContent).orElseThrow(PanXml.Unreadable::new);
        try {
            return new PanJobId(job.strip());
        } catch (IllegalArgumentException notANumber) {
            throw new PanXml.Unreadable();
        }
    }

    static List<PanRule> rulebase(Element response) {
        Element rules = element(result(response), "rules");
        List<PanRule> found = new ArrayList<>();
        Set<String> names = new HashSet<>();
        for (Element entry : PanXml.children(rules)) {
            PanRule rule = PanRule.of(entry, found.size());
            if (!names.add(rule.name())) {
                throw new PanXml.Unreadable();
            }
            found.add(rule);
        }
        return List.copyOf(found);
    }

    /** The nested {@code dg} entries of the hierarchy as child to parent, empty for a group at the top. */
    static Map<String, String> deviceGroupHierarchy(Element response) {
        Element tree = element(result(response), "dg-hierarchy");
        Map<String, String> parents = new LinkedHashMap<>();
        hierarchy(tree, "", parents, 0);
        return Collections.unmodifiableMap(parents);
    }

    private static void hierarchy(Element holder, String parent, Map<String, String> parents, int depth) {
        for (Element child : PanXml.children(holder)) {
            String name = child.getAttribute("name");
            if (!"dg".equals(child.getTagName()) || name.isEmpty() || depth > 16 || parents.put(name, parent) != null) {
                throw new PanXml.Unreadable();
            }
            hierarchy(child, name, parents, depth + 1);
        }
    }

    /** The entries of one object container; {@code node} is the container's element name. */
    static List<PanObject> objects(Element response, String node) {
        Element result = result(response);
        Element container = element(result, node);
        List<PanObject> found = new ArrayList<>();
        Set<String> names = new HashSet<>();
        for (Element entry : PanXml.children(container)) {
            String name = entry.getAttribute("name");
            if (!"entry".equals(entry.getTagName()) || name.isEmpty() || !names.add(name)) {
                throw new PanXml.Unreadable();
            }
            found.add(new PanObject(name, PanXml.canonicalContent(entry)));
        }
        return List.copyOf(found);
    }

    /** The candidate's container: a container that is not there is answered like a rule that is not there. */
    static List<PanObject> candidateObjects(Element response, String node) {
        return noSuchCandidateNode(response) ? List.of() : objects(response, node);
    }

    /** The candidate's whole rulebase: a section that is not there is answered like a rule that is not there. */
    static List<PanRule> candidateRulebase(Element response) {
        return noSuchCandidateNode(response) ? List.of() : rulebase(response);
    }

    /**
     * Whether the text of an error answer is the running view's "that node is not there" and nothing else (real Panorama,
     * 2026-12-27). Only the read of a whole rulebase asks.
     */
    static boolean noSuchNode(String errorText) {
        String text = errorText.strip();
        if (text.endsWith(".")) {
            text = text.substring(0, text.length() - 1);
        }
        return "No such node".equalsIgnoreCase(text);
    }

    /** Success with code 7 and a blank result is the candidate's "that node is not there". */
    private static boolean noSuchCandidateNode(Element response) {
        if (!"7".equals(response.getAttribute("code"))) {
            return false;
        }
        Element result = result(response);
        return PanXml.children(result).isEmpty() && result.getTextContent().isBlank();
    }

    /** One rule by name. Success with code 7 and nothing in it is the candidate's "no such rule". */
    static Function<Element, Optional<PanRule>> rule(String name) {
        return response -> {
            Element result = result(response);
            List<Element> entries = PanXml.children(result);
            if (entries.isEmpty()) {
                if (noSuchCandidateNode(response)) {
                    return Optional.empty();
                }
                throw new PanXml.Unreadable();
            }
            if (entries.size() != 1) {
                throw new PanXml.Unreadable();
            }
            // The place in the rulebase is not in this answer.
            PanRule rule = PanRule.of(entries.get(0), -1);
            if (!rule.name().equals(name)) {
                throw new PanXml.Unreadable();
            }
            return Optional.of(rule);
        };
    }

    private static Element result(Element response) {
        return element(response, "result");
    }

    private static Element element(Element parent, String name) {
        return PanXml.child(parent, name).orElseThrow(PanXml.Unreadable::new);
    }

    private static String required(Element parent, String name) {
        String text = element(parent, name).getTextContent().strip();
        if (text.isEmpty()) {
            throw new PanXml.Unreadable();
        }
        return text;
    }

    private static List<String> members(Element parent) {
        List<String> members = new ArrayList<>();
        for (Element member : PanXml.children(parent)) {
            if (!"member".equals(member.getTagName())) {
                throw new PanXml.Unreadable();
            }
            members.add(member.getTextContent());
        }
        return members;
    }

    private static List<String> lines(Element job, String name) {
        return PanXml.child(job, name).map(holder -> PanXml.children(holder).stream()
                .map(Element::getTextContent).toList()).orElse(List.of());
    }
}
