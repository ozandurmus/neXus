package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * What an unreadable answer looked like, in fixed words and counts only. Besides these, it can hold element names of the
 * pattern of the manager's own tags and lines that read like a vendor heading. Every other line is only counted: it can be
 * the name of a device group, template or administrator.
 */
final class PanAnswerShape {

    private static final int MAX_SHOWN = 10;
    private static final int MAX_HEADING = 40;
    private static final Pattern TAG = Pattern.compile("[a-z][a-z0-9-]{0,40}");
    private static final Pattern HEADING = Pattern.compile("[A-Za-z ]*:?[A-Za-z ]*");

    private PanAnswerShape() {
    }

    /** @param response the {@code response} element of a successful answer */
    static String of(Element response) {
        Element result = PanXml.child(response, "result").orElse(null);
        return result == null ? "no result element, " + content(response) : content(result);
    }

    private static String content(Element holder) {
        StringBuilder direct = new StringBuilder();
        for (Node node = holder.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node.getNodeType() == Node.TEXT_NODE || node.getNodeType() == Node.CDATA_SECTION_NODE) {
                direct.append(node.getNodeValue());
            }
        }
        boolean text = !direct.toString().isBlank();
        if (PanXml.children(holder).isEmpty()) {
            return text ? text(direct.toString()) : "blank";
        }
        return text ? "mixed: " + elements(holder) + "; " + text(direct.toString()) : elements(holder);
    }

    /** The element names below {@code holder}, names only. */
    static String elements(Element holder) {
        Set<String> tags = new LinkedHashSet<>();
        Set<String> others = new LinkedHashSet<>();
        org.w3c.dom.NodeList below = holder.getElementsByTagName("*");
        for (int i = 0; i < below.getLength(); i++) {
            String tag = ((Element) below.item(i)).getTagName();
            (TAG.matcher(tag).matches() ? tags : others).add(tag);
        }
        return "elements: " + (tags.isEmpty() ? "none" : shown(List.copyOf(tags)))
                + (others.isEmpty() ? "" : ", " + others.size() + " other element names");
    }

    private static String text(String text) {
        int lines = 0;
        int known = 0;
        Set<String> headings = new LinkedHashSet<>();
        for (String raw : text.split("\\R")) {
            String line = raw.strip();
            if (line.isEmpty()) {
                continue;
            }
            lines++;
            if (PanAnswers.SUMMARY_HEADINGS.contains(PanAnswers.headingKey(line))) {
                known++;
            } else if (looksLikeHeading(line)) {
                headings.add("\"" + line + "\"");
            }
        }
        return "text with " + lines + " lines, " + known + " known headings, " + (lines - known) + " unknown lines"
                + (headings.isEmpty() ? "" : "; headings seen: " + shown(new ArrayList<>(headings)));
    }

    private static boolean looksLikeHeading(String line) {
        if (line.length() > MAX_HEADING || !HEADING.matcher(line).matches()) {
            return false;
        }
        return line.endsWith(":") || PanAnswers.SUMMARY_HEADINGS.contains(PanAnswers.headingKey(line.replace(":", "")));
    }

    private static String shown(List<String> items) {
        if (items.size() <= MAX_SHOWN) {
            return String.join(", ", items);
        }
        return String.join(", ", items.subList(0, MAX_SHOWN)) + ", +" + (items.size() - MAX_SHOWN) + " more";
    }
}
