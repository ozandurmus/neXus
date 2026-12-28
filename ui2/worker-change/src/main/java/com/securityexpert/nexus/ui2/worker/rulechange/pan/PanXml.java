package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/** XML and XPath text for the requests, and the answers read with document types and external entities refused. */
final class PanXml {

    /**
     * An answer or stored copy that is not what it has to be. Carries nothing of the input, except the shape of an answer
     * as {@link PanAnswerShape} words it, which is empty for every other case.
     */
    static final class Unreadable extends RuntimeException {
        private final String shape;

        Unreadable() {
            this("");
        }

        Unreadable(String shape) {
            super("unreadable XML", null, false, false);
            this.shape = shape;
        }

        String shape() {
            return shape;
        }
    }

    /** Panorama's change marks on a candidate node; they are not part of the rule. */
    private static final Set<String> CHANGE_MARKS = Set.of("admin", "dirtyId", "time");

    private PanXml() {
    }

    /** True when every character may stand in an XML 1.0 document; only those can be sent without being altered. */
    static boolean sendable(String text) {
        return text.codePoints().allMatch(c -> c == '\t' || c == '\n' || c == '\r'
                || c >= 0x20 && c <= 0xD7FF || c >= 0xE000 && c <= 0xFFFD || c >= 0x10000 && c <= 0x10FFFF);
    }

    /** Text for XML element content or an attribute value. */
    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
                .replace("'", "&apos;").replace("\r", "&#13;");
    }

    /**
     * {@code value} as an XPath string literal: in single quotes, or in double quotes when it holds a single quote. A value
     * holding both has no literal form in XPath 1.0, and what Panorama makes of an expression is not known, so it gives
     * empty and nothing is sent.
     */
    static Optional<String> xpathLiteral(String value) {
        if (value.indexOf('\'') < 0) {
            return Optional.of("'" + value + "'");
        }
        return value.indexOf('"') < 0 ? Optional.of("\"" + value + "\"") : Optional.empty();
    }

    static Element parse(String xml) {
        return parse(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    static Element parse(byte[] xml) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            DocumentBuilder builder = factory.newDocumentBuilder();
            // The default handler prints parse errors, with text of the input, to the error stream.
            builder.setErrorHandler(new DefaultHandler());
            return builder.parse(new ByteArrayInputStream(xml)).getDocumentElement();
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("the XML parser cannot be secured", e);
        } catch (SAXException | IOException | RuntimeException e) {
            throw new Unreadable();
        }
    }

    static List<Element> children(Element parent) {
        List<Element> children = new ArrayList<>();
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element) {
                children.add(element);
            }
        }
        return children;
    }

    static Optional<Element> child(Element parent, String name) {
        return children(parent).stream().filter(element -> element.getTagName().equals(name)).findFirst();
    }

    /** The element written one way only: attributes sorted, no change marks, no indentation between elements. */
    static String canonical(Element element) {
        StringBuilder out = new StringBuilder();
        write(element, out);
        return out.toString();
    }

    /** What is inside the element, written as {@link #canonical} writes it. */
    static String canonicalContent(Element element) {
        StringBuilder out = new StringBuilder();
        writeContent(element, out);
        return out.toString();
    }

    private static void write(Element element, StringBuilder out) {
        out.append('<').append(element.getTagName());
        NamedNodeMap attributes = element.getAttributes();
        TreeMap<String, String> sorted = new TreeMap<>();
        for (int i = 0; i < attributes.getLength(); i++) {
            Node attribute = attributes.item(i);
            if (!CHANGE_MARKS.contains(attribute.getNodeName())) {
                sorted.put(attribute.getNodeName(), attribute.getNodeValue());
            }
        }
        sorted.forEach((name, value) -> out.append(' ').append(name).append("=\"")
                .append(escape(value).replace("\n", "&#10;").replace("\t", "&#9;")).append('"'));
        StringBuilder content = new StringBuilder();
        writeContent(element, content);
        if (content.isEmpty()) {
            out.append("/>");
        } else {
            out.append('>').append(content).append("</").append(element.getTagName()).append('>');
        }
    }

    private static void writeContent(Element element, StringBuilder out) {
        boolean parent = !children(element).isEmpty();
        for (Node node = element.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child) {
                write(child, out);
            } else if ((node.getNodeType() == Node.TEXT_NODE || node.getNodeType() == Node.CDATA_SECTION_NODE)
                    && !(parent && node.getNodeValue().isBlank())) {
                out.append(escape(node.getNodeValue()));
            }
        }
    }
}
