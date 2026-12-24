package com.securityexpert.nexus.ui2.service.overview;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

/**
 * The DOM traversal {@link ConfigurationProjection#paloAlto} used until 2026-12-24, kept as the oracle for the stream
 * version. The rules and labels are the production ones: only the way the document is read is compared.
 */
final class DomPaloAltoProjection {

    private final List<ConfigurationProjection.Row> rows = new ArrayList<>();
    private final Map<String, Integer> counters = new HashMap<>();
    private final int[] counts = new int[4]; // interfaces, vsys, virtual routers, zones

    static List<ConfigurationProjection.Row> paloAlto(String xml) {
        Element root;
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setExpandEntityReferences(false);
            DocumentBuilder db = f.newDocumentBuilder();
            db.setErrorHandler(null);
            root = db.parse(new InputSource(new StringReader(xml))).getDocumentElement();
        } catch (Exception e) {
            return List.of();
        }
        DomPaloAltoProjection p = new DomPaloAltoProjection();
        p.walk(root, "", List.of());
        p.push("Network Configuration", "VSYS", String.valueOf(p.counts[1]), false);
        p.push("Network Configuration", "Virtual Routers", String.valueOf(p.counts[2]), false);
        p.push("Network Configuration", "Zones", String.valueOf(p.counts[3]), false);
        p.push("Network Configuration", "Interfaces", String.valueOf(p.counts[0]), false);
        return p.rows;
    }

    private void push(String section, String setting, String value, boolean memberSpecific) {
        String base = section + "|" + setting;
        int n = counters.merge(base, 1, Integer::sum);
        rows.add(new ConfigurationProjection.Row(section, setting, n == 1 ? base : base + "#" + n, value, memberSpecific));
    }

    private void walk(Element el, String path, List<String> names) {
        String name = el.hasAttribute("name") ? el.getAttribute("name") : null;
        String tag = el.getTagName();
        String here = path + "/" + tag;
        List<String> nextNames = names;
        if (name != null && !name.isEmpty()) {
            nextNames = new ArrayList<>(names);
            nextNames.add(name);
        }
        if ("entry".equals(tag)) {
            if (ConfigurationProjection.IFACE_PARENT.matcher(path).find()) {
                counts[0]++;
            }
            if (path.endsWith("/vsys")) {
                counts[1]++;
            }
            if (path.endsWith("/network/virtual-router")) {
                counts[2]++;
            }
            if (path.endsWith("/zone")) {
                counts[3]++;
            }
        }
        List<Element> children = new ArrayList<>();
        NodeList nodes = el.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getNodeType() == Node.ELEMENT_NODE) {
                children.add((Element) nodes.item(i));
            }
        }
        if (children.isEmpty()) {
            String value = el.getTextContent() == null ? "" : el.getTextContent().strip();
            if (here.contains("/network/") || here.contains("/vsys/") || here.contains("/shared/")) {
                return;
            }
            if ("[REDACTED]".equals(value)) {
                return;
            }
            String section = "Other";
            for (ConfigurationProjection.PanRule r : ConfigurationProjection.PAN_RULES) {
                if (r.test().matcher(here).find()) {
                    section = r.section();
                    break;
                }
            }
            boolean member = ConfigurationProjection.PAN_MEMBER_SPECIFIC.matcher(here).find();
            push(section, ConfigurationProjection.panLabel(here, nextNames), value.isEmpty() ? "(set, no value)" : value, member);
            return;
        }
        for (Element child : children) {
            walk(child, here, nextNames);
        }
    }
}
