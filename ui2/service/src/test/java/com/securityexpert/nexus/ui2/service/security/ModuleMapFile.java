package com.securityexpert.nexus.ui2.service.security;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * ui2/MODULE_MAP.yaml as the route tests read it: the modules in file order and the route prefixes each owns
 * (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3). A route belongs to the module with the longest matching
 * prefix; {@code *} in a prefix matches one path segment.
 */
final class ModuleMapFile {

    /** One module entry. */
    record Module(String name, String routeClass, String routeGolden, String frontendApi, List<String> routePrefixes) {
    }

    /** The file, read relative to the service project directory (the Gradle test working directory). */
    static final Path FILE = Path.of("../MODULE_MAP.yaml");

    private final Map<String, Module> modules;

    private ModuleMapFile(Map<String, Module> modules) {
        this.modules = modules;
    }

    static ModuleMapFile load() {
        try (Reader reader = Files.newBufferedReader(FILE, StandardCharsets.UTF_8)) {
            Map<String, Object> root = new Yaml(new SafeConstructor(new LoaderOptions())).load(reader);
            @SuppressWarnings("unchecked")
            Map<String, Map<String, Object>> entries = (Map<String, Map<String, Object>>) root.get("modules");
            var modules = new LinkedHashMap<String, Module>();
            for (var entry : entries.entrySet()) {
                Map<String, Object> value = entry.getValue();
                @SuppressWarnings("unchecked")
                List<String> prefixes = new ArrayList<>((List<String>) value.get("route_prefixes"));
                modules.put(entry.getKey(), new Module(entry.getKey(), (String) value.get("route_class"),
                        (String) value.get("route_golden"), (String) value.get("frontend_api"), List.copyOf(prefixes)));
            }
            return new ModuleMapFile(modules);
        } catch (IOException e) {
            throw new IllegalStateException("cannot read " + FILE.toAbsolutePath(), e);
        }
    }

    Map<String, Module> modules() {
        return modules;
    }

    /** The module owning a path (no method, no query); the longest matching prefix wins. */
    String ownerOf(String path) {
        List<String> segments = segments(path);
        String best = null;
        int bestLength = -1;
        for (Module module : modules.values()) {
            for (String prefix : module.routePrefixes()) {
                List<String> wanted = segments(prefix);
                if (wanted.size() > segments.size() || wanted.size() <= bestLength) continue;
                boolean match = true;
                for (int i = 0; i < wanted.size() && match; i++) {
                    match = wanted.get(i).equals("*") || wanted.get(i).equals(segments.get(i));
                }
                if (match) {
                    best = module.name();
                    bestLength = wanted.size();
                }
            }
        }
        if (best == null) throw new IllegalStateException("no module owns " + path + "; platform-shared must declare \"/\"");
        return best;
    }

    /** The module owning a route label or key ({@code "METHOD /path"}). */
    String ownerOfRoute(String route) {
        return ownerOf(route.substring(route.indexOf(' ') + 1));
    }

    private static List<String> segments(String path) {
        List<String> out = new ArrayList<>();
        for (String segment : path.split("/")) {
            if (!segment.isEmpty()) out.add(segment);
        }
        return out;
    }
}
