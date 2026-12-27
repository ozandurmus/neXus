package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * The checks of the settings page "Policy editing formats", beside {@link FormatRenderer} so that page and engine share
 * them. An error means the settings are not stored; a warning does not stop anything. Nothing is cut or changed.
 */
public final class FormatChecks {

    static final int MAX_FORMAT = 200;
    static final int MAX_ENTRIES = 50;
    static final int MAX_ENTRY_TEXT = 127;
    static final int SHORT_LABEL = 4;

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([A-Za-z]+)}");
    /** Check Point object names refuse these (sk40179, vendor facts of 2026-12-27). */
    private static final String CP_REFUSED = " \t+*()[]?!#<>=,:;'\"\\/@$%^|&~`{}";
    /** Palo Alto address and service names: letters, numbers, space, hyphen, underscore; the period is in the defaults. */
    private static final Pattern PAN_NAME = Pattern.compile("[\\p{L}\\p{M}\\p{N} _.-]*");

    /** One format: its field name, its text, the placeholders it may hold and those it cannot do without. */
    private record Field(String name, String format, Set<String> allowed, List<String> needed) {
    }

    public record Problem(String field, String code, String message) {
    }

    public record Result(List<Problem> errors, List<Problem> warnings) {
        public boolean ok() {
            return errors.isEmpty();
        }
    }

    /** One rendered example; exactly one of {@code text} and {@code problem} is null. */
    public record Example(String text, String problem) {
    }

    private FormatChecks() {
    }

    private static List<Field> fields(NameFormats names) {
        Set<String> port = Set.of("protocol", "port", "portEnd");
        return List.of(
                new Field("host", names.host(), Set.of("address"), List.of("address")),
                new Field("network", names.network(), Set.of("network", "mask"), List.of("network", "mask")),
                new Field("service", names.service(), port, List.of("port")),
                new Field("port_range", names.portRange(), port, List.of("port", "portEnd")),
                new Field("address_range", names.addressRange(), Set.of("address", "addressEnd"),
                        List.of("address", "addressEnd")),
                new Field("rule_name", names.ruleName(), Set.of("ruleUidStart", "n"), List.of("ruleUidStart", "n")));
    }

    public static Result check(EditFormats settings) {
        List<Problem> errors = new ArrayList<>();
        List<Problem> warnings = new ArrayList<>();
        for (Field field : fields(settings.names())) {
            checkFormat(field, errors, warnings);
        }
        label("label_text", settings.labelText(), EditFormats.Kind.WORD, errors, warnings);
        list("passed_over", settings.passedOver(), errors, warnings);
        list("not_existing_access", settings.notExistingAccess(), errors, warnings);
        if (settings.notExistingAccess().stream()
                .noneMatch(e -> e.kind() == EditFormats.Kind.WORD && e.text().equals(settings.labelText()))) {
            warnings.add(new Problem("not_existing_access", "LABEL_NOT_LISTED",
                    "The narrowing label is not in this list, so a rule that waits to be narrowed counts as existing access."));
        }
        return new Result(List.copyOf(errors), List.copyOf(warnings));
    }

    private static void checkFormat(Field field, List<Problem> errors, List<Problem> warnings) {
        String format = field.format();
        if (format.isEmpty() || format.length() > MAX_FORMAT) {
            errors.add(new Problem(field.name(), "BAD_FORMAT",
                    "A format has 1 to " + MAX_FORMAT + " characters."));
            return;
        }
        List<String> used = new ArrayList<>();
        Matcher matcher = PLACEHOLDER.matcher(format);
        while (matcher.find()) {
            used.add(matcher.group(1));
        }
        String literal = PLACEHOLDER.matcher(format).replaceAll("");
        for (String word : used) {
            if (!field.allowed().contains(word)) {
                errors.add(new Problem(field.name(), "UNKNOWN_PLACEHOLDER", "{" + word + "} is not a placeholder here."));
                return;
            }
        }
        if (literal.indexOf('{') >= 0 || literal.indexOf('}') >= 0 || literal.chars().anyMatch(Character::isISOControl)) {
            errors.add(new Problem(field.name(), "BAD_FORMAT",
                    "A brace without a placeholder, or a control character, is in the format."));
            return;
        }
        for (String word : field.needed()) {
            if (!used.contains(word)) {
                errors.add(new Problem(field.name(), "PLACEHOLDER_MISSING",
                        "Without {" + word + "} two different values would get the same name."));
                return;
            }
        }
        if ((field.name().equals("service") || field.name().equals("port_range")) && !used.contains("protocol")) {
            warnings.add(new Problem(field.name(), "PROTOCOL_NOT_IN_NAME",
                    "Without {protocol} a TCP and a UDP service with the same port get the same name."));
        }
        for (RuleChangeVendor vendor : RuleChangeVendor.values()) {
            Example longest = render(field, vendor, true);
            if (longest.problem() != null) {
                errors.add(new Problem(field.name(), longest.problem(), "The longest name this format gives does not fit "
                        + "the limit of " + vendorName(vendor) + "."));
                return;
            }
            String refused = refusedCharacters(vendor, field.name(), literal);
            if (!refused.isEmpty()) {
                errors.add(new Problem(field.name(), "CHARACTER_REFUSED",
                        vendorName(vendor) + " refuses in this name: " + refused));
                return;
            }
        }
    }

    /** The characters of the typed text that the vendor is known to refuse in this kind of name; empty when none. */
    private static String refusedCharacters(RuleChangeVendor vendor, String field, String literal) {
        if (field.equals("rule_name")) {
            return ""; // no documented set for rule names
        }
        StringBuilder refused = new StringBuilder();
        literal.codePoints().distinct().forEach(point -> {
            String character = new String(Character.toChars(point));
            boolean bad = vendor == RuleChangeVendor.CHECK_POINT
                    ? CP_REFUSED.contains(character)
                    : !PAN_NAME.matcher(character).matches();
            if (bad) {
                refused.append(refused.length() == 0 ? "" : " ").append(character.equals(" ") ? "space" : character);
            }
        });
        return refused.toString();
    }

    private static String vendorName(RuleChangeVendor vendor) {
        return vendor == RuleChangeVendor.PALO_ALTO ? "Palo Alto" : "Check Point";
    }

    private static void list(String field, List<EditFormats.LabelEntry> entries, List<Problem> errors,
            List<Problem> warnings) {
        if (entries.size() > MAX_ENTRIES) {
            errors.add(new Problem(field, "TOO_MANY_ENTRIES", "A list holds at most " + MAX_ENTRIES + " entries."));
            return;
        }
        entries.forEach(entry -> label(field, entry.text(), entry.kind(), errors, warnings));
    }

    private static void label(String field, String text, EditFormats.Kind kind, List<Problem> errors,
            List<Problem> warnings) {
        boolean good = switch (kind) {
            case WORD -> Checks.LABEL.matcher(text).matches();
            case RULE_NAME, TAG -> !text.isBlank() && text.length() <= MAX_ENTRY_TEXT
                    && text.chars().noneMatch(Character::isISOControl);
        };
        if (!good) {
            errors.add(new Problem(field, "BAD_LABEL", kind == EditFormats.Kind.WORD
                    ? "'" + text + "' is not one word of 1 to 40 letters, digits or _ / . : -"
                    : "An entry has 1 to " + MAX_ENTRY_TEXT + " characters and no control character."));
            return;
        }
        int length = kind == EditFormats.Kind.RULE_NAME ? text.replace("*", "").length() : text.length();
        if (length < SHORT_LABEL) {
            warnings.add(new Problem(field, "SHORT_LABEL",
                    "'" + text + "' is very short and may match rules that were not meant."));
        }
    }

    /** Per field and vendor, the example a format gives with fixed synthetic values. */
    public static Map<String, Map<String, Example>> examples(NameFormats names) {
        Map<String, Map<String, Example>> all = new LinkedHashMap<>();
        for (Field field : fields(names)) {
            Map<String, Example> perVendor = new LinkedHashMap<>();
            for (RuleChangeVendor vendor : RuleChangeVendor.values()) {
                perVendor.put(vendor.value(), render(field, vendor, false));
            }
            all.put(field.name(), perVendor);
        }
        return all;
    }

    /** {@code longest}: the values that give the longest name, so that no real value can fail to fit later. */
    private static Example render(Field field, RuleChangeVendor vendor, boolean longest) {
        String address = longest ? "255.255.255.254" : "192.0.2.10";
        try {
            var renderer = new FormatRenderer(new NameFormats(field.format(), field.format(), field.format(),
                    field.format(), field.format(), field.format()));
            var rendered = switch (field.name()) {
                case "host" -> renderer.objectName(vendor, new CellTerm.Address(address));
                case "network" -> renderer.objectName(vendor, longest
                        ? new CellTerm.Network(address, 32) : new CellTerm.Network("192.0.2.0", 24));
                case "service" -> renderer.objectName(vendor,
                        new CellTerm.Port(CellTerm.Protocol.TCP, longest ? 65535 : 443));
                case "port_range" -> renderer.objectName(vendor, longest
                        ? new CellTerm.Port(CellTerm.Protocol.TCP, 65534, 65535)
                        : new CellTerm.Port(CellTerm.Protocol.TCP, 8080, 8090));
                case "address_range" -> renderer.objectName(vendor, new CellTerm.Range(address,
                        longest ? "255.255.255.255" : "192.0.2.20"));
                default -> renderer.ruleName(vendor, "0a1b2c3d-0000", longest ? 999 : 1);
            };
            return new Example(rendered.text(), null);
        } catch (EditRefusedException refused) {
            return new Example(null, refused.reason().name());
        }
    }
}
