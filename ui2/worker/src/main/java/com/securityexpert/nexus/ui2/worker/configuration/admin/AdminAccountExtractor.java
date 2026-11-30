package com.securityexpert.nexus.ui2.worker.configuration.admin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.configuration.FortiGateConfigurationAllowlist;
import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;

/**
 * Administrator accounts out of a configuration text the worker already holds (Administrator accounts report ADM-01, PO
 * 2026-11-30): a parse-scope extension of the existing configuration read, no new device command. Each method reads one
 * vendor's text and returns the safe fields only (AGENTS.md raw-evidence law): the account name, a role or profile token,
 * closed flags and a short closed-key detail. A password hash, a key, a secret value or a real name is never copied into a
 * field -- the extractors only learn that a hash or key line exists.
 *
 * <p>An empty result means the text was not recognised as that vendor's configuration (the previous stored set stays); an
 * empty list inside a snapshot means the configuration lists no account. A fact the text does not state is
 * {@link DeviceAdminAccount#UNKNOWN}, never guessed.</p>
 */
public final class AdminAccountExtractor {

    private static final Pattern TOKEN = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"|(\\S+)");
    private static final int MAX_ACCOUNTS = 2000;

    private AdminAccountExtractor() {
    }

    // ---- FortiGate ------------------------------------------------------------------------------------------

    /**
     * FortiOS {@code config system admin}: each {@code edit <name>} gives the access profile, the VDOM list, the trusted host
     * count (never the values), remote authentication, the two-factor setting and whether a password or public key line is
     * present. A missing {@code two-factor} line is UNKNOWN: the stored {@code show} omits default values, which is not proof
     * that the default applies.
     */
    public static Optional<AdminAccountSnapshot> fortiGate(String rawConfig) {
        if (rawConfig == null || !rawConfig.contains("config system")) return Optional.empty();
        String text = FortiGateConfigurationAllowlist.filter(rawConfig).text();
        List<DeviceAdminAccount> out = new ArrayList<>();
        boolean sectionSeen = false;
        List<String> stack = new ArrayList<>();
        Map<String, List<String>> set = null;
        int trusthosts = 0;
        for (String line : text.split("\n")) {
            String t = line.strip();
            if (t.isEmpty() || t.startsWith("#")) continue;
            if (t.startsWith("config ") || t.startsWith("edit ")) {
                stack.add(t);
                if (t.equals("config system admin") && adminScope(stack)) sectionSeen = true;
                if (t.startsWith("edit ") && inAdminList(stack)) {
                    set = new LinkedHashMap<>();
                    trusthosts = 0;
                }
            } else if (t.equals("next") || t.equals("end")) {
                if (stack.isEmpty()) continue;
                if (t.equals("next") && stack.get(stack.size() - 1).startsWith("edit ") && inAdminList(stack) && set != null) {
                    if (out.size() < MAX_ACCOUNTS) {
                        out.add(fortiAccount(unquote(stack.get(stack.size() - 1).substring(5).strip()), set, trusthosts));
                    }
                    set = null;
                }
                stack.remove(stack.size() - 1);
            } else if (t.startsWith("set ") && set != null && inAdminList(stack)) {
                List<String> tokens = tokens(t.substring(4));
                if (tokens.isEmpty()) continue;
                String key = tokens.get(0).toLowerCase(Locale.ROOT);
                if (key.matches("(ipv6-)?trusthost[0-9]+")) {
                    trusthosts++; // a count only, never the addresses
                } else if (FORTI_KEYS.contains(key)) {
                    // Only the keys the report reads are kept; the value of every other setting, secret or not, is dropped here.
                    set.put(key, key.equals("password") || key.startsWith("ssh-public-key") ? List.of("present")
                            : tokens.subList(1, tokens.size()));
                }
            }
        }
        if (!sectionSeen) return Optional.empty();
        return Optional.of(new AdminAccountSnapshot(AdminAccountSnapshot.FORTIOS_SYSTEM_ADMIN, out));
    }

    /** True when {@code stack} ends in {@code config system admin} at the top level or directly inside {@code config global}. */
    private static boolean adminScope(List<String> stack) {
        int n = stack.size();
        if (n == 0 || !stack.get(n - 1).equals("config system admin")) return false;
        return n == 1 || n == 2 && stack.get(0).equals("config global");
    }

    /** True when the top of {@code stack} is one {@code edit <name>} entry directly inside the admin list. */
    private static boolean inAdminList(List<String> stack) {
        int n = stack.size();
        if (n < 2 || !stack.get(n - 1).startsWith("edit ")) return false;
        return adminScope(stack.subList(0, n - 1));
    }

    private static final java.util.Set<String> FORTI_KEYS = java.util.Set.of("accprofile", "vdom", "password",
            "remote-auth", "remote-group", "wildcard", "two-factor", "ssh-public-key1", "ssh-public-key2",
            "ssh-public-key3");

    private static DeviceAdminAccount fortiAccount(String name, Map<String, List<String>> set, int trusthosts) {
        String profile = first(set.get("accprofile"));
        boolean remote = "enable".equalsIgnoreCase(first(set.get("remote-auth")));
        boolean password = set.containsKey("password");
        boolean key = set.containsKey("ssh-public-key1") || set.containsKey("ssh-public-key2")
                || set.containsKey("ssh-public-key3");
        String factor = first(set.get("two-factor"));
        String twoFactor = factor == null ? DeviceAdminAccount.UNKNOWN
                : factor.equalsIgnoreCase("disable") ? DeviceAdminAccount.NO : DeviceAdminAccount.YES;
        String auth = remote ? DeviceAdminAccount.AUTH_REMOTE : password ? DeviceAdminAccount.AUTH_LOCAL : DeviceAdminAccount.UNKNOWN;
        List<String> detail = new ArrayList<>();
        List<String> vdoms = set.get("vdom");
        if (vdoms != null && !vdoms.isEmpty()) detail.add("vdoms=" + String.join(",", vdoms));
        detail.add("trusthosts=" + trusthosts);
        if (remote && set.get("remote-group") != null) detail.add("remote_group=" + first(set.get("remote-group")));
        if ("enable".equalsIgnoreCase(first(set.get("wildcard")))) detail.add("wildcard=enable");
        if (factor != null && !factor.equalsIgnoreCase("disable")) detail.add("two_factor=" + factor);
        return new DeviceAdminAccount(name, profile, auth, twoFactor, key ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN,
                password ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN, String.join("; ", detail));
    }

    // ---- Cisco ASA ------------------------------------------------------------------------------------------

    /**
     * ASA {@code username} lines: {@code username <name> [password <secret> [flags]] [nopassword] [privilege <n>]} and the
     * {@code username <name> attributes} block ({@code service-type}, {@code ssh authentication publickey}). Every username
     * line is the local database, so the source is LOCAL. The secret following {@code password} (or {@code secret}) is skipped,
     * never read into a field.
     */
    public static Optional<AdminAccountSnapshot> ciscoAsa(String rawConfig) {
        if (rawConfig == null) return Optional.empty();
        String normalized = rawConfig.replace("\r\n", "\n").replace('\r', '\n');
        boolean asa = false;
        Map<String, AsaUser> users = new LinkedHashMap<>();
        AsaUser current = null;
        for (String raw : normalized.split("\n")) {
            String line = raw.stripTrailing();
            String t = line.strip();
            String lower = t.toLowerCase(Locale.ROOT);
            if (lower.startsWith("asa version") || lower.startsWith("hostname ")) asa = true;
            boolean child = !line.isEmpty() && Character.isWhitespace(line.charAt(0));
            if (!child) {
                current = null;
                if (lower.startsWith("username ")) {
                    List<String> tokens = tokens(t);
                    if (tokens.size() < 2) continue;
                    AsaUser user = users.computeIfAbsent(tokens.get(1), AsaUser::new);
                    current = user;
                    for (int i = 2; i < tokens.size(); i++) {
                        String token = tokens.get(i).toLowerCase(Locale.ROOT);
                        switch (token) {
                            case "password", "secret" -> {
                                user.password = true;
                                i++; // the value that follows is the secret: skipped, never read
                            }
                            case "nopassword" -> user.noPassword = true;
                            case "privilege" -> {
                                if (i + 1 < tokens.size() && tokens.get(i + 1).matches("[0-9]{1,2}")) {
                                    user.privilege = tokens.get(i + 1);
                                    i++;
                                }
                            }
                            default -> {
                                // encrypted, pbkdf2, nt-encrypted, mschap, attributes, ...: no field
                            }
                        }
                    }
                }
            } else if (current != null) {
                List<String> tokens = tokens(t);
                String head = tokens.isEmpty() ? "" : tokens.get(0).toLowerCase(Locale.ROOT);
                if (head.equals("service-type") && tokens.size() >= 2) {
                    current.serviceType = tokens.get(1).toLowerCase(Locale.ROOT);
                } else if (head.equals("ssh") && lower.contains("authentication") && lower.contains("publickey")) {
                    current.publicKey = true;
                }
            }
        }
        if (!asa) return Optional.empty();
        List<DeviceAdminAccount> out = new ArrayList<>();
        for (AsaUser u : users.values()) {
            if (out.size() >= MAX_ACCOUNTS) break;
            String role = u.privilege != null ? "privilege " + u.privilege
                    : u.serviceType != null ? "service-type " + u.serviceType : DeviceAdminAccount.UNKNOWN;
            String detail = u.serviceType != null && u.privilege != null ? "service_type=" + u.serviceType : "";
            out.add(new DeviceAdminAccount(u.name, role, DeviceAdminAccount.AUTH_LOCAL, DeviceAdminAccount.UNKNOWN,
                    u.publicKey ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN,
                    u.password ? DeviceAdminAccount.YES : u.noPassword ? DeviceAdminAccount.NO : DeviceAdminAccount.UNKNOWN,
                    detail));
        }
        return Optional.of(new AdminAccountSnapshot(AdminAccountSnapshot.ASA_USERNAME, out));
    }

    private static final class AsaUser {
        final String name;
        boolean password;
        boolean noPassword;
        boolean publicKey;
        String privilege;
        String serviceType;

        AsaUser(String name) {
            this.name = name;
        }
    }

    // ---- Check Point Gaia -----------------------------------------------------------------------------------

    /**
     * Gaia {@code show configuration}: {@code add user <name> uid <n> homedir <dir>}, {@code set user <name> shell <path>},
     * {@code set user <name> password-hash <hash>} and {@code add rba user <name> roles <list>}. Gaia OS users are local; the
     * hash line only sets the password flag and the {@code realname} line is never read (personal data). Second factor and
     * public key are not stated in this text and stay UNKNOWN.
     */
    public static Optional<AdminAccountSnapshot> gaiaUsers(String rawConfig) {
        if (rawConfig == null) return Optional.empty();
        Map<String, GaiaUser> users = new LinkedHashMap<>();
        boolean config = false;
        for (String raw : rawConfig.replace("\r\n", "\n").replace('\r', '\n').split("\n")) {
            String t = raw.strip();
            if (t.startsWith("set ") || t.startsWith("add ")) config = true;
            List<String> tokens = tokens(t);
            if (tokens.size() < 4) continue;
            String verb = tokens.get(0).toLowerCase(Locale.ROOT);
            if (!verb.equals("add") && !verb.equals("set")) continue;
            String object = tokens.get(1).toLowerCase(Locale.ROOT);
            if (object.equals("user")) {
                GaiaUser user = users.computeIfAbsent(tokens.get(2), GaiaUser::new);
                String key = tokens.get(3).toLowerCase(Locale.ROOT);
                if (key.equals("uid") && tokens.size() > 4 && tokens.get(4).matches("[0-9]{1,10}")) {
                    user.uid = tokens.get(4);
                } else if (key.equals("shell") && tokens.size() > 4 && tokens.get(4).matches("[A-Za-z0-9_./-]{1,64}")) {
                    user.shell = tokens.get(4);
                } else if (key.equals("password-hash")) {
                    user.passwordHash = true; // the value is never read
                }
                // realname, homedir, gid, ...: never read
            } else if (object.equals("rba") && tokens.size() >= 6 && tokens.get(2).equalsIgnoreCase("user")
                    && tokens.get(4).equalsIgnoreCase("roles")) {
                GaiaUser user = users.computeIfAbsent(tokens.get(3), GaiaUser::new);
                for (String role : tokens.get(5).split(",")) {
                    if (!role.isBlank() && role.matches("[A-Za-z0-9_.:-]{1,64}") && !user.roles.contains(role)) user.roles.add(role);
                }
            }
        }
        if (!config) return Optional.empty();
        List<DeviceAdminAccount> out = new ArrayList<>();
        for (GaiaUser u : users.values()) {
            if (out.size() >= MAX_ACCOUNTS) break;
            List<String> detail = new ArrayList<>();
            if (u.uid != null) detail.add("uid=" + u.uid);
            if (u.shell != null) detail.add("shell=" + u.shell);
            out.add(new DeviceAdminAccount(u.name, u.roles.isEmpty() ? DeviceAdminAccount.UNKNOWN : String.join(",", u.roles),
                    DeviceAdminAccount.AUTH_LOCAL, DeviceAdminAccount.UNKNOWN, DeviceAdminAccount.UNKNOWN,
                    u.passwordHash ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN, String.join("; ", detail)));
        }
        return Optional.of(new AdminAccountSnapshot(AdminAccountSnapshot.GAIA_USER, out));
    }

    private static final class GaiaUser {
        final String name;
        String uid;
        String shell;
        boolean passwordHash;
        final List<String> roles = new ArrayList<>();

        GaiaUser(String name) {
            this.name = name;
        }
    }

    // ---- shared ---------------------------------------------------------------------------------------------

    static List<String> tokens(String text) {
        List<String> out = new ArrayList<>();
        Matcher m = TOKEN.matcher(text);
        while (m.find()) out.add(m.group(1) != null ? m.group(1).replace("\\\"", "\"") : m.group(2));
        return out;
    }

    private static String unquote(String value) {
        List<String> t = tokens(value);
        return t.isEmpty() ? "" : t.get(0);
    }

    private static String first(List<String> values) {
        return values == null || values.isEmpty() ? null : values.get(0);
    }
}
