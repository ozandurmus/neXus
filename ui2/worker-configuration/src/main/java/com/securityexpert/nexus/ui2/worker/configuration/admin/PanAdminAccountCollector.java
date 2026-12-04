package com.securityexpert.nexus.ui2.worker.configuration.admin;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;

/**
 * Administrator accounts from a PAN-OS / Panorama configuration document, fed by the same StAX events as
 * {@code PaloAltoConfigStreamProcessor} (no second pass, no document in memory). Reads {@code mgt-config/users/entry}: the name,
 * the role element ({@code superuser}, {@code superreader}, {@code deviceadmin}, ... or the custom role-based profile name),
 * the authentication profile name, whether a {@code phash} or {@code public-key} element exists (their content is never
 * read), and an {@code access-domain}. The profile's method ({@code radius}, {@code tacplus}, {@code ldap}, {@code saml-idp},
 * {@code kerberos}, {@code local-database}) and its {@code multi-factor-auth/mfa-enable} are read from the same document when
 * it carries the profile; a profile it does not carry leaves the source and the second factor UNKNOWN.
 */
public final class PanAdminAccountCollector {

    private static final int MAX_ACCOUNTS = 2000;
    private static final int MAX_TEXT = 200;

    private static final class User {
        final String name;
        String role;
        boolean customRole;
        String authProfile;
        boolean phash;
        boolean publicKey;
        final List<String> accessDomains = new ArrayList<>();

        User(String name) {
            this.name = name;
        }
    }

    private enum Capture { NONE, AUTH_PROFILE, CUSTOM_PROFILE, ACCESS_DOMAIN }

    private final List<User> users = new ArrayList<>();
    private final Map<String, String> methodByProfile = new HashMap<>();
    private final Map<String, Boolean> mfaByProfile = new HashMap<>();
    private User current;
    private int userDepth = -1;
    private boolean mgtConfigSeen;
    private boolean usersSeen;
    private String profileName;
    private int profileDepth = -1;
    private Capture capture = Capture.NONE;
    private int captureDepth = -1;
    private boolean mfaPending;
    private final StringBuilder text = new StringBuilder();

    /** Call at every START_ELEMENT with {@code path} already including {@code name}; {@code nameAttribute} is {@code @name} or null. */
    public void start(List<String> path, String name, String nameAttribute) {
        int n = path.size();
        if (name.equals("mgt-config")) mgtConfigSeen = true;
        if (name.equals("users") && n >= 2 && path.get(n - 2).equals("mgt-config")) usersSeen = true;
        if (name.equals("entry") && n >= 3 && path.get(n - 2).equals("users") && path.get(n - 3).equals("mgt-config")
                && nameAttribute != null && users.size() < MAX_ACCOUNTS) {
            current = new User(nameAttribute);
            users.add(current);
            userDepth = n;
            return;
        }
        // Authentication profile definitions, wherever the document keeps them: authentication-profile/entry/method/<type>.
        if (name.equals("entry") && n >= 2 && path.get(n - 2).equals("authentication-profile") && current == null
                && nameAttribute != null) {
            profileName = nameAttribute;
            profileDepth = n;
            return;
        }
        if (profileName != null && n == profileDepth + 2 && path.get(n - 2).equals("method")) {
            methodByProfile.putIfAbsent(profileName, name);
            return;
        }
        if (profileName != null && n == profileDepth + 2 && path.get(n - 2).equals("multi-factor-auth")
                && name.equals("mfa-enable")) {
            beginCapture(Capture.NONE, n);
            mfaPending = true;
            return;
        }
        if (current == null || n <= userDepth) return;
        int rel = n - userDepth; // 1 = direct child of the user entry
        if (rel == 1) {
            switch (name) {
                case "phash" -> current.phash = true; // present flag only; the content is never read
                case "public-key" -> current.publicKey = true;
                case "authentication-profile" -> beginCapture(Capture.AUTH_PROFILE, n);
                case "access-domain" -> beginCapture(Capture.ACCESS_DOMAIN, n);
                default -> {
                }
            }
        } else if (rel == 3 && path.get(n - 3).equals("permissions") && path.get(n - 2).equals("role-based")) {
            if (current.role == null) {
                current.role = name;
                current.customRole = name.equals("custom");
            }
        } else if (rel == 4 && name.equals("profile") && current.customRole && path.get(n - 2).equals("custom")) {
            beginCapture(Capture.CUSTOM_PROFILE, n);
        } else if (name.equals("member") && path.get(n - 2).equals("access-domain")) {
            beginCapture(Capture.ACCESS_DOMAIN, n);
        } else if (name.equals("access-domain")) {
            beginCapture(Capture.ACCESS_DOMAIN, n);
        }
    }

    private void beginCapture(Capture kind, int depth) {
        capture = kind;
        captureDepth = depth;
        text.setLength(0);
    }

    public void characters(String chars) {
        if ((capture != Capture.NONE || mfaPending) && text.length() < MAX_TEXT) {
            text.append(chars, 0, Math.min(chars.length(), MAX_TEXT - text.length()));
        }
    }

    /** Call at every END_ELEMENT with {@code path} still including the closing element. */
    public void end(List<String> path) {
        int n = path.size();
        if (mfaPending && profileName != null && n == profileDepth + 2) {
            mfaByProfile.put(profileName, text.toString().strip().equalsIgnoreCase("yes"));
            mfaPending = false;
            text.setLength(0);
        }
        if (capture != Capture.NONE && n == captureDepth) {
            String value = text.toString().strip();
            if (!value.isEmpty() && current != null) {
                switch (capture) {
                    case AUTH_PROFILE -> current.authProfile = value;
                    case CUSTOM_PROFILE -> current.role = value;
                    case ACCESS_DOMAIN -> {
                        if (!current.accessDomains.contains(value)) current.accessDomains.add(value);
                    }
                    default -> {
                    }
                }
            }
            capture = Capture.NONE;
            captureDepth = -1;
            text.setLength(0);
        }
        if (profileName != null && n == profileDepth) {
            profileName = null;
            profileDepth = -1;
        }
        if (current != null && n == userDepth) {
            current = null;
            userDepth = -1;
        }
    }

    /** Empty when the document has no {@code mgt-config/users} element: nothing was read, the stored set stays. */
    public Optional<AdminAccountSnapshot> result() {
        if (!mgtConfigSeen || !usersSeen) return Optional.empty();
        List<DeviceAdminAccount> out = new ArrayList<>();
        for (User u : users) {
            String method = u.authProfile == null ? null : methodByProfile.get(u.authProfile);
            String auth;
            if (u.authProfile != null) {
                auth = method == null ? DeviceAdminAccount.UNKNOWN : switch (method) {
                    case "radius" -> DeviceAdminAccount.AUTH_RADIUS;
                    case "tacplus" -> DeviceAdminAccount.AUTH_TACACS_PLUS;
                    case "ldap" -> DeviceAdminAccount.AUTH_LDAP;
                    case "saml-idp" -> DeviceAdminAccount.AUTH_SAML;
                    case "local-database" -> DeviceAdminAccount.AUTH_LOCAL;
                    default -> DeviceAdminAccount.AUTH_REMOTE; // kerberos and any other server-based method
                };
            } else {
                auth = u.phash || u.publicKey ? DeviceAdminAccount.AUTH_LOCAL : DeviceAdminAccount.UNKNOWN;
            }
            String twoFactor = u.authProfile != null && mfaByProfile.containsKey(u.authProfile)
                    ? (mfaByProfile.get(u.authProfile) ? DeviceAdminAccount.YES : DeviceAdminAccount.NO)
                    : DeviceAdminAccount.UNKNOWN; // a server-side or IdP second factor is not written in this text
            Map<String, String> detail = new LinkedHashMap<>();
            if (u.authProfile != null) detail.put("auth_profile", u.authProfile);
            if (!u.accessDomains.isEmpty()) detail.put("access_domain", String.join(",", u.accessDomains));
            StringBuilder d = new StringBuilder();
            detail.forEach((k, v) -> d.append(d.length() == 0 ? "" : "; ").append(k).append('=').append(v));
            out.add(new DeviceAdminAccount(u.name, u.role == null ? DeviceAdminAccount.UNKNOWN : u.role, auth, twoFactor,
                    u.publicKey ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN,
                    u.phash ? DeviceAdminAccount.YES : DeviceAdminAccount.UNKNOWN, d.toString()));
        }
        return Optional.of(new AdminAccountSnapshot(AdminAccountSnapshot.PAN_MGT_CONFIG, out));
    }
}
