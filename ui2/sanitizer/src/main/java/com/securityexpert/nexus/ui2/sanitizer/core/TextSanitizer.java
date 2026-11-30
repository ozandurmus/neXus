package com.securityexpert.nexus.ui2.sanitizer.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * The text rules (DATA_SANITIZER_CONTRACT.md §1/§2): every IPv4/IPv6 address and CIDR, MAC, FQDN/hostname, e-mail
 * and URL host in a piece of text is replaced in place; everything else is copied unchanged. One instance serves one
 * job (it is not thread-safe); every replacement is offered to the {@link TokenSink} and counted.
 *
 * <p>Detection collects candidates from every detector, then keeps a non-overlapping set: earliest start first, the
 * longer candidate on a tie, then the higher-priority kind. A candidate whose mapping declines (a kept range, a
 * version string, a file name) is not replaced.</p>
 *
 * <p><b>Serial rule (2026-10-19).</b> When the mappers carry {@link IdentityTokens} (every installation keyed through
 * {@link SanitizerKey}), the {@link SerialRule} runs first on every piece of text: a serial pair becomes the
 * inventory's one-way {@code SN-} token. Serial tokens are not offered to the {@link TokenSink} (the vault has no
 * serial kind), so a revert leaves them as they are, like the inventory screens.</p>
 */
public final class TextSanitizer {

    /** Count categories reported in a job summary. */
    public static final String IPV4 = "ipv4";
    public static final String IPV6 = "ipv6";
    public static final String CIDR = "cidr";
    public static final String MAC = "mac";
    public static final String HOSTNAME = "hostname";
    public static final String FQDN = "fqdn";
    public static final String EMAIL = "email";
    public static final String URL_HOST = "url_host";
    public static final String DEVICE_NAME = "device_name";
    public static final String SERIAL = SerialRule.SERIAL;

    private enum Type {
        KEYED(92), URL(90), NAME(88), EMAIL(80), DOMAIN_USER(78), HOME_USER(76), DN(77), USER_AT_HOST(75), MAC(70), IPV6(65), IPV4(60), KNOWN(55), FQDN(50),
        LEARNED(45), LEARNED_PHRASE(44), CONTEXT_HOST(40), SYSLOG_HOST(40), BARE_HOST(10);

        final int priority;

        Type(int priority) {
            this.priority = priority;
        }
    }

    private record Candidate(int start, int end, Type type, String[] parts) {
        int length() {
            return end - start;
        }
    }

    private static final Comparator<Candidate> ORDER = Comparator.comparingInt(Candidate::start)
            .thenComparing(Comparator.comparingInt(Candidate::length).reversed())
            .thenComparing(Comparator.comparingInt((Candidate c) -> c.type().priority).reversed());

    private final Mappers mappers;
    private final TokenSink sink;
    private final Counts counts;
    private final boolean freeTextHostContext;
    private final PublicSuffixes suffixes = PublicSuffixes.get();
    /** Host names this job has seen in a host context; their bare mentions elsewhere in the file follow. */
    private final java.util.Set<String> learned = new java.util.HashSet<>();
    static final int MAX_LEARNED = 200_000;
    /** Multi-word / dotted organisation names (a layer, a policy) seen in a name context; found again as phrases. */
    private final java.util.Set<String> learnedPhrases = new java.util.LinkedHashSet<>();
    static final int MAX_PHRASES = 512;

    public TextSanitizer(Mappers mappers, TokenSink sink, Counts counts) {
        this(mappers, sink, counts, true);
    }

    public TextSanitizer(Mappers mappers, TokenSink sink, Counts counts, boolean freeTextHostContext) {
        this.mappers = mappers;
        this.sink = sink == null ? TokenSink.DISCARD : sink;
        this.counts = counts;
        this.freeTextHostContext = freeTextHostContext;
    }

    public Counts counts() {
        return counts;
    }

    /**
     * Remembers a host name seen in a host context (a host column, a host key) so its bare mentions in free text of
     * the same job are replaced too. Bounded; single characters, numbers and stop words are never learned.
     */
    public void learn(String name) {
        if (name == null || name.length() < 3 || learned.size() >= MAX_LEARNED) return;
        if (!Patterns.BARE_HOST.matcher(name).matches() || name.chars().noneMatch(Character::isLetter)) return;
        if (Patterns.HOST_STOPWORDS.contains(name.toLowerCase(Locale.ROOT))) return;
        learned.add(name);
    }

    /**
     * Remembers an organisation name (a policy, layer, package or rule name, a SIC name, a user) seen in a name
     * context: a single word like a host name, anything longer as a phrase found again in free text of the same job.
     */
    public void learnName(String value) {
        if (value == null) return;
        String v = value.strip();
        if (!isName(v)) return;
        if (looksLikeDn(v)) return;
        if (Patterns.BARE_HOST.matcher(v).matches()) {
            learn(v);
        } else if (v.length() >= 4 && learnedPhrases.size() < MAX_PHRASES) {
            learnedPhrases.add(v);
        }
    }

    /** Free text (a log line, a cell, a JSON string). */
    public String sanitize(String text) {
        return sanitize(text, false);
    }

    /**
     * @param hostContext the value sits under a host-like column header or JSON key, so a bare single-word value
     *                    is a host name even without a keyword in front of it
     */
    public String sanitize(String text, boolean hostContext) {
        return sanitize(text, hostContext, false);
    }

    /**
     * @param nameContext the value sits under a name-like column header or JSON key ({@link HostHeaders#isNameHeader}):
     *                    the whole value is an organisation name (a SIC name is a distinguished name)
     */
    public String sanitize(String text, boolean hostContext, boolean nameContext) {
        if (text == null || text.isEmpty()) return text;
        if (mappers.identity() != null) text = SerialRule.mask(text, mappers.identity(), counts);
        List<Candidate> candidates = new ArrayList<>();
        collect(text, hostContext, nameContext, candidates);
        if (candidates.isEmpty()) return text;
        candidates.sort(ORDER);
        StringBuilder out = null;
        int copied = 0;
        int lastEnd = 0;
        for (Candidate c : candidates) {
            if (c.start() < lastEnd) continue;
            String replacement = replace(text, c);
            if (replacement == null) continue;
            if (out == null) out = new StringBuilder(text.length() + 32);
            out.append(text, copied, c.start()).append(replacement);
            copied = c.end();
            lastEnd = c.end();
        }
        if (out == null) return text;
        out.append(text, copied, text.length());
        return out.toString();
    }

    /**
     * A whole value under a serial-like JSON key or column header ({@link SerialRule#isSerialKey}): its {@code SN-}
     * token whatever its form. Without identity tokens the value gets the ordinary text rules.
     */
    public String serialValue(String value) {
        if (mappers.identity() == null) return sanitize(value, false);
        return SerialRule.value(value, mappers.identity(), counts);
    }

    // ---- detection -----------------------------------------------------------------------------------------

    private void collect(String text, boolean hostContext, boolean nameContext, List<Candidate> out) {
        boolean dot = text.indexOf('.') >= 0;
        boolean colon = text.indexOf(':') >= 0;
        boolean at = text.indexOf('@') >= 0;
        if (colon && text.contains("://")) {
            Matcher m = Patterns.URL.matcher(text);
            while (m.find()) urlCandidate(text, m.end(), out);
        }
        if (at) {
            Matcher m = Patterns.EMAIL.matcher(text);
            while (m.find()) out.add(new Candidate(m.start(), m.end(), Type.EMAIL, new String[] {m.group(1), m.group(2)}));
            m = Patterns.USER_AT_HOST.matcher(text);
            while (m.find()) {
                learn(m.group(2));
                out.add(new Candidate(m.start(), m.end(), Type.USER_AT_HOST, new String[] {m.group(1), m.group(2)}));
            }
        }
        if (colon || text.indexOf('-') >= 0 || dot) {
            Matcher m = Patterns.MAC.matcher(text);
            while (m.find()) out.add(new Candidate(m.start(), m.end(), Type.MAC, new String[] {m.group()}));
        }
        if (colon) ipv6Candidates(text, out);
        if (dot) {
            Matcher m = Patterns.IPV4.matcher(text);
            while (m.find()) {
                out.add(new Candidate(m.start(), m.end(), Type.IPV4, new String[] {m.group(1), m.group(2)}));
            }
            m = Patterns.FQDN.matcher(text);
            while (m.find()) out.add(new Candidate(m.start(), m.end(), Type.FQDN, new String[] {m.group()}));
        }
        Matcher m = Patterns.CONTEXT_HOST.matcher(text);
        while (m.find()) {
            learn(m.group(1));
            out.add(new Candidate(m.start(1), m.end(1), Type.CONTEXT_HOST, new String[] {m.group(1)}));
        }
        if (freeTextHostContext && mayHaveNonKeywordContextHost(text)) {
            m = Patterns.NON_KEYWORD_CONTEXT_HOST.matcher(text);
            while (m.find()) {
                int g = m.group(1) != null ? 1 : (m.group(2) != null ? 2 : 3);
                String host = m.group(g);
                String lower = host.toLowerCase(Locale.ROOT);
                if (!Patterns.HOST_STOPWORDS.contains(lower) && !Patterns.NON_HOST_TOKEN.matcher(host).matches()
                        && !NameMapper.isLabelToken(host) && !IdentityTokens.isToken(host)) {
                    learn(host);
                    out.add(new Candidate(m.start(g), m.end(g), Type.CONTEXT_HOST, new String[] {host}));
                }
            }
        }
        if (text.indexOf('\\') >= 0) {
            m = Patterns.DOMAIN_USER.matcher(text);
            while (m.find()) {
                out.add(new Candidate(m.start(), m.end(), Type.DOMAIN_USER,
                        new String[] {m.group(1), m.group(2), m.group(3)}));
            }
        }
        if (text.indexOf('/') >= 0 || text.indexOf('\\') >= 0) {
            m = Patterns.HOME_PATH.matcher(text);
            while (m.find()) {
                String name = m.group(1);
                if (Set.of("shared", "public", "default", "all", "root", "lost+found", "guest", "user", "users", "home", "ftp",
                        "nobody").contains(name.toLowerCase(Locale.ROOT)) || IdentityTokens.isToken(name)) {
                    continue;
                }
                out.add(new Candidate(m.start(1), m.end(1), Type.HOME_USER, new String[] {name}));
            }
        }
        if (text.indexOf('=') >= 0) {
            m = Patterns.CN_DN.matcher(text);
            while (m.find()) out.add(new Candidate(m.start(), m.end(), Type.DN, new String[] {m.group()}));
            if (text.indexOf('/') >= 0) {
                m = Patterns.SLASH_DN.matcher(text);
                while (m.find()) out.add(new Candidate(m.start(), m.end(), Type.DN, new String[] {m.group()}));
            }
        }
        for (var pattern : List.of(Patterns.SYSLOG_3164, Patterns.SYSLOG_5424)) {
            Matcher s = pattern.matcher(text);
            if (s.find()) {
                learn(s.group(1));
                out.add(new Candidate(s.start(1), s.end(1), Type.SYSLOG_HOST, new String[] {s.group(1)}));
            }
        }
        if (nameContext) {
            String trimmed = text.strip();
            if (isName(trimmed)) {
                int start = text.indexOf(trimmed);
                learnName(trimmed);
                out.add(new Candidate(start, start + trimmed.length(), Type.NAME, new String[] {trimmed}));
            }
        }
        if (text.indexOf('=') >= 0) keyedCandidates(text, out);
        if (!learnedPhrases.isEmpty()) phraseCandidates(text, out);
        if (mappers.known() != KnownNames.NONE || !learned.isEmpty()) {
            Matcher w = Patterns.WORD.matcher(text);
            while (w.find()) {
                String word = w.group();
                int end = w.end();
                while (!word.isEmpty() && (word.endsWith(".") || word.endsWith("-"))) {
                    word = word.substring(0, word.length() - 1);
                    end--;
                }
                if (!word.isEmpty() && mappers.known().pseudonymFor(word).isPresent()) {
                    out.add(new Candidate(w.start(), end, Type.KNOWN, new String[] {word}));
                } else if (!word.isEmpty() && learned.contains(word)) {
                    out.add(new Candidate(w.start(), end, Type.LEARNED, new String[] {word}));
                }
            }
        }
        if (hostContext) {
            String trimmed = text.strip();
            if (Patterns.BARE_HOST.matcher(trimmed).matches() && !Patterns.HOST_STOPWORDS.contains(trimmed.toLowerCase(Locale.ROOT))
                    && trimmed.chars().anyMatch(Character::isLetter)) {
                int start = text.indexOf(trimmed);
                out.add(new Candidate(start, start + trimmed.length(), Type.BARE_HOST, new String[] {trimmed}));
            }
        }
    }

    /** {@code layer_name="..."}, {@code originsicname=CN=...}, {@code fwd_host=...}: the value is the candidate. */
    private void keyedCandidates(String text, List<Candidate> out) {
        Matcher m = Patterns.KEYED.matcher(text);
        while (m.find()) {
            int g = m.group(2) != null ? 2 : (m.group(3) != null ? 3 : 4);
            String key = m.group(1).toLowerCase(Locale.ROOT).replace("-", "_");
            String value = m.group(g);
            int start = m.start(g);
            // A URL query parameter (?user=, &user=) is a principal of the request line, not a Check Point log field;
            // the free-text identity rules own it (they mint the user token).
            int keyStart = m.start(1);
            if (keyStart > 0 && "?&;".indexOf(text.charAt(keyStart - 1)) >= 0) continue;
            boolean dn = key.contains("sic");
            if (g == 4 && !dn) {
                int comma = value.indexOf(',');
                if (comma >= 0) value = value.substring(0, comma);
            }
            if (g == 4) { // a bare value ends before sentence punctuation
                while (!value.isEmpty() && ".,)".indexOf(value.charAt(value.length() - 1)) >= 0) value = value.substring(0, value.length() - 1);
            }
            if (!isName(value) || (!dn && Patterns.EMAIL.matcher(value).matches())) continue;
            learnName(value);
            boolean host = key.contains("machine") || key.equals("fwd_host") || key.startsWith("splunk_server");
            String kind = host ? "host" : "name";
            out.add(new Candidate(start, start + value.length(), Type.KEYED, new String[] {kind, value}));
        }
    }

    private void phraseCandidates(String text, List<Candidate> out) {
        for (String phrase : learnedPhrases) {
            int from = 0;
            int at;
            while ((at = text.indexOf(phrase, from)) >= 0) {
                int end = at + phrase.length();
                from = end;
                boolean before = at > 0 && isNameChar(text.charAt(at - 1));
                boolean after = end < text.length() && isNameChar(text.charAt(end));
                if (!before && !after) out.add(new Candidate(at, end, Type.LEARNED_PHRASE, new String[] {phrase}));
            }
        }
    }

    private static boolean isNameChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '-';
    }

    /** A value worth replacing as a name: not a placeholder, number, identifier, token or pseudonym. */
    private static boolean isName(String v) {
        if (v.isEmpty() || Patterns.NAME_PLACEHOLDERS.contains(v.toLowerCase(Locale.ROOT))) return false;
        if (v.chars().noneMatch(Character::isLetter)) return false; // rule numbers, ports, versions
        if (Patterns.UID_VALUE.matcher(v).matches()) return false;
        return !NameMapper.isLabelToken(v) && !IdentityTokens.isToken(v) && !Patterns.DEVICE_TOKEN.matcher(v).matches();
    }

    private static boolean looksLikeDn(String v) {
        return DN_START.matcher(v).find();
    }

    private static final java.util.regex.Pattern DN_START = java.util.regex.Pattern.compile("(?i)^(?:cn|o|ou|dc|uid)\\s*=");

    private void ipv6Candidates(String text, List<Candidate> out) {
        Matcher m = Patterns.IPV6_RUN.matcher(text);
        while (m.find()) {
            int start = m.start();
            int end = m.end();
            String run = text.substring(start, end);
            while (!run.isEmpty() && Addresses.parseV6(run) == null && (run.endsWith(".") || run.endsWith(":"))) {
                run = run.substring(0, run.length() - 1);
                end--;
            }
            if (run.isEmpty() || Addresses.parseV6(run) == null) continue;
            if (end < text.length() && Character.isLetterOrDigit(text.charAt(end)) && end == m.end()) continue;
            String zone = null;
            String prefix = null;
            int stop = end;
            Matcher z = Patterns.ZONE.matcher(text).region(stop, text.length());
            if (stop < text.length() && text.charAt(stop) == '%' && z.lookingAt()) {
                zone = z.group();
                stop = z.end();
            }
            Matcher p = Patterns.PREFIX.matcher(text).region(stop, text.length());
            if (stop < text.length() && text.charAt(stop) == '/' && p.lookingAt() && Integer.parseInt(p.group(1)) <= 128) {
                prefix = p.group(1);
                stop = p.end();
            }
            out.add(new Candidate(start, stop, Type.IPV6, new String[] {run, zone, prefix}));
        }
    }

    /** A URL's authority: optional {@code user[:password]@}, then a host ({@code [v6]}, IPv4 or name). */
    private void urlCandidate(String text, int from, List<Candidate> out) {
        int end = from;
        while (end < text.length() && "/?#\"'<>`\\ \t\r\n,;)]}".indexOf(text.charAt(end)) < 0) end++;
        if (end < text.length() && text.charAt(end) == ']' && text.substring(from, end).indexOf('[') >= 0) end++;
        String authority = text.substring(from, end);
        int hostStart = from;
        int atIndex = authority.lastIndexOf('@');
        if (atIndex >= 0) {
            String user = authority.substring(0, atIndex);
            if (!user.isEmpty()) out.add(new Candidate(from, from + atIndex, Type.URL, new String[] {"userinfo", user}));
            hostStart = from + atIndex + 1;
        }
        String hostPort = text.substring(hostStart, end);
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close > 1) out.add(new Candidate(hostStart, hostStart + close + 1, Type.URL, new String[] {"v6", hostPort.substring(1, close)}));
            return;
        }
        int colon = hostPort.indexOf(':');
        String host = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (!host.isEmpty()) out.add(new Candidate(hostStart, hostStart + host.length(), Type.URL, new String[] {"host", host}));
    }

    // ---- mapping -------------------------------------------------------------------------------------------

    private String replace(String text, Candidate c) {
        String[] p = c.parts();
        return switch (c.type()) {
            case IPV4 -> ipv4(text, c.start(), p[0], p[1]);
            case IPV6 -> ipv6(p[0], p[1], p[2], IPV6);
            case MAC -> mac(p[0]);
            case FQDN -> fqdn(p[0], FQDN, false);
            case EMAIL -> email(p[0], p[1]);
            case USER_AT_HOST -> {
                String user = p[0].contains("/")
                        ? label(p[0].substring(0, p[0].indexOf('/')), null) + "/" + label(p[0].substring(p[0].indexOf('/') + 1), null)
                        : label(p[0], null);
                String host = host(p[1], EMAIL);
                yield user + "@" + (host == null ? p[1] : host);
            }
            case DOMAIN_USER -> domainUser(p[0], p[1], p[2]);
            case HOME_USER -> label(p[0], null);
            case DN -> distinguishedName(p[0]);
            case NAME -> name(p[0]);
            case KEYED -> keyed(p[0], p[1]);
            case LEARNED_PHRASE -> name(p[0]);
            case CONTEXT_HOST, SYSLOG_HOST, LEARNED -> host(p[0], HOSTNAME);
            case BARE_HOST -> {
                learn(p[0]);
                yield host(p[0], HOSTNAME);
            }
            case KNOWN -> device(p[0]);
            case URL -> url(p[0], p[1]);
        };
    }

    private String ipv4(String text, int start, String address, String prefix) {
        byte[] bytes = Addresses.parseV4(address);
        if (bytes == null) return null;
        int lookback = Math.max(0, start - 16);
        if (Patterns.VERSION_BEFORE.matcher(text.substring(lookback, start)).find()) return null;
        if (mappers.ip().isKept(bytes) || isContiguousMask(bytes)) return null;
        byte[] mapped = mappers.ip().map(bytes);
        if (prefix != null) {
            int bits = Integer.parseInt(prefix);
            if (bits <= 32) {
                counts.add(CIDR);
                return network(bytes, mapped, bits, address, prefix);
            }
            prefix = null;
        }
        String token = Addresses.formatV4(mapped);
        sink.record(new VaultKey(VaultKind.ADDRESS, token), address);
        counts.add(IPV4);
        return prefix == null ? token : token + "/" + prefix;
    }

    /** A prefix: a network (host bits zero) is recorded as one network token, an interface address as an address. */
    private String network(byte[] original, byte[] mapped, int bits, String originalText, String prefix) {
        if (bits < original.length * 8 && hostBitsZero(original, bits)) {
            byte[] net = zeroHostBits(mapped, bits);
            String token = Addresses.format(net) + "/" + prefix;
            sink.record(new VaultKey(VaultKind.NETWORK, token), originalText + "/" + prefix);
            return original.length == 4 ? token : null;
        }
        String token = Addresses.format(mapped);
        sink.record(new VaultKey(VaultKind.ADDRESS, token), originalText);
        return original.length == 4 ? token + "/" + prefix : null;
    }

    private String ipv6(String address, String zone, String prefix, String category) {
        byte[] bytes = Addresses.parseV6(address);
        if (bytes == null || mappers.ip().isKept(bytes)) return null;
        Addresses.V6Style style = Addresses.V6Style.of(address);
        byte[] mapped = mappers.ip().map(bytes);
        String rendered;
        String suffix = (zone == null ? "" : zone);
        if (prefix != null) {
            int bits = Integer.parseInt(prefix);
            if (bits < 128 && hostBitsZero(bytes, bits)) {
                byte[] net = zeroHostBits(mapped, bits);
                rendered = Addresses.formatV6(net, style);
                sink.record(new VaultKey(VaultKind.NETWORK, Addresses.formatV6(net, Addresses.V6Style.CANONICAL) + "/" + prefix),
                        address + "/" + prefix);
                counts.add(CIDR);
                return rendered + suffix + "/" + prefix;
            }
            counts.add(CIDR);
        } else {
            counts.add(category);
        }
        rendered = Addresses.formatV6(mapped, style);
        sink.record(new VaultKey(VaultKind.ADDRESS, Addresses.formatV6(mapped, Addresses.V6Style.CANONICAL)), address);
        return rendered + suffix + (prefix == null ? "" : "/" + prefix);
    }

    private String mac(String text) {
        byte[] bytes = MacText.parse(text);
        if (mappers.mac().isKept(bytes)) return null;
        byte[] mapped = mappers.mac().map(bytes);
        String token = MacText.format(mapped, MacText.Style.of(text));
        sink.record(new VaultKey(VaultKind.MAC, MacText.canonical(mapped)), text);
        counts.add(MAC);
        return token;
    }

    /** An FQDN found in free text: its last label must be a public suffix (checked here). */
    private String fqdn(String name, String category, boolean anySuffix) {
        String[] labels = name.split("\\.", -1);
        int suffix = suffixes.suffixLabels(labels);
        if (suffix == 0 && !anySuffix) return null;
        if (labels.length == 2 && suffix == 1 && !labels[0].contains("-")
                && Patterns.FILE_LIKE_TLDS.contains(labels[1].toLowerCase(Locale.ROOT))) {
            return null;
        }
        if (labels[labels.length - 1].chars().allMatch(Character::isDigit)) return null;
        Optional<String> whole = mappers.known().pseudonymFor(name);
        if (whole.isPresent()) {
            sink.record(new VaultKey(VaultKind.DEVICE, whole.get()), name);
            counts.add(DEVICE_NAME);
            return whole.get();
        }
        String reverse = reverseDns(labels, suffix);
        if (reverse != null) {
            counts.add(category);
            return reverse;
        }
        if (suffix >= labels.length) return null; // the name is itself a public suffix ("co.uk")
        StringBuilder out = new StringBuilder(name.length() + 16);
        for (int i = 0; i < labels.length; i++) {
            if (i > 0) out.append('.');
            if (i >= labels.length - suffix) {
                out.append(labels[i]);
            } else if (i == 0 && mappers.known().pseudonymFor(labels[0]).isPresent()) {
                String pseudonym = mappers.known().pseudonymFor(labels[0]).orElseThrow();
                sink.record(new VaultKey(VaultKind.DEVICE, pseudonym), labels[0]);
                out.append(pseudonym); // the name is counted once, as an FQDN below
            } else {
                out.append(label(labels[i], null));
            }
        }
        counts.add(category);
        return out.toString();
    }

    /** {@code d.c.b.a.in-addr.arpa} / nibble {@code ip6.arpa} names: the address prefix they spell is mapped. */
    private String reverseDns(String[] labels, int suffix) {
        int n = labels.length;
        if (n < 3 || suffix < 2) return null;
        String zone = (labels[n - 2] + "." + labels[n - 1]).toLowerCase(Locale.ROOT);
        int count = n - 2;
        if (zone.equals("in-addr.arpa") && count <= 4) {
            byte[] address = new byte[4];
            for (int i = 0; i < count; i++) {
                byte[] octet = Addresses.parseV4(labels[count - 1 - i] + ".0.0.0");
                if (octet == null) return null;
                address[i] = octet[0];
            }
            if (mappers.ip().isKept(address)) return null;
            byte[] mapped = mappers.ip().map(address);
            StringBuilder out = new StringBuilder();
            for (int i = count - 1; i >= 0; i--) out.append(mapped[i] & 0xff).append('.');
            String token = out.append(labels[n - 2]).append('.').append(labels[n - 1]).toString();
            sink.record(new VaultKey(VaultKind.DNS_NAME, token.toLowerCase(Locale.ROOT)), String.join(".", labels));
            return token;
        }
        if (zone.equals("ip6.arpa") && count <= 32) {
            byte[] address = new byte[16];
            for (int i = 0; i < count; i++) {
                String nibble = labels[count - 1 - i];
                if (nibble.length() != 1 || Character.digit(nibble.charAt(0), 16) < 0) return null;
                int value = Character.digit(nibble.charAt(0), 16);
                address[i / 2] |= (byte) (i % 2 == 0 ? value << 4 : value);
            }
            if (mappers.ip().isKept(address)) return null;
            byte[] mapped = mappers.ip().map(address);
            boolean upper = String.join("", java.util.Arrays.copyOf(labels, count)).chars().anyMatch(ch -> ch >= 'A' && ch <= 'F');
            StringBuilder out = new StringBuilder();
            for (int i = count - 1; i >= 0; i--) {
                int value = i % 2 == 0 ? (mapped[i / 2] >> 4) & 0xf : mapped[i / 2] & 0xf;
                char digit = Character.forDigit(value, 16);
                out.append(upper ? Character.toUpperCase(digit) : digit).append('.');
            }
            String token = out.append(labels[n - 2]).append('.').append(labels[n - 1]).toString();
            sink.record(new VaultKey(VaultKind.DNS_NAME, token.toLowerCase(Locale.ROOT)), String.join(".", labels));
            return token;
        }
        return null;
    }

    private String email(String local, String domain) {
        String[] labels = domain.split("\\.", -1);
        int suffix = suffixes.suffixLabels(labels);
        StringBuilder out = new StringBuilder(label(local, null)).append('@');
        for (int i = 0; i < labels.length; i++) {
            if (i > 0) out.append('.');
            out.append(i >= labels.length - suffix ? labels[i] : label(labels[i], null));
        }
        counts.add(EMAIL);
        return out.toString();
    }

    /** A single-label host name (keyword, syslog header, host column): the device pseudonym or a label token. */
    private String host(String name, String category) {
        if (mappers.known().pseudonymFor(name).isPresent()) return device(name);
        if (Patterns.HOST_STOPWORDS.contains(name.toLowerCase(Locale.ROOT))
                || Patterns.NON_HOST_TOKEN.matcher(name).matches()
                || NameMapper.isLabelToken(name)
                || IdentityTokens.isToken(name)) return null;
        if (category != null) counts.add(category);
        return label(name, null);
    }

    private String domainUser(String domain, String sep, String user) {
        String domLower = domain.toLowerCase(Locale.ROOT);
        String usrLower = user.toLowerCase(Locale.ROOT);
        if (Patterns.HOST_STOPWORDS.contains(domLower) || Patterns.FILE_LIKE_TLDS.contains(usrLower)
                || NameMapper.isLabelToken(domain) || NameMapper.isLabelToken(user)
                || IdentityTokens.isToken(domain) || IdentityTokens.isToken(user)) {
            return null;
        }
        if ("\\".equals(sep) && user.matches("(?i)u[0-9a-f]{4}.*")) return null;
        return label(domain, null) + sep + label(user, HOSTNAME);
    }

    private String distinguishedName(String dn) {
        Matcher m = Patterns.DN_RDN.matcher(dn);
        StringBuilder out = new StringBuilder(dn.length() + 16);
        int last = 0;
        boolean changed = false;
        while (m.find()) {
            String val = m.group(2).strip();
            if (val.isEmpty() || NameMapper.isLabelToken(val) || IdentityTokens.isToken(val)) continue;
            out.append(dn, last, m.start()).append(m.group(1));
            if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                out.append('"').append(dnValue(m.group(1), val.substring(1, val.length() - 1))).append('"');
            } else {
                out.append(dnValue(m.group(1), val));
            }
            last = m.end();
            changed = true;
        }
        if (!changed) return null;
        counts.add(HOSTNAME);
        return out.append(dn, last, dn.length()).toString();
    }

    /** A whole organisation name: the inventory pseudonym when it is a known device, a DN label by label, else one token. */
    private String name(String value) {
        if (looksLikeDn(value)) {
            String dn = distinguishedName(value);
            return dn == null ? null : dn;
        }
        if (mappers.known().pseudonymFor(value).isPresent()) return device(value);
        counts.add(HOSTNAME);
        return label(value, null);
    }

    private String keyed(String kind, String value) {
        if (looksLikeDn(value)) return distinguishedName(value);
        if (kind.equals("name")) return name(value);
        // A server / machine name: an FQDN keeps its public suffix, a single label is a host name.
        if (value.contains(".")) {
            if (Addresses.parseV4(value) != null || !value.matches("(?:" + Patterns.LABEL + "\\.)+" + Patterns.LABEL)) return null;
            return fqdn(value, HOSTNAME, true);
        }
        return host(value, HOSTNAME);
    }

    /**
     * One DN attribute value. The {@code O=} of a Check Point SIC name is {@code <management>.<suffix>}: every label
     * is replaced except a public suffix, so the DN keeps its shape; any other value is one token.
     */
    private String dnValue(String attribute, String value) {
        String attr = attribute.replace("=", "").strip().toLowerCase(Locale.ROOT);
        if (!(attr.equals("o") || attr.equals("cn")) || value.indexOf('.') <= 0 || value.indexOf(' ') >= 0) {
            return label(value, null);
        }
        String[] labels = value.split("\\.", -1);
        int suffix = suffixes.suffixLabels(labels);
        StringBuilder out = new StringBuilder(value.length() + 16);
        for (int i = 0; i < labels.length; i++) {
            if (i > 0) out.append('.');
            boolean keep = labels[i].isEmpty() || i >= labels.length - suffix || NameMapper.isLabelToken(labels[i]);
            out.append(keep ? labels[i] : label(labels[i], null));
        }
        return out.toString();
    }

    private String device(String name) {
        String pseudonym = mappers.known().pseudonymFor(name).orElseThrow();
        sink.record(new VaultKey(VaultKind.DEVICE, pseudonym), name);
        counts.add(DEVICE_NAME);
        return pseudonym;
    }

    private String label(String label, String category) {
        String token = mappers.names().label(label);
        sink.record(new VaultKey(VaultKind.LABEL, token), label);
        if (category != null) counts.add(category);
        return token;
    }

    private String url(String part, String value) {
        switch (part) {
            case "userinfo" -> {
                int colon = value.indexOf(':');
                if (colon < 0) return label(value, null);
                String user = value.substring(0, colon);
                String secret = value.substring(colon + 1);
                return (user.isEmpty() ? "" : label(user, null)) + ":" + (secret.isEmpty() ? "" : label(secret, null));
            }
            case "v6" -> {
                int percent = value.indexOf('%');
                String address = percent >= 0 ? value.substring(0, percent) : value;
                String zone = percent >= 0 ? value.substring(percent) : null;
                String mapped = ipv6(address, zone, null, URL_HOST);
                return mapped == null ? null : "[" + mapped + "]";
            }
            default -> {
                byte[] v4 = Addresses.parseV4(value);
                if (v4 != null) {
                    if (mappers.ip().isKept(v4)) return null;
                    String token = Addresses.formatV4(mappers.ip().map(v4));
                    sink.record(new VaultKey(VaultKind.ADDRESS, token), value);
                    counts.add(URL_HOST);
                    return token;
                }
                if (!value.matches("(?:" + Patterns.LABEL + "\\.)*" + Patterns.LABEL)) return null;
                if (!value.contains(".")) return host(value, URL_HOST);
                String mapped = fqdn(value, URL_HOST, true);
                return mapped;
            }
        }
    }

    // ---- helpers -------------------------------------------------------------------------------------------

    /** Contiguous IPv4 netmasks below /4 (128.0.0.0, 192.0.0.0); larger ones lie in kept ranges already. */
    private static boolean isContiguousMask(byte[] a) {
        int value = ((a[0] & 0xff) << 24) | ((a[1] & 0xff) << 16) | ((a[2] & 0xff) << 8) | (a[3] & 0xff);
        return value == 0x80000000 || value == 0xC0000000;
    }

    static boolean hostBitsZero(byte[] a, int bits) {
        for (int i = bits; i < a.length * 8; i++) {
            if (((a[i >> 3] >> (7 - (i & 7))) & 1) != 0) return false;
        }
        return true;
    }

    static byte[] zeroHostBits(byte[] a, int bits) {
        byte[] out = a.clone();
        for (int i = bits; i < a.length * 8; i++) out[i >> 3] &= (byte) ~(0x80 >>> (i & 7));
        return out;
    }

    private static boolean mayHaveNonKeywordContextHost(String text) {
        if (text.indexOf(' ') < 0 && text.indexOf('\t') < 0) return false;
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains(" is ") || lower.contains(" was ") || lower.contains(" went ")
                || lower.contains(" became ") || lower.contains(" with ") || lower.contains(" via ")
                || lower.contains(" on ") || lower.contains("name (") || lower.contains("found (")
                || lower.contains("failed over") || lower.contains("timed out");
    }
}
