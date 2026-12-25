package com.securityexpert.nexus.ui2.worker.accesspath;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/**
 * The requests the access path report sends to Tufin SecureTrack
 * (PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md): the topology path, the device list, the rule search, and the network
 * objects and services of a device; for the rule queries also the whole rule, object and service lists of a device, page by
 * page, and for a Cisco ASA its interface list. Every one is a GET, built here from typed values only and checked against the
 * approved shapes before it is sent. A timeout, a cut answer, an unreadable answer or a server error is tried once more; a refused
 * credential or an unproven certificate is not, ends the run, and no further request is sent. Neither the header, the answer
 * nor an address is logged or put in an exception.
 */
final class TufinPathClient implements AccessPathEngine {

    private static final String API = "/securetrack/api";
    static final String PATH = API + "/topology/path";
    static final String DEVICES = API + "/devices";
    static final Duration TIMEOUT = Duration.ofSeconds(120);
    static final int MAX_BYTES = 20 * 1024 * 1024;
    static final int IDS_PER_REQUEST = 40;
    static final int PAGE_ROWS = 1000;
    /** A page of a list is asked at most this often before its firewall counts as not read. */
    static final int PAGE_ATTEMPTS = 3;
    private static final int ATTEMPTS = 2;

    private static final Pattern ID = Pattern.compile("[0-9]{1,19}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String IP = "[0-9]{1,3}(\\.[0-9]{1,3}){3}";
    private static final String NUMBER = "[0-9]{1,19}";
    private static final String ENCODED = "([A-Za-z0-9._*\\-]|%[0-9A-F]{2})";
    private static final String KINDS = "(network_objects|services)";
    private static final List<Pattern> APPROVED = List.of(
            Pattern.compile(Pattern.quote(PATH) + "\\?src=" + IP + "&dst=" + IP
                    + "&service=(any|(tcp|udp):[0-9]{1,5})&includeIncompletePaths=true"),
            Pattern.compile(Pattern.quote(DEVICES)),
            Pattern.compile(API + "/rule_search/" + NUMBER + "\\?search_text=uid%3A" + ENCODED + "{1,200}&start=0&count=5"),
            Pattern.compile(API + "/devices/" + NUMBER + "/" + KINDS + "/" + NUMBER + "(," + NUMBER + "){0,39}"),
            Pattern.compile(API + "/devices/" + NUMBER + "/" + KINDS + "\\?name=" + ENCODED + "{1,1000}&start=0&count=50"),
            Pattern.compile(API + "/devices/" + NUMBER + "/(rules|network_objects|services)\\?start=[0-9]{1,7}&count=1000"),
            Pattern.compile(API + "/devices/" + NUMBER + "/interfaces"));

    /** The two object lists of a device; {@code item} is the field one element is written under. */
    enum Kind {
        NETWORK_OBJECTS("network_objects", "network_object"),
        SERVICES("services", "service");

        final String list;
        final String item;

        Kind(String list, String item) {
            this.list = list;
            this.item = item;
        }
    }

    /** The whole lists of a device the rule queries read; {@code item} is the field one element is written under. */
    enum Listing {
        RULES("rules", "rule"),
        NETWORK_OBJECTS("network_objects", "network_object"),
        SERVICES("services", "service");

        final String list;
        final String item;

        Listing(String list, String item) {
            this.list = list;
            this.item = item;
        }
    }

    /** The transport; production is {@link PinnedManagementGet#get}. It has no method but GET. */
    interface Channel {
        PinnedManagementGet.Reply get(String pathAndQuery, Map<String, String> headers, Duration timeout, int maxBytes)
                throws InterruptedException;
    }

    private interface Reading<T> {
        T read(byte[] body) throws IOException;
    }

    private final Channel channel;
    private final Supplier<PanCredentialMaterial> credential;
    private final TufinRuleDetails details;
    private volatile Failure refused;

    TufinPathClient(Channel channel, Supplier<PanCredentialMaterial> credential) {
        this.channel = channel;
        this.credential = credential;
        this.details = new TufinRuleDetails(this::read);
    }

    @Override
    public String source() {
        return "TUFIN";
    }

    static boolean approved(String request) {
        return APPROVED.stream().anyMatch(p -> p.matcher(request).matches());
    }

    static String request(String sourceIp, String destinationIp, String service) {
        if (!AccessPathInput.isIpv4(sourceIp) || !AccessPathInput.isIpv4(destinationIp) || !AccessPathInput.isService(service)) {
            throw notAllowed();
        }
        return PATH + "?src=" + sourceIp + "&dst=" + destinationIp + "&service=" + service + "&includeIncompletePaths=true";
    }

    static boolean isId(String value) {
        return value != null && ID.matcher(value).matches();
    }

    static String ruleSearch(String deviceId, String uid) {
        if (!isId(deviceId) || uid == null || uid.isBlank() || uid.length() > 80) throw notAllowed();
        return API + "/rule_search/" + deviceId + "?search_text=" + encoded("uid:" + uid) + "&start=0&count=5";
    }

    static String objects(String deviceId, Kind kind, List<String> ids) {
        if (!isId(deviceId) || ids.isEmpty() || ids.size() > IDS_PER_REQUEST || !ids.stream().allMatch(TufinPathClient::isId)) {
            throw notAllowed();
        }
        return DEVICES + "/" + deviceId + "/" + kind.list + "/" + String.join(",", ids);
    }

    static String objectsByName(String deviceId, Kind kind, String name) {
        if (!isId(deviceId) || name == null || name.isBlank() || name.length() > 255) throw notAllowed();
        return DEVICES + "/" + deviceId + "/" + kind.list + "?name=" + encoded(name) + "&start=0&count=50";
    }

    static String page(String deviceId, Listing listing, int start) {
        if (!isId(deviceId) || start < 0 || start > 9_999_999) throw notAllowed();
        return DEVICES + "/" + deviceId + "/" + listing.list + "?start=" + start + "&count=" + PAGE_ROWS;
    }

    static String interfaces(String deviceId) {
        if (!isId(deviceId)) throw notAllowed();
        return DEVICES + "/" + deviceId + "/interfaces";
    }

    private static String encoded(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static IllegalArgumentException notAllowed() {
        return new IllegalArgumentException("TUFIN_REQUEST_NOT_ALLOWED");
    }

    @Override
    public PathAnswer path(String sourceIp, String destinationIp, String service) throws Failure, InterruptedException {
        return exchange(request(sourceIp, destinationIp, service), ATTEMPTS, TufinPathResponseParser::parse);
    }

    /** One answer at a time: the details of a run share what was read, and the other GETs stay at three in parallel. */
    @Override
    public RuleDetails details(PathAnswer answer) throws Failure, InterruptedException {
        synchronized (details) {
            return details.of(answer);
        }
    }

    /** One of the detail answers as a JSON object. */
    JsonNode read(String request) throws Failure, InterruptedException {
        return json(request, ATTEMPTS);
    }

    /** One page of a whole list, asked up to {@link #PAGE_ATTEMPTS} times. */
    JsonNode readPage(String request) throws Failure, InterruptedException {
        return json(request, PAGE_ATTEMPTS);
    }

    private JsonNode json(String request, int attempts) throws Failure, InterruptedException {
        return exchange(request, attempts, body -> {
            try (var parser = MAPPER.createParser(body)) {
                JsonNode root = parser.readValueAsTree();
                if (root == null || !root.isObject() || parser.nextToken() != null) throw new IOException("TUFIN_ANSWER_INVALID");
                return root;
            }
        });
    }

    private <T> T exchange(String request, int attempts, Reading<T> reading) throws Failure, InterruptedException {
        if (!approved(request)) throw notAllowed();
        Failure earlier = refused;
        if (earlier != null) throw new Failure(earlier.code(), true);
        Map<String, String> headers = headers();
        Failure last = null;
        for (int attempt = 0; attempt < attempts; attempt++) {
            PinnedManagementGet.Reply reply = channel.get(request, headers, TIMEOUT, MAX_BYTES);
            if (reply.failure() != null) {
                switch (reply.failure()) {
                    case CERTIFICATE_CHANGED -> throw stop("CERTIFICATE_CHANGED");
                    case TLS_REFUSED -> throw stop("TLS_REFUSED");
                    case TIMEOUT -> last = new Failure("TIMEOUT", false);
                    case CHANNEL_FAILED -> last = new Failure("UNREACHABLE", false);
                }
                continue;
            }
            try {
                if (reply.status() == 401 || reply.status() == 403) throw stop("AUTH_REFUSED");
                if (reply.overCap()) throw new Failure("ANSWER_TOO_LARGE", false);
                if (reply.status() >= 500) {
                    last = new Failure("HTTP_" + reply.status(), false);
                    continue;
                }
                if (reply.status() != 200) throw new Failure("HTTP_" + reply.status(), false);
                return reading.read(reply.body());
            } catch (IOException unreadable) {
                last = new Failure("ANSWER_UNREADABLE", false);
            } finally {
                Arrays.fill(reply.body(), (byte) 0);
            }
        }
        throw last;
    }

    /** Remembers the refusal, so that no further request reaches the server and no account is locked by repeats. */
    private Failure stop(String code) {
        refused = new Failure(code, true);
        return refused;
    }

    private Map<String, String> headers() {
        PanCredentialMaterial material = credential.get();
        byte[] user = (material.username() + ":").getBytes(StandardCharsets.UTF_8);
        var encoded = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(material.password()));
        byte[] pair = Arrays.copyOf(user, user.length + encoded.remaining());
        encoded.get(pair, user.length, encoded.remaining());
        try {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Accept", "application/json");
            headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(pair));
            return headers;
        } finally {
            Arrays.fill(pair, (byte) 0);
            Arrays.fill(encoded.array(), (byte) 0);
            Arrays.fill(material.password(), '\0');
        }
    }
}
