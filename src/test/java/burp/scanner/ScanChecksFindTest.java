package burp.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.models.CorsFinding;
import burp.modules.SecretsScanner;
import burp.modules.TechStackFingerprinter;
import burp.utils.CveDatabase;
import burp.utils.SettingsManager;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/** Scanner detection logic (findPassive/findActive) on stubbed messages; AuditIssue needs Burp. */
class ScanChecksFindTest {

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, Function<String, Object> answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
            (p, m, a) -> answer.apply(m.getName()));
    }

    private static HttpHeader header(String n, String v) {
        return stub(HttpHeader.class, m -> switch (m) { case "name" -> n; case "value" -> v; case "toString" -> n + ": " + v; default -> null; });
    }

    /** Immutable request stub: with* methods return a modified copy, like Montoya's HttpRequest. */
    private static HttpRequest request(String url, String method, Map<String, String> headers, String body) {
        String path = url.substring(url.indexOf('/', 8));
        return (HttpRequest) Proxy.newProxyInstance(HttpRequest.class.getClassLoader(), new Class<?>[]{HttpRequest.class},
            (p, m, a) -> switch (m.getName()) {
                case "url" -> url;
                case "method" -> method;
                case "path" -> path;
                case "pathWithoutQuery" -> path.split("\\?", 2)[0];
                case "bodyToString" -> body;
                case "headers" -> headers.entrySet().stream().map(e -> header(e.getKey(), e.getValue())).toList();
                case "headerValue" -> headers.get((String) a[0]);
                case "withHeader" -> { Map<String, String> h = new LinkedHashMap<>(headers); h.put((String) a[0], (String) a[1]); yield request(url, method, h, body); }
                case "withRemovedHeader" -> { Map<String, String> h = new LinkedHashMap<>(headers); h.remove((String) a[0]); yield request(url, method, h, body); }
                case "withMethod" -> request(url, (String) a[0], headers, body);
                case "withPath" -> request(url.substring(0, url.indexOf('/', 8)) + a[0], method, headers, body);
                case "withBody" -> request(url, method, headers, (String) a[0]);
                default -> null;
            });
    }

    private static HttpResponse response(List<HttpHeader> headers, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ByteArray ba = stub(ByteArray.class, m -> "length".equals(m) ? bytes.length : null);
        return stub(HttpResponse.class, m -> switch (m) {
            case "headers" -> headers; case "body" -> ba; case "bodyToString" -> body; default -> null; });
    }

    private static HttpRequestResponse rr(HttpRequest req, HttpResponse resp) {
        HttpService svc = stub(HttpService.class, m -> switch (m) {
            case "host" -> "a.example"; case "port" -> 443; case "secure" -> true; default -> null; });
        return stub(HttpRequestResponse.class, m -> switch (m) {
            case "request" -> req; case "response" -> resp; case "httpService" -> svc; default -> null; });
    }

    private static SettingsManager settings(boolean active) {
        Map<String, String> store = new HashMap<>();
        Preferences prefs = (Preferences) Proxy.newProxyInstance(Preferences.class.getClassLoader(), new Class<?>[]{Preferences.class},
            (p, m, a) -> { if ("setString".equals(m.getName())) store.put((String) a[0], (String) a[1]);
                           return "getString".equals(m.getName()) ? store.get(a[0]) : null; });
        Preferences fp = prefs;
        Persistence pers = stub(Persistence.class, m -> "preferences".equals(m) ? fp : null);
        SettingsManager s = new SettingsManager(stub(MontoyaApi.class, m -> "persistence".equals(m) ? pers : null));
        s.setActiveScanEnabled(active);
        return s;
    }

    private ScanChecks.Passive passive() {
        CveDatabase cve = new CveDatabase();
        cve.load();
        TechStackFingerprinter tech = new TechStackFingerprinter(t -> {}, cve);
        tech.loadSignatures();
        return new ScanChecks.Passive(new SecretsScanner(s -> {}), tech);
    }

    @Test
    void passiveFindsCorsSecretComponentAndCloudWithConsolidatingLocations() {
        HttpRequest req = request("https://a.example/app?x=1", "GET", Map.of(), "");
        HttpResponse resp = response(List.of(
                header("Content-Type", "text/html"), header("Access-Control-Allow-Origin", "*"),
                header("Server", "nginx/1.18.0"),
                header("Content-Security-Policy", "img-src https://cspbucket.s3.amazonaws.com")),
            "key='AKIAIOSFODNN7HFXJMYQ' <img src='https://assets.s3.amazonaws.com/x.png'>");

        List<ScanChecks.Found> found = passive().findPassive(rr(req, resp));
        Map<String, String> byName = new HashMap<>();
        found.forEach(f -> byName.merge(f.spec().name(), f.location(), (a, b) -> a + "," + b));

        assertEquals("https://a.example/app", byName.get("[ReconMaster] CORS misconfiguration (WILDCARD_ORIGIN)"));
        assertTrue(byName.keySet().stream().anyMatch(n -> n.startsWith("[ReconMaster] Exposed secret")), byName.toString());
        assertEquals("https://a.example/", byName.get("[ReconMaster] Vulnerable component: Nginx"));
        assertEquals(2, found.stream().filter(f -> f.spec().name().startsWith("[ReconMaster] Cloud storage")).count(),
            "Body and CSP header assets: " + byName);
    }

    @Test
    void passiveSkipsTextScansOnBinaryBodies() {
        HttpRequest req = request("https://a.example/img.png", "GET", Map.of(), "");
        HttpResponse resp = response(List.of(header("Content-Type", "image/png")), "AKIAIOSFODNN7HFXJMYQ");
        assertTrue(passive().findPassive(rr(req, resp)).stream()
            .noneMatch(f -> f.spec().name().contains("secret")));
    }

    /** Server that reflects any Origin with credentials, and answers introspection. */
    private static Http reflectingServer(List<HttpRequest> sent) {
        return (Http) Proxy.newProxyInstance(Http.class.getClassLoader(),
            new Class<?>[]{Http.class}, (p, m, a) -> {
                HttpRequest r = (HttpRequest) a[0];
                sent.add(r);
                String origin = r.headerValue("Origin");
                List<HttpHeader> h = origin == null ? List.of() : List.of(
                    header("Access-Control-Allow-Origin", origin), header("Access-Control-Allow-Credentials", "true"));
                String body = "POST".equals(r.method())
                    ? "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[]}}}" : "";
                return rr(r, response(h, body));
            });
    }

    @Test
    void activeDisabledSendsNothing() {
        List<HttpRequest> sent = new ArrayList<>();
        HttpRequest base = request("https://a.example/graphql", "GET", Map.of(), "");
        assertTrue(new ScanChecks.Active(settings(false)).findActive(rr(base, response(List.of(), "")), reflectingServer(sent)).isEmpty());
        assertTrue(sent.isEmpty());
    }

    @Test
    void activeReportsEachCorsTypeOnceAndIntrospectionWithoutCompression() {
        List<HttpRequest> sent = new ArrayList<>();
        HttpRequest base = request("https://a.example/graphql?query=%7Bme%7D", "GET",
            Map.of("Accept-Encoding", "gzip, br"), "");
        List<ScanChecks.Found> found = new ScanChecks.Active(settings(true))
            .findActive(rr(base, response(List.of(), "")), reflectingServer(sent));

        Set<String> names = new HashSet<>();
        for (ScanChecks.Found f : found) assertTrue(names.add(f.spec().name()), "Duplicate issue: " + f.spec().name());
        assertTrue(names.contains("[ReconMaster] CORS misconfiguration (" + CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS + ")"));
        assertTrue(names.contains("[ReconMaster] CORS misconfiguration (" + CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS + ")"));
        assertTrue(names.contains("[ReconMaster] CORS misconfiguration (" + CorsFinding.IssueType.TRUSTED_SUBDOMAIN_CREDENTIALS + ")"));
        assertTrue(names.contains("[ReconMaster] GraphQL introspection enabled"), names.toString());

        HttpRequest introspection = sent.stream().filter(r -> "POST".equals(r.method())).findFirst().orElseThrow();
        assertNull(introspection.headerValue("Accept-Encoding"), "Introspection must not ask for compression");
    }
}
