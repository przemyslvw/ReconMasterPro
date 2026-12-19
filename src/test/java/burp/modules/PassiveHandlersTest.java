package burp.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.models.Endpoint;
import burp.models.Secret;
import burp.models.Technology;
import burp.utils.CveDatabase;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/** Regression tests that run the passive handlers end to end (with JDK-proxy HTTP fakes). */
class PassiveHandlersTest {

    @Test
    void techFromHeadersAndCookiesIsFoundOnBodylessResponse() throws Exception {
        List<Technology> found = new CopyOnWriteArrayList<>();
        CveDatabase cve = new CveDatabase();
        cve.load();
        TechStackFingerprinter fp = new TechStackFingerprinter(found::add, cve);
        fp.loadSignatures();

        HttpRequest req = Fakes.request("a.example", "GET", "https://a.example/old", "/old");
        Fakes.deliver(fp, Fakes.response(req, 302,
            Fakes.headers("X-Powered-By", "PHP/8.1.2", "Set-Cookie", "PHPSESSID=abc", "Location", "/new"), ""));
        Fakes.drain(fp);

        assertTrue(found.stream().anyMatch(t -> t.name.equals("PHP")),
            "Empty body must not stop header/cookie detection: " + found);
    }

    @Test
    void endpointDiscoveryRecordsRequestAndLinksSeparately() throws Exception {
        List<Endpoint> found = new CopyOnWriteArrayList<>();
        EndpointDiscovery d = new EndpointDiscovery(found::add);

        HttpRequest req = Fakes.request("a.example", "POST", "https://a.example/api/delete-item?id=5", "/api/delete-item");
        Fakes.deliver(d, Fakes.response(req, 200,
            Fakes.headers("Content-Type", "application/json"), "{\"url\":\"/admin\"} <a href=\"/login#access_token=abc123\"> <a href=\"/x;jsessionid=s3cr3t\">"));
        Fakes.drain(d);

        Endpoint observed = found.stream().filter(e -> e.path.equals("/api/delete-item")).findFirst().orElse(null);
        Endpoint linked = found.stream().filter(e -> e.path.equals("/admin")).findFirst().orElse(null);
        assertNotNull(observed, "The request itself must be recorded: " + found);
        assertEquals("POST", observed.method);
        assertEquals(200, observed.statusCode);
        assertNotNull(linked, "Linked path must be recorded: " + found);
        assertEquals("GET", linked.method, "A link does not inherit the page's method");
        assertEquals(Endpoint.STATUS_UNKNOWN, linked.statusCode, "A link does not inherit the page's status");
        assertNull(linked.originalRequestResponse, "A link must not carry the page's request/response");
        assertTrue(found.stream().noneMatch(e -> e.path.contains("abc123") || e.path.contains("s3cr3t")),
            "Fragment or matrix parameter kept in a path: " + found.stream().map(e -> e.path).toList());
    }

    /** Regression (test 0003): a link to "https://host" showed up as an endpoint with an empty path. */
    @Test
    void linkToBareOriginIsTheRootPath() throws Exception {
        List<Endpoint> found = new CopyOnWriteArrayList<>();
        EndpointDiscovery d = new EndpointDiscovery(found::add);

        HttpRequest req = Fakes.request("a.example", "GET", "https://a.example/blog", "/blog");
        Fakes.deliver(d, Fakes.response(req, 200, Fakes.headers("Content-Type", "text/html"),
            "<script type=\"application/ld+json\">{\"url\":\"https://a.example\"}</script>"
                + "<a href=\"https://a.example/blog/rss.xml\">rss</a>"));
        Fakes.drain(d);

        List<String> paths = found.stream().map(e -> e.path).toList();
        assertTrue(paths.stream().noneMatch(String::isEmpty), "Empty path recorded: " + paths);
        assertTrue(paths.contains("/"), "Bare origin must be recorded as the root: " + paths);
        assertTrue(paths.contains("/blog/rss.xml"), paths.toString());
    }

    @Test
    void secretsHandlerDropsQueryAndKeepsDistinctSecretsWithEqualRedaction() throws Exception {
        List<Secret> found = new CopyOnWriteArrayList<>();
        SecretsScanner sc = new SecretsScanner(found::add);

        // Two different keys whose redacted forms are identical (same 5-char prefix, < 24 chars)
        String body = "k1='AKIAIOSFODNN7HFXJMYQ' k2='AKIAIZZZZZNN7QQXJMYP'";
        HttpRequest req = Fakes.request("a.example", "GET", "https://a.example/app.js?token=SECRET123", "/app.js");
        Fakes.deliver(sc, Fakes.response(req, 200, Fakes.headers("Content-Type", "application/javascript"), body));
        Fakes.drain(sc);

        assertEquals(2, found.stream().filter(s -> s.type.startsWith("AWS")).count(), "Distinct secrets lost: " + found.size());
        assertTrue(found.stream().allMatch(s -> !s.url.contains("SECRET123")), "Query string leaked into Secret.url");
    }

    @Test
    void restDataResponseIsNotGraphQLWithoutRequestSignal() throws Exception {
        List<burp.models.GraphQLEndpoint> found = new CopyOnWriteArrayList<>();
        GraphQLExtractor g = new GraphQLExtractor(found::add, (ep, schema) -> {});

        HttpRequest rest = Fakes.request("a.example", "GET", "https://a.example/api/users/5", "/api/users/5");
        Fakes.deliver(g, Fakes.response(rest, 200, Fakes.headers("Content-Type", "application/json"), "{\"data\":{\"id\":5}}"));
        HttpRequest gql = Fakes.request("a.example", "POST", "https://a.example/graphql", "/graphql");
        Fakes.deliver(g, Fakes.response(gql, 200, Fakes.headers("Content-Type", "application/json"), "{\"data\":{\"me\":{\"id\":5}}}"));
        Fakes.drain(g);

        assertEquals(1, found.size(), "Only the /graphql call is GraphQL: " + found.size());
        assertEquals("https://a.example/graphql", found.get(0).url);
    }
}
