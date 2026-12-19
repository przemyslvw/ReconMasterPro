package burp;

import burp.models.Technology;
import burp.modules.TechStackFingerprinter;
import burp.utils.CveDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class TechStackFingerprinterTest {

    private TechStackFingerprinter fingerprinter;

    @BeforeEach
    void setup() {
        CveDatabase cveDb = new CveDatabase();
        cveDb.load();
        fingerprinter = new TechStackFingerprinter(tech -> {}, cveDb);
        fingerprinter.loadSignatures();
    }

    @Test
    void detectsJQueryFromScriptTag() {
        String body = "<script src='/js/jquery-3.3.1.min.js'></script>";
        List<Technology> result = fingerprinter.detect("example.com",
            List.of("Content-Type: text/html"), body, List.of());
        assertTrue(result.stream().anyMatch(t -> t.name.equals("jQuery")));
    }

    @Test
    void extractsJQueryVersion() {
        String body = "<script src='/assets/jquery-1.9.0.min.js'></script>";
        List<Technology> result = fingerprinter.detect("example.com",
            List.of("Content-Type: text/html"), body, List.of());
        Technology jquery = result.stream()
            .filter(t -> t.name.equals("jQuery")).findFirst().orElse(null);
        assertNotNull(jquery);
        assertEquals("1.9.0", jquery.version);
    }

    @Test
    void detectsWordPressFromMetaTag() {
        String body = "<meta name=\"generator\" content=\"WordPress 6.1.1\">";
        List<Technology> result = fingerprinter.detect("example.com",
            List.of("Content-Type: text/html"), body, List.of());
        assertTrue(result.stream().anyMatch(t -> t.name.equals("WordPress")));
    }

    @Test
    void detectsPhpFromHeader() {
        List<String> headers = List.of(
            "HTTP/1.1 200 OK",
            "X-Powered-By: PHP/8.1.2"
        );
        List<Technology> result = fingerprinter.detect("example.com",
            headers, "", List.of());
        Technology php = result.stream()
            .filter(t -> t.name.equals("PHP")).findFirst().orElse(null);
        assertNotNull(php);
        assertEquals("8.1.2", php.version);
    }

    @Test
    void detectsWordPressFromCookie() {
        List<Technology> result = fingerprinter.detect("example.com",
            List.of(), "", List.of("wordpress_logged_in_abc123"));
        assertTrue(result.stream().anyMatch(t -> t.name.equals("WordPress")));
    }

    @Test
    void vulnerableJQueryGetsCveAttached() {
        String body = "<script src='/js/jquery-1.9.0.min.js'></script>";
        List<Technology> result = fingerprinter.detect("example.com",
            List.of(), body, List.of());
        Technology jquery = result.stream()
            .filter(t -> t.name.equals("jQuery")).findFirst().orElse(null);
        assertNotNull(jquery);
        assertFalse(jquery.cves.isEmpty(), "jQuery 1.9.0 powinien mieć CVE");
    }

    @Test
    void noDuplicateTechsForSameHost() {
        String body = "<script src='/js/jquery-3.3.1.min.js'></script>" +
                      "<script src='/lib/jquery-3.3.1.min.js'></script>";
        List<Technology> result = fingerprinter.detect("example.com",
            List.of(), body, List.of());
        long count = result.stream().filter(t -> t.name.equals("jQuery")).count();
        assertEquals(1, count);
    }

    // ── Regresja: CVE tylko dla znanej wersji, uzupełnienie wersji później ─

    private Technology find(List<Technology> list, String name) {
        return list.stream().filter(t -> t.name.equals(name)).findFirst().orElse(null);
    }

    @Test
    void versionlessDetectionHasNoCves() {
        Technology nginx = find(fingerprinter.detect("a.example",
            List.of("Server: nginx"), "", List.of()), "Nginx");
        assertNotNull(nginx);
        assertNull(nginx.version);
        assertTrue(nginx.cves.isEmpty(), "Unknown version must not inherit every CVE: " + nginx.cves.size());
    }

    @Test
    void laterVersionIsReportedAgainWithCveAssessment() {
        fingerprinter.detect("b.example", List.of("Server: nginx"), "", List.of());

        Technology again = find(fingerprinter.detect("b.example",
            List.of("Server: nginx/1.25.3"), "", List.of()), "Nginx");
        assertNotNull(again, "Version upgrade must be reported");
        assertEquals("1.25.3", again.version);

        assertNull(find(fingerprinter.detect("b.example",
            List.of("Server: nginx/1.25.3"), "", List.of()), "Nginx"), "Same version must not repeat");
    }

    @Test
    // Unit test of detect() only; the handler regression (empty body used to return early)
    // is PassiveHandlersTest.techFromHeadersAndCookiesIsFoundOnBodylessResponse.
    void detectFindsHeaderAndCookieTechWithEmptyBody() {
        List<Technology> found = fingerprinter.detect("c.example",
            List.of("X-Powered-By: PHP/8.1.2", "Set-Cookie: PHPSESSID=abc"), "", List.of("PHPSESSID"));
        assertNotNull(find(found, "PHP"));
    }

    // ── Regression: real sites (test 0003) ───────────────────────────

    private Set<String> names(List<String> headers, String body, List<String> cookies) {
        Set<String> out = new HashSet<>();
        for (Technology t : fingerprinter.detectAll("example.com", headers, body, cookies)) out.add(t.name);
        return out;
    }

    private Technology tech(String name, List<String> headers, String body, List<String> cookies) {
        return fingerprinter.detectAll("example.com", headers, body, cookies).stream()
            .filter(t -> t.name.equals(name)).findFirst().orElse(null);
    }

    /** baluarte.pl (Next.js): "ng-app" inside "#catalog-training-app" in JSON-LD. */
    @Test
    void angularIsNotDetectedFromWordsEndingInNgApp() {
        String body = "<script type=\"application/ld+json\">{\"@id\":\"https://acme.example/#catalog-training-app\"}</script>";
        assertFalse(names(List.of(), body, List.of()).contains("Angular"));
    }

    /** Review round 1: text inside another attribute's value, and '<' as a JS operator. */
    @Test
    void attributePatternsIgnoreAttributeValuesAndScriptOperators() {
        assertFalse(names(List.of(), "<meta name=\"description\" content=\"How ng-app works in legacy apps\">", List.of())
            .contains("Angular"));
        assertFalse(names(List.of(), "<a title='data-reactroot explained' href=\"/x\">x</a>", List.of()).contains("React"));
        assertFalse(names(List.of(), "for(var i=0;i<n;i++)console.warn(\"found ng-app in string\");", List.of())
            .contains("Angular"));
        assertFalse(names(List.of(), "if(a<b){var attrs=\"id class data-reactroot data-v\";}", List.of()).contains("React"));
    }

    @Test
    void attributePatternsAreFastOnLargeScripts() {
        String js = "for(var i=0;i<n;i++){x[i]=\"a b c\"}".repeat(20000) + "<div id=a class='b c'";
        long t0 = System.nanoTime();
        names(List.of(), js, List.of());
        assertTrue(System.nanoTime() - t0 < 2_000_000_000L, "detection took too long on a large script");
    }

    @Test
    void angularIsDetectedFromNgAppAttribute() {
        assertTrue(names(List.of(), "<html ng-app=\"shop\"><body></body></html>", List.of()).contains("Angular"));
        assertTrue(names(List.of(), "<div class=\"x\" data-ng-app>", List.of()).contains("Angular"));
    }

    /** Chatwoot bundle: a session-replay library lists React attribute names to ignore. */
    @Test
    void reactIsNotDetectedFromAttributeNameInScript() {
        String js = "var vs=new Set([\"id\",\"class\",\"data-reactid\",\"data-react-checksum\",\"data-reactroot\"]);";
        assertFalse(names(List.of(), js, List.of()).contains("React"));
    }

    @Test
    void reactIsDetectedFromReactRootAttribute() {
        assertTrue(names(List.of(), "<div id=\"app\" data-reactroot=\"\"><p>x</p></div>", List.of()).contains("React"));
    }

    @Test
    void docusaurusWithVersionFromGeneratorMeta() {
        Technology t = tech("Docusaurus", List.of(), "<meta name=\"generator\" content=\"Docusaurus v3.10.1\">", List.of());
        assertNotNull(t);
        assertEquals("3.10.1", t.version);
    }

    /** Review round 1: react-helmet adds attributes before name; content may come first. */
    @Test
    void generatorMetaInAnyAttributeOrder() {
        Technology a = tech("Docusaurus", List.of(), "<meta data-rh=\"true\" name=\"generator\" content=\"Docusaurus v3.10.1\">", List.of());
        assertNotNull(a);
        assertEquals("3.10.1", a.version);
        Technology b = tech("Docusaurus", List.of(), "<meta content='Docusaurus v2.4.3' name='generator'/>", List.of());
        assertNotNull(b);
        assertEquals("2.4.3", b.version);
        assertTrue(names(List.of(), "<meta content=\"Next.js\" name=\"generator\">", List.of()).contains("Next.js"));
    }

    @Test
    void nuxtFromAssetsOrState() {
        assertTrue(names(List.of(), "<script src=\"/_nuxt/entry.abc123.js\"></script>", List.of()).contains("Nuxt"));
        assertTrue(names(List.of(), "<script>window.__NUXT__ = {}</script>", List.of()).contains("Nuxt"));
    }

    @Test
    void nextJsFromGeneratorMetaOrAssets() {
        assertTrue(names(List.of(), "<meta name=\"generator\" content=\"Next.js\"/>", List.of()).contains("Next.js"));
        assertTrue(names(List.of(), "<script src=\"/_next/static/chunks/main.js\"></script>", List.of()).contains("Next.js"));
    }

    @Test
    void cloudflareFromServerHeaderOrCookie() {
        assertTrue(names(List.of("Server: cloudflare", "CF-RAY: a6c5811a9f292f91-WAW"), "", List.of()).contains("Cloudflare"));
        assertTrue(names(List.of(), "", List.of("__cf_bm")).contains("Cloudflare"));
        assertFalse(names(List.of("Server: nginx"), "", List.of("cf_session")).contains("Cloudflare"));
    }

    @Test
    void chatwootWithVersionFromConfig() {
        String body = "<script>window.chatwootConfig = {\"hostURL\":\"https://chat.acme.example\","
            + "\"FACEBOOK_API_VERSION\":\"v18.0\",\"APP_VERSION\":\"4.20.3\",\"VAPID_PUBLIC_KEY\":\"x\"}</script>";
        Technology t = tech("Chatwoot", List.of(), body, List.of("_chatwoot_session"));
        assertNotNull(t);
        assertEquals("4.20.3", t.version);
    }

    /** Review round 1: the version must come from chatwootConfig's own script. */
    @Test
    void chatwootVersionIsNotTakenFromAnotherScript() {
        String body = "<script>window.chatwootConfig = {\"a\":1};</script>"
            + "<script>var other={\"APP_VERSION\":\"9.9.9\"}</script>";
        Technology t = tech("Chatwoot", List.of(), body, List.of());
        assertNotNull(t);
        assertNull(t.version, "version from an unrelated script: " + t.version);
    }

    @Test
    void appVersionAloneIsNotChatwoot() {
        assertFalse(names(List.of(), "{\"APP_VERSION\":\"1.2.3\"}", List.of()).contains("Chatwoot"));
    }

    @Test
    void odooAndRailsFromPageMarkers() {
        assertTrue(names(List.of(), "<script>odoo.__session_info__ = {\"is_admin\": false}</script>", List.of()).contains("Odoo"));
        assertTrue(names(List.of(), "<meta name=\"csrf-param\" content=\"authenticity_token\" />", List.of()).contains("Ruby on Rails"));
    }
}
