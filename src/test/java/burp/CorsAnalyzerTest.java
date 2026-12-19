package burp;

import burp.models.CorsFinding;
import burp.utils.CorsAnalyzer;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class CorsAnalyzerTest {

    @Test
    void returnsEmptyWhenNoCorsHeaders() {
        Map<String, String> headers = Map.of("Content-Type", "application/json");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isEmpty());
    }

    @Test
    void returnsEmptyWhenAcaoAbsent() {
        Map<String, String> headers = Map.of("Access-Control-Allow-Credentials", "true");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isEmpty());
    }

    @Test
    void detectsWildcardOrigin() {
        Map<String, String> headers = Map.of("Access-Control-Allow-Origin", "*");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.WILDCARD_ORIGIN, result.get().type);
        assertEquals("LOW", result.get().severity);
    }

    @Test
    void detectsCredentialedWildcard() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "*",
            "Access-Control-Allow-Credentials", "true"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.CREDENTIALED_WILDCARD, result.get().type);
        assertEquals("MEDIUM", result.get().severity);
    }

    @Test
    void detectsNullOrigin() {
        Map<String, String> headers = Map.of("Access-Control-Allow-Origin", "null");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.NULL_ORIGIN, result.get().type);
        assertEquals("HIGH", result.get().severity);
    }

    @Test
    void detectsNullOriginWithCredentials() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "null",
            "Access-Control-Allow-Credentials", "true"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS, result.get().type);
        assertEquals("CRITICAL", result.get().severity);
    }

    @Test
    void detectsReflectedOriginWhenAcaoMatchesSentOrigin() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "https://evil.attacker.com"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, "https://evil.attacker.com");
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.REFLECTED_ORIGIN, result.get().type);
        assertEquals("HIGH", result.get().severity);
        assertEquals("https://evil.attacker.com", result.get().testedOrigin);
    }

    @Test
    void detectsReflectedOriginWithCredentials() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "https://evil.attacker.com",
            "Access-Control-Allow-Credentials", "true"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, "https://evil.attacker.com");
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, result.get().type);
        assertEquals("CRITICAL", result.get().severity);
    }

    @Test
    void noFindingWhenAcaoDoesNotMatchSentOrigin() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "https://example.com"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, "https://evil.attacker.com");
        assertTrue(result.isEmpty());
    }

    @Test
    void noFindingWhenAcaoMatchesOwnHost() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "https://example.com"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isEmpty());
    }

    @Test
    void headerNameIsCaseInsensitive() {
        Map<String, String> headers = new HashMap<>();
        headers.put("access-control-allow-origin", "*");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.WILDCARD_ORIGIN, result.get().type);
    }

    @Test
    void acaValueCaseInsensitive() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "null",
            "Access-Control-Allow-Credentials", "True"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, null);
        assertTrue(result.isPresent());
        assertEquals(CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS, result.get().type);
    }

    @Test
    void reflectedWithCredentialsTakesPriorityOverWildcard() {
        Map<String, String> headers = Map.of(
            "Access-Control-Allow-Origin", "https://evil.attacker.com",
            "Access-Control-Allow-Credentials", "true"
        );
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api", "GET",
                headers, "https://evil.attacker.com");
        assertEquals(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, result.get().type);
    }

    @Test
    void findingContainsCorrectUrl() {
        Map<String, String> headers = Map.of("Access-Control-Allow-Origin", "*");
        Optional<CorsFinding> result =
            CorsAnalyzer.analyze("example.com", "https://example.com/api/users", "POST",
                headers, null);
        assertEquals("https://example.com/api/users", result.get().url);
        assertEquals("POST", result.get().method);
        assertEquals("*", result.get().responseAcao);
    }

    // ── Regresja: klasyfikacja sond aktywnych ──────────────────────────

    private static java.util.Map<String, String> acao(String origin, boolean creds) {
        java.util.Map<String, String> h = new java.util.HashMap<>();
        h.put("access-control-allow-origin", origin);
        if (creds) h.put("access-control-allow-credentials", "true");
        return h;
    }

    @Test
    void reflectedNullProbeIsNullOriginNotReflected() {
        var f = CorsAnalyzer.analyze("example.com", "https://example.com/a", "GET", acao("null", true), "null");
        assertEquals(CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS, f.orElseThrow().type);
    }

    @Test
    void trustedSubdomainIsWeakerClass() {
        var f = CorsAnalyzer.analyze("example.com", "https://example.com/a", "GET",
            acao("https://evil.example.com", true), "https://evil.example.com");
        assertEquals(CorsFinding.IssueType.TRUSTED_SUBDOMAIN_CREDENTIALS, f.orElseThrow().type);
        assertEquals("MEDIUM", f.orElseThrow().severity);
    }

    @Test
    void suffixMatchStaysCriticalBecauseAttackerCanRegisterIt() {
        var f = CorsAnalyzer.analyze("example.com", "https://example.com/a", "GET",
            acao("https://example.com.evil.attacker.com", true), "https://example.com.evil.attacker.com");
        assertEquals(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, f.orElseThrow().type);
    }

    // ── Regression: real sites (test 0003) ───────────────────────────

    private static Optional<CorsFinding> passive(String url, String contentType) {
        Map<String, String> h = new HashMap<>();
        h.put("access-control-allow-origin", "*");
        if (contentType != null) h.put("content-type", contentType);
        return CorsAnalyzer.analyze("cdn.example", url, "GET", h, null);
    }

    @Test
    void passiveWildcardOnStaticAssetsIsNotReported() {
        assertTrue(passive("https://fonts.gstatic.com/s/inter/v21/x.woff2", "font/woff2").isEmpty());
        assertTrue(passive("https://fonts.googleapis.com/css2?family=Inter", "text/css; charset=utf-8").isEmpty());
        assertTrue(passive("https://chat.example/audio/widget/ding.mp3", null).isEmpty());
        assertTrue(passive("https://stats.example/script.js", "application/javascript").isEmpty());
    }

    @Test
    void passiveWildcardOnApiIsStillReported() {
        Optional<CorsFinding> f = passive("https://stats.example/api/send", "application/json");
        assertTrue(f.isPresent());
        assertEquals(CorsFinding.IssueType.WILDCARD_ORIGIN, f.get().type);
    }

    /** Review round 1: an explicit data type wins over a static-looking extension. */
    @Test
    void passiveWildcardOnJsonWithStaticExtensionIsReported() {
        assertTrue(passive("https://api.example/api/locations.map", "application/json").isPresent());
        assertTrue(passive("https://api.example/export.js", "application/json; charset=utf-8").isPresent());
    }

    @Test
    void activeProbeWildcardOnStaticAssetIsReported() {
        Map<String, String> h = new HashMap<>();
        h.put("access-control-allow-origin", "*");
        h.put("content-type", "font/woff2");
        Optional<CorsFinding> f = CorsAnalyzer.analyze("cdn.example", "https://cdn.example/f.woff2", "GET", h,
            "https://evil.example");
        assertTrue(f.isPresent());
        assertEquals(CorsFinding.IssueType.WILDCARD_ORIGIN, f.get().type);
    }

    @Test
    void credentialedWildcardOnStaticAssetIsStillReported() {
        Map<String, String> h = new HashMap<>();
        h.put("access-control-allow-origin", "*");
        h.put("access-control-allow-credentials", "true");
        h.put("content-type", "application/javascript");
        Optional<CorsFinding> f = CorsAnalyzer.analyze("cdn.example", "https://cdn.example/a.js", "GET", h, null);
        assertTrue(f.isPresent());
        assertEquals(CorsFinding.IssueType.CREDENTIALED_WILDCARD, f.get().type);
    }
}
