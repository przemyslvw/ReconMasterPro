package burp;

import burp.models.CorsFinding;
import burp.utils.CorsPoCGenerator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class CorsPoCGeneratorTest {

    @Test
    void pocForReflectedWithCredentialsContainsFetch() {
        CorsFinding f = new CorsFinding(
            CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS,
            "example.com", "https://example.com/api/profile", "GET");
        f.responseAcao = "https://evil.attacker.com";
        f.testedOrigin = "https://evil.attacker.com";

        String poc = CorsPoCGenerator.generate(f);

        assertTrue(poc.contains("fetch"), "PoC musi zawierać fetch()");
        assertTrue(poc.contains("https://example.com/api/profile"), "PoC musi zawierać URL celu");
        assertTrue(poc.contains("credentials"), "PoC musi używać credentials");
        assertTrue(poc.contains("<!DOCTYPE html"), "PoC musi być pełnym dokumentem HTML");
    }

    @Test
    void pocForNullOriginContainsSandboxedIframe() {
        CorsFinding f = new CorsFinding(
            CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS,
            "example.com", "https://example.com/api/admin", "GET");
        f.responseAcao = "null";

        String poc = CorsPoCGenerator.generate(f);

        assertTrue(poc.contains("iframe"), "PoC dla null origin musi używać sandboxed iframe");
        assertTrue(poc.contains("sandbox"), "iframe musi mieć atrybut sandbox");
        assertTrue(poc.contains("https://example.com/api/admin"), "PoC musi zawierać URL celu");
    }

    @Test
    void pocForWildcardContainsFetch() {
        CorsFinding f = new CorsFinding(
            CorsFinding.IssueType.WILDCARD_ORIGIN,
            "example.com", "https://example.com/api/public", "GET");
        f.responseAcao = "*";

        String poc = CorsPoCGenerator.generate(f);

        assertTrue(poc.contains("fetch"), "PoC dla wildcard musi zawierać fetch()");
        assertFalse(poc.contains("credentials: 'include'"),
            "PoC dla wildcard bez ACAC nie powinien używać credentials");
    }

    @Test
    void pocContainsEvidenceComment() {
        CorsFinding f = new CorsFinding(
            CorsFinding.IssueType.REFLECTED_ORIGIN,
            "example.com", "https://example.com/api", "GET");
        f.responseAcao = "https://evil.attacker.com";
        f.testedOrigin = "https://evil.attacker.com";

        String poc = CorsPoCGenerator.generate(f);

        assertTrue(poc.contains("Access-Control-Allow-Origin"),
            "PoC musi zawierać dowód (nagłówek response)");
    }

    @Test
    void generatesValidHtmlForAllTypes() {
        for (CorsFinding.IssueType type : CorsFinding.IssueType.values()) {
            CorsFinding f = new CorsFinding(type, "example.com",
                "https://example.com/api", "GET");
            f.responseAcao = "*";
            String poc = CorsPoCGenerator.generate(f);
            assertNotNull(poc);
            assertFalse(poc.isBlank());
            assertTrue(poc.contains("</html>"), "PoC dla " + type + " musi być zamkniętym HTML");
        }
    }

    // ── Regresja: PoC musi być poprawnym JS i poprawnym null-origin ──────

    private static burp.models.CorsFinding finding(burp.models.CorsFinding.IssueType type, String url) {
        burp.models.CorsFinding f = new burp.models.CorsFinding(type, "example.com", url, "GET");
        f.responseAcao = "https://evil.attacker.com";
        f.responseAcac = "true";
        return f;
    }

    @Test
    void credentialedFetchHasValidArgumentList() {
        String poc = CorsPoCGenerator.generate(finding(
            burp.models.CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, "https://example.com/api/profile"));
        assertTrue(poc.contains("fetch('https://example.com/api/profile', { credentials: 'include' })"), poc);
    }

    @Test
    void nullOriginIframeHasOpaqueOriginAndUsesPostMessage() {
        String poc = CorsPoCGenerator.generate(finding(
            burp.models.CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS, "https://example.com/api/admin"));
        assertTrue(poc.contains("sandbox=\"allow-scripts\""), poc);
        assertFalse(poc.contains("allow-same-origin"), poc);
        assertTrue(poc.contains("postMessage"), poc);
        assertFalse(poc.contains("parent.document"), poc);
    }

    @Test
    void wildcardPocDoesNotSendCredentials() {
        String poc = CorsPoCGenerator.generate(finding(
            burp.models.CorsFinding.IssueType.CREDENTIALED_WILDCARD, "https://example.com/x"));
        assertFalse(poc.contains("credentials"), poc);
    }

    @Test
    void urlFromTrafficCannotBreakOutOfJsOrHtml() {
        String evil = "https://example.com/a'); alert(1); //</script><script>alert(2)</script>-->";
        String poc = CorsPoCGenerator.generate(finding(
            burp.models.CorsFinding.IssueType.REFLECTED_ORIGIN, evil));
        // The quote is escaped, so the string literal is not closed by the URL
        assertTrue(poc.contains("fetch('https://example.com/a\\'); alert(1); //\\x3c/script\\x3e"), poc);
        assertFalse(poc.contains("</script><script>alert(2)"), poc);
        assertEquals(1, poc.split("-->", -1).length - 1, "Only the PoC's own comment terminator may appear");
    }
}
