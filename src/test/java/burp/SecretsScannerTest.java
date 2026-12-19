package burp;

import burp.models.Secret;
import burp.modules.SecretsScanner;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class SecretsScannerTest {

    private SecretsScanner scanner;

    @BeforeEach
    void setup() {
        scanner = new SecretsScanner(secret -> {});
    }

    // ── Regex detekcja ────────────────────────────────────────────────

    @Test
    void detectsAwsAccessKey() {
        String body = "config.aws_key = 'AKIAIOSFODNN7REALKEY';";
        List<Secret> found = scanner.scan("example.com", "/app.js", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("AWS")));
    }

    @Test
    void detectsGitHubToken() {
        String body = "Authorization: Bearer ghp_16C7e42F292c6912E7710c838347Ae178B4a";
        List<Secret> found = scanner.scan("example.com", "/config.js", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("GitHub")));
    }

    @Test
    void detectsJwt() {
        String body = "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        List<Secret> found = scanner.scan("example.com", "/auth", body);
        assertTrue(found.stream().anyMatch(s -> s.type.equals("JWT")));
    }

    @Test
    void detectsPrivateKey() {
        String body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ...";
        List<Secret> found = scanner.scan("example.com", "/cert.pem", body);
        assertTrue(found.stream().anyMatch(s -> s.severity.equals("CRITICAL")));
    }

    @Test
    void detectsStripeLiveKey() {
        String body = "const stripe = require('stripe')('sk_live_4eC39HqLyjWDarjtT1zdp7dc');";
        List<Secret> found = scanner.scan("example.com", "/payment.js", body);
        Secret s = found.stream().filter(x -> x.type.contains("Stripe")).findFirst().orElse(null);
        assertNotNull(s);
        assertEquals("CRITICAL", s.severity);
    }

    @Test
    void stripeTestKeyIsLowerSeverity() {
        String body = "const key = 'sk_test_4eC39HqLyjWDarjtT1zdp7dc';";
        List<Secret> found = scanner.scan("example.com", "/payment.js", body);
        Secret s = found.stream().filter(x -> x.type.contains("Stripe")).findFirst().orElse(null);
        assertNotNull(s);
        assertNotEquals("CRITICAL", s.severity);
    }

    // Regression: captured value starts with `https://`. The false-positive
    // filter must NOT drop URL-prefixed secrets matched by legitimate patterns.
    @Test
    void detectsSlackWebhook() {
        // Token split across string literals so GitHub push protection doesn't
        // flag the source file as containing a real webhook. At runtime the
        // concatenated value is a full Slack URL that the regex matches.
        String token = "T12345678/B12345678/abcdef" + "ghijklmnopqrstuvwx";
        String body = "const webhook = 'https://hooks.slack.com/services/" + token + "';";
        List<Secret> found = scanner.scan("example.com", "/config.js", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("Slack Webhook")),
            "Slack Webhook URL must be flagged");
    }

    @Test
    void detectsCredentialsInUrl() {
        String body = "DB_URL = 'https://admin:Sup3rSecretPass@db.acme.io/prod'";
        List<Secret> found = scanner.scan("acme.io", "/config.js", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("Credentials in URL")),
            "URL with embedded credentials must be flagged");
    }

    // ── Context-aware filtering ───────────────────────────────────────

    @Test
    void ignoresExampleAwsKey() {
        // oficjalny przykład z dokumentacji AWS — nie jest prawdziwym kluczem
        String body = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE";
        List<Secret> found = scanner.scan("example.com", "/readme.html", body);
        assertTrue(found.stream().noneMatch(s -> s.type.contains("AWS")),
            "EXAMPLE key nie powinien być flagowany");
    }

    @Test
    void ignoresPlaceholderValues() {
        String body = "api_key = 'your_api_key_here'";
        List<Secret> found = scanner.scan("example.com", "/docs.html", body);
        assertTrue(found.isEmpty());
    }

    @Test
    void ignoresXxxPlaceholders() {
        String body = "token = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'";
        List<Secret> found = scanner.scan("example.com", "/config.js", body);
        assertTrue(found.isEmpty());
    }

    // ── Entropy detekcja ─────────────────────────────────────────────

    @Test
    void detectsHighEntropyApiKeyByContext() {
        // brak pasującego regex, ale "api_key=" + wysoka entropia
        String body = "api_key = \"wJalrXUtnFEMIK7MDENGbPxRfiCYREALKEY123\"";
        List<Secret> found = scanner.scan("example.com", "/config.js", body);
        assertTrue(found.stream().anyMatch(s -> s.detectedBy.equals("entropy")));
    }

    @Test
    void doesNotFlagLowEntropyContextualValue() {
        // kontekst jest, ale wartość niska entropia → nie flaguj
        String body = "api_key = \"development\"";
        List<Secret> found = scanner.scan("example.com", "/config.js", body);
        assertTrue(found.stream().noneMatch(s -> s.detectedBy.equals("entropy")));
    }

    // ── Severity i redakcja ───────────────────────────────────────────

    @Test
    void secretValueIsRedacted() {
        String body = "const key = 'AKIAIOSFODNN7HFXJMYQ';";
        List<Secret> found = scanner.scan("example.com", "/app.js", body);
        assertFalse(found.isEmpty());
        Secret s = found.get(0);
        assertTrue(s.value.contains("..."), "Wartość powinna być zredagowana: " + s.value);
        assertFalse(s.value.equals(s.fullValue));
    }

    @Test
    void contextIsExtracted() {
        String body = "let secret = 'AKIAIOSFODNN7HFXJMYQ'; // aws key";
        List<Secret> found = scanner.scan("example.com", "/app.js", body);
        assertFalse(found.isEmpty());
        assertFalse(found.get(0).context.isEmpty());
    }

    // ── Regresja: kontekst nie może zawierać pełnego sekretu ──────────

    @Test
    void contextDoesNotContainFullSecret() {
        String key = "AKIAIOSFODNN7HFXJMYQ";
        String body = "let secret = '" + key + "'; // aws key";
        List<Secret> found = scanner.scan("example.com", "/app.js", body);
        assertFalse(found.isEmpty());
        for (Secret s : found) {
            assertFalse(s.context.contains(key), "Kontekst zawiera pełny sekret: " + s.context);
            assertTrue(s.context.contains(s.value), "Kontekst powinien mieć wersję zredagowaną: " + s.context);
        }
    }

    @Test
    void contextRedactsOtherSecretsNearby() {
        String keyId = "AKIAIOSFODNN7HFXJMYQ";
        String body = "aws_key_id='" + keyId + "' api_key='Zx9kQ2mV8rT4wL7pN3bH6yJ1cF5dS0aG'";
        List<Secret> found = scanner.scan("example.com", "/app.js", body);
        assertTrue(found.size() >= 2, "Oczekiwano dwóch sekretów: " + found.size());
        for (Secret s : found) {
            for (Secret other : found) {
                assertFalse(s.context.contains(other.fullValue),
                    "Kontekst " + s.type + " zawiera pełną wartość " + other.type + ": " + s.context);
            }
        }
    }

    @Test
    void redactionNeverRevealsWholeShortSecret() {
        String v = "abcdefghij12";   // 12 znaków
        String r = Secret.redact(v);
        assertFalse(r.replace("...", "").equals(v), r);
        assertTrue(r.replace("...", "").length() <= v.length() / 2, r);
    }

    // ── Regresja (agy): powtórzony sekret, PEM, fragment na krawędzi okna ─

    @Test
    void repeatedSecretInContextIsRedactedEverywhere() {
        String v = "Zx9kQ2mV8rT4wL7pN3bH6yJ1cF5dS0aG";
        for (Secret s : scanner.scan("h", "/u", "api_key='" + v + "'; send('" + v + "');")) {
            assertFalse(s.context.contains(v), s.context);
        }
    }

    @Test
    void privateKeyContextHasNoKeyMaterial() {
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw";
        List<Secret> found = scanner.scan("h", "/u", pem);
        assertFalse(found.isEmpty());
        for (Secret s : found) assertFalse(s.context.contains("MIIEowIBAAKCAQEAu1SU1"), s.context);
    }

    @Test
    void fragmentCutByWindowEdgeIsRedacted() {
        String v = "Zx9kQ2mV8rT4wL7pN3bH6yJ1cF5dS0aG";
        String w = "prefix text " + v.substring(0, 12);
        String out = burp.modules.SecretsScannerAccess.redactEdge(w, v);
        assertFalse(out.contains(v.substring(0, 12)), out);
    }

    // ── Regresja (agy runda 2) ──────────────────────────────────────────

    @Test
    void genericPkcs8KeyMaterialIsNotInContext() {
        String pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        List<Secret> found = scanner.scan("h", "/u", pem);
        assertFalse(found.isEmpty());
        for (Secret s : found) assertFalse(s.context.contains("MIIEvQIBADANBgkq"), s.context);
    }

    @Test
    void keyInJsonStringWithEscapedLineBreaksIsNotInNeighbourContext() {
        // Service-account JSON: the PEM line breaks are the two characters backslash and n.
        // The AWS key comes first, so its context window reaches into the key material.
        String body = "{\"api_key\":\"AKIAIOSFODNN7HFXJMYQ\",\"private_key\":\"-----BEGIN PRIVATE KEY-----"
            + "\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\\nAgEAAoIBAQC7VJTUt9Us8cKj\\n-----END PRIVATE KEY-----\\n\"}";
        List<Secret> found = scanner.scan("h", "/u", body);
        assertTrue(found.stream().anyMatch(s -> s.fullValue.startsWith("AKIA")), found.toString());
        for (Secret s : found) {
            assertFalse(s.context.contains("MIIEvQ"), s.type + ": " + s.context);
            assertFalse(s.context.contains("AgEAAoIBAQC7VJTUt9Us8cKj"), s.type + ": " + s.context);
        }
    }

    @Test
    void neighbouringSecretCutByWindowDoesNotLeakFragment() {
        String aws = "AKIAIOSFODNN7HFXJMYQ";
        String gh = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A";
        String body = "token='" + aws + "' " + "x".repeat(40) + " gh='" + gh + "'";
        for (Secret s : scanner.scan("h", "/u", body)) {
            assertFalse(s.context.contains(gh.substring(0, 12)), "GitHub token fragment in " + s.type + ": " + s.context);
            assertFalse(s.context.contains(aws.substring(aws.length() - 12)), "AWS key fragment in " + s.type + ": " + s.context);
        }
    }

    @Test
    void encryptedDsaAndPgpKeysAreDetectedAndTheirMaterialHidden() {
        for (String header : new String[]{"-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----BEGIN DSA PRIVATE KEY-----",
                                          "-----BEGIN PGP PRIVATE KEY BLOCK-----"}) {
            String body = header + "\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI+CLOyS56YyCFGeJZ\n"
                + " gh='ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A'";
            List<Secret> found = scanner.scan("h", "/u", body);
            assertTrue(found.stream().anyMatch(s -> s.type.contains("Private Key")), header);
            for (Secret s : found) assertFalse(s.context.contains("CLOyS56YyCFGeJZ"), s.type + ": " + s.context);
        }
    }

    // ── Regression: real sites (test 0003) ───────────────────────────

    /** JSON-LD from baluarte.pl: one URL ran into the next "@id" key and looked like user:pass@host. */
    @Test
    void jsonLdUrlsAreNotCredentials() {
        String body = "{\"@context\":\"https://schema.org\",\"@graph\":[{\"@type\":\"Organization\","
            + "\"sameAs\":[\"https://www.linkedin.com/company/acme-lab\",\"https://github.com/acme-lab\"],"
            + "\"founder\":{\"@id\":\"https://acme.example/#founder\"}},{\"@type\":\"Offer\","
            + "\"availability\":\"https://schema.org/InStock\",\"url\":\"https://acme.example/#pricing\","
            + "\"offeredBy\":{\"@id\":\"https://acme.example/#org\"}}]}";
        List<Secret> found = scanner.scan("acme.example", "/", body);
        assertTrue(found.stream().noneMatch(s -> s.type.contains("Credentials in URL")),
            () -> "JSON-LD must not be read as credentials: " + found);
    }

    @Test
    void jsonLdLikeConnectionStringsAreNotCredentials() {
        // Old patterns ran over spaces, quotes and braces: "postgres://see the docs","next":{...,"@id"
        // and a JS template literal that only builds a connection string.
        String body = "{\"docs\":\"postgres://see the docs\",\"next\":{\"title\":\"x\",\"@id\":\"y\"}} "
            + "const uri = `mongodb://${user}:${pass}@${host}/db`;";
        List<Secret> found = scanner.scan("acme.example", "/app.js", body);
        assertTrue(found.stream().noneMatch(s -> s.type.contains("Connection String")),
            () -> "text around a scheme must not be read as a connection string: " + found);
    }

    /** Test 0004: "apiKey: this.webWidgetAPIKey" in Chatwoot's dashboard bundle. */
    @Test
    void codeExpressionAfterKeyIsNotASecret() {
        // Both values have entropy above the default 4.0 threshold, like the one seen (4.08).
        String body = "e.channel.provider_config={api_key:this.webWidgetInboxAPIKey,secret_key:e.inbox.hmacSecretKeyJWT};";
        List<Secret> found = scanner.scan("chat.example", "/dashboard.js", body);
        assertTrue(found.isEmpty(), () -> "code read as a secret: " + found);
    }

    @Test
    void dottedTokensAreStillSecrets() {
        String body = "access_token = \"ya29.a0AfH6SMBx3kQ9Lp2Zr7Tn4Vw8YdE1cF\"";
        List<Secret> found = scanner.scan("api.example", "/cfg.js", body);
        assertTrue(found.stream().anyMatch(s -> s.fullValue.startsWith("ya29.")), () -> found.toString());
    }

    @Test
    void credentialsWithSubDelimitersInPasswordAreStillFound() {
        String body = "url: \"https://deploy:p,a;ss(w)rd!@ci.acme.io/hook\"";
        List<Secret> found = scanner.scan("acme.io", "/config.js", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("Credentials in URL")), () -> found.toString());
    }

    @Test
    void postgresConnectionStringIsStillFound() {
        String body = "DATABASE_URL=postgresql://app:Xk9pQ2mZ@db.internal:5432/prod";
        List<Secret> found = scanner.scan("acme.io", "/env", body);
        assertTrue(found.stream().anyMatch(s -> s.type.contains("PostgreSQL")), () -> found.toString());
    }
}
