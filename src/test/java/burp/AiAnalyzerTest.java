package burp;

import burp.models.*;
import burp.modules.AiAnalyzer;
import burp.utils.SettingsManager;
import burp.utils.AiProvider;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

public class AiAnalyzerTest {

    private Map<String, String> configStore;
    private MontoyaApi fakeApi;
    private SettingsManager settings;

    // Suppliers lists
    private List<Endpoint> endpoints;
    private List<Technology> technologies;
    private List<Secret> secrets;
    private List<CorsFinding> corsFindings;
    private List<CloudAsset> cloudAssets;
    private List<GraphQLEndpoint> graphqlEndpoints;

    private AiAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        configStore = new HashMap<>();
        
        Preferences fakePreferences = (Preferences) Proxy.newProxyInstance(
            Preferences.class.getClassLoader(),
            new Class<?>[]{Preferences.class},
            (proxy, method, args) -> {
                if ("setString".equals(method.getName())) {
                    configStore.put((String) args[0], (String) args[1]);
                    return null;
                } else if ("getString".equals(method.getName())) {
                    return configStore.get((String) args[0]);
                }
                return null;
            }
        );

        Persistence fakePersistence = (Persistence) Proxy.newProxyInstance(
            Persistence.class.getClassLoader(),
            new Class<?>[]{Persistence.class},
            (proxy, method, args) -> {
                if ("preferences".equals(method.getName())) {
                    return fakePreferences;
                }
                return null;
            }
        );

        fakeApi = (MontoyaApi) Proxy.newProxyInstance(
            MontoyaApi.class.getClassLoader(),
            new Class<?>[]{MontoyaApi.class},
            (proxy, method, args) -> {
                if ("persistence".equals(method.getName())) {
                    return fakePersistence;
                }
                return null;
            }
        );

        settings = new SettingsManager(fakeApi);

        endpoints = new ArrayList<>();
        technologies = new ArrayList<>();
        secrets = new ArrayList<>();
        corsFindings = new ArrayList<>();
        cloudAssets = new ArrayList<>();
        graphqlEndpoints = new ArrayList<>();

        analyzer = new AiAnalyzer(
            settings,
            () -> endpoints,
            () -> technologies,
            () -> secrets,
            () -> corsFindings,
            () -> cloudAssets,
            () -> graphqlEndpoints
        );
    }

    @Test
    void systemPromptIncludesCoreHeadings() {
        String prompt = analyzer.buildSystemPrompt();
        assertNotNull(prompt);
        assertTrue(prompt.contains("# Risk Summary"));
        assertTrue(prompt.contains("# Recommended Attack Paths"));
        assertTrue(prompt.contains("# PoC Commands & Scripts"));
        assertTrue(prompt.contains("Write in English"));
        // BApp Store extensions serve an international audience: no Polish in the prompt.
        assertFalse(prompt.matches("(?s).*[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ].*"), prompt);
    }

    /**
     * Regression (test 0003): the model reported file uploads, open redirects and missing CSP/HSTS
     * that no finding showed (the site sends a full set of security headers).
     */
    @Test
    void systemPromptLimitsClaimsToTheFindings() {
        String prompt = analyzer.buildSystemPrompt();
        assertTrue(prompt.contains("only when a finding below shows it"), prompt);
        assertTrue(prompt.contains("does not include response security headers"), prompt);
        assertTrue(prompt.contains("leads to verify, not confirmed vulnerabilities"), prompt);
    }

    @Test
    void contextDropsHostFragmentCutAtTheEnd() {
        String ctx = AiAnalyzer.contextForPrompt("...<script>var cfg={db:'jenkins.corp-int...", true, true);
        assertFalse(ctx.contains("jenkins"), ctx);
        assertFalse(ctx.contains("corp-int"), ctx);
        assertTrue(ctx.endsWith("db:'..."), ctx);
    }

    @Test
    void contextDropsFragmentCutAtTheStart() {
        String ctx = AiAnalyzer.contextForPrompt("...rp-internal.net/admin' rel=x>", false, true);
        assertFalse(ctx.contains("internal"), ctx);
        assertTrue(ctx.startsWith("...'"), ctx);
    }

    @Test
    void contextMasksUrlParameterValuesWhenSecretMaskingIsOn() {
        String raw = "<img src=\"https://h.example/logo.png?AWSAccessKeyId=AKIAI...&Signature=SIGSECRET\"> "
            + "<a href=\"/login#access_token=FRAGMENTSECRET\">";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        assertFalse(ctx.contains("SIGSECRET"), ctx);
        assertFalse(ctx.contains("FRAGMENTSECRET"), ctx);
        assertTrue(ctx.contains("Signature=***"), ctx);
        assertTrue(ctx.contains("access_token=***"), ctx);
    }

    @Test
    void contextIsUnchangedWhenMaskingIsOff() {
        String raw = "...x?Signature=SIGSECRET db:'jenkins.corp-int...";
        assertEquals(raw, AiAnalyzer.contextForPrompt(raw, false, false));
    }

    @Test
    void promptCarriesNoSignatureOrCutHostFromSecretContext() {
        settings.setAiMaskSecrets(true);
        settings.setAiMaskDomains(true);
        secrets.add(new Secret("AWS Access Key ID", "CRITICAL", "AKIAIOSFODNN7HFXJMYQ",
            // The URL sits inside the context, not on its cut edge, so only parameter
            // masking (not edge-fragment removal) can keep the signature out.
            "...ader <img src=\"https://cdn.example.org/logo.png?AWSAccessKeyId=AKIAI...&Signature=SIGSECRET\"> "
                + "<script>var cfg={db:'jenkins.corp-int...",
            "127.0.0.1", "http://127.0.0.1:18080/", "regex"));

        String prompt = analyzer.buildUserPrompt();

        assertFalse(prompt.contains("SIGSECRET"), prompt);
        assertTrue(prompt.contains("Signature=***"), prompt);
        assertFalse(prompt.contains("jenkins"), prompt);
        assertFalse(prompt.contains("AKIAIOSFODNN7HFXJMYQ"), prompt);
    }

    @Test
    void corsProbeOriginStaysReadableWhileTargetIsPseudonymised() {
        settings.setAiMaskDomains(true);
        CorsFinding f = new CorsFinding(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS,
            "shop.client.example", "https://shop.client.example/api/cors", "GET");
        f.testedOrigin = "https://evil.attacker.com";
        f.responseAcao = "https://evil.attacker.com";
        f.responseAcac = "true";
        corsFindings.add(f);

        String prompt = analyzer.buildUserPrompt();

        assertFalse(prompt.contains("shop.client.example"), prompt);
        assertTrue(prompt.contains("| https://evil.attacker.com | https://evil.attacker.com |"), prompt);
    }

    @Test
    void targetNameInsideProbeOriginIsStillMasked() {
        settings.setAiMaskDomains(true);
        CorsFinding f = new CorsFinding(CorsFinding.IssueType.REFLECTED_ORIGIN,
            "shop.client.example", "https://shop.client.example/api/cors", "GET");
        f.testedOrigin = "https://shop.client.example.evil.attacker.com";
        f.responseAcao = "https://shop.client.example.evil.attacker.com";
        corsFindings.add(f);

        String prompt = analyzer.buildUserPrompt();

        assertFalse(prompt.contains("shop.client.example"), prompt);
        assertFalse(prompt.contains("client.example"), prompt);
        assertTrue(prompt.contains(".evil.attacker.com"), prompt);
    }

    @Test
    void hasFindingsIsFalseWhenEverySelectedModuleIsEmpty() {
        assertFalse(analyzer.hasFindings(true, true, true, true, true, true));
    }

    @Test
    void hasFindingsCountsOnlySelectedModules() {
        endpoints.add(new Endpoint("target.com", "GET", "/api", 200));

        assertTrue(analyzer.hasFindings(true, false, false, false, false, false));
        assertFalse(analyzer.hasFindings(false, true, true, true, true, true),
            "Endpoints exist but the Endpoints module is not selected");
    }

    @Test
    void interestingEndpointsSortedAndLimited() {
        for (int i = 1; i <= 105; i++) {
            Endpoint ep = new Endpoint("example.com", "GET", "/path" + i, 200);
            ep.riskScore = i;
            endpoints.add(ep);
        }

        String report = analyzer.buildUserPrompt();
        assertNotNull(report);

        // Since we sort by riskScore descending, top 100 should be included.
        // /path105 should be there. /path1 should be excluded.
        assertTrue(report.contains("/path105"));
        assertFalse(report.contains("/path1 |"));
    }

    @Test
    void domainMaskingOpSecConvertsHosts() {
        settings.setAiMaskDomains(true);

        endpoints.add(new Endpoint("target.com", "GET", "/api", 200));
        endpoints.add(new Endpoint("api.target.com", "POST", "/login", 200));
        endpoints.add(new Endpoint("192.168.1.100", "GET", "/status", 200));

        Map<String, String> hostMap = analyzer.buildOpSecHostMap();

        assertEquals("192.0.2.1", hostMap.get("192.168.1.100"));
        assertTrue(hostMap.get("target.com").startsWith("target-"));
        assertTrue(hostMap.get("api.target.com").startsWith("target-"));
        assertNotEquals(hostMap.get("target.com"), hostMap.get("api.target.com"));

        String text = "Contact api.target.com or target.com or 192.168.1.100";
        String masked = analyzer.maskText(text, hostMap);

        assertFalse(masked.contains("target.com"));
        assertFalse(masked.contains("192.168.1.100"));
        assertTrue(masked.contains(hostMap.get("api.target.com")));
        assertTrue(masked.contains(hostMap.get("target.com")));
        assertTrue(masked.contains("192.0.2.1"));
    }

    @Test
    void secretRedactionBasedOnSettings() {
        Secret sec = new Secret("Slack Webhook", "HIGH", "xoxb-123456789-abcdef", "token context", "target.com", "/url", "regex");
        secrets.add(sec);

        settings.setAiMaskSecrets(true);
        String reportWithMask = analyzer.buildUserPrompt();
        assertTrue(reportWithMask.contains(Secret.redact("xoxb-123456789-abcdef")));
        assertFalse(reportWithMask.contains("xoxb-123456789-abcdef"));

        settings.setAiMaskSecrets(false);
        String reportNoMask = analyzer.buildUserPrompt();
        assertTrue(reportNoMask.contains("xoxb-123456789-abcdef"));
    }

    @Test
    void aggregatesAllPanelTypes() {
        settings.setAiMaskDomains(false);

        Technology tech = new Technology("Apache", "Web Server", "myhost.com");
        CveEntry cve = new CveEntry();
        cve.cve_id = "CVE-2024-1234";
        cve.cvss = 9.8;
        cve.severity = "CRITICAL";
        cve.description = "RCE in apache";
        tech.cves.add(cve);
        technologies.add(tech);

        corsFindings.add(new CorsFinding(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, "myhost.com", "http://myhost.com/cors", "GET"));

        GraphQLEndpoint gql = new GraphQLEndpoint("myhost.com", "http://myhost.com/graphql", "path");
        gql.introspectionEnabled = true;
        graphqlEndpoints.add(gql);

        cloudAssets.add(new CloudAsset(CloudProvider.S3, "my-bucket", "http://s3.amazonaws.com/my-bucket", "http://myhost.com", "body"));

        String report = analyzer.buildUserPrompt();

        assertTrue(report.contains("Apache"));
        assertTrue(report.contains("CVE-2024-1234"));
        assertTrue(report.contains("REFLECTED_ORIGIN_CREDENTIALS"));
        assertTrue(report.contains("Introspection Enabled"));
        assertTrue(report.contains("my-bucket"));
    }

    @Test
    void selectivePromptInclusion() {
        settings.setAiMaskDomains(false);

        Technology tech = new Technology("Apache", "Web Server", "myhost.com");
        technologies.add(tech);

        endpoints.add(new Endpoint("myhost.com", "GET", "/api", 200));

        // Let's call with only endpoints and tech excluded
        String reportExcluding = analyzer.buildUserPrompt(false, false, true, true, true, true);
        assertFalse(reportExcluding.contains("Detected Technologies"));
        assertFalse(reportExcluding.contains("## 🔗 Endpoints"));

        // Let's call with endpoints included and tech excluded
        String reportOnlyEndpoints = analyzer.buildUserPrompt(true, false, false, false, false, false);
        assertTrue(reportOnlyEndpoints.contains("## 🔗 Endpoints"));
        assertFalse(reportOnlyEndpoints.contains("Detected Technologies"));
        assertFalse(reportOnlyEndpoints.contains("Secrets"));
    }

    // ── Regresja: mapowanie hostów nie może trafić do dostawcy AI ────

    @Test
    void maskedPromptDoesNotContainRealHosts() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("internal.bank.example", "GET", "/admin", 200));
        endpoints.add(new Endpoint("10.20.30.40", "GET", "/status", 200));

        String prompt = analyzer.buildUserPrompt();

        assertFalse(prompt.contains("internal.bank.example"), prompt);
        assertFalse(prompt.contains("10.20.30.40"), prompt);
        assertTrue(analyzer.getLastHostMap().get("internal.bank.example").matches("target-\\d+\\.local"));
    }

    @Test
    void unmaskRestoresHostsWithoutPrefixCollisions() {
        Map<String, String> hostMap = new HashMap<>();
        for (int i = 1; i <= 11; i++) hostMap.put("host" + i + ".example", "target-" + i + ".local");
        hostMap.put("10.0.0.5", "192.0.2.1");

        String response = "Try curl https://target-11.local/api and target-1.local, then nmap 192.0.2.1.";
        String unmasked = analyzer.unmaskText(response, hostMap);

        assertEquals("Try curl https://host11.example/api and host1.example, then nmap 10.0.0.5.", unmasked);
    }

    @Test
    void maskingIsSinglePassAndDoesNotChainReplacements() {
        // The longer key is replaced first; its placeholder is itself a (shorter) key.
        // Sequential replacement used to chain: aa.example.com -> b.example -> target-2.local
        Map<String, String> hostMap = new HashMap<>();
        hostMap.put("aa.example.com", "b.example");
        hostMap.put("b.example", "target-2.local");

        assertEquals("b.example", analyzer.maskText("aa.example.com", hostMap));
    }

    @Test
    void unmappedSubdomainLabelsAreNotLeaked() {
        Map<String, String> hostMap = Map.of("bank.example", "target-1.local");
        String masked = analyzer.maskText("see https://internal-admin.bank.example/x", hostMap);
        assertFalse(masked.contains("internal-admin"), masked);
        assertTrue(masked.matches("see https://s\\d+\\.target-1\\.local/x"), masked);
    }

    @Test
    void absorbedSubdomainIsRestoredExactlyInTheResponse() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("bank.example", "GET", "/", 200));
        secrets.add(new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "via internal-admin.bank.example",
            "bank.example", "https://bank.example/", "regex"));
        String prompt = analyzer.buildUserPrompt();
        assertFalse(prompt.contains("internal-admin"), prompt);
        // The model echoes the prompt's placeholders; unmasking must restore the exact name.
        assertTrue(analyzer.unmaskWith(prompt, analyzer.getLastUnmaskMap()).contains("internal-admin.bank.example"));
    }

    @Test
    void mappedSubdomainWinsOverParent() {
        Map<String, String> hostMap = Map.of("bank.example", "target-1.local", "api.bank.example", "target-2.local");
        assertEquals("https://target-2.local/", analyzer.maskText("https://api.bank.example/", hostMap));
    }

    @Test
    void suffixProbeOriginIsMaskedAndUnmaskedBack() {
        Map<String, String> hostMap = Map.of("bank.example", "target-1.local");
        String masked = analyzer.maskText("Origin https://bank.example.evil.attacker.com", hostMap);
        assertFalse(masked.contains("bank.example"), masked);
        assertEquals("Origin https://bank.example.evil.attacker.com", analyzer.unmaskText(masked, hostMap));
    }

    @Test
    void bucketNamesDoNotRewriteUnrelatedPaths() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("shop.example", "GET", "/assets/app.js", 200));
        cloudAssets.add(new CloudAsset(CloudProvider.S3, "assets", "https://s3.amazonaws.com/assets/x.png",
            "https://shop.example/", "body"));
        String prompt = analyzer.buildUserPrompt();
        assertTrue(prompt.contains("/assets/app.js"), "Endpoint path was rewritten: " + prompt);
        assertTrue(prompt.contains("bucket-1"), prompt);
        assertFalse(prompt.contains("s3.amazonaws.com/assets"), "Bucket in its own URL must be masked: " + prompt);
    }

    @Test
    void ipv6HostsAreMasked() {
        settings.setAiMaskDomains(true);
        cloudAssets.add(new CloudAsset(CloudProvider.S3, "b", "http://[2001:db8::1]:8080/b/x",
            "http://[2001:db8::1]:8080/", "body"));
        String prompt = analyzer.buildUserPrompt();
        assertFalse(prompt.contains("2001:db8::1"), prompt);
    }

    @Test
    void queryStringsAreDroppedWhenSecretsAreMasked() {
        settings.setAiMaskSecrets(true);
        settings.setAiMaskDomains(false);
        secrets.add(new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "c", "a.example",
            "https://a.example/x?access_token=abc123", "regex"));
        assertFalse(analyzer.buildUserPrompt().contains("abc123"));
    }

    @Test
    void hostsFromUnselectedSectionsAreStillMasked() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("hidden.example", "GET", "/", 200));
        secrets.add(new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "seen on hidden.example login",
            "a.example", "https://a.example/", "regex"));
        // endpoints section excluded, secrets included
        String prompt = analyzer.buildUserPrompt(false, false, true, false, false, false);
        assertFalse(prompt.contains("hidden.example"), prompt);
    }

    // ── Regresja (agy runda 2) ──────────────────────────────────────────

    @Test
    void numericAndUnderscoreSubdomainsAreMasked() {
        Map<String, String> hostMap = Map.of("bank.example", "target-1.local");
        for (String h : new String[]{"01.bank.example", "v2.0.bank.example", "dev_api.bank.example"}) {
            String masked = analyzer.maskText("https://" + h + "/api", hostMap);
            assertFalse(masked.contains("bank.example"), masked);
        }
    }

    @Test
    void siblingSubdomainsAndInternalIpsInContextAreMasked() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("app.client.example", "GET", "/", 200));
        secrets.add(new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ",
            "login via sso.client.example from 10.42.19.8", "app.client.example", "https://app.client.example/", "regex"));
        String prompt = analyzer.buildUserPrompt();
        assertFalse(prompt.contains("sso.client.example"), prompt);
        assertFalse(prompt.contains("10.42.19.8"), prompt);
    }

    @Test
    void bucketNamedLikeHostDoesNotBreakUnmasking() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("client.com", "GET", "/", 200));
        cloudAssets.add(new CloudAsset(CloudProvider.S3, "client.com", "https://s3.amazonaws.com/client.com/app.js",
            "https://client.com/", "body"));
        analyzer.buildUserPrompt();
        String hostPlaceholder = analyzer.getLastHostMap().get("client.com");
        assertEquals("see client.com", analyzer.unmaskWith("see " + hostPlaceholder, analyzer.getLastUnmaskMap()));
    }

    @Test
    void parentDomainHeuristic() {
        assertEquals("client.example", AiAnalyzer.parentDomain("a.b.client.example"));
        assertEquals("client.co.uk", AiAnalyzer.parentDomain("app.client.co.uk"));
        assertNull(AiAnalyzer.parentDomain("client.example"));
        assertNull(AiAnalyzer.parentDomain("10.0.0.1"));
    }

    // ── Regresja (Opus runda 3) ─────────────────────────────────────────

    @Test
    void unrelatedInternalHostAndIpv6InContextAreMasked() {
        settings.setAiMaskDomains(true);
        endpoints.add(new Endpoint("app.bank.example", "GET", "/assets/app.js", 200));
        secrets.add(new Secret("GitHub", "HIGH", "ghp_x", "var cfg={db:'jenkins.corp-internal.net', ip6:'fd00::1:5'}",
            "app.bank.example", "https://app.bank.example/", "regex"));
        String prompt = analyzer.buildUserPrompt();
        assertFalse(prompt.contains("jenkins.corp-internal.net"), prompt);
        assertFalse(prompt.contains("fd00::1:5"), prompt);
        assertTrue(prompt.contains("/assets/app.js"), "File names are not hosts: " + prompt);
        String restored = analyzer.unmaskWith(prompt, analyzer.getLastUnmaskMap());
        assertTrue(restored.contains("jenkins.corp-internal.net") && restored.contains("fd00::1:5"), restored);
    }

    @Test
    void codeAndFileNamesAreNotTakenForHosts() {
        var found = AiAnalyzer.hostsInText("window.location jquery.min.js app.ts 12:30:45 a.json /static/main.css");
        assertTrue(found.isEmpty(), found.toString());
        assertTrue(AiAnalyzer.hostsInText("see db.internal and api.client.co.uk").containsAll(
            java.util.List.of("db.internal", "api.client.co.uk")));
    }

    // ── Regression: real sites (test 0003) ───────────────────────────

    /**
     * Chatwoot's widget page: the scanner found window.authToken (a JWT) and redacted it, but the
     * pubsub token next to it went to the AI provider in full.
     */
    @Test
    void contextMasksNeighbouringTokenWhenSecretMaskingIsOn() {
        String raw = "...Socket = 'wss://x' window.chatwootPubsubToken = 'jJT1ofQwVE1davhvFF5skRAS' "
            + "window.authToken = 'eyJhbGci...UV-8' window.globalConfig = {\"LOGO_THUMBNAIL\":\"...";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        assertFalse(ctx.contains("jJT1ofQwVE1davhvFF5skRAS"), ctx);
        assertTrue(ctx.contains("chatwootPubsubToken = '***'"), ctx);
        assertTrue(ctx.contains("eyJhbGci...UV-8"), ctx);
        assertTrue(ctx.contains("LOGO_THUMBNAIL"), ctx);
    }

    @Test
    void contextMasksUuidsAndHexIds() {
        String raw = "\"sessionId\":\"cea7d069-680d-5ec5-ae70-7cbf125d274f\",\"build\":\"7cbf125d274fa6b4904b\"";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        assertFalse(ctx.contains("cea7d069"), ctx);
        assertFalse(ctx.contains("7cbf125d274fa6b4904b"), ctx);
    }

    /** Review round 1: base64 with '/', a UUID with few letter-digit switches, base64url. */
    @Test
    void contextMasksBase64UuidAndBase64UrlTokens() {
        String raw = "window.chatwootPubsubToken = 'jJT1ofQwVE1/avhvFF5skRAS' "
            + "\"sessionId\":\"550e8400-e29b-41d4-a716-446655440000\" t = 'kL9_mN2-pQ7_rS4-tU8_vW1x' "
            + "img = 'iVBORw0KGgoAAAANSUhEUgAA+/8='";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        assertFalse(ctx.contains("jJT1"), ctx);
        assertFalse(ctx.contains("avhvFF5skRAS"), ctx);
        assertFalse(ctx.contains("550e8400"), ctx);
        assertFalse(ctx.contains("446655440000"), ctx);
        assertFalse(ctx.contains("kL9"), ctx);
        assertFalse(ctx.contains("iVBORw0KGgo"), ctx);
    }

    /** Review round 2: lowercase+digit tokens, hex without many digit switches, hashed path segments. */
    @Test
    void contextMasksLowercaseAndHexTokensAndOnlyTheHashOfAPath() {
        String raw = "k = 'c4anec0wemilckzp42' id = '0123456789abcdef0123456789abcdef' "
            + "src=\"/_next/static/chunks/309f7c379a30a5dd\"";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        assertFalse(ctx.contains("c4anec0wemilckzp42"), ctx);
        assertFalse(ctx.contains("0123456789abcdef"), ctx);
        assertTrue(ctx.contains("/_next/static/chunks/***"), ctx);
    }

    /** Measured share of random tokens that pass, so a weaker heuristic shows up as a failure. */
    @Test
    void randomTokensRarelyPass() {
        java.util.Random rnd = new java.util.Random(42);
        String[] alphabets = {"abcdefghijklmnopqrstuvwxyz0123456789", "0123456789abcdef",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"};
        for (String alphabet : alphabets) {
            int passed = 0;
            for (int i = 0; i < 2000; i++) {
                StringBuilder sb = new StringBuilder();
                for (int k = 0; k < 24; k++) sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
                if (!AiAnalyzer.contextForPrompt(sb.toString(), true, false).equals("***")) passed++;
            }
            assertTrue(passed <= 60, alphabet + ": " + passed + " of 2000 random 24-char tokens passed");
        }
    }

    /** Test 0004: Chatwoot /auth/sign_in put the user's name next to the access token. */
    @Test
    void contextMasksPersonalFieldsWhenSecretMaskingIsOn() {
        String raw = "{\"data\":{\"access_token\":\"JiN4su...67he\",\"account_id\":1,"
            + "\"available_name\":\"Jan Kowalski\",\"email\":\"jan@firma.example\",\"phone_number\":\"+48 600 100 200\","
            + "\"display_name\":\"Jan \\\"JK\\\" K.\"}} {name: 'Anna Nowak', role: 'admin'}";
        String ctx = AiAnalyzer.contextForPrompt(raw, true, false);
        for (String pii : new String[]{"Kowalski", "jan@firma", "600 100", "JK", "Anna Nowak"}) {
            assertFalse(ctx.contains(pii), pii + " in " + ctx);
        }
        assertTrue(ctx.contains("\"available_name\":\"***\""), ctx);
        assertTrue(ctx.contains("\"account_id\":1"), ctx);
        assertTrue(ctx.contains("role: 'admin'"), ctx);
        assertEquals(raw, AiAnalyzer.contextForPrompt(raw, false, false));
    }

    /** Test 0004: a Cloudflare challenge token in an endpoint path reached the prompt. */
    @Test
    void endpointPathTokensAreMaskedInPrompt() {
        Endpoint e = new Endpoint("a.example", "POST",
            "/cdn-cgi/challenge-platform/h/g/jsd/oneshot/17ee31ac63b7/lt2gMAmqy6JfEO1yTymF_7oL7igvNzcJ4KBwrVN9okI/a6c5e63a89b1020f", 200);
        e.riskScore = 50;
        endpoints.add(e);
        String prompt = analyzer.buildUserPrompt();
        assertFalse(prompt.contains("lt2gMAmqy6JfEO1yTymF"), prompt);
        assertFalse(prompt.contains("a6c5e63a89b1020f"), prompt);
        assertTrue(prompt.contains("/cdn-cgi/challenge-platform/h/g/jsd/oneshot/"), prompt);
    }

    @Test
    void contextKeepsIdentifiersSlugsAndPlaceholders() {
        String raw = "avatar_128_access_token subscription_cancels_on LOGO_THUMBNAIL getElementById "
            + "encodeURIComponent XMLHttpRequestUpload __REACT_DEVTOOLS_GLOBAL_HOOK__ FACEBOOK_API_VERSION "
            + "qrToImageData useI18nComponentName getElementsByTagName /ms-icon-144x144 "
            + "/docs/opracowanie-iso27002/srodki /blog/managed-agents-rozdzielenie-mozgu-od-rak "
            + "https://target-14.local/#website";
        assertEquals(raw, AiAnalyzer.contextForPrompt(raw, true, false));
    }

    @Test
    void contextKeepsTokensWhenSecretMaskingIsOff() {
        String raw = "token = 'jJT1ofQwVE1davhvFF5skRAS'";
        assertEquals(raw, AiAnalyzer.contextForPrompt(raw, false, false));
    }
}
