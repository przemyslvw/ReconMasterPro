package burp;

import burp.models.Endpoint;
import burp.utils.RiskScorer;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RiskScorerTest {

    private final RiskScorer scorer = new RiskScorer();

    @Test
    void adminEndpointHighRisk() {
        Endpoint e = new Endpoint("example.com", "GET", "/admin/users", 200);
        assertTrue(scorer.score(e) >= 70);
    }

    @Test
    void staticAssetLowRisk() {
        Endpoint e = new Endpoint("example.com", "GET", "/styles/main.css", 200);
        assertTrue(scorer.score(e) <= 20);
    }

    @Test
    void postMethodIncreasesScore() {
        Endpoint get = new Endpoint("example.com", "GET",  "/api/data", 200);
        Endpoint post = new Endpoint("example.com", "POST", "/api/data", 200);
        assertTrue(scorer.score(post) > scorer.score(get));
    }

    @Test
    void deleteMethodHighestAmongMethods() {
        Endpoint del = new Endpoint("example.com", "DELETE", "/api/item", 200);
        Endpoint get = new Endpoint("example.com", "GET",    "/api/item", 200);
        assertTrue(scorer.score(del) > scorer.score(get));
    }

    @Test
    void scoreIsCappedAt100() {
        Endpoint e = new Endpoint("example.com", "DELETE", "/admin/secret/backup/config", 200);
        assertTrue(scorer.score(e) <= 100);
    }

    // ── Regression: real sites (test 0003) ───────────────────────────

    private int get(String path) {
        return scorer.score(new Endpoint("example.com", "GET", path, 200));
    }

    @Test
    void blogSlugsAreNotHighRisk() {
        assertEquals(10, get("/blog/managed-agents-rozdzielenie-mozgu-od-rak"));
        assertEquals(10, get("/docs/kurs-owasp/testowanie-podatnosci/a05-security-misconfiguration-opis"));
        assertEquals(10, get("/blog/tags/management"));
    }

    /** Review round 1: long kebab-case segments are not content slugs by default. */
    @Test
    void kebabCaseApiPathsKeepTheirKeywords() {
        assertTrue(get("/v1/reset-admin-user-password") >= 60);
        assertTrue(get("/files/prod-db-backup-2026.sql") >= 60);
        assertTrue(get("/--admin-panel") >= 60);
    }

    /** Review round 2: whole-word matching lost admin panels, OAuth and compound words. */
    @Test
    void keywordAtStartOrEndOfAWordCounts() {
        for (String p : new String[]{"/phpmyadmin/", "/adminer.php", "/webadmin", "/sysadmin"}) {
            assertTrue(get(p) >= 60, p + " = " + get(p));
        }
        for (String p : new String[]{"/oauth/authorize", "/api/authenticate", "/userinfo", "/username",
                "/v1/accesstoken", "/uploader"}) {
            assertTrue(get(p) > 10, p + " = " + get(p));
        }
    }

    @Test
    void falseFriendsDoNotCount() {
        assertEquals(10, get("/blog/author/jan"));
        assertEquals(10, get("/news/important-changes"));
        assertEquals(10, get("/team/secretary"));
        // Test 0004: a Polish blog slug and Odoo's product configurator.
        assertEquals(10, get("/docs/atuin-kurs-wstep/atuin-kurs-problemy-debugowanie"));
        assertEquals(10, get("/sale/product_configurator/get_values"));
    }

    @Test
    void mediaExtensionIgnoresQueryAndCoversCommonFormats() {
        assertEquals(5, get("/audio/dashboard/ding.mp3?v=1"));
        assertEquals(5, get("/audio/dashboard/call.m4a"));
        assertEquals(5, get("/media/intro.mov"));
    }

    @Test
    void mediaFilesAreLowRisk() {
        assertEquals(5, get("/audio/dashboard/ding.mp3"));
        assertEquals(5, get("/img/przemyslaw-majdak.webp"));
    }

    @Test
    void keywordsAsWholeWordsStillCount() {
        assertTrue(get("/super_admin") >= 60);
        assertTrue(get("/wp-admin/") >= 60);
        assertTrue(get("/administrator/index.php") >= 60);
        assertTrue(get("/api/v1/accounts/1/dashboard_apps") >= 90);
        assertTrue(get("/api/v1/auth/saml_login") >= 50);
        assertTrue(get("/getUserInfo") > 10);
        assertTrue(get("/manager/html") >= 60);
    }
}
