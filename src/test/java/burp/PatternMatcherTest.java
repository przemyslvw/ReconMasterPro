package burp;

import burp.utils.PatternMatcher;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PatternMatcherTest {

    private final PatternMatcher pm = new PatternMatcher();

    @Test
    void numericSegmentReplacedWithId() {
        assertEquals("/api/users/{id}", pm.normalize("/api/users/123"));
    }

    @Test
    void uuidSegmentReplacedWithUuid() {
        assertEquals("/api/items/{uuid}",
            pm.normalize("/api/items/550e8400-e29b-41d4-a716-446655440000"));
    }

    @Test
    void hexHashReplacedWithHash() {
        assertEquals("/assets/{hash}.js",
            pm.normalize("/assets/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4.js"));
    }

    @Test
    void staticPathUnchanged() {
        assertEquals("/login", pm.normalize("/login"));
    }

    @Test
    void multipleSegmentsNormalized() {
        assertEquals("/api/orders/{id}/items/{id}",
            pm.normalize("/api/orders/42/items/7"));
    }

    @Test
    void emptyPathReturnedAsIs() {
        assertEquals("/", pm.normalize("/"));
    }

    // Regression (test 0003): "5.23-..." is a slug, not an id with a ".23-..." extension.
    @Test
    void numberStartingASlugIsKept() {
        assertEquals("/docs/iso27002/organisational/5.23-information-security",
            pm.normalize("/docs/iso27002/organisational/5.23-information-security"));
    }

    /** Review round 2: query, fragment, matrix part and double extensions after an id. */
    @Test
    void numberWithExtensionBeforeQueryOrSecondExtensionIsAnId() {
        assertEquals("/{id}.html#x", pm.normalize("/42.html#x"));
        assertEquals("/{id}.json;jsessionid=x", pm.normalize("/42.json;jsessionid=x"));
        assertEquals("/files/{id}.tar.gz", pm.normalize("/files/2024.tar.gz"));
    }

    @Test
    void numberWithExtensionIsAnId() {
        assertEquals("/api/orders/{id}.json", pm.normalize("/api/orders/42.json"));
        assertEquals("/api/orders/{id}.json/items", pm.normalize("/api/orders/42.json/items"));
    }
}
