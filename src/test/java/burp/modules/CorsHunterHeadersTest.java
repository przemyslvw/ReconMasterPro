package burp.modules;

import burp.api.montoya.http.message.HttpHeader;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: the first response header used to be skipped (loop started at index 1). */
class CorsHunterHeadersTest {

    private static HttpHeader header(String name, String value) {
        return (HttpHeader) Proxy.newProxyInstance(HttpHeader.class.getClassLoader(),
            new Class<?>[]{HttpHeader.class},
            (p, m, a) -> switch (m.getName()) {
                case "name" -> name;
                case "value" -> value;
                case "toString" -> name + ": " + value;
                default -> null;
            });
    }

    @Test
    void firstHeaderIsIncluded() {
        Map<String, String> map = CorsHunter.headerMap(List.of(
            header("Access-Control-Allow-Origin", "https://evil.attacker.com"),
            header("Access-Control-Allow-Credentials", "true")));

        assertEquals("https://evil.attacker.com", map.get("access-control-allow-origin"));
        assertEquals("true", map.get("access-control-allow-credentials"));
    }

    @Test
    void firstOccurrenceOfDuplicateHeaderWins() {
        Map<String, String> map = CorsHunter.headerMap(List.of(
            header("ACCESS-CONTROL-ALLOW-ORIGIN", "a"),
            header("access-control-allow-origin", "b")));
        assertEquals("a", map.get("access-control-allow-origin"));
    }
}
