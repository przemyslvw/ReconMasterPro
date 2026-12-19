package burp.modules;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression (test 0003): the request to the AI endpoint carried Chrome's navigation headers
 * (User-Agent, Accept: text/html, Sec-Fetch-*) that {@code httpRequestFromUrl} fills in.
 */
class AiClientApiRequestTest {

    private static HttpHeader header(String name, String value) {
        return (HttpHeader) Proxy.newProxyInstance(HttpHeader.class.getClassLoader(),
            new Class<?>[]{HttpHeader.class}, (p, m, a) -> switch (m.getName()) {
                case "name" -> name;
                case "value" -> value;
                case "toString" -> name + ": " + value;
                case "hashCode" -> System.identityHashCode(p);
                case "equals" -> p == a[0];
                default -> throw new UnsupportedOperationException(m.getName());
            });
    }

    /** Immutable request stub: only the header methods apiRequest uses. */
    private static HttpRequest request(List<HttpHeader> headers) {
        return (HttpRequest) Proxy.newProxyInstance(HttpRequest.class.getClassLoader(),
            new Class<?>[]{HttpRequest.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "headers":
                        return List.copyOf(headers);
                    case "withRemovedHeaders": {
                        List<?> gone = a[0] instanceof List<?> l ? l : List.of((Object[]) a[0]);
                        List<HttpHeader> kept = new ArrayList<>(headers);
                        kept.removeIf(gone::contains);
                        return request(kept);
                    }
                    case "withHeader": {
                        List<HttpHeader> next = new ArrayList<>(headers);
                        String name = (String) a[0];
                        next.removeIf(h -> h.name().equalsIgnoreCase(name));
                        next.add(header(name, (String) a[1]));
                        return request(next);
                    }
                    case "hashCode": return System.identityHashCode(p);
                    case "equals": return p == a[0];
                    default: throw new UnsupportedOperationException(m.getName());
                }
            });
    }

    @Test
    void apiRequestDropsBrowserHeadersAndAsksForJson() {
        HttpRequest fromUrl = request(List.of(
            header("Host", "127.0.0.1:18082"),
            header("Sec-Ch-Ua", "\"Google Chrome\";v=\"159\""),
            header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0.0.0"),
            header("Accept", "text/html,application/xhtml+xml"),
            header("Sec-Fetch-Mode", "navigate"),
            header("Accept-Language", "en-US"),
            header("Connection", "close")));

        Map<String, String> out = AiClient.BurpHttpTransport.apiRequest(fromUrl).headers().stream()
            .collect(Collectors.toMap(HttpHeader::name, HttpHeader::value));

        assertEquals(Map.of(
            "Host", "127.0.0.1:18082",
            "Accept", "application/json",
            "User-Agent", "ReconMasterPro"), out);
    }
}
