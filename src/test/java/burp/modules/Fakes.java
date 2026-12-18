package burp.modules;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * JDK-proxy stand-ins for the Montoya HTTP types the passive handlers read, so the
 * handlers themselves (not only their helper methods) run in unit tests.
 */
final class Fakes {

    private Fakes() {}

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, Map<String, Object> answers) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, m, a) -> {
            if (answers.containsKey(m.getName())) return answers.get(m.getName());
            if (m.getReturnType() == boolean.class) return true;   // e.g. ToolSource.isFromTool
            if (m.getReturnType() == int.class) return 0;
            return null;
        });
    }

    static HttpHeader header(String name, String value) {
        return proxy(HttpHeader.class, Map.of("name", name, "value", value, "toString", name + ": " + value));
    }

    static List<HttpHeader> headers(String... nameValue) {
        List<HttpHeader> out = new ArrayList<>();
        for (int i = 0; i + 1 < nameValue.length; i += 2) out.add(header(nameValue[i], nameValue[i + 1]));
        return out;
    }

    static HttpRequest request(String host, String method, String url, String pathWithoutQuery) {
        HttpService service = proxy(HttpService.class, Map.of("host", host, "port", 443, "secure", true));
        return proxy(HttpRequest.class, Map.of(
            "httpService", service, "method", method, "url", url,
            "path", url.substring(url.indexOf('/', 8)), "pathWithoutQuery", pathWithoutQuery,
            "headers", List.of(), "bodyToString", ""));
    }

    static HttpResponseReceived response(HttpRequest request, int status, List<HttpHeader> headers, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ByteArray byteArray = proxy(ByteArray.class, Map.of("length", bytes.length, "getBytes", bytes));
        ToolSource source = proxy(ToolSource.class, Map.of());
        return proxy(HttpResponseReceived.class, Map.of(
            "initiatingRequest", request, "statusCode", (short) status, "headers", headers,
            "bodyToString", body, "body", byteArray, "toolSource", source));
    }

    /** Runs the handler; continueWith() needs Burp's factory and throws here, which is fine. */
    static void deliver(AbstractReconHandler handler, HttpResponseReceived response) {
        try {
            handler.handleHttpResponseReceived(response);
        } catch (RuntimeException | LinkageError expectedOutsideBurp) {
            // the analysis task was already queued
        }
    }

    static void drain(AbstractReconHandler handler) throws InterruptedException {
        handler.executor.shutdown();
        if (!handler.executor.awaitTermination(10, TimeUnit.SECONDS)) throw new AssertionError("handler did not finish");
    }
}
