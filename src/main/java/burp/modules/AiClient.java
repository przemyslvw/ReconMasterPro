package burp.modules;

import burp.ReconMasterPro;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ai.chat.Message;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.utils.SettingsManager;
import burp.utils.AiProvider;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Sends the analysis prompt to the configured provider.
 *
 * <p>Burp AI ({@code api.ai()}) is the default provider, as required by the BApp Store
 * criteria. Third-party providers are optional; their HTTP calls go through Burp's
 * networking stack ({@code api.http()}) so Burp's upstream proxy and TLS settings apply.
 */
public class AiClient {

    static final long REQUEST_TIMEOUT_MILLIS = 90_000;

    /** Minimal HTTP POST abstraction: Burp's stack in production, a local stub server in tests. */
    public interface HttpTransport {
        Response post(String url, String body, Map<String, String> headers) throws IOException;

        record Response(int statusCode, String body) {}
    }

    private final SettingsManager settings;
    private final HttpTransport transport;
    private final ExecutorService aiExecutor;

    // Package-private to allow mock server override in tests
    String geminiBaseUrl = "https://generativelanguage.googleapis.com";
    String deepseekBaseUrl = "https://api.deepseek.com";

    public interface AiCallback {
        void onSuccess(String response);
        void onFailure(Throwable t);
    }

    public AiClient(SettingsManager settings) {
        this(settings, new BurpHttpTransport());
    }

    public AiClient(SettingsManager settings, HttpTransport transport) {
        this.settings = settings;
        this.transport = transport;
        this.aiExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ReconMaster-AI");
            t.setDaemon(true);
            return t;
        });
    }

    public void shutdown() {
        aiExecutor.shutdownNow();
    }

    /**
     * Sends the prompts to the selected AI provider synchronously.
     */
    public String sendPrompt(String systemPrompt, String userPrompt) throws Exception {
        AiProvider provider = settings.getAiProvider();
        switch (provider) {
            case BURP_AI:
                return sendBurpAi(systemPrompt, userPrompt);
            case GOOGLE:
                return sendGoogleGemini(systemPrompt, userPrompt);
            case DEEPSEEK:
                return sendDeepSeek(systemPrompt, userPrompt);
            case LOCAL:
                return sendLocalApi(systemPrompt, userPrompt);
            default:
                throw new IllegalStateException("Unknown AI provider: " + provider);
        }
    }

    /**
     * Sends the prompts to the selected AI provider asynchronously.
     */
    public void sendPromptAsync(String systemPrompt, String userPrompt, AiCallback callback) {
        aiExecutor.submit(() -> {
            try {
                String response = sendPrompt(systemPrompt, userPrompt);
                callback.onSuccess(response);
            } catch (Throwable t) {
                logError("Failed to communicate with AI API", t);
                callback.onFailure(t);
            }
        });
    }

    /** True when Burp AI can be used: running inside Burp and "Use AI" is enabled for the extension. */
    public static boolean isBurpAiAvailable() {
        MontoyaApi api = ReconMasterPro.api;
        if (api == null) return false;
        try {
            return api.ai().isEnabled();
        } catch (RuntimeException e) {
            return false;   // edition or Burp version without AI support
        }
    }

    private String sendBurpAi(String systemPrompt, String userPrompt) throws Exception {
        if (!isBurpAiAvailable()) {
            throw new IllegalStateException(
                "Burp AI is not available. Enable 'Use AI' for this extension in Extensions > Installed " +
                "(requires Burp Suite Professional with AI credits), or choose another provider in Settings.");
        }
        Message[] messages = (systemPrompt != null && !systemPrompt.isEmpty())
            ? new Message[]{Message.systemMessage(systemPrompt), Message.userMessage(userPrompt)}
            : new Message[]{Message.userMessage(userPrompt)};
        return ReconMasterPro.api.ai().prompt().execute(messages).content();
    }

    private String sendGoogleGemini(String systemPrompt, String userPrompt) throws Exception {
        String key = settings.getAiGoogleKey();
        if (key == null || key.trim().isEmpty()) {
            throw new IllegalArgumentException("Google Gemini API Key is not configured");
        }
        String model = settings.getAiModel();
        // Key in a header, not the URL, so it does not end up in error messages or URL logs.
        String url = geminiBaseUrl + "/v1beta/models/" + model + ":generateContent";

        JsonObject requestJson = new JsonObject();
        JsonArray contents = new JsonArray();
        JsonObject contentObj = new JsonObject();
        JsonArray parts = new JsonArray();
        JsonObject partObj = new JsonObject();
        partObj.addProperty("text", userPrompt);
        parts.add(partObj);
        contentObj.add("parts", parts);
        contents.add(contentObj);
        requestJson.add("contents", contents);

        if (systemPrompt != null && !systemPrompt.isEmpty()) {
            JsonObject sysInstObj = new JsonObject();
            JsonArray sysParts = new JsonArray();
            JsonObject sysPartObj = new JsonObject();
            sysPartObj.addProperty("text", systemPrompt);
            sysParts.add(sysPartObj);
            sysInstObj.add("parts", sysParts);
            requestJson.add("systemInstruction", sysInstObj);
        }

        String requestBody = new Gson().toJson(requestJson);
        Map<String, String> headers = new HashMap<>();
        headers.put("x-goog-api-key", key.trim());
        String responseBody = sendPostRequest(url, requestBody, headers);

        JsonObject responseJson = JsonParser.parseString(responseBody).getAsJsonObject();
        JsonArray candidates = responseJson.getAsJsonArray("candidates");
        if (candidates == null || candidates.size() == 0) {
            throw new IOException("No candidates returned from Gemini API");
        }
        JsonObject firstCandidate = candidates.get(0).getAsJsonObject();
        JsonObject content = firstCandidate.getAsJsonObject("content");
        if (content == null) {
            throw new IOException("No content in Gemini response candidate");
        }
        JsonArray resParts = content.getAsJsonArray("parts");
        if (resParts == null || resParts.size() == 0) {
            throw new IOException("No parts returned in Gemini response candidate content");
        }
        return resParts.get(0).getAsJsonObject().get("text").getAsString();
    }

    private String sendDeepSeek(String systemPrompt, String userPrompt) throws Exception {
        String key = settings.getAiDeepSeekKey();
        if (key == null || key.trim().isEmpty()) {
            throw new IllegalArgumentException("DeepSeek API Key is not configured");
        }
        String url = deepseekBaseUrl + "/v1/chat/completions";

        JsonObject requestJson = new JsonObject();
        requestJson.addProperty("model", settings.getAiModel());

        JsonArray messages = new JsonArray();
        if (systemPrompt != null && !systemPrompt.isEmpty()) {
            JsonObject sysMsg = new JsonObject();
            sysMsg.addProperty("role", "system");
            sysMsg.addProperty("content", systemPrompt);
            messages.add(sysMsg);
        }
        JsonObject userMsg = new JsonObject();
        userMsg.addProperty("role", "user");
        userMsg.addProperty("content", userPrompt);
        messages.add(userMsg);
        requestJson.add("messages", messages);

        String requestBody = new Gson().toJson(requestJson);

        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer " + key);

        String responseBody = sendPostRequest(url, requestBody, headers);

        JsonObject responseJson = JsonParser.parseString(responseBody).getAsJsonObject();
        JsonArray choices = responseJson.getAsJsonArray("choices");
        if (choices == null || choices.size() == 0) {
            throw new IOException("No choices returned from DeepSeek API");
        }
        JsonObject choice = choices.get(0).getAsJsonObject();
        JsonObject message = choice.getAsJsonObject("message");
        if (message == null || !message.has("content")) {
            throw new IOException("No content in DeepSeek response choice");
        }
        return message.get("content").getAsString();
    }

    private String sendLocalApi(String systemPrompt, String userPrompt) throws Exception {
        String localUrl = settings.getAiLocalUrl();
        if (localUrl == null || localUrl.trim().isEmpty()) {
            throw new IllegalArgumentException("Local API URL is not configured");
        }
        if (!localUrl.endsWith("/chat/completions") && !localUrl.endsWith("/completions")) {
            if (localUrl.endsWith("/")) {
                localUrl += "chat/completions";
            } else {
                localUrl += "/chat/completions";
            }
        }

        JsonObject requestJson = new JsonObject();
        requestJson.addProperty("model", settings.getAiModel());

        JsonArray messages = new JsonArray();
        if (systemPrompt != null && !systemPrompt.isEmpty()) {
            JsonObject sysMsg = new JsonObject();
            sysMsg.addProperty("role", "system");
            sysMsg.addProperty("content", systemPrompt);
            messages.add(sysMsg);
        }
        JsonObject userMsg = new JsonObject();
        userMsg.addProperty("role", "user");
        userMsg.addProperty("content", userPrompt);
        messages.add(userMsg);
        requestJson.add("messages", messages);

        String requestBody = new Gson().toJson(requestJson);
        String responseBody = sendPostRequest(localUrl, requestBody, null);

        JsonObject responseJson = JsonParser.parseString(responseBody).getAsJsonObject();
        JsonArray choices = responseJson.getAsJsonArray("choices");
        if (choices == null || choices.size() == 0) {
            throw new IOException("No choices returned from Local API");
        }
        JsonObject choice = choices.get(0).getAsJsonObject();
        JsonObject message = choice.getAsJsonObject("message");
        if (message == null || !message.has("content")) {
            throw new IOException("No content in Local API response choice");
        }
        return message.get("content").getAsString();
    }

    private String sendPostRequest(String url, String requestBody, Map<String, String> headers) throws Exception {
        Map<String, String> allHeaders = new HashMap<>();
        allHeaders.put("Content-Type", "application/json");
        if (headers != null) allHeaders.putAll(headers);

        HttpTransport.Response response = transport.post(url, requestBody, allHeaders);
        int statusCode = response.statusCode();
        String responseBody = response.body() != null ? response.body() : "";

        if (statusCode < 200 || statusCode >= 300) {
            String errorDetails = "";
            try {
                JsonObject errorJson = JsonParser.parseString(responseBody).getAsJsonObject();
                if (errorJson.has("error")) {
                    JsonObject err = errorJson.getAsJsonObject("error");
                    if (err.has("message")) {
                        errorDetails = ": " + err.get("message").getAsString();
                    }
                }
            } catch (Exception e) {
                // Non-JSON error body: keep the status code only, never echo the raw body.
            }

            throw new IOException("HTTP Error " + statusCode + errorDetails);
        }

        return responseBody;
    }

    private void logError(String message, Throwable t) {
        String line = "[AiClient] " + message + (t != null ? ": " + t.getMessage() : "");
        if (ReconMasterPro.api != null) {
            ReconMasterPro.api.logging().logToError(line);
        } else {
            System.err.println(line);
        }
    }

    /** Production transport: Burp's HTTP stack with upstream TLS verification. */
    static final class BurpHttpTransport implements HttpTransport {
        @Override
        public Response post(String url, String body, Map<String, String> headers) throws IOException {
            MontoyaApi api = ReconMasterPro.api;
            if (api == null) throw new IOException("Burp API not initialised");

            HttpRequest request = HttpRequest.httpRequestFromUrl(url)
                .withMethod("POST")
                .withBody(ByteArray.byteArray(body.getBytes(StandardCharsets.UTF_8)));
            for (Map.Entry<String, String> h : headers.entrySet()) {
                request = request.withHeader(h.getKey(), h.getValue());
            }
            RequestOptions options = RequestOptions.requestOptions()
                .withUpstreamTLSVerification()
                .withResponseTimeout(REQUEST_TIMEOUT_MILLIS);

            HttpRequestResponse rr = api.http().sendRequest(request, options);
            if (rr == null || rr.response() == null) {
                throw new IOException("No response from " + request.httpService().host());
            }
            byte[] bytes = rr.response().body().getBytes();
            return new Response(rr.response().statusCode(), new String(bytes, StandardCharsets.UTF_8));
        }
    }
}
