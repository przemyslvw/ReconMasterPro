package burp.modules;

import burp.ReconMasterPro;
import burp.models.GraphQLEndpoint;
import burp.utils.GraphQLDetector;
import burp.utils.GraphQLSchemaParser;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

public class GraphQLExtractor extends AbstractReconHandler {

    // klucz: host|url → endpoint (deduplikacja)
    private final Map<String, GraphQLEndpoint> discovered = new ConcurrentHashMap<>();

    private final Consumer<GraphQLEndpoint> onEndpointFound;
    private final BiConsumer<GraphQLEndpoint, GraphQLSchemaParser.ParsedSchema> onSchemaReady;

    public GraphQLExtractor(
            Consumer<GraphQLEndpoint> onEndpointFound,
            BiConsumer<GraphQLEndpoint, GraphQLSchemaParser.ParsedSchema> onSchemaReady) {
        super("GraphQL");
        this.onEndpointFound = onEndpointFound;
        this.onSchemaReady = onSchemaReady;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        if (isFromAuditableSource(requestToBeSent.toolSource())) {
            submitPassive(requestToBeSent.body().length(), () -> processRequest(requestToBeSent));
        }
        return RequestToBeSentAction.continueWith(requestToBeSent);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (isFromAuditableSource(responseReceived.toolSource())) {
            submitPassive(responseReceived.body().length(), () -> processResponse(responseReceived));
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    /** Standard introspection query body, shared with the Burp Scanner check. */
    public static final String INTROSPECTION_QUERY =
        "{\"query\":\"{__schema{queryType{name}mutationType{name}" +
        "subscriptionType{name}types{kind name description fields{name description " +
        "type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}\"}";

    /** Forgets discovered endpoints so they show up again after the panel is cleared. */
    public void reset() {
        discovered.clear();
    }

    private void processRequest(HttpRequestToBeSent request) {
        try {
            String host = request.httpService().host();
            // One endpoint per host+path: GET-style calls carry a different ?query= each time.
            String url = withoutQuery(request.url());

            String detectionMethod = GraphQLDetector.requestSignal(
                request.path(), getContentType(request.headers()), request.bodyToString());

            if (detectionMethod != null) {
                String key = host + "|" + url;
                final String finalMethod = detectionMethod;
                discovered.computeIfAbsent(key, k -> {
                    HttpRequestResponse reqResp = toTempFile(HttpRequestResponse.httpRequestResponse(request, null));
                    GraphQLEndpoint ep = new GraphQLEndpoint(host, url, finalMethod, reqResp);
                    onEndpointFound.accept(ep);
                    return ep;
                });
            }
        } catch (Exception e) {
            logError("processRequest error: " + e.getMessage());
        }
    }

    private void processResponse(HttpResponseReceived response) {
        try {
            HttpRequest request = response.initiatingRequest();
            if (request == null) return;

            String host = request.httpService().host();
            String url = withoutQuery(request.url());

            String body = response.bodyToString();
            if (body == null || body.isBlank()) return;

            boolean introspection = GraphQLDetector.isIntrospectionResponse(body);
            boolean requestLooksGraphQL = GraphQLDetector.requestSignal(
                request.path(), getContentType(request.headers()), request.bodyToString()) != null;

            // An introspection result is unambiguous; any other {"data":...} body needs a
            // GraphQL signal on the request side, or every REST/JSON:API call would match.
            if (introspection || (requestLooksGraphQL && GraphQLDetector.isGraphQLResponseBody(body))) {
                java.util.function.Supplier<HttpRequestResponse> reqResp = lazyTempCopy(request, response);

                if (introspection) {
                    String key = host + "|" + url;
                    GraphQLEndpoint ep = discovered.computeIfAbsent(key, k -> {
                        GraphQLEndpoint e = new GraphQLEndpoint(host, url, "response-body", reqResp.get());
                        onEndpointFound.accept(e);
                        return e;
                    });

                    ep.introspectionEnabled = true;
                    GraphQLSchemaParser.ParsedSchema schema = GraphQLSchemaParser.parse(body);
                    if (!schema.types.isEmpty()) ep.schemaLoaded = true;
                    if (!schema.types.isEmpty() || schema.parseError != null) {
                        onSchemaReady.accept(ep, schema);
                    }
                    return;
                }

                String key = host + "|" + url;
                discovered.computeIfAbsent(key, k -> {
                    GraphQLEndpoint ep = new GraphQLEndpoint(host, url, "response-body", reqResp.get());
                    onEndpointFound.accept(ep);
                    return ep;
                });
            }
        } catch (Exception e) {
            logError("processResponse error: " + e.getMessage());
        }
    }

    /**
     * Aktywne zapytanie introspection — wywoływane przez UI po kliknięciu przycisku.
     * Wysyła standardowe zapytanie do wskazanego endpointu i parsuje odpowiedź.
     */
    public void runIntrospection(GraphQLEndpoint endpoint) {
        submitUserAction(() -> {
            try {
                String introspectionQuery = INTROSPECTION_QUERY;

                // buduj żądanie HTTP
                // httpRequestFromUrl keeps the port and uses "/" for an empty path. The query of a
                // GET-style endpoint (?query=...) is dropped: the introspection query goes in the body.
                HttpRequest request = HttpRequest.httpRequestFromUrl(withoutQuery(endpoint.url))
                    .withMethod("POST")
                    .withHeader("Content-Type", "application/json")
                    .withHeader("Accept", "application/json")
                    .withHeader("User-Agent", "Mozilla/5.0")
                    .withBody(introspectionQuery);

                HttpRequestResponse responseInfo = ReconMasterPro.api.http().sendRequest(request);
                if (responseInfo == null || responseInfo.response() == null) return;

                String responseBody = responseInfo.response().bodyToString();

                if (GraphQLDetector.isIntrospectionResponse(responseBody)) {
                    endpoint.introspectionEnabled = true;
                    GraphQLSchemaParser.ParsedSchema schema =
                        GraphQLSchemaParser.parse(responseBody);
                    if (!schema.types.isEmpty()) endpoint.schemaLoaded = true;
                    if (!schema.types.isEmpty() || schema.parseError != null) {
                        onSchemaReady.accept(endpoint, schema);
                    }
                } else {
                    // introspection wyłączone lub odpowiedź błędu
                    endpoint.introspectionEnabled = false;
                    onSchemaReady.accept(endpoint, new GraphQLSchemaParser.ParsedSchema());
                }

            } catch (Exception e) {
                logError("GraphQL introspection failed for " + endpoint.url + ": " + e.getMessage());
            }
        });
    }


    public static String withoutQuery(String url) {
        if (url == null) return "";
        int cut = url.length();
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        if (q >= 0) cut = Math.min(cut, q);
        if (h >= 0) cut = Math.min(cut, h);
        return url.substring(0, cut);
    }
}
