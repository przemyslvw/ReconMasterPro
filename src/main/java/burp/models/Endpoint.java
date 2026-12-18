package burp.models;

import burp.api.montoya.http.message.HttpRequestResponse;
import java.time.Instant;

public class Endpoint {
    /** Status of a path that was only linked from a page, never requested. */
    public static final int STATUS_UNKNOWN = -1;

    public String host;
    public String method;
    public String path;
    public String patternGroup;
    public int statusCode;
    public int riskScore;
    public Instant discoveredAt;
    public transient HttpRequestResponse originalRequestResponse;

    /** Status for display: the code, or "linked" for a path that was never requested. */
    public String statusLabel() {
        return statusCode >= 0 ? String.valueOf(statusCode) : "linked";
    }

    public Endpoint(String host, String method, String path, int statusCode) {
        this.host = host;
        this.method = method;
        this.path = path;
        this.statusCode = statusCode;
        this.discoveredAt = Instant.now();
    }

    public Endpoint(String host, String method, String path, int statusCode, HttpRequestResponse originalRequestResponse) {
        this(host, method, path, statusCode);
        this.originalRequestResponse = originalRequestResponse;
    }
}
