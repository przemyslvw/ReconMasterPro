package burp.modules;

import burp.models.Secret;

/** Test-only bridge to package-private SecretsScanner helpers from the burp test package. */
public final class SecretsScannerAccess {
    private SecretsScannerAccess() {}

    public static String redactEdge(String window, String value) {
        return SecretsScanner.redactEdgeFragments(window, value, Secret.redact(value));
    }
}
