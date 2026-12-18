package burp.modules;

import burp.models.*;
import burp.utils.SettingsManager;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Pattern;

public class AiAnalyzer {

    private final SettingsManager settings;
    private final Map<String, Pattern> maskPatternCache = new ConcurrentHashMap<>();
    private volatile Map<String, String> lastHostMap = Map.of();
    private volatile Map<String, String> lastUnmaskMap = Map.of();
    private final Supplier<List<Endpoint>> endpointSupplier;
    private final Supplier<List<Technology>> techSupplier;
    private final Supplier<List<Secret>> secretSupplier;
    private final Supplier<List<CorsFinding>> corsSupplier;
    private final Supplier<List<CloudAsset>> cloudSupplier;
    private final Supplier<List<GraphQLEndpoint>> graphqlSupplier;

    public AiAnalyzer(
            SettingsManager settings,
            Supplier<List<Endpoint>> endpointSupplier,
            Supplier<List<Technology>> techSupplier,
            Supplier<List<Secret>> secretSupplier,
            Supplier<List<CorsFinding>> corsSupplier,
            Supplier<List<CloudAsset>> cloudSupplier,
            Supplier<List<GraphQLEndpoint>> graphqlSupplier) {
        this.settings = settings;
        this.endpointSupplier = endpointSupplier;
        this.techSupplier = techSupplier;
        this.secretSupplier = secretSupplier;
        this.corsSupplier = corsSupplier;
        this.cloudSupplier = cloudSupplier;
        this.graphqlSupplier = graphqlSupplier;
    }

    /**
     * Builds the system prompt describing the expert pentester role and expected output format.
     */
    public String buildSystemPrompt() {
        return "You are an expert cybersecurity pentester and security researcher.\n" +
               "Analyze the target's attack surface based on the security findings and reconnaissance data provided below.\n" +
               "Your task is to identify potential vulnerabilities, assess the risk, and recommend specific, actionable exploitation steps and commands.\n\n" +
               "Format your output in Markdown with the following headings:\n" +
               "# Podsumowanie ryzyka (Risk Summary)\n" +
               "Provide a high-level summary of the target's attack surface and overall security posture.\n\n" +
               "# Rekomendowane ataki (Recommended Attack Paths)\n" +
               "Provide concrete attack paths and vulnerability assessments based on the gathered findings (CORS, Secrets, GraphQL, Cloud Assets, etc.).\n\n" +
               "# Przykładowe polecenia / POC (PoC Commands & Scripts)\n" +
               "Provide specific, ready-to-run PoC commands (e.g. curl, python scripts, nmap commands) to verify and exploit the potential issues. Ensure any hostnames or secrets are replaced consistently with the masked values provided.";
    }

    /**
     * Aggregates findings and generates the user prompt (payload).
     * Automatically applies OpSec domain masking and secret masking if configured.
     */
    public String buildUserPrompt() {
        return buildUserPrompt(true, true, true, true, true, true);
    }

    public synchronized String buildUserPrompt(boolean includeEndpoints, boolean includeTech, boolean includeSecrets,
                                  boolean includeCors, boolean includeCloud, boolean includeGraphql) {
        boolean maskDomains = settings.isAiMaskDomains();
        boolean maskSecrets = settings.isAiMaskSecrets();

        Map<String, String> hostMap = maskDomains ? buildOpSecHostMap(includeEndpoints, includeTech, includeSecrets, includeCors, includeCloud, includeGraphql) : Collections.emptyMap();
        // The real-host mapping stays local: it is used only to unmask the model's response
        // (see unmaskText) and must never be part of the prompt.
        Map<String, String> bucketMap = maskDomains ? buildBucketMap() : Collections.emptyMap();
        absorbedPlaceholders.clear();
        lastHostMap = Map.copyOf(hostMap);
        // Reverse map (placeholder -> real) for the response: placeholders are unique, so a
        // bucket named like a host cannot overwrite the host's entry.
        Map<String, String> reverse = new HashMap<>();
        hostMap.forEach((real, placeholder) -> reverse.put(placeholder, real));
        bucketMap.forEach((real, placeholder) -> reverse.put(placeholder, real));
        lastUnmaskMap = Map.copyOf(reverse);

        StringBuilder sb = new StringBuilder();
        sb.append("# Target Reconnaissance & Security Findings Report\n\n");
        if (maskDomains && !hostMap.isEmpty()) {
            sb.append("Host names and IP addresses are pseudonymised (target-N.local, documentation-range IPs). ")
              .append("Refer to them exactly as given.\n\n");
        }

        // --- Section 1: Technologies & CVEs ---
        if (includeTech) {
            sb.append("## 🛠️ Detected Technologies & CVEs\n");
            List<Technology> techs = techSupplier != null ? techSupplier.get() : null;
            if (techs == null || techs.isEmpty()) {
                sb.append("No technologies detected.\n\n");
            } else {
                for (Technology t : techs) {
                    String tName = maskDomains ? maskText(t.name, hostMap) : t.name;
                    String tVersion = t.version != null ? t.version : "Unknown";
                    String tCategory = t.category != null ? t.category : "General";
                    String tHost = maskDomains ? maskText(t.host, hostMap) : t.host;
                    sb.append(String.format("### %s %s (Host: %s, Category: %s)\n", tName, tVersion, tHost, tCategory));
                    if (t.cves != null && !t.cves.isEmpty()) {
                        sb.append("| CVE ID | CVSS | Severity | Description |\n");
                        sb.append("|---|---|---|---|\n");
                        for (CveEntry c : t.cves) {
                            String cDesc = maskDomains ? maskText(c.description, hostMap) : c.description;
                            sb.append(String.format("| %s | %.1f | %s | %s |\n", c.cve_id, c.cvss, c.severity, cDesc));
                        }
                    } else {
                        sb.append("No known CVEs associated in local DB.\n");
                    }
                    sb.append("\n");
                }
            }
        }

        // --- Section 2: Endpoints ---
        if (includeEndpoints) {
            sb.append("## 🔗 Endpoints\n");
            List<Endpoint> endpoints = getInterestingEndpoints();
            if (endpoints.isEmpty()) {
                sb.append("No endpoints discovered.\n\n");
            } else {
                sb.append("| Method | Path | Status Code | Risk Score | Host |\n");
                sb.append("|---|---|---|---|---|\n");
                for (Endpoint e : endpoints) {
                    String eHost = maskDomains ? maskText(e.host, hostMap) : e.host;
                    String ePath = maskDomains ? maskText(e.path, hostMap) : e.path;
                    String status = e.statusCode >= 0 ? String.valueOf(e.statusCode) : "linked, not requested";
                    sb.append(String.format("| %s | %s | %s | %d | %s |\n", e.method, ePath, status, e.riskScore, eHost));
                }
                sb.append("\n");
            }
        }

        // --- Section 3: CORS Findings ---
        if (includeCors) {
            sb.append("## 🌐 CORS Misconfigurations\n");
            List<CorsFinding> cors = corsSupplier != null ? corsSupplier.get() : null;
            if (cors == null || cors.isEmpty()) {
                sb.append("No CORS misconfigurations detected.\n\n");
            } else {
                sb.append("| Host | Method | URL | Issue Type | Severity | Tested Origin | ACAO | ACAC |\n");
                sb.append("|---|---|---|---|---|---|---|---|\n");
                for (CorsFinding c : cors) {
                    String cHost = maskDomains ? maskText(c.host, hostMap) : c.host;
                    String cUrl = maskDomains ? maskText(urlForPrompt(c.url, maskSecrets), hostMap) : urlForPrompt(c.url, maskSecrets);
                    String cOrigin = maskDomains ? maskText(c.testedOrigin, hostMap) : c.testedOrigin;
                    String cAcao = maskDomains ? maskText(c.responseAcao, hostMap) : c.responseAcao;
                    String cAcac = maskDomains ? maskText(c.responseAcac, hostMap) : c.responseAcac;
                    sb.append(String.format("| %s | %s | %s | %s | %s | %s | %s | %s |\n",
                            cHost, c.method, cUrl, c.type.name(), c.severity, cOrigin, cAcao, cAcac));
                }
                sb.append("\n");
            }
        }

        // --- Section 4: GraphQL Endpoints ---
        if (includeGraphql) {
            sb.append("## 📊 GraphQL Endpoints\n");
            List<GraphQLEndpoint> gqls = graphqlSupplier != null ? graphqlSupplier.get() : null;
            if (gqls == null || gqls.isEmpty()) {
                sb.append("No GraphQL endpoints detected.\n\n");
            } else {
                sb.append("| Host | URL | Detection Method | Introspection Enabled | Schema Loaded |\n");
                sb.append("|---|---|---|---|---|\n");
                for (GraphQLEndpoint g : gqls) {
                    String gHost = maskDomains ? maskText(g.host, hostMap) : g.host;
                    String gUrl = maskDomains ? maskText(urlForPrompt(g.url, maskSecrets), hostMap) : urlForPrompt(g.url, maskSecrets);
                    sb.append(String.format("| %s | %s | %s | %b | %b |\n",
                            gHost, gUrl, g.detectionMethod, g.introspectionEnabled, g.schemaLoaded));
                }
                sb.append("\n");
            }
        }

        // --- Section 5: Cloud Assets ---
        if (includeCloud) {
            sb.append("## ☁️ Cloud Assets\n");
            List<CloudAsset> clouds = cloudSupplier != null ? cloudSupplier.get() : null;
            if (clouds == null || clouds.isEmpty()) {
                sb.append("No cloud assets detected.\n\n");
            } else {
                sb.append("| Provider | Bucket/Account | URL | Source URL | Source Type | Access Status | HTTP Code |\n");
                sb.append("|---|---|---|---|---|---|---|\n");
                for (CloudAsset c : clouds) {
                    String cBucket = maskDomains ? bucketMap.getOrDefault(lower(c.bucketOrAccount), c.bucketOrAccount) : c.bucketOrAccount;
                    String cUrl = urlForPrompt(c.url, maskSecrets);
                    String cSource = urlForPrompt(c.sourceUrl, maskSecrets);
                    if (maskDomains) {
                        cUrl = maskBucket(maskText(cUrl, hostMap), c.bucketOrAccount, bucketMap);
                        cSource = maskBucket(maskText(cSource, hostMap), c.bucketOrAccount, bucketMap);
                    }
                    sb.append(String.format("| %s | %s | %s | %s | %s | %s | %d |\n",
                            c.provider.name(), cBucket, cUrl, cSource, c.sourceType, c.accessStatus, c.accessStatusCode));
                }
                sb.append("\n");
            }
        }

        // --- Section 6: Secrets ---
        if (includeSecrets) {
            sb.append("## 🔑 Discovered Secrets\n");
            List<Secret> secrets = secretSupplier != null ? secretSupplier.get() : null;
            if (secrets == null || secrets.isEmpty()) {
                sb.append("No secrets detected.\n\n");
            } else {
                sb.append("| Type | Severity | Value | Host | URL | Detected By | Context |\n");
                sb.append("|---|---|---|---|---|---|---|\n");
                for (Secret s : secrets) {
                    String sHost = maskDomains ? maskText(s.host, hostMap) : s.host;
                    String sUrl = urlForPrompt(s.url, maskSecrets);
                    String sVal = maskSecrets ? s.value : s.fullValue;
                    if (maskDomains) {
                        sVal = maskText(sVal, hostMap);
                        sUrl = maskText(sUrl, hostMap);
                    }
                    String sCtx = maskDomains ? maskText(s.context, hostMap) : s.context;
                    sCtx = sCtx.replace("|", "\\|").replace("\n", " ").replace("\r", " ");
                    sb.append(String.format("| %s | %s | %s | %s | %s | %s | %s |\n",
                            s.type, s.severity, sVal, sHost, sUrl, s.detectedBy, sCtx));
                }
                sb.append("\n");
            }
        }

        if (!absorbedPlaceholders.isEmpty()) {
            Map<String, String> withAbsorbed = new HashMap<>(lastUnmaskMap);
            absorbedPlaceholders.forEach((real, placeholder) -> withAbsorbed.put(placeholder, real));
            lastUnmaskMap = Map.copyOf(withAbsorbed);
        }
        return sb.toString();
    }

    /**
     * Gathers all unique hosts from all data sources to build an OpSec host mapping dictionary.
     */
    private static final Pattern IPV4_IN_TEXT =
        Pattern.compile("(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\d.]*\\d)");

    /** Our own placeholder ranges (RFC 5737) must not be re-mapped. */
    private static boolean isPlaceholderIp(String ip) {
        return ip.startsWith("192.0.2.") || ip.startsWith("198.51.100.") || ip.startsWith("203.0.113.");
    }

    /**
     * Registrable-looking parent of a host with 3+ labels: last two labels, or last three
     * for "co.uk"-style suffixes. Heuristic (no public suffix list in the extension).
     */
    public static String parentDomain(String host) {
        if (host == null || host.contains(":") || host.matches("[\\d.]+")) return null;
        String[] l = host.split("\\.");
        if (l.length < 3) return null;
        boolean twoPartSuffix = l[l.length - 1].length() == 2
            && Set.of("co", "com", "org", "net", "gov", "edu", "ac").contains(l[l.length - 2]);
        int keep = twoPartSuffix ? 3 : 2;
        if (l.length <= keep) return null;
        return String.join(".", java.util.Arrays.copyOfRange(l, l.length - keep, l.length));
    }

    /** With secret masking on, query strings (which often carry tokens) are left out. */
    private static String urlForPrompt(String url, boolean maskSecrets) {
        return maskSecrets ? GraphQLExtractor.withoutQuery(url) : url;
    }

    private static String lower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    /**
     * Bucket/account names get their own placeholders (bucket-N) instead of joining the host
     * map: as plain words they would also replace unrelated paths such as /assets/.
     */
    Map<String, String> buildBucketMap() {
        Set<String> names = new TreeSet<>();
        if (cloudSupplier != null && cloudSupplier.get() != null)
            for (CloudAsset c : cloudSupplier.get()) if (!lower(c.bucketOrAccount).isEmpty()) names.add(lower(c.bucketOrAccount));
        Map<String, String> map = new LinkedHashMap<>();
        int n = 1;
        for (String name : names) map.put(name, "bucket-" + n++);
        return map;
    }

    /** Replaces the asset's own bucket name inside its URL (path-style or virtual-host label). */
    private static String maskBucket(String text, String bucket, Map<String, String> bucketMap) {
        String placeholder = bucketMap.get(lower(bucket));
        if (text == null || placeholder == null) return text;
        return Pattern.compile("(?<![\\w-])" + Pattern.quote(bucket.trim()) + "(?![\\w-])", Pattern.CASE_INSENSITIVE)
            .matcher(text).replaceAll(java.util.regex.Matcher.quoteReplacement(placeholder));
    }

    /** Real host -> placeholder mapping used by the last {@link #buildUserPrompt} call (empty if not masked). */
    public Map<String, String> getLastHostMap() {
        return lastHostMap;
    }

    /** Placeholder -> real value (hosts and buckets) from the last {@link #buildUserPrompt} call. */
    public Map<String, String> getLastUnmaskMap() {
        return lastUnmaskMap;
    }

    /** Puts real hosts and bucket names back into a response, using a placeholder -> real map. */
    public String unmaskWith(String text, Map<String, String> placeholderToReal) {
        return replaceInOnePass(text, placeholderToReal, "(?<![\\w-])", "(?![\\w-])");
    }

    public Map<String, String> buildOpSecHostMap() {
        return buildOpSecHostMap(true, true, true, true, true, true);
    }

    /**
     * The include flags are ignored on purpose: a host known from any panel can appear in the
     * free text (secret context, CVE text) of a section that is sent, so all of them are mapped.
     */
    public Map<String, String> buildOpSecHostMap(boolean includeEndpoints, boolean includeTech, boolean includeSecrets,
                                                 boolean includeCors, boolean includeCloud, boolean includeGraphql) {
        Set<String> uniqueHosts = new HashSet<>();
        java.util.function.Consumer<String> add = h -> {
            String n = ReportGenerator.normalizeHost(h);
            if (!n.isEmpty()) uniqueHosts.add(n);
        };
        if (endpointSupplier != null && endpointSupplier.get() != null)
            for (Endpoint e : endpointSupplier.get()) add.accept(e.host);
        if (techSupplier != null && techSupplier.get() != null)
            for (Technology t : techSupplier.get()) add.accept(t.host);
        if (secretSupplier != null && secretSupplier.get() != null)
            for (Secret x : secretSupplier.get()) { add.accept(x.host); add.accept(x.url); }
        if (corsSupplier != null && corsSupplier.get() != null)
            for (CorsFinding c : corsSupplier.get()) { add.accept(c.host); add.accept(c.url); }
        if (graphqlSupplier != null && graphqlSupplier.get() != null)
            for (GraphQLEndpoint g : graphqlSupplier.get()) { add.accept(g.host); add.accept(g.url); }
        if (cloudSupplier != null && cloudSupplier.get() != null)
            for (CloudAsset c : cloudSupplier.get()) { add.accept(c.url); add.accept(c.sourceUrl); }

        // Parent domains, so sibling subdomains seen only in free text (sso.client.example
        // next to a visited app.client.example) are absorbed into a placeholder too.
        for (String h : new ArrayList<>(uniqueHosts)) {
            String parent = parentDomain(h);
            if (parent != null) uniqueHosts.add(parent);
        }
        // IPv4 literals that appear only inside free text (secret context, paths).
        StringBuilder free = new StringBuilder();
        if (secretSupplier != null && secretSupplier.get() != null)
            for (Secret x : secretSupplier.get()) free.append(' ').append(x.context);
        if (endpointSupplier != null && endpointSupplier.get() != null)
            for (Endpoint e : endpointSupplier.get()) free.append(' ').append(e.path);
        java.util.regex.Matcher ip = IPV4_IN_TEXT.matcher(free);
        while (ip.find()) {
            if (!isPlaceholderIp(ip.group())) uniqueHosts.add(ip.group());
        }

        Map<String, String> hostMap = new HashMap<>();
        int ipCounter = 1;
        int domainCounter = 1;

        List<String> sortedUnique = new ArrayList<>(uniqueHosts);
        Collections.sort(sortedUnique);

        for (String host : sortedUnique) {
            if (isIpAddress(host)) {
                hostMap.put(host, maskedIp(ipCounter++));
            } else {
                hostMap.put(host, "target-" + domainCounter++ + ".local");
            }
        }

        return hostMap;
    }

    /**
     * Placeholder IPs come from the RFC 5737 documentation ranges, so they cannot collide
     * with private (10/8, 192.168/16) addresses that pentest targets commonly use, and the
     * response can be unmasked unambiguously.
     */
    private static String maskedIp(int n) {
        String[] ranges = {"192.0.2.", "198.51.100.", "203.0.113."};
        int idx = (n - 1) / 254;
        if (idx < ranges.length) {
            return ranges[idx] + ((n - 1) % 254 + 1);
        }
        return "ip-" + n + ".masked.invalid";
    }

    /**
     * Consistent replacement of matched domains/IPs in a single pass (longest key first),
     * so a replacement value is never matched again by another key.
     */
    public String maskText(String text, Map<String, String> hostMap) {
        // Not inside a longer token on the right; on the left, unmapped subdomain labels
        // (e.g. "internal-admin." before a mapped "bank.example") must not leak. They get
        // their own placeholder label (s1.target-1.local), remembered for unmasking. The
        // lazy prefix lets a mapped longer host win.
        if (text == null || text.isEmpty() || hostMap == null || hostMap.isEmpty()) return text;
        Pattern p = alternation(hostMap.keySet(), "(?<![\\w.-])((?:[\\w-]+\\.)*?)", "(?![\\w-])");
        Map<String, String> lower = lowerKeys(hostMap);
        java.util.regex.Matcher m = p.matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String prefix = m.group(1);
            String key = m.group(2).toLowerCase(Locale.ROOT);
            String placeholder = lower.getOrDefault(key, m.group(2));
            if (!prefix.isEmpty()) {
                String full = (prefix + key).toLowerCase(Locale.ROOT);
                placeholder = absorbedPlaceholders.computeIfAbsent(full,
                    k -> "s" + (absorbedPlaceholders.size() + 1) + "." + lower.getOrDefault(key, key));
            }
            m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(placeholder));
        }
        m.appendTail(out);
        return out.toString();
    }

    /** Unmapped subdomain (real, lower case) -> its placeholder, e.g. "evil.bank.example" -> "s1.target-1.local". */
    private final Map<String, String> absorbedPlaceholders = new ConcurrentHashMap<>();

    private Pattern alternation(java.util.Collection<String> keys, String before, String after) {
        List<String> sorted = new ArrayList<>(keys);
        sorted.sort((a, b) -> Integer.compare(b.length(), a.length()));
        StringBuilder sb = new StringBuilder(before).append("(");
        for (int i = 0; i < sorted.size(); i++) {
            if (i > 0) sb.append('|');
            sb.append(Pattern.quote(sorted.get(i)));
        }
        sb.append(')').append(after);
        if (maskPatternCache.size() > 32) maskPatternCache.clear();
        return maskPatternCache.computeIfAbsent(sb.toString(), k -> Pattern.compile(k, Pattern.CASE_INSENSITIVE));
    }

    private static Map<String, String> lowerKeys(Map<String, String> map) {
        Map<String, String> lower = new HashMap<>();
        map.forEach((k, v) -> lower.put(k.toLowerCase(Locale.ROOT), v));
        return lower;
    }

    /**
     * Reverses {@link #maskText}: puts the real hosts back into text returned by the AI
     * provider. The mapping itself is never sent to the provider.
     */
    public String unmaskText(String text, Map<String, String> hostMap) {
        if (hostMap == null || hostMap.isEmpty()) return text;
        Map<String, String> reverse = new HashMap<>();
        hostMap.forEach((real, masked) -> reverse.put(masked, real));
        // Placeholders are whole tokens: "target-1.local" must not match inside "target-11.local".
        return unmaskWith(text, reverse);
    }

    private String replaceInOnePass(String text, Map<String, String> map, String before, String after) {
        if (text == null || text.isEmpty() || map == null || map.isEmpty()) {
            return text;
        }
        Pattern p = alternation(map.keySet(), before, after);
        Map<String, String> lower = lowerKeys(map);
        java.util.regex.Matcher m = p.matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String replacement = lower.getOrDefault(m.group(1).toLowerCase(Locale.ROOT), m.group());
            m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    private List<Endpoint> getInterestingEndpoints() {
        if (endpointSupplier == null || endpointSupplier.get() == null) {
            return Collections.emptyList();
        }
        List<Endpoint> all = new ArrayList<>(endpointSupplier.get());
        all.sort((a, b) -> Integer.compare(b.riskScore, a.riskScore));
        if (all.size() > 100) {
            return all.subList(0, 100);
        }
        return all;
    }


    private boolean isIpAddress(String host) {
        if (host == null) return false;
        if (host.matches("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$")) {
            return true;
        }
        return host.contains(":");
    }
}
