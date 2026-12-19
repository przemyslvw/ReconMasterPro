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
               "Your task is to identify potential vulnerabilities, assess the risk, and recommend specific, actionable exploitation steps and commands.\n" +
               "Base every statement on the data provided. Use only the hosts, paths and values given; " +
               "do not invent targets or use generic placeholders such as example.com.\n" +
               "Name a vulnerability class (file upload, open redirect, missing security headers, outdated " +
               "versions and so on) only when a finding below shows it. The data does not include response " +
               "security headers, so do not judge them. Endpoints marked \"linked, not requested\" and LOW " +
               "findings are leads to verify, not confirmed vulnerabilities. If the data shows little risk, say so.\n\n" +
               "Write in English. Format your output in Markdown with the following headings:\n" +
               "# Risk Summary\n" +
               "Provide a high-level summary of the target's attack surface and overall security posture.\n\n" +
               "# Recommended Attack Paths\n" +
               "Provide concrete attack paths and vulnerability assessments based on the gathered findings (CORS, Secrets, GraphQL, Cloud Assets, etc.).\n\n" +
               "# PoC Commands & Scripts\n" +
               "Provide specific, ready-to-run PoC commands (e.g. curl, python scripts, nmap commands) to verify and exploit the potential issues. Ensure any hostnames or secrets are replaced consistently with the masked values provided.";
    }

    /**
     * True when at least one selected module has findings. With nothing to analyze the
     * prompt would only list empty sections, and the model answers with generic advice.
     */
    public boolean hasFindings(boolean includeEndpoints, boolean includeTech, boolean includeSecrets,
                               boolean includeCors, boolean includeCloud, boolean includeGraphql) {
        return (includeEndpoints && !getInterestingEndpoints().isEmpty())
            || (includeTech && notEmpty(techSupplier))
            || (includeSecrets && notEmpty(secretSupplier))
            || (includeCors && notEmpty(corsSupplier))
            || (includeCloud && notEmpty(cloudSupplier))
            || (includeGraphql && notEmpty(graphqlSupplier));
    }

    private static boolean notEmpty(Supplier<? extends List<?>> supplier) {
        if (supplier == null) return false;
        List<?> list = supplier.get();
        return list != null && !list.isEmpty();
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
                    String rawPath = maskSecrets ? maskTokenLike(e.path) : e.path;
                    String ePath = maskDomains ? maskText(rawPath, hostMap) : rawPath;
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
                    String sCtx = contextForPrompt(s.context, maskSecrets, maskDomains);
                    if (maskDomains) sCtx = maskText(sCtx, hostMap);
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
    /** Domain-looking token; the last label is checked against KNOWN_TLDS separately. */
    private static final Pattern DOMAIN_IN_TEXT = Pattern.compile(
        "(?<![\\w.@-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\\.)+([a-z]{2,24}))(?![\\w-])",
        Pattern.CASE_INSENSITIVE);

    /** Candidate IPv6 literal; validated by {@link #isIpv6Literal}. */
    private static final Pattern IPV6_IN_TEXT = Pattern.compile("(?<![\\w:.])[0-9a-f:]{3,39}(?![\\w:])",
        Pattern.CASE_INSENSITIVE);

    /**
     * TLDs accepted for free-text detection: common generic ones, internal-network names and
     * the country TLDs in {@link #COUNTRY_TLDS}. Without this list "window.location" or "jquery.min.js"
     * would be treated as host names.
     */
    private static final Set<String> KNOWN_TLDS = Set.of(
        "com", "net", "org", "io", "dev", "app", "cloud", "ai", "co", "biz", "info", "tech", "online",
        "site", "xyz", "gov", "edu", "mil", "int", "corp", "internal", "intra", "intranet", "lan",
        "local", "localdomain", "home", "priv", "private", "test", "example", "invalid", "aws", "azure");

    /** ISO 3166-1 alpha-2 codes plus "uk" and "eu" (".js", ".ts" are not country TLDs). */
    private static final Set<String> COUNTRY_TLDS = Set.of(("ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw").split(" "));

    /** Host names, IPv4 and IPv6 literals found in arbitrary text (excluding our placeholders). */
    public static Set<String> hostsInText(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null || text.isEmpty()) return out;
        java.util.regex.Matcher d = DOMAIN_IN_TEXT.matcher(text);
        while (d.find()) {
            String host = d.group(1).toLowerCase(Locale.ROOT);
            String tld = d.group(2).toLowerCase(Locale.ROOT);
            boolean placeholder = host.endsWith(".local") && host.matches("(s\\d+\\.)?target-\\d+\\.local");
            // "/assets/app.js": a path segment, not a host (a host in a URL follows "//").
            int at = d.start(1);
            boolean pathSegment = at > 0 && text.charAt(at - 1) == '/' && (at < 2 || text.charAt(at - 2) != '/');
            boolean knownTld = KNOWN_TLDS.contains(tld) || (tld.length() == 2 && COUNTRY_TLDS.contains(tld));
            if (!placeholder && !pathSegment && knownTld) out.add(host);
        }
        java.util.regex.Matcher v4 = IPV4_IN_TEXT.matcher(text);
        while (v4.find()) {
            if (!isPlaceholderIp(v4.group())) out.add(v4.group());
        }
        java.util.regex.Matcher v6 = IPV6_IN_TEXT.matcher(text);
        while (v6.find()) {
            if (isIpv6Literal(v6.group())) out.add(v6.group().toLowerCase(Locale.ROOT));
        }
        return out;
    }

    /** "::" or eight groups, and parseable; times such as 12:30:45 are rejected. */
    static boolean isIpv6Literal(String s) {
        long colons = s.chars().filter(c -> c == ':').count();
        if (!(s.contains("::") || colons == 7)) return false;
        if (s.indexOf("::") != s.lastIndexOf("::")) return false;
        try {
            // A literal containing ':' is parsed, never resolved through DNS.
            return java.net.InetAddress.getByName(s) instanceof java.net.Inet6Address;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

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

    /** Token cut by the context window: everything up to the nearest space, quote or bracket. */
    private static final Pattern LEADING_CUT_TOKEN = Pattern.compile("^\\.\\.\\.[^\\s'\"`<>(){}\\[\\]]+");
    private static final Pattern TRAILING_CUT_TOKEN = Pattern.compile("[^\\s'\"`<>(){}\\[\\]]+\\.\\.\\.$");
    /** Value of a URL query or fragment parameter, e.g. presigned-URL Signature=... */
    private static final Pattern URL_PARAM_VALUE = Pattern.compile("([?&#;][A-Za-z0-9_.\\-]{1,64}=)[^&\\s'\"`<>#]+");

    /**
     * Secret context as sent to the AI provider. The scanner cuts the context at a fixed
     * radius, which can leave half a host name or half a token at either edge; a fragment
     * no longer matches the host or secret it came from, so masking would let it through.
     * Those edge fragments are dropped. With secret masking on, URL parameter values in the
     * context (presigned-URL signatures, tokens) are replaced like query strings in URLs.
     */
    public static String contextForPrompt(String context, boolean maskSecrets, boolean maskDomains) {
        if (context == null) return "";
        String ctx = context;
        if (maskSecrets || maskDomains) {
            ctx = LEADING_CUT_TOKEN.matcher(ctx).replaceFirst("...");
            ctx = TRAILING_CUT_TOKEN.matcher(ctx).replaceFirst("...");
        }
        if (maskSecrets) {
            ctx = URL_PARAM_VALUE.matcher(ctx).replaceAll("$1***");
            ctx = PERSONAL_FIELD.matcher(ctx).replaceAll("$1$2***$2");
            ctx = maskTokenLike(ctx);
        }
        return ctx;
    }

    /**
     * Value of a personal-data field in JSON or a JS object literal. A login response carries
     * the user's name and e-mail next to the token the scanner found (Chatwoot /auth/sign_in:
     * "access_token":"...","available_name":"Jan Kowalski").
     */
    private static final Pattern PERSONAL_FIELD = Pattern.compile(
        "([\"']?(?:[a-z_]*name|e-?mail|phone(?:_number)?|mobile|address|birth_?date|pesel)[\"']?\\s*:\\s*)([\"'])(?:\\\\.|(?!\\2).){0,300}?\\2",
        Pattern.CASE_INSENSITIVE);

    /**
     * Run of token characters long enough to be a credential; checked by {@link #looksRandom}.
     * '/' and '+' belong to the base64 alphabet, '_' and '-' to base64url.
     */
    private static final Pattern TOKEN_CANDIDATE =
        Pattern.compile("(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{16,}(?![A-Za-z0-9_+/=-])");

    private static final Pattern UUID_IN_TOKEN =
        Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", Pattern.CASE_INSENSITIVE);

    /** Words of an identifier: an acronym, a (capitalised) word or a number. */
    private static final Pattern IDENTIFIER_WORD = Pattern.compile("[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+");

    /**
     * The context is a window of the page around a secret, so it can hold other credentials
     * the scanner has no pattern for, e.g. Chatwoot's {@code chatwootPubsubToken = '...'} next to
     * {@code window.authToken}. With secret masking on, every random-looking run is replaced.
     */
    static String maskTokenLike(String ctx) {
        java.util.regex.Matcher m = TOKEN_CANDIDATE.matcher(ctx);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(maskCandidate(m.group())));
        }
        m.appendTail(out);
        return out.toString();
    }

    /**
     * An absolute path whose other segments are words loses only its random segment
     * ("/_next/static/chunks/***"); anything else random-looking is replaced as a whole,
     * so a base64 token split by '/' never leaves part of itself behind.
     */
    private static String maskCandidate(String c) {
        if (!looksRandom(c)) return c;
        String[] segments = c.split("/", -1);
        // Only an absolute path: a base64 token with '/' inside must not leave short pieces behind.
        if (c.startsWith("/") && segments.length > 2) {
            boolean path = true;
            for (String seg : segments) {
                if (!looksRandom(seg) && !wordLike(seg)) { path = false; break; }
            }
            if (path) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < segments.length; i++) {
                    if (i > 0) sb.append('/');
                    sb.append(looksRandom(segments[i]) ? "***" : segments[i]);
                }
                return sb.toString();
            }
        }
        return "***";
    }

    /** A path segment made of words, or too short to carry a secret ("h", "v1", "jsd"). */
    private static boolean wordLike(String seg) {
        String alnum = seg.replaceAll("[^A-Za-z0-9]", "");
        return alnum.length() <= 4 || averageWordLength(alnum) >= 3.0;
    }

    /**
     * Random-looking. Heuristic, so it can miss: it catches UUIDs, hex strings, runs that
     * mix letters and digits back and forth (tokens, hashes, base64) and runs whose letters
     * and digits split into words shorter than 3 characters on average ("jJT1ofQw..." =
     * j JT 1 of Qw). Identifiers, constants and paths are made of longer words
     * ("encodeURIComponent", "avatar_128_access_token", "/docs/opracowanie-iso27002/srodki")
     * and are kept. Measured on 5 000 random strings per kind: a random token made only of
     * letters is indistinguishable from a word and passes about one time in five; mixed-case
     * base64/base62 passes about 3% at 16 characters and none at 40.
     */
    static boolean looksRandom(String s) {
        if (UUID_IN_TOKEN.matcher(s).find()) return true;
        for (String run : s.split("[^A-Za-z0-9]+")) {
            if (run.length() < 12) continue;
            long digits = run.chars().filter(Character::isDigit).count();
            boolean hex = run.matches("[0-9a-fA-F]+") && digits < run.length();
            if (hex && (digits >= 2 || run.length() >= 24)) return true;
            if (digits >= 2 && letterDigitSwitches(run) >= 4) return true;
            if (averageWordLength(run) < 3.0) return true;
        }
        String alnum = s.replaceAll("[^A-Za-z0-9]", "");
        return alnum.length() >= 12 && averageWordLength(alnum) < 3.0;
    }

    private static double averageWordLength(String alnum) {
        java.util.regex.Matcher w = IDENTIFIER_WORD.matcher(alnum);
        int words = 0;
        while (w.find()) words++;
        return words == 0 ? Double.MAX_VALUE : (double) alnum.length() / words;
    }

    private static int letterDigitSwitches(String run) {
        int n = 0;
        for (int i = 1; i < run.length(); i++) {
            if (Character.isDigit(run.charAt(i)) != Character.isDigit(run.charAt(i - 1))) n++;
        }
        return n;
    }

    /** With secret masking on, query strings are left out and token-like path segments masked. */
    private static String urlForPrompt(String url, boolean maskSecrets) {
        // Tokens also travel in the path (e.g. Cloudflare challenge URLs), not only in the query.
        return maskSecrets ? maskTokenLike(GraphQLExtractor.withoutQuery(url)) : url;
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
        // Hosts and addresses that appear only inside free text (secret context, paths, CORS
        // header values): bundled JS often names internal infrastructure nobody visited.
        StringBuilder free = new StringBuilder();
        if (secretSupplier != null && secretSupplier.get() != null)
            for (Secret x : secretSupplier.get()) free.append(' ').append(x.context);
        if (endpointSupplier != null && endpointSupplier.get() != null)
            for (Endpoint e : endpointSupplier.get()) free.append(' ').append(e.path);
        uniqueHosts.addAll(hostsInText(free.toString()));
        // CORS header values: the probe's own attacker origin (evil.attacker.com) is not target
        // data. Pseudonymising it as target-N.local would tell the model the server trusts its
        // own host and hide a reflected origin. A target name embedded in a probe origin
        // (target.example.evil.attacker.com) is still masked by maskText.
        StringBuilder corsText = new StringBuilder();
        if (corsSupplier != null && corsSupplier.get() != null)
            for (CorsFinding c : corsSupplier.get()) corsText.append(' ').append(c.responseAcao).append(' ').append(c.testedOrigin);
        for (String h : hostsInText(corsText.toString())) {
            if (!isProbeOriginHost(h)) uniqueHosts.add(h);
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


    /** Host of the attacker origins CorsHunter sends ({@link CorsHunter#PROBE_ORIGINS}). */
    static boolean isProbeOriginHost(String host) {
        String h = lower(host);
        return h.equals(PROBE_ATTACKER_DOMAIN) || h.endsWith("." + PROBE_ATTACKER_DOMAIN);
    }

    private static final String PROBE_ATTACKER_DOMAIN = "attacker.com";

    private boolean isIpAddress(String host) {
        if (host == null) return false;
        if (host.matches("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$")) {
            return true;
        }
        return host.contains(":");
    }
}
