package burp.modules;

import burp.models.*;
import burp.utils.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public class ReportGenerator {

    private final Supplier<List<Endpoint>>        endpointSupplier;
    private final Supplier<List<Technology>>      techSupplier;
    private final Supplier<List<Secret>>          secretSupplier;
    private final Supplier<List<CorsFinding>>     corsSupplier;
    private final Supplier<List<CloudAsset>>      cloudSupplier;
    private final Supplier<List<GraphQLEndpoint>> graphqlSupplier;

    public ReportGenerator(
            Supplier<List<Endpoint>>        endpointSupplier,
            Supplier<List<Technology>>      techSupplier,
            Supplier<List<Secret>>          secretSupplier,
            Supplier<List<CorsFinding>>     corsSupplier,
            Supplier<List<CloudAsset>>      cloudSupplier,
            Supplier<List<GraphQLEndpoint>> graphqlSupplier) {
        this.endpointSupplier = endpointSupplier;
        this.techSupplier     = techSupplier;
        this.secretSupplier   = secretSupplier;
        this.corsSupplier     = corsSupplier;
        this.cloudSupplier    = cloudSupplier;
        this.graphqlSupplier  = graphqlSupplier;
    }

    public enum Format { JSON, CSV, MARKDOWN, HTML }

    public void export(Format format, String targetHost, File outputFile) throws IOException {
        ReportData data = snapshot(targetHost);

        switch (format) {
            case JSON     -> writeText(JsonReportWriter.write(data), outputFile);
            case MARKDOWN -> writeText(MarkdownReportWriter.write(data), outputFile);
            case HTML     -> writeText(HtmlReportWriter.write(data), outputFile);
            case CSV      -> Files.write(outputFile.toPath(), CsvReportWriter.writeZip(data));
        }
    }

    private void writeText(String content, File file) throws IOException {
        try (Writer w = new OutputStreamWriter(
                new FileOutputStream(file), StandardCharsets.UTF_8)) {
            w.write(content);
        }
    }

    public static final String ALL_HOSTS_LABEL = "All hosts (no filter)";

    /**
     * Report data restricted to the target host and its subdomains. Panels hold findings
     * from every host seen in traffic (other clients, third parties), so an unfiltered
     * export could leak one engagement's data into another's report. A blank target
     * means an explicit "all hosts" export, labelled as such in the report.
     */
    public ReportData snapshot(String targetHost) {
        String target = normalizeHost(targetHost);
        if (target.isEmpty() && targetHost != null && !targetHost.isBlank()) {
            // e.g. "https://" or ":8080": never fall back to exporting every host
            throw new IllegalArgumentException("Not a valid target host: " + targetHost.trim());
        }
        if (target.isEmpty()) {
            return new ReportData(ALL_HOSTS_LABEL,
                endpointSupplier.get(), techSupplier.get(), secretSupplier.get(),
                forReport(corsSupplier.get(), UrlRedaction::forReport),
                forReport(cloudSupplier.get(), UrlRedaction::forReport),
                forReport(graphqlSupplier.get(), UrlRedaction::forReport));
        }
        return new ReportData(target,
            filter(endpointSupplier.get(), e -> e.host, target),
            filter(techSupplier.get(),     t -> t.host, target),
            filter(secretSupplier.get(),   s -> s.host, target),
            forReport(filter(corsSupplier.get(), c -> c.host, target), UrlRedaction::forReport),
            // A bucket is third-party by nature: keep it when it was referenced from the target.
            forReport(filter(cloudSupplier.get(), a -> normalizeHost(a.sourceUrl), target), UrlRedaction::forReport),
            forReport(filter(graphqlSupplier.get(), g -> g.host, target), UrlRedaction::forReport));
    }

    /** Report copies with credential-bearing query values replaced (see UrlRedaction). */
    private static <T> List<T> forReport(List<T> items, Function<T, T> copy) {
        if (items == null) return List.of();
        return items.stream().map(copy).collect(Collectors.toList());
    }

    private static <T> List<T> filter(List<T> items, Function<T, String> hostOf, String target) {
        if (items == null) return List.of();
        return items.stream()
            .filter(i -> matchesTarget(hostOf.apply(i), target))
            .collect(Collectors.toList());
    }

    /** True for the target itself and its subdomains ("api.a.pl" matches "a.pl", "xa.pl" does not). */
    static boolean matchesTarget(String host, String target) {
        String h = normalizeHost(host);
        if (h.isEmpty()) return false;
        if (h.contains(":") || target.contains(":")) return h.equals(target);   // IPv6: exact only
        return h.equals(target) || h.endsWith("." + target);
    }

    /**
     * Accepts a bare host or a URL; returns the lowercase host without scheme, port or path.
     * IPv6 is returned without brackets ("[::1]:8080" and "::1" both give "::1").
     */
    public static String normalizeHost(String hostOrUrl) {
        if (hostOrUrl == null) return "";
        String s = hostOrUrl.trim().toLowerCase(Locale.ROOT);
        int scheme = s.indexOf("://");
        if (scheme >= 0) s = s.substring(scheme + 3);
        int cut = s.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = s.indexOf(c);
            if (i >= 0 && i < cut) cut = i;
        }
        s = s.substring(0, cut);
        int at = s.lastIndexOf('@');
        if (at >= 0) s = s.substring(at + 1);
        if (s.startsWith("[")) {               // bracketed IPv6, optional port
            int end = s.indexOf(']');
            return end > 1 ? s.substring(1, end) : "";
        }
        if (s.indexOf(':') != s.lastIndexOf(':')) {
            return s;                          // bare IPv6 (two or more colons, no port)
        }
        int colon = s.indexOf(':');
        if (colon >= 0) s = s.substring(0, colon);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s;
    }
}
