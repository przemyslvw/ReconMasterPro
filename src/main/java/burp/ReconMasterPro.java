package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.EnhancedCapability;
import burp.api.montoya.MontoyaApi;
import burp.modules.*;
import burp.ui.*;
import burp.utils.BackgroundTasks;
import burp.utils.CveDatabase;
import burp.utils.DatabaseManager;
import burp.utils.SettingsManager;

import javax.swing.*;

public class ReconMasterPro implements BurpExtension {

    public static MontoyaApi api;
    // Assigned on the EDT in initialize(), read by the unload handler on another thread.
    private volatile DatabaseManager db;
    private volatile EndpointDiscovery discovery;
    private volatile TechStackFingerprinter fingerprinter;
    private volatile SecretsScanner secretsScanner;
    private volatile CorsHunter corsHunter;
    private volatile GraphQLExtractor graphqlExtractor;
    private volatile CloudAssetsAggregator cloudAggregator;
    private volatile AiAssistantPanel aiAssistantPanel;

    /** Declares Burp AI use so Burp offers the per-extension "Use AI" switch. */
    @Override
    public java.util.Set<EnhancedCapability> enhancedCapabilities() {
        return java.util.Set.of(EnhancedCapability.AI_FEATURES);
    }

    private final java.util.function.Supplier<DatabaseManager> dbFactory;
    private final java.util.function.Supplier<DatabaseManager> fallbackDbFactory;

    public ReconMasterPro() {
        this(DatabaseManager::forProduction);
    }

    /** Tests pass an in-memory database so they never touch ~/.reconmaster. */
    ReconMasterPro(java.util.function.Supplier<DatabaseManager> dbFactory) {
        this(dbFactory, () -> new DatabaseManager(":memory:"));
    }

    ReconMasterPro(java.util.function.Supplier<DatabaseManager> dbFactory,
                   java.util.function.Supplier<DatabaseManager> fallbackDbFactory) {
        this.dbFactory = dbFactory;
        this.fallbackDbFactory = fallbackDbFactory;
    }

    @Override
    public void initialize(MontoyaApi api) {
        ReconMasterPro.api = api;
        api.extension().setName("ReconMaster Pro - Passive HTTP Recon Suite");

        SwingUtilities.invokeLater(() -> {
            SettingsManager settings = new SettingsManager(api);

            // The database only backs the timeline: a failure there must not take down
            // endpoint discovery, secrets, CORS and the rest of the extension.
            db = openDatabase(api);

            EndpointsPanel endpointsPanel = new EndpointsPanel(api);

            CveDatabase cveDb = new CveDatabase();
            cveDb.load();
            TechStackPanel techPanel = new TechStackPanel(api);

            SecretsPanel secretsPanel = new SecretsPanel(api);

            TimelinePanel timelinePanel = new TimelinePanel(api);
            timelinePanel.setDatabase(db);
            final TimelineAnalyzer analyzer = db != null
                ? new TimelineAnalyzer(db, timelinePanel::addEvent)
                : null;
            if (analyzer != null) analyzer.setWindowMinutes(settings.getTimelineWindowMinutes());

            CorsPanel corsPanel = new CorsPanel(api);
            corsHunter = new CorsHunter(corsPanel::addFinding);
            corsPanel.setHunter(corsHunter);
            api.http().registerHttpHandler(corsHunter);

            GraphQLPanel graphqlPanel = new GraphQLPanel(api);
            graphqlExtractor = new GraphQLExtractor(
                graphqlPanel::addEndpoint,
                graphqlPanel::updateSchema
            );
            graphqlPanel.setExtractor(graphqlExtractor);
            api.http().registerHttpHandler(graphqlExtractor);

            discovery = new EndpointDiscovery(ep -> {
                endpointsPanel.addEndpoint(ep);
                if (analyzer != null) analyzer.trackEndpoint(ep);
            });
            api.http().registerHttpHandler(discovery);

            fingerprinter = new TechStackFingerprinter(tech -> {
                techPanel.addTechnology(tech);
                if (analyzer != null) analyzer.trackTechnology(tech);
            }, cveDb);
            fingerprinter.loadSignatures();
            api.http().registerHttpHandler(fingerprinter);

            secretsScanner = new SecretsScanner(secret -> {
                secretsPanel.addSecret(secret);
                if (analyzer != null) analyzer.trackSecret(secret);
            });
            secretsScanner.setEntropyThreshold(settings.getEntropyThreshold());
            api.http().registerHttpHandler(secretsScanner);

            // Burp Scanner issues on Professional only; Community keeps the panels above.
            burp.scanner.ScanChecks.registerIfProfessional(api, settings, secretsScanner, fingerprinter);

            CloudAssetsPanel cloudAssetsPanel = new CloudAssetsPanel(api);
            cloudAggregator = new CloudAssetsAggregator(cloudAssetsPanel::addAsset);
            cloudAssetsPanel.setAggregator(cloudAggregator);
            api.http().registerHttpHandler(cloudAggregator);

            ReportGenerator reportGenerator = new ReportGenerator(
                endpointsPanel::getEndpoints,
                techPanel::getTechnologies,
                secretsPanel::getSecrets,
                corsPanel::getFindings,
                cloudAssetsPanel::getAssets,
                graphqlPanel::getEndpoints
            );
            ReportPanel reportPanel = new ReportPanel(reportGenerator);
            reportPanel.setDefaultFormat(settings.getDefaultExportFormat());

            aiAssistantPanel = new AiAssistantPanel(
                settings,
                endpointsPanel::getEndpoints,
                techPanel::getTechnologies,
                secretsPanel::getSecrets,
                corsPanel::getFindings,
                cloudAssetsPanel::getAssets,
                graphqlPanel::getEndpoints
            );

            SettingsPanel settingsPanel = new SettingsPanel(settings, () -> {
                secretsScanner.setEntropyThreshold(settings.getEntropyThreshold());
                if (analyzer != null) analyzer.setWindowMinutes(settings.getTimelineWindowMinutes());
                reportPanel.setDefaultFormat(settings.getDefaultExportFormat());
                aiAssistantPanel.refreshSettings();
            });

            aiAssistantPanel.setOnOpSecChanged(settingsPanel::syncMaskFlags);

            AboutPanel aboutPanel = new AboutPanel();

            // Settings belong in Burp's Settings window; keep a sub-tab only if this Burp
            // version cannot host extension settings panels.
            boolean nativeSettings;
            try {
                api.userInterface().registerSettingsPanel(settingsPanel);
                nativeSettings = true;
            } catch (Throwable t) {   // NoSuchMethodError / UnsupportedOperationException on older Burp
                api.logging().logToOutput("ReconMaster: settings shown as a sub-tab (" + t + ")");
                nativeSettings = false;
            }

            ReconMasterTab tab = new ReconMasterTab(
                endpointsPanel, techPanel, secretsPanel, timelinePanel, corsPanel,
                graphqlPanel, cloudAssetsPanel, reportPanel, aiAssistantPanel,
                nativeSettings ? null : settingsPanel, aboutPanel
            );

            api.userInterface().registerSuiteTab("ReconMaster Pro", tab);
        });

        api.extension().registerUnloadingHandler(() -> {
            // Each step is isolated: one failing shutdown must not leave the rest running.
            // Stop handlers first so they stop writing to db/analyzer.
            stopQuietly("EndpointDiscovery", () -> { if (discovery != null) discovery.shutdown(); });
            stopQuietly("TechStackFingerprinter", () -> { if (fingerprinter != null) fingerprinter.shutdown(); });
            stopQuietly("SecretsScanner", () -> { if (secretsScanner != null) secretsScanner.shutdown(); });
            stopQuietly("CorsHunter", () -> { if (corsHunter != null) corsHunter.shutdown(); });
            stopQuietly("GraphQLExtractor", () -> { if (graphqlExtractor != null) graphqlExtractor.shutdown(); });
            stopQuietly("CloudAssetsAggregator", () -> { if (cloudAggregator != null) cloudAggregator.shutdown(); });
            stopQuietly("AiAssistantPanel", () -> { if (aiAssistantPanel != null) aiAssistantPanel.shutdown(); });
            stopQuietly("BackgroundTasks", BackgroundTasks::shutdownNow);
            stopQuietly("DatabaseManager", () -> { if (db != null) db.close(); });
        });

        api.logging().logToOutput("ReconMaster Pro loaded (Montoya API Edition). DB: " +
            System.getProperty("user.home") + "/.reconmaster/reconmaster.db");
    }

    private DatabaseManager openDatabase(MontoyaApi api) {
        try {
            DatabaseManager d = dbFactory.get();
            d.initialize();
            return d;
        } catch (Exception | LinkageError e) {   // LinkageError: SQLite native library missing
            api.logging().raiseErrorEvent("ReconMaster: timeline database unavailable (" + e.getMessage() +
                "). Using an in-memory timeline for this session; other modules are unaffected.");
        }
        try {
            DatabaseManager mem = fallbackDbFactory.get();
            mem.initialize();
            return mem;
        } catch (Exception | LinkageError e) {   // LinkageError: SQLite native library missing
            api.logging().raiseErrorEvent("ReconMaster: timeline disabled (" + e.getMessage() + ").");
            return null;
        }
    }

    private static void stopQuietly(String component, Runnable step) {
        try {
            step.run();
        } catch (Throwable e) {   // unload must reach every step, whatever one of them throws
            if (api != null) {
                api.logging().logToError("[ReconMaster] Unload: " + component + " shutdown failed: " + e);
            }
        }
    }
}
