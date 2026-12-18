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
    private DatabaseManager db;
    private EndpointDiscovery discovery;
    private TechStackFingerprinter fingerprinter;
    private SecretsScanner secretsScanner;
    private CorsHunter corsHunter;
    private GraphQLExtractor graphqlExtractor;
    private CloudAssetsAggregator cloudAggregator;
    private AiAssistantPanel aiAssistantPanel;

    /** Declares Burp AI use so Burp offers the per-extension "Use AI" switch. */
    @Override
    public java.util.Set<EnhancedCapability> enhancedCapabilities() {
        return java.util.Set.of(EnhancedCapability.AI_FEATURES);
    }

    @Override
    public void initialize(MontoyaApi api) {
        ReconMasterPro.api = api;
        api.extension().setName("ReconMaster Pro - Passive HTTP Recon Suite");

        SwingUtilities.invokeLater(() -> {
            SettingsManager settings = new SettingsManager(api);

            db = DatabaseManager.forProduction();
            try {
                db.initialize();
            } catch (Exception e) {
                api.logging().raiseErrorEvent("DB init failed: " + e.getMessage());
                return;
            }

            EndpointsPanel endpointsPanel = new EndpointsPanel(api);

            CveDatabase cveDb = new CveDatabase();
            cveDb.load();
            TechStackPanel techPanel = new TechStackPanel(api);

            SecretsPanel secretsPanel = new SecretsPanel(api);

            TimelinePanel timelinePanel = new TimelinePanel(api);
            timelinePanel.setDatabase(db);
            TimelineAnalyzer analyzer = new TimelineAnalyzer(db, timelinePanel::addEvent);
            analyzer.setWindowMinutes(settings.getTimelineWindowMinutes());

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
                analyzer.trackEndpoint(ep);
            });
            api.http().registerHttpHandler(discovery);

            fingerprinter = new TechStackFingerprinter(tech -> {
                techPanel.addTechnology(tech);
                analyzer.trackTechnology(tech);
            }, cveDb);
            fingerprinter.loadSignatures();
            api.http().registerHttpHandler(fingerprinter);

            secretsScanner = new SecretsScanner(secret -> {
                secretsPanel.addSecret(secret);
                analyzer.trackSecret(secret);
            });
            secretsScanner.setEntropyThreshold(settings.getEntropyThreshold());
            api.http().registerHttpHandler(secretsScanner);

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
                analyzer.setWindowMinutes(settings.getTimelineWindowMinutes());
                aiAssistantPanel.refreshSettings();
            });

            aiAssistantPanel.setOnOpSecChanged(settingsPanel::syncMaskFlags);

            AboutPanel aboutPanel = new AboutPanel();

            ReconMasterTab tab = new ReconMasterTab(
                endpointsPanel, techPanel, secretsPanel, timelinePanel, corsPanel,
                graphqlPanel, cloudAssetsPanel, reportPanel, aiAssistantPanel, settingsPanel, aboutPanel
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

    private static void stopQuietly(String component, Runnable step) {
        try {
            step.run();
        } catch (Exception e) {
            if (api != null) {
                api.logging().logToError("[ReconMaster] Unload: " + component + " shutdown failed: " + e);
            }
        }
    }
}
