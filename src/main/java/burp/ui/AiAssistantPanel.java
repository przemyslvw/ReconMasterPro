package burp.ui;

import burp.models.*;
import burp.modules.AiAnalyzer;
import burp.modules.AiClient;
import burp.ui.utils.CodeBlockPanel;
import burp.ui.utils.MarkdownRenderer;
import burp.ui.utils.ThemeColors;
import burp.utils.SettingsManager;
import burp.utils.AiProvider;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

public class AiAssistantPanel extends JPanel {

    private final SettingsManager settings;
    private final AiClient aiClient;
    private final AiAnalyzer aiAnalyzer;

    // Checkboxes
    private final JCheckBox techCheck;
    private final JCheckBox endpointsCheck;
    private final JCheckBox corsCheck;
    private final JCheckBox graphqlCheck;
    private final JCheckBox cloudCheck;
    private final JCheckBox secretsCheck;

    // OpSec Info Panel
    private final JPanel opsecInfoPanel;
    private Runnable onOpSecChanged = () -> {};

    // Right Pane - Card Layout
    private final JPanel rightPanel;
    private final CardLayout rightLayout;
    private final JPanel resultsContainer;
    private final JLabel loadingStatusLabel;

    public AiAssistantPanel(
            SettingsManager settings,
            Supplier<List<Endpoint>> endpointSupplier,
            Supplier<List<Technology>> techSupplier,
            Supplier<List<Secret>> secretSupplier,
            Supplier<List<CorsFinding>> corsSupplier,
            Supplier<List<CloudAsset>> cloudSupplier,
            Supplier<List<GraphQLEndpoint>> graphqlSupplier) {
        super(new BorderLayout());
        this.settings = settings;
        this.aiClient = new AiClient(settings);
        this.aiAnalyzer = new AiAnalyzer(
                settings,
                endpointSupplier,
                techSupplier,
                secretSupplier,
                corsSupplier,
                cloudSupplier,
                graphqlSupplier
        );

        // ── Left Configuration Panel ─────────────────────────────────────────
        JPanel leftPanel = new JPanel();
        leftPanel.setLayout(new BoxLayout(leftPanel, BoxLayout.Y_AXIS));
        leftPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Group 1: Data Modules Selection
        JPanel modulesGroup = new JPanel(new GridLayout(6, 1, 4, 4));
        modulesGroup.setBorder(new TitledBorder("Select Recon Data to Analyze"));

        techCheck = new JCheckBox("Technologies & CVEs", true);
        endpointsCheck = new JCheckBox("Endpoints", true);
        corsCheck = new JCheckBox("CORS Misconfigurations", true);
        graphqlCheck = new JCheckBox("GraphQL Endpoints", true);
        cloudCheck = new JCheckBox("Cloud Assets", true);
        secretsCheck = new JCheckBox("Secrets Scanner", true);

        modulesGroup.add(techCheck);
        modulesGroup.add(endpointsCheck);
        modulesGroup.add(corsCheck);
        modulesGroup.add(graphqlCheck);
        modulesGroup.add(cloudCheck);
        modulesGroup.add(secretsCheck);

        // Group 2: OpSec & Privacy Info
        opsecInfoPanel = new JPanel();
        opsecInfoPanel.setBorder(new TitledBorder("Privacy & OpSec Info"));
        updateOpSecPanel();

        // Run Analysis Button
        JButton runBtn = new JButton("Analyze Attack Surface");
        runBtn.setFont(new Font("SansSerif", Font.BOLD, 12));
        runBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        runBtn.setMaximumSize(new Dimension(Short.MAX_VALUE, 40));
        runBtn.setBackground(new Color(0xff, 0x66, 0x00)); // burp orange
        runBtn.setForeground(Color.WHITE);
        runBtn.setFocusPainted(false);
        runBtn.addActionListener(e -> runAnalysis());

        leftPanel.add(modulesGroup);
        leftPanel.add(Box.createVerticalStrut(10));
        leftPanel.add(opsecInfoPanel);
        leftPanel.add(Box.createVerticalStrut(10));
        leftPanel.add(runBtn);
        leftPanel.add(Box.createVerticalStrut(6));
        JButton settingsBtn = new JButton("Provider & API key settings...");
        settingsBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        settingsBtn.addActionListener(e -> openBurpSettings());
        leftPanel.add(settingsBtn);
        leftPanel.add(Box.createVerticalGlue());

        JScrollPane leftScroll = new JScrollPane(leftPanel);
        leftScroll.setMinimumSize(new Dimension(300, 200));
        leftScroll.setPreferredSize(new Dimension(320, 400));
        leftScroll.setBorder(BorderFactory.createEmptyBorder());
        leftScroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);

        // ── Right Panel (Card Layout) ────────────────────────────────────────
        rightLayout = new CardLayout();
        rightPanel = new JPanel(rightLayout);

        // Card 1: Initial/Empty State
        JPanel initialCard = new JPanel(new GridBagLayout());
        // Plain text: this label showed its HTML markup literally inside Burp.
        JLabel initialLabel = new JLabel("No analysis has been run yet. Select the data on the left and click Analyze Attack Surface.");
        initialLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        initialLabel.setForeground(Color.GRAY);
        initialCard.add(initialLabel);

        // Card 2: Loading State
        JPanel loadingCard = new JPanel(new GridBagLayout());
        GridBagConstraints lc = new GridBagConstraints();
        lc.gridx = 0; lc.gridy = GridBagConstraints.RELATIVE;
        lc.insets = new Insets(8, 8, 8, 8);

        JProgressBar progressBar = new JProgressBar();
        progressBar.setIndeterminate(true);
        progressBar.setPreferredSize(new Dimension(220, 16));

        JLabel loadingTitle = new JLabel("AI Agent Analyzing Attack Surface...");
        loadingTitle.setFont(new Font("SansSerif", Font.BOLD, 13));

        loadingStatusLabel = new JLabel("Aggregating reconnaissance findings...");
        loadingStatusLabel.setFont(new Font("SansSerif", Font.PLAIN, 11));
        loadingStatusLabel.setForeground(Color.GRAY);

        loadingCard.add(loadingTitle, lc);
        loadingCard.add(progressBar, lc);
        loadingCard.add(loadingStatusLabel, lc);

        // Card 3: Results State
        resultsContainer = new JPanel();
        resultsContainer.setLayout(new BoxLayout(resultsContainer, BoxLayout.Y_AXIS));
        resultsContainer.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JScrollPane resultsScroll = new JScrollPane(resultsContainer);
        resultsScroll.getVerticalScrollBar().setUnitIncrement(16);
        resultsScroll.setBorder(BorderFactory.createEmptyBorder());

        rightPanel.add(initialCard, "INITIAL");
        rightPanel.add(loadingCard, "LOADING");
        rightPanel.add(resultsScroll, "RESULTS");

        rightLayout.show(rightPanel, "INITIAL");

        // ── Main SplitPane ───────────────────────────────────────────────────
        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftScroll, rightPanel);
        splitPane.setDividerLocation(320);
        splitPane.setBorder(BorderFactory.createEmptyBorder());

        add(splitPane, BorderLayout.CENTER);
    }

    public void shutdown() {
        aiClient.shutdown();
    }

    private void openBurpSettings() {
        try {
            if (burp.ReconMasterPro.api != null) burp.ReconMasterPro.api.userInterface().openSettingsWindow();
        } catch (Throwable t) {   // older Burp: settings are in the ReconMaster "Settings" sub-tab
            JOptionPane.showMessageDialog(this,
                "Open the Settings sub-tab of ReconMaster Pro.", "Settings", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    public void refreshSettings() {
        updateOpSecPanel();
    }

    /** Called after the masking checkboxes in this panel change a setting (keeps the Settings tab in sync). */
    public void setOnOpSecChanged(Runnable callback) {
        this.onOpSecChanged = callback != null ? callback : () -> {};
    }

    /**
     * One-time confirmation per destination before findings leave Burp. Names the provider
     * and the exact endpoint, and repeats the current masking state. A loopback Ollama URL
     * is the only destination that does not ask.
     */
    private boolean confirmDataTransfer() {
        AiProvider provider = settings.getAiProvider();
        String destination = aiDestination(provider);
        if (provider == AiProvider.LOCAL && isLoopback(destination)) return true;

        // Consent covers the masking state shown in the dialog: turning masking off later
        // must ask again before unmasked data is sent.
        String consentKey = consentKey(provider, destination,
            settings.isAiMaskSecrets(), settings.isAiMaskDomains());
        if (consentKey.equals(settings.getAiTransferConsent())) return true;

        String message = "<html><body style='width:380px'>" +
            "<b>Recon findings will be sent to " + escapeHtml(provider.name()) + "</b><br>" +
            "Destination: <code>" + escapeHtml(destination) + "</code><br><br>" +
            "The prompt can contain target host names, endpoint paths, detected secrets, " +
            "technologies and vulnerability details from your testing.<br><br>" +
            "Mask secrets: <b>" + (settings.isAiMaskSecrets() ? "ON" : "OFF") + "</b><br>" +
            "Pseudonymise hosts: <b>" + (settings.isAiMaskDomains() ? "ON" : "OFF") + "</b><br><br>" +
            "Send now? You will not be asked again for this destination." +
            "</body></html>";
        int answer = JOptionPane.showConfirmDialog(this, message,
            "Send data to external AI provider?", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (answer != JOptionPane.OK_OPTION) return false;
        settings.setAiTransferConsent(consentKey);
        return true;
    }

    /** Why the selected provider cannot be used right now, or null if it can. */
    static String providerUnavailableReason(AiProvider provider, boolean burpAiAvailable) {
        if (provider == AiProvider.BURP_AI && !burpAiAvailable) {
            return "Burp AI is not available. Enable 'Use AI' for this extension in Extensions > Installed "
                + "(Burp Suite Professional with AI credits), or choose another provider in Settings.";
        }
        return null;
    }

    static String consentKey(AiProvider provider, String destination, boolean maskSecrets, boolean maskHosts) {
        return provider.name() + "|" + destination + "|maskSecrets=" + maskSecrets + "|maskHosts=" + maskHosts;
    }

    private String aiDestination(AiProvider provider) {
        return switch (provider) {
            case BURP_AI  -> "Burp AI (PortSwigger)";
            case GOOGLE   -> "generativelanguage.googleapis.com";
            case DEEPSEEK -> "api.deepseek.com";
            case LOCAL    -> settings.getAiLocalUrl();
        };
    }

    static boolean isLoopback(String url) {
        try {
            String host = java.net.URI.create(url.trim()).getHost();
            if (host == null) return false;
            host = host.toLowerCase(java.util.Locale.ROOT);
            // Only real loopback literals: "127.attacker.com" or "127.0.0.1.nip.io" are
            // remote names that merely start with 127.
            return host.equals("localhost") || host.equals("::1") || host.equals("[::1]")
                || host.matches("127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private void updateOpSecPanel() {
        opsecInfoPanel.removeAll();
        opsecInfoPanel.setLayout(new GridBagLayout());

        GridBagConstraints c = new GridBagConstraints();
        c.fill = GridBagConstraints.HORIZONTAL;
        c.anchor = GridBagConstraints.WEST;
        c.weightx = 1.0;
        c.gridx = 0; c.gridy = 0;
        c.insets = new Insets(3, 8, 3, 8);

        AiProvider provider = settings.getAiProvider();
        String model = settings.getAiModel();
        boolean maskSecrets = settings.isAiMaskSecrets();
        boolean maskDomains = settings.isAiMaskDomains();

        opsecInfoPanel.add(makeHtmlLabel("<b>AI Provider:</b> " + provider.name()), c);
        c.gridy++;
        opsecInfoPanel.add(makeHtmlLabel("<b>Model Name:</b> " + (provider == AiProvider.BURP_AI ? "managed by Burp" : model)), c);
        c.gridy++;
        // Masking controls live next to the Analyze button (not only in Settings), so the
        // user sees and can change them right before data is sent.
        JCheckBox maskSecretsBox = new JCheckBox("Mask secrets in prompt", maskSecrets);
        maskSecretsBox.addActionListener(e -> {
            settings.setAiMaskSecrets(maskSecretsBox.isSelected());
            onOpSecChanged.run();
        });
        opsecInfoPanel.add(maskSecretsBox, c);
        c.gridy++;
        JCheckBox maskDomainsBox = new JCheckBox("Pseudonymise hosts and IPs in prompt", maskDomains);
        maskDomainsBox.addActionListener(e -> {
            settings.setAiMaskDomains(maskDomainsBox.isSelected());
            onOpSecChanged.run();
        });
        opsecInfoPanel.add(maskDomainsBox, c);
        c.gridy++;

        // Gap before warning box
        c.insets = new Insets(10, 8, 4, 8);

        JPanel warningBox = new JPanel(new BorderLayout());
        warningBox.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(provider == AiProvider.LOCAL ? new Color(0x50, 0xc8, 0x78) : new Color(0xff, 0x99, 0x00), 1),
                BorderFactory.createEmptyBorder(8, 8, 8, 8)
        ));

        // Adjust warning background based on Dark/Light Theme
        Color panelBg = UIManager.getColor("Panel.background");
        boolean isDark = panelBg != null && (panelBg.getRed() + panelBg.getGreen() + panelBg.getBlue()) / 3 < 128;
        if (isDark) {
            warningBox.setBackground(provider == AiProvider.LOCAL ? new Color(0x1a, 0x33, 0x22) : new Color(0x33, 0x22, 0x00));
        } else {
            warningBox.setBackground(provider == AiProvider.LOCAL ? new Color(0xf0, 0xf9, 0xf4) : new Color(0xff, 0xf9, 0xe6));
        }

        String warningHtml;
        if (provider == AiProvider.BURP_AI) {
            boolean enabled = AiClient.isBurpAiAvailable();
            warningHtml = "<html><body style='font-family:sans-serif;font-size:11px;'>" +
                    "<font color='#ff9900'><b>Burp AI</b></font><br>" +
                    (enabled
                        ? "Selected findings are sent to PortSwigger's Burp AI service and use your AI credits.<br>"
                        : "<b>Burp AI is not enabled.</b> Tick 'Use AI' for this extension in Extensions &gt; Installed " +
                          "(Burp Suite Professional), or choose another provider in Settings.<br>") +
                    "Use a local model (Ollama) in Settings for highly confidential systems." +
                    "</body></html>";
        } else if (provider == AiProvider.LOCAL) {
            warningHtml = "<html><body style='font-family:sans-serif;font-size:11px;'>" +
                    "<font color='#50c878'><b>&#x1F6E1;&#xFE0F; Local Mode Active</b></font><br>" +
                    "Using local Ollama endpoint (" + escapeHtml(settings.getAiLocalUrl()) + ").<br>" +
                    (isLoopback(settings.getAiLocalUrl())
                        ? "Recon data remains private and does not leave your machine."
                        : "<b>This address is not on this machine:</b> findings are sent over the network to it.") +
                    "</body></html>";
        } else {
            warningHtml = "<html><body style='font-family:sans-serif;font-size:11px;'>" +
                    "<font color='#ff9900'><b>&#x26A0;&#xFE0F; Cloud Provider Active</b></font><br>" +
                    "Using cloud API (" + provider.name() + "). Selected findings data will be transmitted.<br>" +
                    "<b>Recommendation:</b> Use local model (e.g. Ollama with <b>llama3</b> or <b>mistral</b>) in Settings for highly confidential systems." +
                    "</body></html>";
        }

        JEditorPane warningText = new JEditorPane("text/html", warningHtml) {
            @Override
            public boolean getScrollableTracksViewportWidth() {
                return true; // force wrap to parent width — no horizontal overflow
            }
            @Override
            public Dimension getPreferredSize() {
                Dimension d = super.getPreferredSize();
                // clamp width to parent container so text wraps properly
                Container parent = getParent();
                if (parent != null) {
                    d.width = parent.getWidth() - 20;
                }
                return d;
            }
        };
        warningText.setEditable(false);
        warningText.setOpaque(false);
        warningText.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
        warningText.setFont(new Font("SansSerif", Font.PLAIN, 11));
        if (isDark) {
            warningText.setForeground(Color.WHITE);
        } else {
            warningText.setForeground(Color.BLACK);
        }

        warningBox.add(warningText, BorderLayout.CENTER);
        opsecInfoPanel.add(warningBox, c);

        // Filler takes the spare height so the content sits at the top, not centred.
        c.gridy++;
        c.weighty = 1.0;
        c.fill = GridBagConstraints.BOTH;
        opsecInfoPanel.add(Box.createGlue(), c);

        opsecInfoPanel.revalidate();
        opsecInfoPanel.repaint();
    }

    private void runAnalysis() {
        boolean includeTech = techCheck.isSelected();
        boolean includeEndpoints = endpointsCheck.isSelected();
        boolean includeCors = corsCheck.isSelected();
        boolean includeGraphql = graphqlCheck.isSelected();
        boolean includeCloud = cloudCheck.isSelected();
        boolean includeSecrets = secretsCheck.isSelected();

        if (!includeTech && !includeEndpoints && !includeCors && !includeGraphql && !includeCloud && !includeSecrets) {
            JOptionPane.showMessageDialog(this,
                    "Please select at least one data module to analyze.",
                    "No Data Selected", JOptionPane.WARNING_MESSAGE);
            return;
        }

        if (!aiAnalyzer.hasFindings(includeEndpoints, includeTech, includeSecrets, includeCors, includeCloud, includeGraphql)) {
            JOptionPane.showMessageDialog(this,
                    "No recon data yet for the selected modules. Browse the target through Burp Proxy " +
                    "first, then run the analysis again. Nothing was sent.",
                    "Nothing to analyze", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // An unusable provider is reported before the consent dialog: asking to send data
        // that cannot be sent anyway was confusing (Burp AI on Community, "Use AI" off).
        String unavailable = providerUnavailableReason(settings.getAiProvider(), AiClient.isBurpAiAvailable());
        if (unavailable != null) {
            JOptionPane.showMessageDialog(this, unavailable, "AI provider not available", JOptionPane.WARNING_MESSAGE);
            return;
        }

        if (!confirmDataTransfer()) return;

        rightLayout.show(rightPanel, "LOADING");
        loadingStatusLabel.setText("Aggregating reconnaissance findings...");

        String systemPrompt = aiAnalyzer.buildSystemPrompt();
        String userPrompt = aiAnalyzer.buildUserPrompt(includeEndpoints, includeTech, includeSecrets, includeCors, includeCloud, includeGraphql);
        Map<String, String> unmaskMap = aiAnalyzer.getLastUnmaskMap();

        loadingStatusLabel.setText("Connecting to " + settings.getAiProvider() + " API...");

        aiClient.sendPromptAsync(systemPrompt, userPrompt, new AiClient.AiCallback() {
            @Override
            public void onSuccess(String response) {
                // Put real hosts back locally; the mapping itself never left this machine.
                String unmasked = aiAnalyzer.unmaskWith(response, unmaskMap);
                SwingUtilities.invokeLater(() -> {
                    displayMarkdown(unmasked);
                    rightLayout.show(rightPanel, "RESULTS");
                });
            }

            @Override
            public void onFailure(Throwable t) {
                SwingUtilities.invokeLater(() -> {
                    JOptionPane.showMessageDialog(AiAssistantPanel.this,
                            "AI Analysis failed:\n" + t.getMessage(),
                            "Analysis Error", JOptionPane.ERROR_MESSAGE);
                    rightLayout.show(rightPanel, "INITIAL");
                });
            }
        });
    }

    private void displayMarkdown(String markdown) {
        resultsContainer.removeAll();

        // Timestamp Header Panel
        JPanel timePanel = new JPanel(new BorderLayout());
        timePanel.setBackground(resultsContainer.getBackground());
        timePanel.setBorder(BorderFactory.createEmptyBorder(0, 0, 10, 0));
        
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        JLabel timeLabel = new JLabel("AI Security Report - " + sdf.format(new Date()));
        timeLabel.setFont(new Font("SansSerif", Font.BOLD, 14));
        timePanel.add(timeLabel, BorderLayout.WEST);
        resultsContainer.add(timePanel);

        if (markdown == null || markdown.trim().isEmpty()) {
            resultsContainer.add(new JLabel("No response returned from the model."));
            resultsContainer.revalidate();
            resultsContainer.repaint();
            return;
        }

        String[] lines = markdown.split("\n");
        StringBuilder currentText = new StringBuilder();
        StringBuilder currentCode = new StringBuilder();
        String currentCodeLang = "";
        boolean inCodeBlock = false;

        for (String line : lines) {
            if (line.startsWith("```")) {
                if (inCodeBlock) {
                    // Code block ended
                    addTextBlock(currentText.toString());
                    currentText.setLength(0);

                    addCodeBlock(currentCodeLang, currentCode.toString());
                    currentCode.setLength(0);
                    currentCodeLang = "";
                    inCodeBlock = false;
                } else {
                    // Code block started
                    addTextBlock(currentText.toString());
                    currentText.setLength(0);

                    currentCodeLang = line.substring(3).trim();
                    inCodeBlock = true;
                }
            } else {
                if (inCodeBlock) {
                    currentCode.append(line).append("\n");
                } else {
                    currentText.append(line).append("\n");
                }
            }
        }

        // Add final leftovers
        if (inCodeBlock) {
            addCodeBlock(currentCodeLang, currentCode.toString());
        } else {
            addTextBlock(currentText.toString());
        }

        resultsContainer.revalidate();
        resultsContainer.repaint();
    }

    private void addTextBlock(String md) {
        if (md == null || md.trim().isEmpty()) return;

        String html = MarkdownRenderer.toHtml(md);

        JTextPane textPane = new JTextPane();
        textPane.setContentType("text/html");
        textPane.setEditable(false);
        textPane.setBackground(resultsContainer.getBackground());
        textPane.setMargin(new Insets(6, 6, 6, 6));

        boolean isDark = ThemeColors.isDark();
        String bgHex = ThemeColors.toHex(ThemeColors.background());
        String fgHex = ThemeColors.toHex(ThemeColors.foreground());
        String borderHex   = isDark ? "#444444" : "#dddddd";
        String headerBgHex = isDark ? "#2d2d2d" : "#f2f2f2";
        String codeBgHex   = isDark ? "#282828" : "#f5f5f5";
        String evenRowHex  = isDark ? "#232323" : "#fafafa";

        String styledHtml = "<html><head><style>" +
                "body { font-family: sans-serif; font-size: 11px; color: " + fgHex + "; margin: 0; }" +
                "h1 { font-size: 14px; color: " + fgHex + "; border-bottom: 1px solid " + borderHex + "; padding-bottom: 3px; margin-top: 14px; margin-bottom: 6px; }" +
                "h2 { font-size: 12px; color: " + fgHex + "; border-bottom: 1px solid " + borderHex + "; padding-bottom: 2px; margin-top: 10px; margin-bottom: 4px; }" +
                "h3 { font-size: 11px; color: " + fgHex + "; margin-top: 8px; margin-bottom: 2px; }" +
                "table { border-collapse: collapse; width: 100%; margin-bottom: 8px; margin-top: 4px; }" +
                "th { background-color: " + headerBgHex + "; border: 1px solid " + borderHex + "; padding: 4px; text-align: left; font-weight: bold; color: " + fgHex + "; }" +
                "td { border: 1px solid " + borderHex + "; padding: 4px; color: " + fgHex + "; }" +
                "tr:nth-child(even) { background-color: " + evenRowHex + "; }" +
                "ul { margin-top: 2px; margin-bottom: 2px; padding-left: 16px; }" +
                "li { margin-bottom: 1px; }" +
                "p { margin-top: 2px; margin-bottom: 2px; }" +
                "code { background-color: " + codeBgHex + "; padding: 1px 2px; font-family: monospaced; font-size: 9px; border-radius: 2px; color: " + fgHex + "; }" +
                "</style></head><body>" + html + "</body></html>";

        textPane.setText(styledHtml);
        resultsContainer.add(textPane);
        resultsContainer.add(Box.createVerticalStrut(4));
    }

    private void addCodeBlock(String language, String code) {
        if (code == null || code.trim().isEmpty()) return;

        CodeBlockPanel codeBlock = new CodeBlockPanel(language, code);
        // Align left and allow natural growth
        codeBlock.setAlignmentX(Component.LEFT_ALIGNMENT);
        
        // Wrap code block in a small margin container
        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.setBackground(resultsContainer.getBackground());
        wrapper.setBorder(BorderFactory.createEmptyBorder(4, 6, 6, 6));
        wrapper.add(codeBlock, BorderLayout.CENTER);
        wrapper.setMaximumSize(new Dimension(Short.MAX_VALUE, 300)); // cap height but stretch width

        resultsContainer.add(wrapper);
        resultsContainer.add(Box.createVerticalStrut(4));
    }

    /**
     * Creates a non-editable JEditorPane that renders HTML properly and wraps text
     * to the container width (prevents horizontal scrollbar in the left panel).
     * JLabel can fail to render HTML in some Burp Suite Look-and-Feel configurations.
     */
    private static JEditorPane makeHtmlLabel(String innerHtml) {
        String html = "<html><body style='font-family:sans-serif;font-size:11px;'>" + innerHtml + "</body></html>";
        JEditorPane pane = new JEditorPane("text/html", html) {
            @Override
            public boolean getScrollableTracksViewportWidth() {
                return true; // force wrap to parent width — no horizontal overflow
            }
        };
        pane.setEditable(false);
        pane.setOpaque(false);
        pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
        pane.setFont(new Font("SansSerif", Font.PLAIN, 11));
        return pane;
    }
}
