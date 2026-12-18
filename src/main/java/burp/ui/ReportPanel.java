package burp.ui;

import burp.modules.ReportGenerator;
import burp.models.ReportData;

import javax.swing.*;
import java.awt.*;
import java.io.File;

public class ReportPanel extends JPanel {

    private final ReportGenerator generator;

    private final JComboBox<String> formatCombo;
    private final JTextField targetField;
    private final JLabel statusLabel;
    private final burp.ui.utils.ReadOnlyTextView summaryArea;

    public ReportPanel(ReportGenerator generator) {
        super(new BorderLayout());
        this.generator = generator;

        // ── Toolbar ──────────────────────────────────────────────────────
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));

        targetField = new JTextField("", 20);
        targetField.putClientProperty("JTextField.placeholderText", "host, e.g. client.com (+ subdomains)");
        targetField.setToolTipText("Only findings for this host and its subdomains are exported. Leave empty to export every host seen in traffic.");

        formatCombo = new JComboBox<>(new String[]{"HTML", "JSON", "Markdown", "CSV (ZIP)"});

        JButton exportBtn = new JButton("Export Report");
        exportBtn.addActionListener(e -> onExport());

        JButton refreshBtn = new JButton("Refresh Summary");
        refreshBtn.addActionListener(e -> refreshSummary());

        toolbar.add(new JLabel("Target:"));
        toolbar.add(targetField);
        toolbar.add(Box.createHorizontalStrut(12));
        toolbar.add(new JLabel("Format:"));
        toolbar.add(formatCombo);
        toolbar.add(Box.createHorizontalStrut(8));
        toolbar.add(exportBtn);
        toolbar.add(Box.createHorizontalStrut(8));
        toolbar.add(refreshBtn);

        // ── Podgląd summary ───────────────────────────────────────────────
        summaryArea = new burp.ui.utils.ReadOnlyTextView(burp.ReconMasterPro.api, "Click 'Refresh Summary' to see current data counts.");
        summaryArea.setText("Click 'Refresh Summary' to see current data counts.");

        statusLabel = new JLabel("Ready.");
        JPanel statusBar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        statusBar.add(statusLabel);

        add(toolbar,            BorderLayout.NORTH);
        add(summaryArea.component(), BorderLayout.CENTER);
        add(statusBar,          BorderLayout.SOUTH);
    }

    /** Applies the "Default export format" setting (HTML, JSON, Markdown, CSV). */
    public void setDefaultFormat(String format) {
        if (format == null) return;
        String item = "CSV".equalsIgnoreCase(format) ? "CSV (ZIP)" : format;
        SwingUtilities.invokeLater(() -> formatCombo.setSelectedItem(item));
    }

    private void onExport() {
        String format = (String) formatCombo.getSelectedItem();
        String ext    = switch (format) {
            case "JSON"      -> ".json";
            case "Markdown"  -> ".md";
            case "CSV (ZIP)" -> ".zip";
            default          -> ".html";
        };

        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("reconmaster-report" + ext));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;

        File outFile = fc.getSelectedFile();
        String host  = targetField.getText().trim();
        try {
            generator.snapshot(host);   // validates the target before anything is written
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Invalid target", JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (host.isEmpty()) {
            int answer = JOptionPane.showConfirmDialog(this,
                "No target host given.\n\nThe report will contain findings from EVERY host seen in traffic,\n" +
                "including other targets and third-party sites in this Burp project.\n\nExport all hosts?",
                "Export all hosts?", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (answer != JOptionPane.OK_OPTION) return;
        }

        ReportGenerator.Format fmt = switch (format) {
            case "JSON"      -> ReportGenerator.Format.JSON;
            case "Markdown"  -> ReportGenerator.Format.MARKDOWN;
            case "CSV (ZIP)" -> ReportGenerator.Format.CSV;
            default          -> ReportGenerator.Format.HTML;
        };

        final String targetHost = host;
        final ReportGenerator.Format finalFmt = fmt;
        statusLabel.setText("Generating report...");

        burp.utils.BackgroundTasks.submit("report-export", () -> {
            try {
                generator.export(finalFmt, targetHost, outFile);
                SwingUtilities.invokeLater(() ->
                    statusLabel.setText("Saved: " + outFile.getAbsolutePath()));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Error: " + ex.getMessage());
                    JOptionPane.showMessageDialog(ReportPanel.this,
                        "Export failed:\n" + ex.getMessage(), "Error",
                        JOptionPane.ERROR_MESSAGE);
                });
            }
        });
    }

    private void refreshSummary() {
        String host = targetField.getText().trim();

        ReportData snap;
        try {
            snap = generator.snapshot(host);
        } catch (IllegalArgumentException ex) {
            summaryArea.setText(ex.getMessage());
            statusLabel.setText("Invalid target.");
            return;
        }
        summaryArea.setText(
            "=== ReconMaster Pro — Data Summary ===\n\n" +
            "Target Host:      " + snap.targetHost + "\n" +
            "Snapshot:         " + snap.generatedAt + "\n\n" +
            "Endpoints:        " + snap.endpoints.size()        + "\n" +
            "Technologies:     " + snap.technologies.size()     + "\n" +
            "Secrets:          " + snap.secrets.size()          +
                (snap.criticalCount() > 0
                    ? "  ← " + snap.criticalCount() + " CRITICAL!" : "") + "\n" +
            "CORS Findings:    " + snap.corsFindings.size()     + "\n" +
            "Cloud Assets:     " + snap.cloudAssets.size()      + "\n" +
            "GraphQL Endpoints:" + snap.graphqlEndpoints.size() + "\n\n" +
            "Export formats available: HTML, JSON, Markdown, CSV (ZIP)\n"
        );
        statusLabel.setText("Summary refreshed.");
    }
}
