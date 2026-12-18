package burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.models.CloudAsset;
import burp.models.CloudProvider;
import burp.modules.CloudAssetsAggregator;

import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

public class CloudAssetsPanel extends JPanel {

    private static final String[] COLUMNS = {
        "Provider", "Bucket / Account", "Access", "Source Type", "Source URL", "Asset URL"
    };

    private final DefaultTableModel tableModel;
    private final List<CloudAsset> assets = new ArrayList<>();
    private final JLabel statusLabel;
    private final burp.ui.utils.ReadOnlyTextView detailArea;
    private final MontoyaApi api;

    private CloudAssetsAggregator aggregator;

    public CloudAssetsPanel(MontoyaApi api) {
        super(new BorderLayout());
        this.api = api;

        tableModel = new DefaultTableModel(COLUMNS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };

        JTable table = new JTable(tableModel);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(140);  // Provider
        table.getColumnModel().getColumn(1).setPreferredWidth(150);  // Bucket/Account
        table.getColumnModel().getColumn(2).setPreferredWidth(75);   // Access
        table.getColumnModel().getColumn(3).setPreferredWidth(100);  // Source Type
        table.getColumnModel().getColumn(4).setPreferredWidth(200);  // Source URL
        table.getColumnModel().getColumn(5).setPreferredWidth(300);  // Asset URL

        table.setDefaultRenderer(Object.class, new AccessStatusRenderer());

        burp.ui.utils.ContextMenuFactory.addContextMenu(table,
            row -> {
                synchronized (assets) {
                    if (row >= 0 && row < assets.size()) {
                        return assets.get(row).originalRequestResponse;
                    }
                }
                return null;
            },
            row -> {
                synchronized (assets) {
                    if (row >= 0 && row < assets.size()) {
                        return assets.get(row).url;
                    }
                }
                return null;
            }
        );

        // panel dolny — szczegóły wybranego zasobu
        detailArea = new burp.ui.utils.ReadOnlyTextView(api, "");

        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int viewRow = table.getSelectedRow();
            if (viewRow < 0) return;
            int modelRow = table.convertRowIndexToModel(viewRow);
            showDetail(assets.get(modelRow));
        });

        // ── Toolbar ──────────────────────────────────────────────────────
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        statusLabel = new JLabel("Assets: 0");

        JButton checkBtn = new JButton("Check Access");
        checkBtn.setToolTipText("Send HEAD request to selected asset URL via Burp");
        checkBtn.addActionListener(e -> {
            int viewRow = table.getSelectedRow();
            if (viewRow < 0) {
                JOptionPane.showMessageDialog(this, "Select an asset first.");
                return;
            }
            int modelRow = table.convertRowIndexToModel(viewRow);
            CloudAsset asset = assets.get(modelRow);
            statusLabel.setText("Checking access: " + asset.bucketOrAccount + "...");
            checkAccess(asset, table, modelRow);
        });

        JTextField filterField = new JTextField(18);
        filterField.putClientProperty("JTextField.placeholderText", "Filter...");
        burp.ui.utils.FilterSupport.onTextChanged(filterField, () -> applyFilter(table, filterField.getText()));

        JButton exportBtn = new JButton("Export CSV");
        exportBtn.addActionListener(e -> exportCsv());

        JButton clearBtn = new JButton("Clear");
        clearBtn.addActionListener(e -> {
            synchronized (assets) {
                assets.clear();
            }
            if (aggregator != null) aggregator.reset();
            tableModel.setRowCount(0);
            detailArea.setText("");
            statusLabel.setText("Assets: 0");
        });

        toolbar.add(new JLabel("Filter:"));
        toolbar.add(filterField);
        toolbar.add(Box.createHorizontalStrut(8));
        toolbar.add(checkBtn);
        toolbar.add(Box.createHorizontalStrut(8));
        toolbar.add(exportBtn);
        toolbar.add(Box.createHorizontalStrut(8));
        toolbar.add(clearBtn);
        toolbar.add(Box.createHorizontalStrut(20));
        toolbar.add(statusLabel);

        tableModel.addTableModelListener(e ->
            statusLabel.setText("Assets: " + tableModel.getRowCount()));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
            new JScrollPane(table),
            detailArea.component());
        split.setResizeWeight(0.70);

        add(toolbar, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    public void setAggregator(CloudAssetsAggregator aggregator) {
        this.aggregator = aggregator;
    }

    public void addAsset(CloudAsset asset) {
        SwingUtilities.invokeLater(() -> {
            synchronized (assets) {
                assets.add(asset);
            }
            tableModel.addRow(new Object[]{
                asset.provider.displayName,
                asset.bucketOrAccount,
                asset.accessStatus,
                asset.sourceType,
                truncate(asset.sourceUrl, 80),
                asset.url
            });
        });
    }

    public List<CloudAsset> getAssets() {
        synchronized (assets) {
            return List.copyOf(assets);
        }
    }

    private void showDetail(CloudAsset a) {
        detailArea.setText(
            "Provider:    " + a.provider.displayName + "\n" +
            "Bucket/Acct: " + a.bucketOrAccount + "\n" +
            "Access:      " + a.accessStatus +
                (a.accessStatusCode > 0 ? " (HTTP " + a.accessStatusCode + ")" : "") + "\n" +
            "Source:      " + a.sourceType + "\n" +
            "Found in:    " + a.sourceUrl + "\n" +
            "Asset URL:   " + a.url + "\n" +
            "Discovered:  " + a.discoveredAt
        );
    }

    private void checkAccess(CloudAsset asset, JTable table, int modelRow) {
        burp.utils.BackgroundTasks.submit("cloud-access-check", () -> {
            try {
                // httpRequestFromUrl keeps port, path and query of the asset URL as found.
                HttpRequest request = HttpRequest.httpRequestFromUrl(asset.url)
                    .withMethod("HEAD")
                    .withHeader("Accept", "*/*");

                HttpRequestResponse reqResp = api.http().sendRequest(request);
                if (reqResp == null || reqResp.response() == null) {
                    updateStatus(asset, table, modelRow, "ERROR", 0);
                    return;
                }

                int statusCode = reqResp.response().statusCode();

                String status = "ERROR";
                switch (statusCode / 100) {
                    case 2:
                        status = "PUBLIC";
                        break;
                    case 4:
                        status = (statusCode == 404) ? "NOT_FOUND" : "PRIVATE";
                        break;
                    default:
                        status = "ERROR";
                        break;
                }
                updateStatus(asset, table, modelRow, status, statusCode);

            } catch (Exception ex) {
                updateStatus(asset, table, modelRow, "ERROR", 0);
                if (api != null) {
                    api.logging().logToError("CloudAssets checkAccess: " + ex.getMessage());
                }
            }
        });
    }

    private void updateStatus(CloudAsset asset, JTable table, int modelRow,
                               String status, int code) {
        asset.accessStatus     = status;
        asset.accessStatusCode = code;
        SwingUtilities.invokeLater(() -> {
            // The table may have been cleared or refilled while the HEAD request ran:
            // locate the asset's current row instead of trusting the index from the click.
            int row = -1;
            synchronized (assets) {
                for (int i = 0; i < assets.size(); i++) {
                    if (assets.get(i) == asset) { row = i; break; }
                }
            }
            if (row < 0 || row >= tableModel.getRowCount()) return;
            tableModel.setValueAt(status, row, 2);
            statusLabel.setText("Access: " + status +
                (code > 0 ? " (HTTP " + code + ")" : "") +
                " — " + asset.bucketOrAccount);
            table.repaint();
        });
    }

    private void applyFilter(JTable table, String text) {
        TableRowSorter<?> sorter = (TableRowSorter<?>) table.getRowSorter();
        sorter.setRowFilter(text.isEmpty() ? null
            : burp.ui.utils.FilterSupport.caseInsensitive(text, 0, 1, 3, 4, 5));
    }

    /** RFC 4180 field: quoted, inner quotes doubled. */
    static String csv(String v) {
        return "\"" + (v == null ? "" : v.replace("\"", "\"\"")) + "\"";
    }

    private void exportCsv() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("cloud-assets.csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try (java.io.PrintWriter pw = new java.io.PrintWriter(fc.getSelectedFile(), "UTF-8")) {
            pw.println("provider,bucket_or_account,access,http_code,source_type,source_url,asset_url");
            for (CloudAsset a : assets) {
                // Same redaction as the report exports: presigned URLs carry credentials.
                pw.printf("%s,%s,%s,%d,%s,%s,%s%n",
                    csv(a.provider.displayName), csv(a.bucketOrAccount), csv(a.accessStatus),
                    a.accessStatusCode, csv(a.sourceType),
                    csv(burp.utils.UrlRedaction.redactQuery(a.sourceUrl)),
                    csv(burp.utils.UrlRedaction.redactQuery(a.url)));
            }
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Export failed: " + e.getMessage());
        }
    }

    private String truncate(String s, int max) {
        return s != null && s.length() > max ? s.substring(0, max - 3) + "..." : s;
    }

    private static class AccessStatusRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            Component c = super.getTableCellRendererComponent(
                table, value, selected, focus, row, column);
            if (!selected) {
                String status = String.valueOf(table.getValueAt(row, 2));
                switch (status) {
                    case "PUBLIC":
                        c.setBackground(new Color(255, 160, 160));
                        break;
                    case "PRIVATE":
                        c.setBackground(new Color(210, 235, 210));
                        break;
                    case "NOT_FOUND":
                        c.setBackground(new Color(230, 230, 230));
                        break;
                    case "ERROR":
                        c.setBackground(new Color(255, 220, 180));
                        break;
                    default:
                        c.setBackground(Color.WHITE);
                        break;
                }
            }
            return c;
        }
    }
}
