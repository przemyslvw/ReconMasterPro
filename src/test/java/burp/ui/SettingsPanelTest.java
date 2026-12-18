package burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.utils.SettingsManager;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.awt.*;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SettingsPanelTest {

    @Test
    void labelsArePlainTextBecauseBurpSettingsDialogShowsHtmlRaw() {
        SettingsPanel panel = new SettingsPanel(new SettingsManager(fakeApi()));

        List<String> texts = new ArrayList<>();
        collectLabelTexts(panel, texts);

        assertTrue(texts.stream().anyMatch(t -> t.startsWith("Default: 4.0")), texts.toString());
        assertTrue(texts.stream().anyMatch(t -> t.startsWith("Warning: sends additional HTTP requests")), texts.toString());
        for (String t : texts) {
            assertFalse(t.toLowerCase().contains("<html"), "HTML label in settings panel: " + t);
        }
    }

    private static void collectLabelTexts(Component c, List<String> out) {
        if (c instanceof JLabel l && l.getText() != null) out.add(l.getText());
        if (c instanceof Container container) {
            for (Component child : container.getComponents()) collectLabelTexts(child, out);
        }
    }

    private static MontoyaApi fakeApi() {
        Map<String, Object> store = new HashMap<>();
        Preferences prefs = (Preferences) Proxy.newProxyInstance(
            Preferences.class.getClassLoader(), new Class<?>[]{Preferences.class},
            (proxy, method, args) -> {
                String name = method.getName();
                if (name.startsWith("set")) { store.put((String) args[0], args[1]); return null; }
                if (name.startsWith("get")) return store.get((String) args[0]);
                return null;
            });
        Persistence persistence = (Persistence) Proxy.newProxyInstance(
            Persistence.class.getClassLoader(), new Class<?>[]{Persistence.class},
            (proxy, method, args) -> "preferences".equals(method.getName()) ? prefs : null);
        return (MontoyaApi) Proxy.newProxyInstance(
            MontoyaApi.class.getClassLoader(), new Class<?>[]{MontoyaApi.class},
            (proxy, method, args) -> "persistence".equals(method.getName()) ? persistence : null);
    }
}
