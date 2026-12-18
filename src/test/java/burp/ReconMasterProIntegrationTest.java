package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.Http;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.ui.UserInterface;
import burp.utils.DatabaseManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Smoke-tests that ReconMasterPro.initialize() completes without crashing.
 * Uses JDK dynamic proxies to stub MontoyaApi - no external mock library needed.
 * The database is always in-memory: tests must never create ~/.reconmaster.
 */
class ReconMasterProIntegrationTest {

    private MontoyaApi savedApi = ReconMasterPro.api;

    @AfterEach
    void restoreApi() {
        ReconMasterPro.api = savedApi;
    }

    /** Fake Burp that records what the extension registers. */
    private static final class FakeBurp {
        final AtomicReference<ExtensionUnloadingHandler> unloadHandler = new AtomicReference<>();
        final AtomicInteger httpHandlers = new AtomicInteger();
        final AtomicInteger suiteTabs = new AtomicInteger();
        final List<String> errorEvents = new ArrayList<>();
        final MontoyaApi api;

        FakeBurp() {
            Map<String, String> prefs = new HashMap<>();
            Preferences fakePrefs = proxy(Preferences.class, (method, args) -> {
                if ("setString".equals(method.getName())) { prefs.put((String) args[0], (String) args[1]); return null; }
                if ("getString".equals(method.getName())) { return prefs.get(args[0]); }
                return null;
            });
            Persistence fakePersistence = proxy(Persistence.class, (method, args) ->
                "preferences".equals(method.getName()) ? fakePrefs : null);
            Extension fakeExtension = proxy(Extension.class, (method, args) -> {
                if ("registerUnloadingHandler".equals(method.getName())) {
                    unloadHandler.set((ExtensionUnloadingHandler) args[0]);
                }
                return null;
            });
            Logging fakeLogging = proxy(Logging.class, (method, args) -> {
                if ("raiseErrorEvent".equals(method.getName())) {
                    synchronized (errorEvents) { errorEvents.add((String) args[0]); }
                }
                return null;
            });
            Http fakeHttp = proxy(Http.class, (method, args) -> {
                if ("registerHttpHandler".equals(method.getName())) httpHandlers.incrementAndGet();
                return null;
            });
            UserInterface fakeUi = proxy(UserInterface.class, (method, args) -> {
                if ("registerSuiteTab".equals(method.getName())) suiteTabs.incrementAndGet();
                return deepStub(method.getReturnType());
            });
            api = proxy(MontoyaApi.class, (method, args) -> switch (method.getName()) {
                case "persistence"   -> fakePersistence;
                case "extension"     -> fakeExtension;
                case "logging"       -> fakeLogging;
                case "http"          -> fakeHttp;
                case "userInterface" -> fakeUi;
                default              -> null;
            });
        }
    }

    @Test
    void initializeDoesNotThrowAndRegistersUnloadHandler() throws Exception {
        FakeBurp burp = new FakeBurp();
        ReconMasterPro ext = new ReconMasterPro(() -> new DatabaseManager(":memory:"));

        assertDoesNotThrow(() -> ext.initialize(burp.api));
        SwingUtilities.invokeAndWait(() -> {});   // flush invokeLater tasks

        assertNotNull(burp.unloadHandler.get(),
            "initialize() must call api.extension().registerUnloadingHandler(...)");
        assertEquals(1, burp.suiteTabs.get());
        assertTrue(burp.httpHandlers.get() >= 6, "HTTP handlers registered: " + burp.httpHandlers.get());
        assertTrue(burp.errorEvents.isEmpty(), "Unexpected error events: " + burp.errorEvents);

        assertDoesNotThrow(() -> burp.unloadHandler.get().extensionUnloaded(),
            "unloadingHandler must not throw");
    }

    @Test
    void databaseFailureDisablesOnlyTheTimeline() throws Exception {
        FakeBurp burp = new FakeBurp();
        ReconMasterPro ext = new ReconMasterPro(() -> {
            throw new IllegalStateException("read-only home directory");
        });

        ext.initialize(burp.api);
        SwingUtilities.invokeAndWait(() -> {});

        assertEquals(1, burp.suiteTabs.get(), "Suite tab must still be registered");
        assertTrue(burp.httpHandlers.get() >= 6, "All passive modules must still run");
        assertTrue(burp.errorEvents.stream().anyMatch(e -> e.contains("in-memory timeline")),
            "User must be told about the fallback: " + burp.errorEvents);

        assertDoesNotThrow(() -> burp.unloadHandler.get().extensionUnloaded());
    }

    @Test
    void noDatabaseAtAllStillLoadsWithoutTimeline() throws Exception {
        FakeBurp burp = new FakeBurp();
        ReconMasterPro ext = new ReconMasterPro(
            () -> { throw new IllegalStateException("home not writable"); },
            () -> { throw new UnsatisfiedLinkError("no sqlite native library"); });

        ext.initialize(burp.api);
        SwingUtilities.invokeAndWait(() -> {});

        assertEquals(1, burp.suiteTabs.get(), "Suite tab must still be registered");
        assertTrue(burp.httpHandlers.get() >= 6);
        assertTrue(burp.errorEvents.stream().anyMatch(e -> e.contains("timeline disabled")), burp.errorEvents.toString());
        assertDoesNotThrow(() -> burp.unloadHandler.get().extensionUnloaded());
    }

    // ── helper ──────────────────────────────────────────────────────────

    /**
     * Stub for Burp UI objects (editors, swing utils): Swing components become empty
     * panels, Montoya interfaces become further stubs, everything else a neutral default.
     * Returning null here hid that the suite tab was never built in this test.
     */
    static Object deepStub(Class<?> type) {
        if (type == void.class) return null;
        if (type == boolean.class) return false;
        if (type.isPrimitive()) return type == long.class ? 0L : type == double.class ? 0.0 : type == float.class ? 0f : 0;
        if (java.awt.Component.class.isAssignableFrom(type)) {
            return type.isAssignableFrom(JPanel.class) ? new JPanel() : null;
        }
        if (type == String.class) return "";
        if (type == java.util.Optional.class) return java.util.Optional.empty();
        if (type.isInterface() && type.getName().startsWith("burp.api.montoya")) {
            return proxy(type, (method, args) -> deepStub(method.getReturnType()));
        }
        return null;
    }

    @FunctionalInterface
    interface MethodHandler {
        Object handle(java.lang.reflect.Method method, Object[] args) throws Throwable;
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> iface, MethodHandler handler) {
        return (T) Proxy.newProxyInstance(
            iface.getClassLoader(),
            new Class<?>[]{ iface },
            (proxy, method, args) -> {
                try {
                    return handler.handle(method, args);
                } catch (Exception e) {
                    return null;
                }
            }
        );
    }
}
