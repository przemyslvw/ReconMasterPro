package burp;

import burp.api.montoya.MontoyaApi;
import burp.models.Endpoint;
import burp.models.Technology;
import burp.ui.EndpointsPanel;
import burp.ui.TechStackPanel;
import org.junit.jupiter.api.Test;

import javax.swing.*;

import static org.junit.jupiter.api.Assertions.*;

/** Panels replace a provisional row (linked path, versionless tech) instead of duplicating it. */
class PanelsUpsertTest {

    private static MontoyaApi api() {
        return (MontoyaApi) ReconMasterProIntegrationTest.deepStub(MontoyaApi.class);
    }

    @Test
    void observedRequestReplacesLinkedEndpointRow() throws Exception {
        EndpointsPanel[] panel = new EndpointsPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new EndpointsPanel(api()));
        panel[0].addEndpoint(new Endpoint("a.example", "GET", "/admin", Endpoint.STATUS_UNKNOWN));
        panel[0].addEndpoint(new Endpoint("a.example", "GET", "/admin", 403));
        SwingUtilities.invokeAndWait(() -> {});

        assertEquals(1, panel[0].getEndpoints().size());
        assertEquals(403, panel[0].getEndpoints().get(0).statusCode);
    }

    @Test
    void versionedDetectionReplacesVersionlessTechRow() throws Exception {
        TechStackPanel[] panel = new TechStackPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = new TechStackPanel(api()));
        Technology bare = new Technology("Nginx", "Web Server", "a.example");
        Technology versioned = new Technology("Nginx", "Web Server", "a.example");
        versioned.version = "1.25.3";
        panel[0].addTechnology(bare);
        panel[0].addTechnology(versioned);
        SwingUtilities.invokeAndWait(() -> {});

        assertEquals(1, panel[0].getTechnologies().size());
        assertEquals("1.25.3", panel[0].getTechnologies().get(0).version);
    }

    @Test
    void unloadStepFailureDoesNotEscape() throws Exception {
        java.lang.reflect.Method stop = ReconMasterPro.class.getDeclaredMethod("stopQuietly", String.class, Runnable.class);
        stop.setAccessible(true);
        assertDoesNotThrow(() -> stop.invoke(null, "x", (Runnable) () -> { throw new IllegalStateException("boom"); }));
        assertDoesNotThrow(() -> stop.invoke(null, "y", (Runnable) () -> { throw new NoClassDefFoundError("gone"); }));
    }
}
