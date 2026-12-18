package burp.utils;

import burp.ReconMasterPro;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Shared pool for one-off background work started from the UI (bucket access checks,
 * report export). Unlike {@code new Thread(...)}, tasks here are stopped by the extension
 * unload handler via {@link #shutdownNow()}, and failures go to Burp's error log.
 */
public final class BackgroundTasks {

    private static final AtomicInteger COUNTER = new AtomicInteger();
    private static ExecutorService pool = newPool();

    private BackgroundTasks() {}

    private static ExecutorService newPool() {
        return Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "ReconMaster-ui-task-" + COUNTER.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    /** Runs {@code task} off the EDT; any exception is logged with its stack trace. */
    public static synchronized void submit(String name, Runnable task) {
        if (pool.isShutdown()) pool = newPool();
        pool.submit(() -> {
            try {
                task.run();
            } catch (Throwable t) {
                logError("Background task '" + name + "' failed", t);
            }
        });
    }

    /** Interrupts running tasks and rejects new ones until the next {@link #submit}. Called on unload. */
    public static synchronized void shutdownNow() {
        pool.shutdownNow();
    }

    private static void logError(String message, Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        String line = "[ReconMaster] " + message + ": " + sw;
        if (ReconMasterPro.api != null) {
            ReconMasterPro.api.logging().logToError(line);
        } else {
            System.err.println(line);
        }
    }
}
