package burp.modules;

import burp.ReconMasterPro;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import burp.utils.BackgroundTasks;

import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Base class for ReconMaster passive HTTP handlers. Provides the shared
 * executor, tool-source filter, content-type extraction, and logging
 * boilerplate so each module focuses only on its analysis logic.
 */
public abstract class AbstractReconHandler implements HttpHandler {

    /**
     * Pending passive analyses per module. Each queued task holds a full HTTP message, so an
     * unbounded queue lets heavy Intruder/Scanner traffic exhaust Burp's heap. When the queue
     * is full, new passive work is dropped (counted and logged) instead of queued.
     */
    static final int QUEUE_CAPACITY = 256;
    /** Bodies above this size are not analysed passively (memory and regex time). */
    public static final int MAX_BODY_BYTES = 10 * 1024 * 1024;

    protected final ExecutorService executor;
    protected final String moduleName;
    private final AtomicLong droppedTasks = new AtomicLong();

    protected AbstractReconHandler(String moduleName) {
        this(moduleName, 1);
    }

    protected AbstractReconHandler(String moduleName, int threads) {
        this.moduleName = moduleName;
        ThreadFactory factory = r -> {
            Thread t = new Thread(r, "ReconMaster-" + moduleName);
            t.setDaemon(true);
            return t;
        };
        int n = Math.max(1, threads);
        this.executor = new ThreadPoolExecutor(n, n, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(QUEUE_CAPACITY), factory, new ThreadPoolExecutor.AbortPolicy());
    }

    /**
     * Queues passive analysis of one HTTP message. Skips oversized bodies and drops the task
     * when the module is saturated; never blocks Burp's HTTP thread.
     */
    protected void submitPassive(int bodyLength, Runnable task) {
        if (bodyLength > MAX_BODY_BYTES) return;
        try {
            executor.execute(() -> runSafely(task));
        } catch (RejectedExecutionException e) {
            long dropped = droppedTasks.incrementAndGet();
            if (dropped == 1 || dropped % 1000 == 0) {
                logError("analysis queue full, skipped " + dropped + " message(s) so far");
            }
        }
    }

    /**
     * Runs work the user explicitly asked for (e.g. a probe button). It must not be dropped:
     * when the module queue is full it falls back to the shared background pool.
     */
    protected void submitUserAction(Runnable task) {
        try {
            executor.execute(() -> runSafely(task));
        } catch (RejectedExecutionException e) {
            if (!executor.isShutdown()) BackgroundTasks.submit(moduleName + "-user-action", task);
        }
    }

    /**
     * Lazily creates one disk-backed copy ({@link HttpRequestResponse#copyToTempFile()}) of the
     * message, only when a finding actually needs it. Findings live in UI lists for the whole
     * session, so keeping full in-memory messages there grows the heap without bound.
     */
    protected static Supplier<HttpRequestResponse> lazyTempCopy(HttpRequest request, HttpResponse response) {
        return new Supplier<>() {
            private HttpRequestResponse value;
            private boolean done;

            @Override
            public synchronized HttpRequestResponse get() {
                if (!done) {
                    value = persist(request, response);
                    done = true;
                }
                return value;
            }
        };
    }

    /**
     * Disk-backed copy of a request/response pair, or null when it cannot be built (outside
     * Burp the Montoya factories are unavailable; a finding is still reported without it).
     */
    protected static HttpRequestResponse persist(HttpRequest request, HttpResponse response) {
        try {
            return toTempFile(HttpRequestResponse.httpRequestResponse(request, response));
        } catch (RuntimeException | LinkageError e) {
            return null;
        }
    }

    protected static HttpRequestResponse toTempFile(HttpRequestResponse rr) {
        if (rr == null) return null;
        try {
            return rr.copyToTempFile();
        } catch (RuntimeException e) {
            return rr;   // fall back to the in-memory copy rather than losing the reference
        }
    }

    long droppedTaskCount() {
        return droppedTasks.get();
    }

    private void runSafely(Runnable task) {
        try {
            task.run();
        } catch (Throwable t) {
            logError("error: " + t);
        }
    }

    protected static boolean isFromAuditableSource(ToolSource src) {
        return src.isFromTool(ToolType.PROXY, ToolType.REPEATER, ToolType.INTRUDER, ToolType.SCANNER);
    }

    protected static String getContentType(List<HttpHeader> headers) {
        for (HttpHeader h : headers) {
            if ("content-type".equalsIgnoreCase(h.name())) {
                return h.value().toLowerCase();
            }
        }
        return "";
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        return ResponseReceivedAction.continueWith(response);
    }

    protected void log(String msg) {
        if (ReconMasterPro.api != null) {
            ReconMasterPro.api.logging().logToOutput("[" + moduleName + "] " + msg);
        } else {
            System.out.println("[" + moduleName + "] " + msg);
        }
    }

    protected void logError(String msg) {
        if (ReconMasterPro.api != null) {
            ReconMasterPro.api.logging().logToError("[" + moduleName + "] " + msg);
        } else {
            System.err.println("[" + moduleName + "] " + msg);
        }
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
