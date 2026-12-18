package burp.modules;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: passive analysis must not queue without bound (heap exhaustion under Intruder load). */
class AbstractReconHandlerQueueTest {

    private final TestHandler handler = new TestHandler();
    private final CountDownLatch release = new CountDownLatch(1);

    private static final class TestHandler extends AbstractReconHandler {
        TestHandler() { super("QueueTest"); }
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        handler.shutdown();
    }

    private void blockWorker() throws InterruptedException {
        CountDownLatch started = new CountDownLatch(1);
        handler.submitPassive(0, () -> {
            started.countDown();
            try { release.await(); } catch (InterruptedException ignored) {}
        });
        assertTrue(started.await(5, TimeUnit.SECONDS));
    }

    @Test
    void fullQueueDropsPassiveTasksInsteadOfGrowing() throws Exception {
        blockWorker();
        int extra = 50;
        for (int i = 0; i < AbstractReconHandler.QUEUE_CAPACITY + extra; i++) {
            handler.submitPassive(10, () -> {});
        }
        assertEquals(extra, handler.droppedTaskCount());
    }

    @Test
    void oversizedBodyIsSkipped() throws Exception {
        AtomicInteger ran = new AtomicInteger();
        handler.submitPassive(AbstractReconHandler.MAX_BODY_BYTES + 1, ran::incrementAndGet);
        CountDownLatch done = new CountDownLatch(1);
        handler.submitPassive(1, done::countDown);
        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertEquals(0, ran.get());
    }

    @Test
    void userActionRunsEvenWhenQueueIsFull() throws Exception {
        blockWorker();
        for (int i = 0; i < AbstractReconHandler.QUEUE_CAPACITY; i++) {
            handler.submitPassive(10, () -> {});
        }
        CountDownLatch probeRan = new CountDownLatch(1);
        handler.submitUserAction(probeRan::countDown);
        assertTrue(probeRan.await(5, TimeUnit.SECONDS), "User-triggered probe was dropped");
    }

    @Test
    void exceptionInTaskDoesNotKillWorker() throws Exception {
        handler.submitPassive(1, () -> { throw new IllegalStateException("boom"); });
        CountDownLatch next = new CountDownLatch(1);
        handler.submitPassive(1, next::countDown);
        assertTrue(next.await(5, TimeUnit.SECONDS));
    }
}
