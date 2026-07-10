package com.demo.upimesh;

import com.demo.upimesh.crypto.HybridCryptoService;
import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import com.demo.upimesh.service.BridgeIngestionService;
import com.demo.upimesh.service.ConflictDetectionService;
import com.demo.upimesh.service.IdempotencyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.math.BigDecimal;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies that ConflictDetectionService correctly identifies clock-value reuse
 * (suspected double-spend) while accepting legitimate out-of-order mesh delivery.
 *
 * Key insight under test:
 *   CONFLICT  → same lamportClock, different packetHash, same sender
 *   NOT conflict → different lamportClock values, regardless of arrival order
 *
 * Test strategy:
 *   Build PaymentInstruction objects with explicit lamportClock values (bypassing
 *   DemoService's auto-increment) and pass them through the real encrypt→ingest
 *   pipeline so the full decryption + conflict check path is exercised.
 */
@SpringBootTest
class LamportConflictDetectionTest {

    @Autowired private BridgeIngestionService bridge;
    @Autowired private IdempotencyService idempotency;
    @Autowired private ConflictDetectionService conflictDetection;
    @Autowired private HybridCryptoService crypto;
    @Autowired private ServerKeyHolder serverKey;

    @BeforeEach
    void resetState() {
        idempotency.clear();
        conflictDetection.clear();
    }

    // -----------------------------------------------------------------------
    // Helper: build a fully encrypted MeshPacket with an explicit lamportClock.
    // -----------------------------------------------------------------------
    private MeshPacket buildPacket(String senderVpa, String receiverVpa,
                                   BigDecimal amount, long lamportClock) throws Exception {
        PaymentInstruction instruction = new PaymentInstruction(
                senderVpa,
                receiverVpa,
                amount,
                "test-pin-hash",
                UUID.randomUUID().toString(),   // unique nonce — different payment intent
                System.currentTimeMillis(),
                lamportClock
        );
        String ciphertext = crypto.encrypt(instruction, serverKey.getPublicKey());

        MeshPacket packet = new MeshPacket();
        packet.setPacketId(UUID.randomUUID().toString());
        packet.setTtl(5);
        packet.setCreatedAt(System.currentTimeMillis());
        packet.setCiphertext(ciphertext);
        return packet;
    }

    // -----------------------------------------------------------------------
    // Test 1 (kept): two DIFFERENT payments from the same sender submitted
    // concurrently with the SAME lamportClock value → at least one flagged.
    //
    // This is the canonical double-spend scenario: a device attempts to spend
    // its balance twice by creating two payments at the same logical time.
    // -----------------------------------------------------------------------
    @Test
    void concurrentPaymentsWithSameLamportClockAreFlaggedAsConflict() throws Exception {
        final long sameClock = 42L;

        // Two payments: same sender, different receiver & amount → genuinely different packets.
        MeshPacket packetA = buildPacket("alice@demo", "bob@demo",   new BigDecimal("100.00"), sameClock);
        MeshPacket packetB = buildPacket("alice@demo", "carol@demo", new BigDecimal("200.00"), sameClock);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        List<BridgeIngestionService.IngestResult> results = new CopyOnWriteArrayList<>();

        Future<?> fa = pool.submit(() -> {
            try {
                start.await();
                results.add(bridge.ingest(packetA, "bridge-A", 2));
            } catch (Exception e) { throw new RuntimeException(e); }
        });
        Future<?> fb = pool.submit(() -> {
            try {
                start.await();
                results.add(bridge.ingest(packetB, "bridge-B", 2));
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        start.countDown();
        fa.get(5, TimeUnit.SECONDS);
        fb.get(5, TimeUnit.SECONDS);
        pool.shutdown();

        assertEquals(2, results.size(), "both packets should produce a result");
        long conflictCount = results.stream()
                .filter(BridgeIngestionService.IngestResult::conflictSuspected)
                .count();
        assertTrue(conflictCount >= 1,
                "at least one of two same-clock payments must be flagged; results: " + results);
    }

    // -----------------------------------------------------------------------
    // Test 2 (kept): sequential payments with strictly increasing clocks are
    // not flagged — the normal happy path.
    // -----------------------------------------------------------------------
    @Test
    void sequentialPaymentsWithStrictlyIncreasingClocksAreNotFlagged() throws Exception {
        MeshPacket first  = buildPacket("alice@demo", "bob@demo",   new BigDecimal("50.00"), 1L);
        MeshPacket second = buildPacket("alice@demo", "carol@demo", new BigDecimal("75.00"), 2L);

        BridgeIngestionService.IngestResult r1 = bridge.ingest(first,  "bridge-seq-1", 1);
        BridgeIngestionService.IngestResult r2 = bridge.ingest(second, "bridge-seq-2", 1);

        assertFalse(r1.conflictSuspected(),
                "first payment (clock=1, no prior state) must not be flagged");
        assertFalse(r2.conflictSuspected(),
                "second payment (clock=2, different clock value) must not be flagged");
    }

    // -----------------------------------------------------------------------
    // Test 3 (replaces deleted `lateArrivingOlderClockPaymentIsFlagged`):
    // out-of-order mesh delivery of payments with DIFFERENT clock values must
    // NOT be flagged — this is normal variable-latency mesh routing.
    //
    // Scenario: bob signs payment A (clock=5) then payment B (clock=10).
    //   Payment B takes a shorter mesh path and arrives at the server first.
    //   Payment A arrives later via a longer path.
    //   Both are legitimate — they just have different clock values.
    // -----------------------------------------------------------------------
    @Test
    void outOfOrderDeliveryOfDifferentClocksIsNotFlagged() throws Exception {
        // Build two legitimate, distinct payments from the same sender.
        MeshPacket laterClock  = buildPacket("bob@demo", "carol@demo", new BigDecimal("30.00"), 10L);
        MeshPacket earlierClock = buildPacket("bob@demo", "alice@demo", new BigDecimal("20.00"),  5L);

        // clock=10 arrives first (shorter mesh path), clock=5 arrives second (longer path).
        BridgeIngestionService.IngestResult rLater  = bridge.ingest(laterClock,  "bridge-fast", 1);
        BridgeIngestionService.IngestResult rEarlier = bridge.ingest(earlierClock, "bridge-slow", 3);

        assertFalse(rLater.conflictSuspected(),
                "payment with clock=10 (first to arrive) must not be flagged");
        assertFalse(rEarlier.conflictSuspected(),
                "payment with clock=5 (late arrival, different clock value) must NOT be flagged " +
                "— out-of-order delivery is normal mesh behavior, not a double-spend");
    }

    // -----------------------------------------------------------------------
    // Test 4 (new): sequential submission of two payments that reuse the SAME
    // clock value — the second must be flagged regardless of arrival order.
    //
    // Clock reuse is impossible on an honest device. Detecting it sequentially
    // (not just concurrently) proves the rule is about the clock value, not timing.
    // -----------------------------------------------------------------------
    @Test
    void sameClockValueReusedIsFlagged() throws Exception {
        final long reusedClock = 7L;

        // Two distinct payments from carol with the same clock value.
        MeshPacket first  = buildPacket("carol@demo", "alice@demo", new BigDecimal("60.00"), reusedClock);
        MeshPacket second = buildPacket("carol@demo", "dave@demo",  new BigDecimal("80.00"), reusedClock);

        // Sequential ingestion — arrival order must not affect detection.
        BridgeIngestionService.IngestResult r1 = bridge.ingest(first,  "bridge-s1", 1);
        BridgeIngestionService.IngestResult r2 = bridge.ingest(second, "bridge-s2", 1);

        assertFalse(r1.conflictSuspected(),
                "first payment at clock=7 must not be flagged (no prior state for this clock)");
        assertTrue(r2.conflictSuspected(),
                "second payment reusing clock=7 with a different packetHash must be flagged");
    }
}
