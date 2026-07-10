package com.demo.upimesh.service;

import com.demo.upimesh.crypto.HybridCryptoService;
import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.Account;
import com.demo.upimesh.model.AccountRepository;
import com.demo.upimesh.model.GossipDigest;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Helper service that:
 *   - seeds demo accounts on startup
 *   - simulates "sender phone creates an encrypted packet" flow
 */
@Service
public class DemoService {

    private static final Logger log = LoggerFactory.getLogger(DemoService.class);

    /**
     * Per-sender Lamport clocks. Each sender VPA gets its own independent counter,
     * matching real-world behaviour where each device maintains its own logical clock.
     * A single global counter would be wrong: alice's clock and bob's clock are
     * completely independent; they just happen to share this demo server.
     */
    private final ConcurrentHashMap<String, AtomicLong> senderClocks = new ConcurrentHashMap<>();

    @Autowired private AccountRepository accounts;
    @Autowired private HybridCryptoService crypto;
    @Autowired private ServerKeyHolder serverKey;

    @PostConstruct
    public void seedAccounts() {
        if (accounts.count() == 0) {
            accounts.save(new Account("alice@demo", "Alice",   new BigDecimal("5000.00")));
            accounts.save(new Account("bob@demo",   "Bob",     new BigDecimal("1000.00")));
            accounts.save(new Account("carol@demo", "Carol",   new BigDecimal("2500.00")));
            accounts.save(new Account("dave@demo",  "Dave",    new BigDecimal("500.00")));
            log.info("Seeded 4 demo accounts");
        }
    }

    /**
     * Simulates the sender's phone:
     *   1. Build a PaymentInstruction with a fresh nonce + signedAt timestamp.
     *   2. Encrypt with the server's public key (hybrid RSA+AES).
     *   3. Wrap in a MeshPacket with TTL.
     *
     * In a real Android app, this exact code (minus the server-side reference)
     * would run on the phone. The phone would have already cached the server's
     * public key during a previous online session.
     */
    /**
     * Bundles a {@link MeshPacket} with its companion {@link GossipDigest}.
     * The digest lets mesh devices detect clock-value reuse (suspected double-spends)
     * before either conflicting packet reaches the backend.
     */
    public record PacketBundle(MeshPacket packet, GossipDigest digest) {}

    /**
     * Creates an encrypted payment packet AND a companion gossip digest.
     * This is the primary creation method; use it when injecting via the mesh
     * simulator so that digest-based in-mesh conflict detection works.
     *
     * @see #createPacket for a backward-compatible wrapper that returns the packet only.
     */
    public PacketBundle createBundle(String senderVpa, String receiverVpa,
                                    BigDecimal amount, String pin, int ttl) throws Exception {
        long clock = senderClocks
                .computeIfAbsent(senderVpa, __ -> new AtomicLong(0))
                .incrementAndGet();

        return createBundleWithClock(senderVpa, receiverVpa, amount, pin, ttl, clock);
    }

    /**
     * DEMO ONLY: Crafts two DIFFERENT payments that illegally share the SAME lamportClock.
     * Bypasses the normal auto-incrementing clock to force a clock collision.
     */
    public java.util.List<PacketBundle> createConflictingPair(String senderVpa, String receiver1, String receiver2,
                                                              BigDecimal amount, String pin, int ttl) throws Exception {
        long forcedClock = senderClocks
                .computeIfAbsent(senderVpa, __ -> new AtomicLong(0))
                .incrementAndGet();

        PacketBundle bundle1 = createBundleWithClock(senderVpa, receiver1, amount, pin, ttl, forcedClock);
        PacketBundle bundle2 = createBundleWithClock(senderVpa, receiver2, amount, pin, ttl, forcedClock);
        return java.util.List.of(bundle1, bundle2);
    }

    private PacketBundle createBundleWithClock(String senderVpa, String receiverVpa,
                                               BigDecimal amount, String pin, int ttl, long clock) throws Exception {

        PaymentInstruction instruction = new PaymentInstruction(
                senderVpa,
                receiverVpa,
                amount,
                sha256Hex(pin),
                UUID.randomUUID().toString(),
                Instant.now().toEpochMilli(),
                clock
        );

        String ciphertext = crypto.encrypt(instruction, serverKey.getPublicKey());

        MeshPacket packet = new MeshPacket();
        packet.setPacketId(UUID.randomUUID().toString());
        packet.setTtl(ttl);
        packet.setCreatedAt(Instant.now().toEpochMilli());
        packet.setCiphertext(ciphertext);

        // Build the companion digest — only possible here because we know senderVpa
        // and lamportClock (they are inside the encrypted blob, opaque to relayers).
        GossipDigest digest = new GossipDigest(
                senderVpa,
                clock,
                computeFingerprint(ciphertext),
                packet.getPacketId()
        );

        return new PacketBundle(packet, digest);
    }

    /**
     * Backward-compatible wrapper — returns the packet only.
     * Existing callers (tests, direct bridge ingest) can continue to use this.
     * For mesh-simulator flows, prefer {@link #createBundle}.
     */
    public MeshPacket createPacket(String senderVpa, String receiverVpa,
                                   BigDecimal amount, String pin, int ttl) throws Exception {
        return createBundle(senderVpa, receiverVpa, amount, pin, ttl).packet();
    }

    /**
     * Computes a short fingerprint for a ciphertext — the first 16 hex characters
     * of its SHA-256 hash. 64 bits is more than sufficient to distinguish two
     * different payment packets in this demo.
     */
    private String computeFingerprint(String ciphertext) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] hash = sha.digest(ciphertext.getBytes());
        StringBuilder hex = new StringBuilder();
        for (byte b : hash) hex.append(String.format("%02x", b));
        return hex.substring(0, 16);
    }

    private String sha256Hex(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(input.getBytes());
        StringBuilder hex = new StringBuilder();
        for (byte b : hash) hex.append(String.format("%02x", b));
        return hex.toString();
    }
}
