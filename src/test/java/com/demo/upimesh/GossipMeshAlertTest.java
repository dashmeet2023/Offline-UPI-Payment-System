package com.demo.upimesh;

import com.demo.upimesh.crypto.HybridCryptoService;
import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.GossipDigest;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import com.demo.upimesh.service.MeshSimulatorService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.math.BigDecimal;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class GossipMeshAlertTest {

    @Autowired private MeshSimulatorService mesh;
    @Autowired private HybridCryptoService crypto;
    @Autowired private ServerKeyHolder serverKey;

    @BeforeEach
    void reset() {
        mesh.resetMesh();
    }

    // Build a packet with an explicit lamportClock
    private MeshPacket buildPacket(String senderVpa, String receiverVpa,
                                   BigDecimal amount, long clock) throws Exception {
        PaymentInstruction instruction = new PaymentInstruction(
                senderVpa,
                receiverVpa,
                amount,
                "test-pin-hash",
                UUID.randomUUID().toString(),
                Instant.now().toEpochMilli(),
                clock
        );

        String ciphertext = crypto.encrypt(instruction, serverKey.getPublicKey());

        MeshPacket packet = new MeshPacket();
        packet.setPacketId(UUID.randomUUID().toString());
        packet.setTtl(5);
        packet.setCreatedAt(Instant.now().toEpochMilli());
        packet.setCiphertext(ciphertext);
        return packet;
    }

    private String fingerprint(MeshPacket p) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] hash = sha256.digest(p.getCiphertext().getBytes());
        StringBuilder hex = new StringBuilder();
        for (byte b : hash) hex.append(String.format("%02x", b));
        return hex.substring(0, 16);
    }

    @Test
    void digestExchangeSurfacesDoubleSpendBeforeBackendIngestion() throws Exception {
        // Two DIFFERENT payments from alice, SAME clock=99.
        MeshPacket p1 = buildPacket("alice@demo", "bob@demo",   new BigDecimal("100"), 99L);
        MeshPacket p2 = buildPacket("alice@demo", "carol@demo", new BigDecimal("200"), 99L);
        String fp1 = fingerprint(p1), fp2 = fingerprint(p2);
        assertNotEquals(fp1, fp2, "sanity: different ciphertexts must have different fingerprints");

        // Inject into TWO DIFFERENT source devices (simulates two colluding bridge nodes
        // or a compromised device with a cloned payment).
        GossipDigest d1 = new GossipDigest("alice@demo", 99L, fp1, p1.getPacketId());
        GossipDigest d2 = new GossipDigest("alice@demo", 99L, fp2, p2.getPacketId());
        mesh.injectWithDigest("phone-alice",    p1, d1);
        mesh.injectWithDigest("phone-stranger1", p2, d2);

        // Run ONE gossip round — phone-alice and phone-stranger1 share digests
        // with a shared neighbour (all devices are neighbours in the demo).
        MeshSimulatorService.GossipResult result = mesh.gossipOnce();

        // Assert MESH_ALERT was raised DURING gossip — backend has NOT been called yet.
        assertFalse(result.meshAlerts().isEmpty(),
            "gossip round must detect the clock collision in-mesh before backend ingestion");

        MeshSimulatorService.MeshAlert alert = result.meshAlerts().get(0);
        assertEquals("alice@demo", alert.senderVpa());
        assertEquals(99L, alert.lamportClock());
        assertNotEquals(alert.firstFingerprint(), alert.conflictingFingerprint());
    }

    @Test
    void legitimateOutOfOrderDigestsDoNotTriggerMeshAlert() throws Exception {
        // Digests with DIFFERENT clock values must not raise an alert, even out of order.
        MeshPacket p1 = buildPacket("bob@demo", "carol@demo", new BigDecimal("50"), 10L);
        MeshPacket p2 = buildPacket("bob@demo", "alice@demo", new BigDecimal("30"),  5L);
        GossipDigest d1 = new GossipDigest("bob@demo", 10L, fingerprint(p1), p1.getPacketId());
        GossipDigest d2 = new GossipDigest("bob@demo",  5L, fingerprint(p2), p2.getPacketId());
        mesh.injectWithDigest("phone-alice",    p1, d1);  // clock=10 arrives first
        mesh.injectWithDigest("phone-stranger1", p2, d2); // clock=5 arrives second

        MeshSimulatorService.GossipResult result = mesh.gossipOnce();

        assertTrue(result.meshAlerts().isEmpty(),
            "different clock values (just out-of-order delivery) must NOT raise MESH_ALERT");
    }
}
