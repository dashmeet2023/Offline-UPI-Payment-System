package com.demo.upimesh.service;

import com.demo.upimesh.model.GossipDigest;
import com.demo.upimesh.model.MeshPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Simulates the Bluetooth mesh.
 *
 * <p>Each {@link VirtualDevice} represents a phone. The gossip step picks pairs of
 * devices that are nearby (we say all devices are nearby for the demo) and copies
 * packets between them, decrementing TTL each hop.
 *
 * <p>Task 2 addition — gossip digest exchange:
 * When a device is about to relay a packet to a neighbour, it also pushes its local
 * {@link GossipDigest} registry to that neighbour. If the neighbour's digest
 * registry already contains a different fingerprint for the same
 * {@code (senderVpa, lamportClock)}, a {@link MeshAlert} is raised immediately —
 * before either conflicting packet has reached the backend.
 *
 * <p>This is an early-warning layer only. The backend's {@code ConflictDetectionService}
 * (Task 1) remains the authoritative, cryptographically-grounded record.
 */
@Service
public class MeshSimulatorService {

    private static final Logger log = LoggerFactory.getLogger(MeshSimulatorService.class);

    private final Map<String, VirtualDevice> devices = new ConcurrentHashMap<>();

    public MeshSimulatorService() {
        seedDefaultDevices();
    }

    private void seedDefaultDevices() {
        devices.put("phone-alice",    new VirtualDevice("phone-alice",    false));
        devices.put("phone-stranger1", new VirtualDevice("phone-stranger1", false));
        devices.put("phone-stranger2", new VirtualDevice("phone-stranger2", false));
        devices.put("phone-stranger3", new VirtualDevice("phone-stranger3", false));
        devices.put("phone-bridge",   new VirtualDevice("phone-bridge",   true));
    }

    public Collection<VirtualDevice> getDevices() {
        return devices.values();
    }

    public VirtualDevice getDevice(String id) {
        return devices.get(id);
    }

    // -------------------------------------------------------------------------
    // Packet injection
    // -------------------------------------------------------------------------

    /**
     * Sender drops a packet into the mesh by handing it to their own device.
     * Use this overload when no gossip digest is available (e.g. direct bridge ingest).
     */
    public void inject(String senderDeviceId, MeshPacket packet) {
        VirtualDevice sender = devices.get(senderDeviceId);
        if (sender == null) throw new IllegalArgumentException("Unknown device: " + senderDeviceId);
        sender.hold(packet);
        log.info("Packet {} injected at {} (TTL={})",
                packet.getPacketId().substring(0, 8), senderDeviceId, packet.getTtl());
    }

    /**
     * Sender drops a packet AND its companion gossip digest into the mesh.
     *
     * <p>The digest is seeded into the starting device's own registry so it will
     * be propagated to neighbours during the first gossip round. This is the primary
     * entry point when payments are created via {@code DemoService.createBundle()}.
     */
    public void injectWithDigest(String senderDeviceId, MeshPacket packet, GossipDigest digest) {
        VirtualDevice sender = devices.get(senderDeviceId);
        if (sender == null) throw new IllegalArgumentException("Unknown device: " + senderDeviceId);
        sender.hold(packet);
        sender.receiveDigest(digest); // seed the originating device's own registry
        log.info("Packet {} + digest (sender={} clock={}) injected at {} (TTL={})",
                packet.getPacketId().substring(0, 8),
                digest.senderVpa(), digest.lamportClock(),
                senderDeviceId, packet.getTtl());
    }

    // -------------------------------------------------------------------------
    // Gossip round
    // -------------------------------------------------------------------------

    /**
     * One round of gossip. Every device shares everything it has with every other
     * device. TTL is decremented per hop; packets at TTL 0 stay where they are
     * but are not forwarded further.
     *
     * <p><strong>Digest exchange (Task 2):</strong> for each (src → dst) packet
     * transfer, src also pushes its full digest list to dst. If dst's registry
     * detects a clock collision while processing any of those digests, a
     * {@link MeshAlert} is added to the result — raised in-mesh, before backend
     * ingestion.
     *
     * <p>Real BLE gossip would be pair-by-pair when devices come into range.
     * For the demo we let everyone gossip with everyone in one round.
     */
    public GossipResult gossipOnce() {
        int transfers = 0;
        List<MeshAlert> alerts = new ArrayList<>();
        List<VirtualDevice> deviceList = new ArrayList<>(devices.values());

        // Snapshot what each device holds at the start of this round, so
        // we don't gossip the same packet through 5 devices in 1 step.
        Map<String, List<MeshPacket>> snapshot = new HashMap<>();
        for (VirtualDevice d : deviceList) {
            snapshot.put(d.getDeviceId(), new ArrayList<>(d.getHeldPackets()));
        }

        for (VirtualDevice src : deviceList) {
            for (MeshPacket pkt : snapshot.get(src.getDeviceId())) {
                if (pkt.getTtl() <= 0) continue;

                for (VirtualDevice dst : deviceList) {
                    if (dst == src) continue;
                    if (dst.holds(pkt.getPacketId())) continue;

                    // ---- existing packet relay (unchanged) ----
                    MeshPacket copy = new MeshPacket();
                    copy.setPacketId(pkt.getPacketId());
                    copy.setTtl(pkt.getTtl() - 1);
                    copy.setCreatedAt(pkt.getCreatedAt());
                    copy.setCiphertext(pkt.getCiphertext());
                    dst.hold(copy);
                    transfers++;

                    // ---- NEW: digest exchange (src pushes its digests to dst) ----
                    // This is a small local sync step — digests are tiny records,
                    // NOT re-sends of the full encrypted payment packet.
                    for (GossipDigest digest : src.getDigestsForRelay()) {
                        dst.receiveDigest(digest).ifPresent(alert -> {
                            log.warn("MESH_ALERT: possible double-spend detected in-mesh " +
                                            "before backend arrival — sender={} lamportClock={} " +
                                            "fingerprint1={}... vs fingerprint2={}... " +
                                            "detectedBy={}",
                                    alert.senderVpa(), alert.lamportClock(),
                                    alert.firstFingerprint(), alert.conflictingFingerprint(),
                                    alert.detectedByDeviceId());
                            alerts.add(alert);
                        });
                    }
                }
            }
        }

        log.info("Gossip round complete: {} packet transfer(s), {} mesh alert(s)",
                transfers, alerts.size());
        return new GossipResult(transfers, snapshotMap(), List.copyOf(alerts));
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    public Map<String, Integer> snapshotMap() {
        Map<String, Integer> m = new LinkedHashMap<>();
        for (VirtualDevice d : devices.values()) {
            m.put(d.getDeviceId(), d.packetCount());
        }
        return m;
    }

    /**
     * Returns all packets held by devices with internet — these are what would
     * be uploaded to the backend the moment they reach connectivity.
     */
    public List<BridgeUpload> collectBridgeUploads() {
        List<BridgeUpload> out = new ArrayList<>();
        for (VirtualDevice d : devices.values()) {
            if (!d.hasInternet()) continue;
            for (MeshPacket pkt : d.getHeldPackets()) {
                out.add(new BridgeUpload(d.getDeviceId(), pkt));
            }
        }
        return out;
    }

    public void resetMesh() {
        devices.values().forEach(VirtualDevice::clear);
    }

    // -------------------------------------------------------------------------
    // Nested records
    // -------------------------------------------------------------------------

    /**
     * A conflict signal raised by the mesh gossip layer — an early warning that
     * two different payment packets share the same {@code (senderVpa, lamportClock)}.
     *
     * <p>This is advisory only. The backend's {@code ConflictDetectionService}
     * is the authoritative check.
     */
    public record MeshAlert(
            String detectedByDeviceId,
            String senderVpa,
            long   lamportClock,
            String firstFingerprint,
            String conflictingFingerprint
    ) {}

    public record GossipResult(
            int transfers,
            Map<String, Integer> deviceCounts,
            List<MeshAlert> meshAlerts
    ) {}

    public record BridgeUpload(String bridgeNodeId, MeshPacket packet) {}
}
