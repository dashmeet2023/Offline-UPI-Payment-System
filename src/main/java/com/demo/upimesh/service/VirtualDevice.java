package com.demo.upimesh.service;

import com.demo.upimesh.model.GossipDigest;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.service.MeshSimulatorService.MeshAlert;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A simulated phone in the mesh. Holds packets it has seen and a bounded
 * registry of {@link GossipDigest}s exchanged with neighbouring devices.
 *
 * <p>In the real system, this state would be on a physical Android device,
 * with packets exchanged via BLE GATT characteristics and digests broadcast
 * as small, readable advertisements alongside the opaque payment packets.
 *
 * <h3>Digest registry design</h3>
 * <p>Each device maintains two parallel data structures for digests:
 * <ul>
 *   <li>{@code digestDeque} — a FIFO {@link ArrayDeque} bounded at
 *       {@value #MAX_DIGEST_CACHE} entries. Used to relay digests to neighbours.
 *       When full, the oldest entry is evicted (FIFO).</li>
 *   <li>{@code digestIndex} — a nested map
 *       {@code senderVpa → (lamportClock → ciphertextFingerprint)} for O(1)
 *       conflict lookup. Kept in sync with {@code digestDeque} on eviction.</li>
 * </ul>
 * <p>This is a local early-warning cache, not the authoritative conflict record.
 * The backend's {@code ConflictDetectionService} is unbounded and authoritative.
 */
public class VirtualDevice {

    /** Maximum number of digests kept in each device's local cache. */
    static final int MAX_DIGEST_CACHE = 50;

    private final String deviceId;
    private final boolean hasInternet;
    private final Map<String, MeshPacket> heldPackets = new ConcurrentHashMap<>();

    // ---- Digest registry (for gossip-based in-mesh conflict detection) ------

    /**
     * FIFO queue of all digests this device has seen, bounded at MAX_DIGEST_CACHE.
     * Used to relay digests to neighbours during gossip.
     */
    private final ArrayDeque<GossipDigest> digestDeque = new ArrayDeque<>();

    /**
     * Conflict-lookup index: senderVpa → (lamportClock → ciphertextFingerprint).
     * Allows O(1) detection of clock-value reuse per sender.
     * Kept in sync with digestDeque: entries are removed when their corresponding
     * deque entry is evicted.
     */
    private final Map<String, Map<Long, String>> digestIndex = new HashMap<>();

    public VirtualDevice(String deviceId, boolean hasInternet) {
        this.deviceId = deviceId;
        this.hasInternet = hasInternet;
    }

    public String getDeviceId() { return deviceId; }
    public boolean hasInternet() { return hasInternet; }

    // ---- Packet operations (unchanged from original) ------------------------

    public void hold(MeshPacket packet) {
        heldPackets.putIfAbsent(packet.getPacketId(), packet);
    }

    public Collection<MeshPacket> getHeldPackets() {
        return heldPackets.values();
    }

    public boolean holds(String packetId) {
        return heldPackets.containsKey(packetId);
    }

    public int packetCount() {
        return heldPackets.size();
    }

    // ---- Digest operations --------------------------------------------------

    /**
     * Offer a digest to this device's registry.
     *
     * <p>Three outcomes are possible:
     * <ol>
     *   <li>New {@code (senderVpa, lamportClock)} pair — record it, return empty.</li>
     *   <li>Same {@code (senderVpa, lamportClock)} with the same fingerprint —
     *       idempotent re-gossip, ignore, return empty.</li>
     *   <li>Same {@code (senderVpa, lamportClock)} with a DIFFERENT fingerprint —
     *       clock reuse detected, return a {@link MeshAlert}.</li>
     * </ol>
     *
     * @return an {@link Optional} containing a {@link MeshAlert} if a clock
     *         collision was detected, or empty otherwise.
     */
    public Optional<MeshAlert> receiveDigest(GossipDigest digest) {
        Map<Long, String> innerMap =
                digestIndex.computeIfAbsent(digest.senderVpa(), __ -> new HashMap<>());

        String existing = innerMap.putIfAbsent(digest.lamportClock(),
                                               digest.ciphertextFingerprint());

        if (existing == null) {
            // First time this (sender, clock) pair seen on this device — record it.
            digestDeque.addLast(digest);
            if (digestDeque.size() > MAX_DIGEST_CACHE) {
                evictOldest();
            }
            return Optional.empty();
        }

        if (existing.equals(digest.ciphertextFingerprint())) {
            // Same digest re-gossiped — harmless duplicate, do not re-add.
            return Optional.empty();
        }

        // Same clock value, different fingerprint → clock reuse detected.
        // Do NOT overwrite the index; keep the first-seen fingerprint.
        // Do NOT add to deque (we already have an entry for this clock value).
        return Optional.of(new MeshAlert(
                deviceId,
                digest.senderVpa(),
                digest.lamportClock(),
                existing,
                digest.ciphertextFingerprint()
        ));
    }

    /**
     * Returns an unmodifiable snapshot of this device's current digest deque
     * for relay to a neighbour during gossip.
     */
    public List<GossipDigest> getDigestsForRelay() {
        return List.copyOf(digestDeque);
    }

    // ---- Eviction -----------------------------------------------------------

    /**
     * FIFO eviction: removes the oldest digest from the deque and cleans up
     * its entry from the index.
     *
     * <p>We only remove the index entry if the stored fingerprint still matches
     * the evicted digest (i.e. no conflict was recorded for that clock value).
     * If a conflict was detected, the index retains the first-seen fingerprint
     * as a permanent marker — eviction of the deque entry is still fine because
     * the device's early-warning purpose for that clock value is already served.
     */
    private void evictOldest() {
        GossipDigest oldest = digestDeque.pollFirst();
        if (oldest == null) return;

        Map<Long, String> innerMap = digestIndex.get(oldest.senderVpa());
        if (innerMap != null) {
            // Only remove if the index value still matches the evicted digest's fingerprint.
            innerMap.remove(oldest.lamportClock(), oldest.ciphertextFingerprint());
            if (innerMap.isEmpty()) {
                digestIndex.remove(oldest.senderVpa());
            }
        }
    }

    // ---- Reset --------------------------------------------------------------

    public void clear() {
        heldPackets.clear();
        digestDeque.clear();
        digestIndex.clear();
    }
}
