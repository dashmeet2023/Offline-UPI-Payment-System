package com.demo.upimesh.model;

/**
 * A lightweight, human-readable "payment announcement" that a sender's device
 * broadcasts through the mesh alongside the encrypted {@link MeshPacket}.
 *
 * <p>Unlike {@code MeshPacket.ciphertext}, this record is completely readable by
 * intermediate relay devices. Its purpose is to allow mesh participants to detect
 * clock-value reuse (a suspected double-spend) <em>before</em> either conflicting
 * packet reaches the backend — an early-warning layer on top of the backend's
 * authoritative {@code ConflictDetectionService}.
 *
 * <h3>Why a separate record?</h3>
 * <p>The {@code senderVpa} and {@code lamportClock} that are needed for conflict
 * detection live inside the AES-GCM encrypted blob. Relaying devices cannot decrypt
 * that blob — only the backend can. The sender's device, however, knows these values
 * at packet-creation time and can publish them separately in this small sidecar.
 *
 * <h3>⚠ SECURITY LIMITATION — unauthenticated digest</h3>
 * <p><strong>This digest is NOT cryptographically authenticated.</strong>
 * A malicious device could fabricate a fake digest for any
 * {@code (senderVpa, lamportClock)} pair without ever possessing a real packet from
 * that sender. This would allow an attacker to:
 * <ul>
 *   <li>Trigger a false {@code MESH_ALERT} against an honest sender (false positive).</li>
 *   <li>Pollute a relaying device's digest index so a legitimate digest from the real
 *       sender gets rejected as a "conflict" (index-poisoning / early-warning DoS).</li>
 * </ul>
 * <p>This is an acknowledged limitation for this demo. A production system would
 * require the sender to sign the digest — for example, using an HMAC-SHA256 keyed
 * on a value derived from the sender's PIN or a persistent device keypair, or a
 * lightweight ECDSA signature — so that relaying devices can verify authenticity
 * before recording or forwarding the digest. The backend's
 * {@code ConflictDetectionService} (Task 1) remains the authoritative, tamper-proof
 * layer regardless, because it operates only on decrypted, cryptographically
 * authenticated payment instructions.
 *
 * @param senderVpa              The sender's virtual payment address (e.g. "alice@demo").
 * @param lamportClock           The sender's logical clock value at the moment this
 *                               payment was signed. Same value that is embedded inside
 *                               the encrypted {@code PaymentInstruction}.
 * @param ciphertextFingerprint  First 16 hex characters of {@code SHA-256(ciphertext)}.
 *                               64 bits — sufficient to distinguish two different
 *                               payment packets without revealing any payment details.
 * @param originatingPacketId    The {@code MeshPacket.packetId} of the payment this
 *                               digest describes. Used for log correlation only.
 */
public record GossipDigest(
        String senderVpa,
        long   lamportClock,
        String ciphertextFingerprint,
        String originatingPacketId
) {}
