package com.demo.upimesh.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Detects suspected double-spend payments by tracking every (senderVpa, lamportClock)
 * pair seen and flagging clock-value reuse.
 *
 * Correct conflict semantics — why clock REUSE and not clock ORDER:
 *
 *   A Lamport clock on a sender device increments once per payment issued.
 *   Payments can arrive at the server in ANY order — a packet that took 10 hops
 *   through the mesh arrives later than one that took 2 hops, regardless of which
 *   was signed first.  Out-of-order arrival is NORMAL and must NOT be flagged.
 *
 *   The one thing that is truly impossible for an honest single device:
 *   issuing two DIFFERENT payments with the SAME lamportClock value.
 *   A device's clock increments before every new payment; it can never emit two
 *   distinct payments sharing a clock value.  If we see this, at least one of
 *   the two payments is fraudulent.
 *
 * Data structure:
 *   outer map: senderVpa → inner map
 *   inner map: lamportClock → packetHash of the FIRST packet seen with that clock
 *
 * Conflict rule in checkAndRecord():
 *   1. Insert (lamportClock → packetHash) into the sender's inner map atomically
 *      via putIfAbsent.
 *   2. If putIfAbsent returns null → first time this clock value is seen → no conflict.
 *   3. If putIfAbsent returns an existing hash that EQUALS this packetHash
 *      → idempotent re-delivery → no conflict.
 *   4. If putIfAbsent returns an existing hash that DIFFERS from this packetHash
 *      → same clock, different payment → CONFLICT SUSPECTED.
 *
 * Thread safety:
 *   Both maps are ConcurrentHashMap.  putIfAbsent on the inner map is atomic, so
 *   two concurrent bridge uploads for the same sender+clock are handled correctly
 *   without any additional locking: exactly one wins and the other is flagged.
 *
 * Note: this map is unbounded for the scope of this demo.  In production, add TTL
 * eviction (matching IdempotencyService's @Scheduled pattern) as a follow-up task.
 */
@Service
public class ConflictDetectionService {

    private static final Logger log = LoggerFactory.getLogger(ConflictDetectionService.class);

    /**
     * outer key = senderVpa
     * inner key = lamportClock value
     * inner value = packetHash of the first packet seen with that clock
     */
    private final ConcurrentHashMap<String, ConcurrentHashMap<Long, String>> senderClocks =
            new ConcurrentHashMap<>();

    /**
     * Record this packet and return whether its lamportClock value has already been
     * used by a DIFFERENT packet from the same sender.
     *
     * @param senderVpa    the sender's virtual payment address
     * @param lamportClock the clock value embedded in the encrypted payload
     * @param packetHash   SHA-256 of the ciphertext (idempotency key)
     * @return true if a conflict is suspected (clock reuse with a different packet)
     */
    public boolean checkAndRecord(String senderVpa, long lamportClock, String packetHash) {
        ConcurrentHashMap<Long, String> clockMap =
                senderClocks.computeIfAbsent(senderVpa, __ -> new ConcurrentHashMap<>());

        // Atomic: insert if absent, return the value that ends up in the map.
        String existing = clockMap.putIfAbsent(lamportClock, packetHash);

        if (existing == null) {
            // First time this (sender, clock) pair is seen — no conflict.
            return false;
        }

        if (existing.equals(packetHash)) {
            // Same packet delivered again (idempotent re-delivery) — not a conflict.
            // IdempotencyService will have already dropped this before we get here,
            // but be defensive.
            return false;
        }

        // Same clock value, different packetHash — clock reuse detected.
        log.warn("CONFLICT_SUSPECTED sender={} lamportClock={} "
                + "newHash={}... priorHash={}...",
                senderVpa, lamportClock,
                packetHash.substring(0, 12),
                existing.substring(0, 12));
        return true;
    }

    /** Test / demo helper — reset all tracked state. */
    public void clear() {
        senderClocks.clear();
    }

    /** Visible for tests. */
    public int trackedSenderCount() {
        return senderClocks.size();
    }
}
