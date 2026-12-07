import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { KiB } from '../util/dataSize';

export const NONCE_LEN = 24;
export const PQ_CT_LEN = 1088;
export const MSG_LEN = KiB(16); // 16,384
export const TAG_LEN = 16;
export const OGPA_PACKET_LEN = NONCE_LEN + PQ_CT_LEN + MSG_LEN + TAG_LEN; // 17,512

export interface IncomingPacketParameters {
    packet: Uint8Array;     // must be 17,512 bytes
    messageKey: Uint8Array; // must be 32 bytes (derived from decapsulating pqKemCiphertext)
}

export interface ParsedIncomingPacket {
    nonce: Uint8Array;           // 24 B
    pqKemCiphertext: Uint8Array; // 1,088 B
    messagePlaintext: Uint8Array;// 16,384 B
}

/**
 * Helper to slice out the 1,088-byte PQ KEM ciphertext before decryption
 * so the receiver can derive `messageKey` via ML-KEM-768 decapsulation.
 */
export function extractPqKemCiphertext(packet: Uint8Array): Uint8Array {
    if (packet.byteLength !== OGPA_PACKET_LEN) {
        throw new Error(`Improper packet byteLength: expected ${OGPA_PACKET_LEN}, got ${packet.byteLength}`);
    }
    return packet.subarray(NONCE_LEN, NONCE_LEN + PQ_CT_LEN);
}

/**
 * Verifies AAD + Poly1305 tag, decrypts the 16 KiB frame, and wipes `messageKey`.
 */
export function readIncomingPacket(p: IncomingPacketParameters): ParsedIncomingPacket {
    if (p.packet.byteLength !== OGPA_PACKET_LEN) {
        throw new Error(`Improper packet byteLength: expected ${OGPA_PACKET_LEN}, got ${p.packet.byteLength}`);
    }
    if (p.messageKey.byteLength !== 32) {
        throw new Error("Improper byteLength of passed messageKey U8Array, must be 32");
    }

    // 1. Slice wire segments (zero-copy views)
    const nonce = p.packet.subarray(0, NONCE_LEN);
    const pqKemCiphertext = p.packet.subarray(NONCE_LEN, NONCE_LEN + PQ_CT_LEN);
    const sealed = p.packet.subarray(NONCE_LEN + PQ_CT_LEN); // 16,384 B ciphertext + 16 B tag

    try {
        // 2. Decrypt and authenticate (verifies pqKemCiphertext AAD + 16-byte tag)
        const messagePlaintext = xchacha20poly1305(p.messageKey, nonce, pqKemCiphertext).decrypt(sealed);

        return {
            nonce: new Uint8Array(nonce), // copy so caller owns independent buffers
            pqKemCiphertext: new Uint8Array(pqKemCiphertext),
            messagePlaintext,
        };
    } finally {
        // 3. Always wipe the one-time message key in RAM, even if authentication fails
        p.messageKey.fill(0);
    }
}
