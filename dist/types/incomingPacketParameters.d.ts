export declare const NONCE_LEN = 24;
export declare const PQ_CT_LEN = 1088;
export declare const MSG_LEN: number;
export declare const TAG_LEN = 16;
export declare const OGPA_PACKET_LEN: number;
export interface IncomingPacketParameters {
    packet: Uint8Array;
    messageKey: Uint8Array;
}
export interface ParsedIncomingPacket {
    nonce: Uint8Array;
    pqKemCiphertext: Uint8Array;
    messagePlaintext: Uint8Array;
}
/**
 * Helper to slice out the 1,088-byte PQ KEM ciphertext before decryption
 * so the receiver can derive `messageKey` via ML-KEM-768 decapsulation.
 */
export declare function extractPqKemCiphertext(packet: Uint8Array): Uint8Array;
/**
 * Verifies AAD + Poly1305 tag, decrypts the 16 KiB frame, and wipes `messageKey`.
 */
export declare function readIncomingPacket(p: IncomingPacketParameters): ParsedIncomingPacket;
//# sourceMappingURL=incomingPacketParameters.d.ts.map