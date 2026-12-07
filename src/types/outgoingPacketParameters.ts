import { randomBytes } from '@noble/ciphers/utils.js';
import { KiB } from '../util/dataSize';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';


const NONCE_LEN = 24;
const PQ_CT_LEN = 1088;
const MSG_LEN = KiB(16); // 16,384
const TAG_LEN = 16;
export const OGPA_PACKET_LEN = NONCE_LEN + PQ_CT_LEN + MSG_LEN + TAG_LEN; // 17,512

export interface OutgoingPacketParameters {
    nonceBuf: Uint8Array;        // err if not .byteLength === 24
    messagePlaintext: Uint8Array;// err if not .byteLength === KiB(16)
    messageKey: Uint8Array;      // err if not .byteLength === 32
    pqKemCiphertext: Uint8Array; // err if not .byteLength === 1088
}

export function createOutgoingPacket(p: OutgoingPacketParameters): Uint8Array {
    // 1. Validate all input buffer lengths
    if (p.nonceBuf.byteLength !== NONCE_LEN) {
        throw new Error("Improper byteLength of passed nonce U8Array on OutgoingPacketParameters, must be 24");
    }
    if (p.messagePlaintext.byteLength !== MSG_LEN) {
        throw new Error("Improper byteLength of passed message U8Array on OutgoingPacketParameters, must be KiB(16)");
    }
    if (p.messagePlaintext.every(byte => byte === 0)) {
        throw new Error("Passed message U8Array on OutgoingPacketParameters must contain data");
    }
    if (p.messageKey.byteLength !== 32) {
        throw new Error("Improper byteLength of passed messageKey U8Array on OutgoingPacketParameters, must be 32");
    }
    if (p.pqKemCiphertext.byteLength !== PQ_CT_LEN) {
        throw new Error("Improper byteLength of passed pqKemCiphertext U8Array on OutgoingPacketParameters, must be 1088");
    }

    // 2. Generate 24-byte random nonce and copy into caller's nonceBuf
    const nonce = randomBytes(NONCE_LEN);
    p.nonceBuf.set(nonce);

    // 3. Encrypt 16 KiB frame (binds pqKemCiphertext as AAD; outputs 16,384 B ciphertext + 16 B authTag)
    const sealed = xchacha20poly1305(p.messageKey, nonce, p.pqKemCiphertext).encrypt(p.messagePlaintext);

    // 4. Assemble the 17,512-byte OgPa wire packet
    const packet = new Uint8Array(OGPA_PACKET_LEN);
    packet.set(nonce, 0);                            // bytes 0..23       (24 B)
    packet.set(p.pqKemCiphertext, NONCE_LEN);        // bytes 24..1111    (1,088 B)
    packet.set(sealed, NONCE_LEN + PQ_CT_LEN);       // bytes 1112..17511 (16,384 B ciphertext + 16 B authTag)

    return packet;
}
