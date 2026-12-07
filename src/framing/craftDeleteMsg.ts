import { randomBytes } from "@noble/ciphers/utils.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { hasFlag, packFlags } from "../kx/_exports";
import { sizes } from "../util/sizes";
import { Opcodes, padFrame } from "./framing";



export interface DeleteMessageParameters {
    convoId: Uint8Array;         // must be 32 B
    messageId: Uint8Array;
    secretH_0: Uint8Array;
}

export interface DecodedDeleteMessage {
    convoId: Uint8Array;         // must be 32 B
    messageId: Uint8Array;
    secretH_0: Uint8Array;
    isVerified: boolean;
}



/**
 * DeleteMsg Frame Layout (16,384 bytes / 16 KiB total)
 *
 * Byte Offset   | Size       | Field          | Description
 * --------------|------------|----------------|------------------------------------------------------------
 * 0             | 1 B        | opCode         | Opcodes.DeleteMsg
 * 1..32         | 32 B       | convoId        | 32B BLAKE3(sorted ephemeral publicKeys) for O(1) routing
 * 33..64        | 32 B       | messageId      | 32B original messageId (tip H_N of the hash chain)
 * 65..96        | 32 B       | secretH_0      | 32B root secret H_0 proving ownership of the chain
 * 97..16383     | 16,287 B   | padding        | Cryptographically random padding to fill exact 16,384 B
 */
export function craftDeleteMessage(p: DeleteMessageParameters): Uint8Array {
    if (p.convoId.byteLength !== 32) {
        throw new Error(`Invalid convoId length: expected 32, got ${p.convoId.byteLength}`);
    }
    if (p.messageId.byteLength !== 32) {
        throw new Error(`Invalid messageId length: expected 32, got ${p.messageId.byteLength}`);
    }
    if (p.secretH_0.byteLength !== 32) {
        throw new Error(`Invalid secretH_0 length: expected 32, got ${p.secretH_0.byteLength}`);
    }

    const frame = new Uint8Array(sizes.MessagePlaintext);
    frame[0] = Opcodes.DeleteMsg;
    frame.set(p.convoId, 1);
    frame.set(p.messageId, 33);
    frame.set(p.secretH_0, 65);

    padFrame(frame, sizes.DeleteHeader);
    return frame;
}


export interface DecodedDeleteMessage {
    convoId: Uint8Array;         // must be 32 B
    messageId: Uint8Array;
    secretH_0: Uint8Array;
    isVerified: boolean;
}

export function verifyDeleteMessage(
    secretH_0: Uint8Array,
    messageId: Uint8Array,
    maxSteps = 16
): boolean {
    let current = secretH_0;

    for (let step = 1; step <= maxSteps; step++) {
        current = blake3(current);
        if (bytesEqual(current, messageId)) {
            return true; // Legit sender! Safe to delete.
        }
    }

    return false; // Fake secret! Ignore this delete request.
}

export function decodeDeleteMessage(frame: Uint8Array, maxSteps = 16): DecodedDeleteMessage {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    if (frame[0] !== Opcodes.DeleteMsg) {
        throw new Error(`Invalid opcode: expected ${Opcodes.DeleteMsg}, got ${frame[0]}`);
    }

    const convoId = frame.slice(1, 33);
    const messageId = frame.slice(33, 65);
    const secretH_0 = frame.slice(65, 97);

    return {
        convoId,
        messageId,
        secretH_0,
        isVerified: verifyDeleteMessage(secretH_0, messageId, maxSteps),
    };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.byteLength !== b.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < a.byteLength; i++) {
        diff |= a[i]! ^ b[i]!;
    }
    return diff === 0;
}

