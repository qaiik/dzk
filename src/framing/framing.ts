import { randomBytes } from "@noble/ciphers/utils.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { sizes } from "../util/sizes";

export const Opcodes = {
    CoverPkt: 0x00,
    PushMsg: 0x01,
    EditMsg: 0x02,
    DeleteMsg: 0x03,
    DmInvite: 0x04,
    GroupInvite: 0x05,
} as const;


export function padFrame(frame: Uint8Array, offset: number): Uint8Array {
    if (offset < sizes.MessagePlaintext) {
        frame.set(randomBytes(sizes.MessagePlaintext - offset), offset);
    }
    return frame;
}

export function createCoverFrame(): Uint8Array {
    const frame = new Uint8Array(sizes.MessagePlaintext);
    frame[0] = Opcodes.CoverPkt;
    return padFrame(frame, 1);
}

export function isCoverFrame(frame: Uint8Array): boolean {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    return frame[0] === Opcodes.CoverPkt;
}

// Bytewise lexicographical sorting
function compareKeys(a: Uint8Array, b: Uint8Array): number {
    const len = Math.min(a.byteLength, b.byteLength);
    for (let i = 0; i < len; i++) {
        if (a[i]! !== b[i]!) return a[i]! - b[i]!;
    }
    return a.byteLength - b.byteLength;
}

/**
 * Deterministically derives a 32-byte conversation/group ID from all participants'
 * ephemeral public keys (sorted smallest-to-largest bytewise).
 */
export function deriveConvoId(publicKeys: Uint8Array[]): Uint8Array {
    if (publicKeys.length < 2) {
        throw new Error("deriveConvoId requires at least 2 public keys");
    }
    const sorted = [...publicKeys].sort(compareKeys);
    const hasher = blake3.create();
    for (const pk of sorted) {
        hasher.update(pk);
    }
    return hasher.digest();
}

export const DEFAULT_CHAIN_STEPS = 16; // supports up to 15 edits + 1 delete

export function hashChainStep(input: Uint8Array, steps: number): Uint8Array {
    let current = input;
    for (let i = 0; i < steps; i++) {
        current = blake3(current);
    }
    return current;
}

export function deriveMessageId(messageSecret: Uint8Array, totalSteps = DEFAULT_CHAIN_STEPS): Uint8Array {
    return hashChainStep(messageSecret, totalSteps);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.byteLength !== b.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < a.byteLength; i++) {
        diff |= a[i]! ^ b[i]!;
    }
    return diff === 0;
}
