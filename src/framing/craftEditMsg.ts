/**
 * EditMsg Frame Layout (16,384 bytes / 16 KiB total)
 *
 * Byte Offset   | Size       | Field          | Description
 * --------------|------------|----------------|------------------------------------------------------------
 * 0             | 1 B        | opCode         | Opcodes.EditMsg
 * 1..32         | 32 B       | convoId        | 32B BLAKE3(sorted ephemeral publicKeys) for O(1) routing
 * 33..64        | 32 B       | messageId      | 32B original messageId (tip H_N of the hash chain)
 * 65..96        | 32 B       | editSecret     | 32B preimage H_{N - editNumber} proving ownership
 * 97..104       | 8 B        | streamId       | Random 8B ID grouping chunks of this edit
 * 105..108      | 4 B        | chunkIndex     | uint32 (BE) 0-based index of this chunk
 * 109..112      | 4 B        | totalChunks    | uint32 (BE) total chunks in this edit (1 = single-frame)
 * 113..114      | 2 B        | contentLen     | uint16 (BE) byte length of edited payload slice in this frame
 * 115..115+N    | contentLen | contentBytes   | New UTF-8 / binary payload slice (max 16,269 bytes per frame)
 * end..16383    | remaining  | padding        | Cryptographically random padding to fill exact 16,384 B
 */

import { randomBytes } from "@noble/ciphers/utils.js";
import { sizes } from "../util/sizes";
import { DEFAULT_CHAIN_STEPS, hashChainStep, Opcodes, padFrame } from "./framing";
import { blake3 } from "@noble/hashes/blake3.js";


const EDIT_HEADER_LEN = 115;
const MAX_EDIT_CONTENT_LEN = sizes.MessagePlaintext - EDIT_HEADER_LEN; // 16,269 bytes

export interface EditMessageParameters {
    convoId: Uint8Array;         // must be 32 B
    messageId: Uint8Array;       // must be 32 B (original H_16)
    secretH_0: Uint8Array;       // must be 32 B (root secret kept by sender)
    editNumber: number;          // 1..15 (1 = first edit, 2 = second edit, etc.)
    content: Uint8Array;         // new edited payload
    totalSteps?: number;         // defaults to DEFAULT_CHAIN_STEPS (16)
}

export interface CraftedEditMsg {
    frames: Uint8Array[];        // 1 or more 16,384-byte frames ready for createOutgoingPacket
    editSecret: Uint8Array;      // 32-byte H_{N - editNumber} revealed in this edit
    streamId: Uint8Array;        // 8-byte ID linking the chunks together
}

export function craftEditMsg(p: EditMessageParameters): CraftedEditMsg {
    const totalSteps = p.totalSteps ?? DEFAULT_CHAIN_STEPS;

    // 1. Validate inputs
    if (p.convoId.byteLength !== 32) {
        throw new Error(`Invalid convoId length: expected 32, got ${p.convoId.byteLength}`);
    }
    if (p.messageId.byteLength !== 32) {
        throw new Error(`Invalid messageId length: expected 32, got ${p.messageId.byteLength}`);
    }
    if (p.secretH_0.byteLength !== 32) {
        throw new Error(`Invalid secretH_0 length: expected 32, got ${p.secretH_0.byteLength}`);
    }
    // Reserve step 0 (secretH_0) strictly for DeleteMsg so an edit never exposes the delete root
    if (!Number.isInteger(p.editNumber) || p.editNumber < 1 || p.editNumber >= totalSteps) {
        throw new Error(`Invalid editNumber: must be an integer between 1 and ${totalSteps - 1}`);
    }

    // 2. Derive the hash-chain preimage for this edit (e.g., edit #1 -> H_15, edit #2 -> H_14)
    const editSecret = hashChainStep(p.secretH_0, totalSteps - p.editNumber);
    const streamId = randomBytes(8);

    // Always produce at least 1 frame (even for an empty 0-byte payload)
    const totalChunks = Math.max(1, Math.ceil(p.content.byteLength / MAX_EDIT_CONTENT_LEN));
    const frames: Uint8Array[] = [];

    // 3. Slice content and build each 16,384-byte frame
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
        const start = chunkIndex * MAX_EDIT_CONTENT_LEN;
        const chunk = p.content.subarray(start, start + MAX_EDIT_CONTENT_LEN);

        const frame = new Uint8Array(sizes.MessagePlaintext);
        const view = new DataView(frame.buffer);

        frame[0] = Opcodes.EditMsg;
        frame.set(p.convoId, 1);
        frame.set(p.messageId, 33);
        frame.set(editSecret, 65);
        frame.set(streamId, 97);

        view.setUint32(105, chunkIndex, false);
        view.setUint32(109, totalChunks, false);
        view.setUint16(113, chunk.byteLength, false);

        frame.set(chunk, EDIT_HEADER_LEN);
        padFrame(frame, EDIT_HEADER_LEN + chunk.byteLength);

        frames.push(frame);
    }

    return { frames, editSecret, streamId };
}

export interface DecodedEditMsgFrame {
    convoId: Uint8Array;
    messageId: Uint8Array;
    editSecret: Uint8Array;
    streamId: Uint8Array;
    chunkIndex: number;
    totalChunks: number;
    content: Uint8Array;
}

export interface AssembledEditMsg {
    convoId: Uint8Array;
    messageId: Uint8Array;
    editSecret: Uint8Array;
    streamId: Uint8Array;
    content: Uint8Array;
    isVerified: boolean;         // true if editSecret hashes forward to currentChainTip
}

/**
 * Decodes a single 16,384-byte EditMsg frame into its fields.
 */
export function decodeEditMsgFrame(frame: Uint8Array): DecodedEditMsgFrame {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    if (frame[0] !== Opcodes.EditMsg) {
        throw new Error(`Invalid opcode: expected ${Opcodes.EditMsg}, got ${frame[0]}`);
    }

    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);

    const chunkIndex = view.getUint32(105, false);
    const totalChunks = view.getUint32(109, false);
    const contentLen = view.getUint16(113, false);

    if (totalChunks === 0 || chunkIndex >= totalChunks) {
        throw new Error(`Invalid chunk bounds: ${chunkIndex} of ${totalChunks}`);
    }
    if (contentLen > MAX_EDIT_CONTENT_LEN) {
        throw new Error(`Invalid contentLen: ${contentLen}`);
    }

    return {
        convoId: frame.slice(1, 33),
        messageId: frame.slice(33, 65),
        editSecret: frame.slice(65, 97),
        streamId: frame.slice(97, 105),
        chunkIndex,
        totalChunks,
        content: frame.slice(EDIT_HEADER_LEN, EDIT_HEADER_LEN + contentLen),
    };
}

export function verifyEditStep(
    editSecret: Uint8Array,
    currentChainTip: Uint8Array,
    maxSteps = DEFAULT_CHAIN_STEPS
): boolean {
    if (editSecret.byteLength !== 32 || currentChainTip.byteLength !== 32) {
        return false;
    }

    let current = editSecret;
    for (let step = 1; step <= maxSteps; step++) {
        current = blake3(current);
        if (bytesEqual(current, currentChainTip)) {
            return true;
        }
    }
    return false;
}

/**
 * Sorts a complete set of decoded EditMsg frames by chunkIndex, stitches their content together,
 * and verifies `editSecret` against `currentChainTip` (defaults to `first.messageId` for first edit).
 */
export function assembleEditMsg(
    frames: DecodedEditMsgFrame[],
    currentChainTip?: Uint8Array,
    maxSteps = DEFAULT_CHAIN_STEPS
): AssembledEditMsg {
    if (frames.length === 0) {
        throw new Error("Cannot assemble empty frame list");
    }

    const first = frames[0]!;
    if (frames.length !== first.totalChunks) {
        throw new Error(`Missing chunks: expected ${first.totalChunks}, got ${frames.length}`);
    }

    const sorted = [...frames].sort((a, b) => a.chunkIndex - b.chunkIndex);

    let totalBytes = 0;
    for (let i = 0; i < sorted.length; i++) {
        const chunk = sorted[i]!;
        if (chunk.chunkIndex !== i) {
            throw new Error(`Missing or duplicate chunk at index ${i}`);
        }
        if (
            !bytesEqual(chunk.messageId, first.messageId) ||
            !bytesEqual(chunk.editSecret, first.editSecret) ||
            !bytesEqual(chunk.streamId, first.streamId)
        ) {
            throw new Error(`Mismatched messageId, editSecret, or streamId at chunk index ${i}`);
        }
        totalBytes += chunk.content.byteLength;
    }

    const content = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of sorted) {
        content.set(chunk.content, offset);
        offset += chunk.content.byteLength;
    }

    const tipToCheck = currentChainTip ?? first.messageId;
    const isVerified = verifyEditStep(first.editSecret, tipToCheck, maxSteps);

    return {
        convoId: first.convoId,
        messageId: first.messageId,
        editSecret: first.editSecret,
        streamId: first.streamId,
        content,
        isVerified,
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
