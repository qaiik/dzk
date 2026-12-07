/**
 * PushMsg Frame Layout (16,384 bytes / 16 KiB total)
 *
 * Byte Offset   | Size       | Field          | Description
 * --------------|------------|----------------|------------------------------------------------------------
 * 0             | 1 B        | opCode         | Opcodes.PushMsg (0x01)
 * 1             | 1 B        | flags          | Bitmask: bit 0 (0b01) = group (0 = dm), bit 1 (0b10) = replying
 * 2..33         | 32 B       | convoId        | 32B BLAKE3(sorted ephemeral publicKeys) for O(1) routing
 * 34..65        | 32 B       | messageId      | Random 32B hash key used with BLAKE3 to sign future edits/deletes/replies
 * 66..97        | 32 B       | replyingTo     | 32B BLAKE3(messageSecret, messageContent)
 * 98..105       | 8 B        | streamId       | Random 8B ID grouping chunks of the same message/transfer
 * 106..109      | 4 B        | chunkIndex     | uint32 (BE) 0-based index of this chunk
 * 110..113      | 4 B        | totalChunks    | uint32 (BE) total chunks in this message (1 = single-frame)
 * 114..115      | 2 B        | contentLen     | uint16 (BE) byte length of payload slice in this frame
 * 116..116+N    | contentLen | contentBytes   | UTF-8 / binary payload slice (max 16,268 bytes per frame)
 * end..16383    | remaining  | padding        | Cryptographically random padding to fill exact 16,384 B
 */

import { randomBytes } from "@noble/ciphers/utils.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { hasFlag, packFlags } from "../kx/_exports";
import { sizes } from "../util/sizes";
import { deriveMessageId, Opcodes, padFrame } from "./framing";

export const PushMsgFlags = {
    IsGroup: 0b01,
    IsReply: 0b10,
} as const;

export function readPushMsgFlags(mask: number) {
    const isGroup = hasFlag(mask, PushMsgFlags.IsGroup);
    const isReply = hasFlag(mask, PushMsgFlags.IsReply);

    return {
        isGroup,
        isDm: !isGroup,
        isReply,
        isNotReply: !isReply,
    };
}

export interface PushMessageParameters {
    isGroup: boolean;
    isReply: boolean;
    convoId: Uint8Array;         // must be 32 B
    content: Uint8Array;
    replyingTo?: Uint8Array;     // required when isReply is true (32 B)
}

const PUSH_HEADER_LEN = 116;
const MAX_PUSH_CONTENT_LEN = sizes.MessagePlaintext - PUSH_HEADER_LEN; // 16,268 bytes

export interface CraftedPushMsg {
    frames: Uint8Array[];        // 1 or more 16,384-byte frames ready for createOutgoingPacket
    messageId: Uint8Array;       // 32-byte BLAKE3(messageSecret) commitment sent in frame
    messageSecret: Uint8Array;   // 32-byte private secret kept by sender to authorize delete/edit
    streamId: Uint8Array;        // 8-byte ID linking the chunks together
}

export function craftPushMsg(p: PushMessageParameters): CraftedPushMsg {
    // 1. Validate inputs
    if (p.convoId.byteLength !== 32) {
        throw new Error(`Invalid convoId length: expected 32, got ${p.convoId.byteLength}`);
    }
    if (p.isReply && (!p.replyingTo || p.replyingTo.byteLength !== 32)) {
        throw new Error("replyingTo must be 32 bytes when isReply is true");
    }

    // 2. Generate private secret, derive BLAKE3 commitment ID, and generate stream metadata
    const messageSecret = randomBytes(32);
    const messageId = deriveMessageId(messageSecret);
    const streamId = randomBytes(8);
    const flagsByte = packFlags({
        [PushMsgFlags.IsGroup]: p.isGroup,
        [PushMsgFlags.IsReply]: p.isReply,
    });

    // Always produce at least 1 frame (even for an empty 0-byte payload)
    const totalChunks = Math.max(1, Math.ceil(p.content.byteLength / MAX_PUSH_CONTENT_LEN));
    const frames: Uint8Array[] = [];

    // 3. Slice content and build each 16,384-byte frame
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
        const start = chunkIndex * MAX_PUSH_CONTENT_LEN;
        const chunk = p.content.subarray(start, start + MAX_PUSH_CONTENT_LEN);

        const frame = new Uint8Array(sizes.MessagePlaintext);
        const view = new DataView(frame.buffer);

        frame[0] = Opcodes.PushMsg;
        frame[1] = flagsByte;
        frame.set(p.convoId, 2);
        frame.set(messageId, 34);

        if (p.isReply && p.replyingTo) {
            frame.set(p.replyingTo, 66);
        }

        frame.set(streamId, 98);
        view.setUint32(106, chunkIndex, false);
        view.setUint32(110, totalChunks, false);
        view.setUint16(114, chunk.byteLength, false);

        frame.set(chunk, PUSH_HEADER_LEN);
        padFrame(frame, PUSH_HEADER_LEN + chunk.byteLength);

        frames.push(frame);
    }

    return { frames, messageId, messageSecret, streamId };
}

export interface DecodedPushMsgFrame {
    isGroup: boolean;
    isReply: boolean;
    convoId: Uint8Array;
    messageId: Uint8Array;
    replyingTo?: Uint8Array;
    streamId: Uint8Array;
    chunkIndex: number;
    totalChunks: number;
    content: Uint8Array;
}

export interface AssembledPushMsg {
    isGroup: boolean;
    isReply: boolean;
    convoId: Uint8Array;
    messageId: Uint8Array;
    replyingTo?: Uint8Array;
    streamId: Uint8Array;
    content: Uint8Array;
}

/**
 * Decodes a single 16,384-byte PushMsg frame into its fields.
 */
export function decodePushMsgFrame(frame: Uint8Array): DecodedPushMsgFrame {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    if (frame[0] !== Opcodes.PushMsg) {
        throw new Error(`Invalid opcode: expected ${Opcodes.PushMsg}, got ${frame[0]}`);
    }

    const flags = readPushMsgFlags(frame[1]!);
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);

    const chunkIndex = view.getUint32(106, false);
    const totalChunks = view.getUint32(110, false);
    const contentLen = view.getUint16(114, false);

    if (totalChunks === 0 || chunkIndex >= totalChunks) {
        throw new Error(`Invalid chunk bounds: ${chunkIndex} of ${totalChunks}`);
    }
    if (contentLen > MAX_PUSH_CONTENT_LEN) {
        throw new Error(`Invalid contentLen: ${contentLen}`);
    }

    return {
        isGroup: flags.isGroup,
        isReply: flags.isReply,
        convoId: frame.slice(2, 34),
        messageId: frame.slice(34, 66),
        replyingTo: flags.isReply ? frame.slice(66, 98) : undefined,
        streamId: frame.slice(98, 106),
        chunkIndex,
        totalChunks,
        content: frame.slice(PUSH_HEADER_LEN, PUSH_HEADER_LEN + contentLen),
    };
}

/**
 * Sorts a complete set of decoded frames by chunkIndex and stitches their content together.
 */
export function assemblePushMsg(frames: DecodedPushMsgFrame[]): AssembledPushMsg {
    if (frames.length === 0) {
        throw new Error("Cannot assemble empty frame list");
    }

    const first = frames[0]!;
    if (frames.length !== first.totalChunks) {
        throw new Error(`Missing chunks: expected ${first.totalChunks}, got ${frames.length}`);
    }

    // Sort in order (0 -> totalChunks - 1) in case they arrived out of order
    const sorted = [...frames].sort((a, b) => a.chunkIndex - b.chunkIndex);

    // Calculate total byte size and verify every index 0..N-1 is present
    let totalBytes = 0;
    for (let i = 0; i < sorted.length; i++) {
        if (sorted[i]!.chunkIndex !== i) {
            throw new Error(`Missing or duplicate chunk at index ${i}`);
        }
        totalBytes += sorted[i]!.content.byteLength;
    }

    // Copy all content slices into one contiguous Uint8Array
    const content = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of sorted) {
        content.set(chunk.content, offset);
        offset += chunk.content.byteLength;
    }

    return {
        isGroup: first.isGroup,
        isReply: first.isReply,
        convoId: first.convoId,
        messageId: first.messageId,
        replyingTo: first.replyingTo,
        streamId: first.streamId,
        content,
    };
}
