import { randomBytes } from "@noble/ciphers/utils.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { hasFlag, packFlags } from "../kx/_exports";
import { sizes } from "../util/sizes";
import { bytesEqual, Opcodes, padFrame } from "./framing";

/**
 * GroupInvite Frame Layout (16,384 bytes / 16 KiB total)
 *
 * Byte Offset       | Size       | Field            | Description
 * ------------------|------------|------------------|------------------------------------------------------------
 * 0                 | 1 B        | opCode           | Opcodes.GroupInvite (0x05)
 * 1                 | 1 B        | flags            | Bit 0 (0b01) = isRotation (1 if rotating key after kick/leave)
 * 2..33             | 32 B       | groupKey         | 32B shared symmetric key for XChaCha20-Poly1305 group frames
 * 34..65            | 32 B       | convoId          | 32B BLAKE3(groupKey || "dzk-group-v1")
 * 66..97            | 32 B       | previousConvoId  | Previous convoId if isRotation === true (zeroed otherwise)
 * 98..99            | 2 B        | titleLen         | uint16 (BE) byte length of UTF-8 group title
 * 100..100+titleLen | titleLen   | titleBytes       | Optional UTF-8 group title
 * end..16383        | remaining  | padding          | Cryptographically random padding to fill exact 16,384 B
 */

const GROUP_INVITE_HEADER_LEN = 100;
const GROUP_CONVO_DOMAIN = new TextEncoder().encode("dzk-group-v1");

export const GroupInviteFlags = {
    IsRotation: 0b0000_0001,
} as const;

export function deriveGroupConvoId(groupKey: Uint8Array): Uint8Array {
    if (groupKey.byteLength !== 32) {
        throw new Error(`Invalid groupKey length: expected 32, got ${groupKey.byteLength}`);
    }
    const hasher = blake3.create();
    hasher.update(groupKey);
    hasher.update(GROUP_CONVO_DOMAIN);
    return hasher.digest();
}

export interface GroupInviteParameters {
    groupKey?: Uint8Array;          // optional 32 B (auto-generated if omitted)
    title?: string;                 // optional UTF-8 group title
    previousConvoId?: Uint8Array;   // 32 B if rotating/kicking an existing group
}

export interface CraftedGroupInvite {
    frame: Uint8Array;              // 16,384-byte frame ready for createOutgoingPacket
    groupKey: Uint8Array;           // 32-byte symmetric group key
    convoId: Uint8Array;            // derived 32-byte group convoId
}

export interface DecodedGroupInvite {
    isRotation: boolean;
    groupKey: Uint8Array;
    convoId: Uint8Array;
    previousConvoId: Uint8Array;
    title: string;
    isVerified: boolean;            // true if deriveGroupConvoId(groupKey) === convoId
}

export function craftGroupInvite(p: GroupInviteParameters = {}): CraftedGroupInvite {
    const groupKey = p.groupKey ?? randomBytes(32);
    if (groupKey.byteLength !== 32) {
        throw new Error(`Invalid groupKey length: expected 32, got ${groupKey.byteLength}`);
    }

    const isRotation = Boolean(p.previousConvoId);
    if (p.previousConvoId && p.previousConvoId.byteLength !== 32) {
        throw new Error(`Invalid previousConvoId length: expected 32, got ${p.previousConvoId.byteLength}`);
    }

    const titleBytes = p.title ? new TextEncoder().encode(p.title) : new Uint8Array(0);
    if (GROUP_INVITE_HEADER_LEN + titleBytes.byteLength > sizes.MessagePlaintext) {
        throw new Error(`Group title too long: max ${sizes.MessagePlaintext - GROUP_INVITE_HEADER_LEN} bytes`);
    }

    const convoId = deriveGroupConvoId(groupKey);
    const flagsByte = packFlags({
        [GroupInviteFlags.IsRotation]: isRotation,
    });

    const frame = new Uint8Array(sizes.MessagePlaintext);
    const view = new DataView(frame.buffer);

    frame[0] = Opcodes.GroupInvite;
    frame[1] = flagsByte;
    frame.set(groupKey, 2);
    frame.set(convoId, 34);

    if (p.previousConvoId) {
        frame.set(p.previousConvoId, 66);
    }

    view.setUint16(98, titleBytes.byteLength, false);
    if (titleBytes.byteLength > 0) {
        frame.set(titleBytes, GROUP_INVITE_HEADER_LEN);
    }

    padFrame(frame, GROUP_INVITE_HEADER_LEN + titleBytes.byteLength);
    return { frame, groupKey, convoId };
}

export function decodeGroupInviteFrame(frame: Uint8Array): DecodedGroupInvite {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    if (frame[0] !== Opcodes.GroupInvite) {
        throw new Error(`Invalid opcode: expected ${Opcodes.GroupInvite}, got ${frame[0]}`);
    }

    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const isRotation = hasFlag(frame[1]!, GroupInviteFlags.IsRotation);

    const groupKey = frame.slice(2, 34);
    const convoId = frame.slice(34, 66);
    const previousConvoId = frame.slice(66, 98);
    const titleLen = view.getUint16(98, false);

    const titleEnd = GROUP_INVITE_HEADER_LEN + titleLen;
    if (titleEnd > sizes.MessagePlaintext) {
        throw new Error(`Invalid titleLen: exceeds frame size`);
    }

    const title = titleLen > 0 ? new TextDecoder().decode(frame.slice(GROUP_INVITE_HEADER_LEN, titleEnd)) : "";
    const isVerified = bytesEqual(deriveGroupConvoId(groupKey), convoId);

    return {
        isRotation,
        groupKey,
        convoId,
        previousConvoId,
        title,
        isVerified,
    };
}
