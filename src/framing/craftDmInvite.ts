import { randomBytes } from "@noble/ciphers/utils.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { hasFlag, packFlags } from "../kx/_exports";
import { sizes } from "../util/sizes";
import { Opcodes, padFrame } from "./framing";






/**
 * DmInvite Frame Layout (16,384 bytes / 16 KiB total)
 *
 * Byte Offset   | Size       | Field          | Description
 * --------------|------------|----------------|------------------------------------------------------------
 * 0             | 1 B        | opCode         | Opcodes.DmInvite (0x04)
 * 1             | 1 B        | stage          | 0x00 = Offer (initiator -> recipient), 0x01 = Accept (reply)
 * 2..33         | 32 B       | inviteId       | Random 32B ID linking an Offer to its matching Accept
 * 34..1217      | 1,184 B    | ephemeralPk    | Sender's ephemeral ML-KEM-768 public key for this DM
 * 1218..16383   | 15,166 B   | padding        | Cryptographically random padding to fill exact 16,384 B
 */


export const DmInviteStage = {
    Offer: 0,
    Accept: 1,
} as const;

export type DmInviteStageType = (typeof DmInviteStage)[keyof typeof DmInviteStage];

const DM_INVITE_HEADER_LEN = 1218; // 1 + 1 + 32 + 1184

export interface DmInviteParameters {
    stage: DmInviteStageType;
    ephemeralPk: Uint8Array;     // must be 1,184 B (ML-KEM-768 public key)
    inviteId?: Uint8Array;       // optional on Offer (auto-generated 32 B), required on Accept (32 B)
}

export interface CraftedDmInvite {
    frame: Uint8Array;           // 16,384-byte frame ready for createOutgoingPacket
    inviteId: Uint8Array;        // 32-byte ID linking Offer and Accept
}

export interface DecodedDmInvite {
    stage: DmInviteStageType;
    inviteId: Uint8Array;
    ephemeralPk: Uint8Array;
}

export function craftDmInvite(p: DmInviteParameters): CraftedDmInvite {
    if (p.ephemeralPk.byteLength !== 1184) {
        throw new Error(`Invalid ephemeralPk length: expected 1184, got ${p.ephemeralPk.byteLength}`);
    }
    if (p.stage === DmInviteStage.Accept && (!p.inviteId || p.inviteId.byteLength !== 32)) {
        throw new Error("inviteId must be 32 bytes when stage is Accept");
    }
    if (p.inviteId && p.inviteId.byteLength !== 32) {
        throw new Error(`Invalid inviteId length: expected 32, got ${p.inviteId.byteLength}`);
    }

    const inviteId = p.inviteId ?? randomBytes(32);

    const frame = new Uint8Array(sizes.MessagePlaintext);
    frame[0] = Opcodes.DmInvite;
    frame[1] = p.stage;
    frame.set(inviteId, 2);
    frame.set(p.ephemeralPk, 34);

    padFrame(frame, DM_INVITE_HEADER_LEN);
    return { frame, inviteId };
}

export function decodeDmInviteFrame(frame: Uint8Array): DecodedDmInvite {
    if (frame.byteLength !== sizes.MessagePlaintext) {
        throw new Error(`Invalid frame length: expected ${sizes.MessagePlaintext}, got ${frame.byteLength}`);
    }
    if (frame[0] !== Opcodes.DmInvite) {
        throw new Error(`Invalid opcode: expected ${Opcodes.DmInvite}, got ${frame[0]}`);
    }

    const stage = frame[1];
    if (stage !== DmInviteStage.Offer && stage !== DmInviteStage.Accept) {
        throw new Error(`Invalid DmInvite stage: ${stage}`);
    }

    return {
        stage,
        inviteId: frame.slice(2, 34),
        ephemeralPk: frame.slice(34, 1218),
    };
}
