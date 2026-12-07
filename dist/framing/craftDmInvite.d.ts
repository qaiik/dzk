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
export declare const DmInviteStage: {
    readonly Offer: 0;
    readonly Accept: 1;
};
export type DmInviteStageType = (typeof DmInviteStage)[keyof typeof DmInviteStage];
export interface DmInviteParameters {
    stage: DmInviteStageType;
    ephemeralPk: Uint8Array;
    inviteId?: Uint8Array;
}
export interface CraftedDmInvite {
    frame: Uint8Array;
    inviteId: Uint8Array;
}
export interface DecodedDmInvite {
    stage: DmInviteStageType;
    inviteId: Uint8Array;
    ephemeralPk: Uint8Array;
}
export declare function craftDmInvite(p: DmInviteParameters): CraftedDmInvite;
export declare function decodeDmInviteFrame(frame: Uint8Array): DecodedDmInvite;
//# sourceMappingURL=craftDmInvite.d.ts.map