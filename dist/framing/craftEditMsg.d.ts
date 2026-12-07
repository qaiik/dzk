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
export interface EditMessageParameters {
    convoId: Uint8Array;
    messageId: Uint8Array;
    secretH_0: Uint8Array;
    editNumber: number;
    content: Uint8Array;
    totalSteps?: number;
}
export interface CraftedEditMsg {
    frames: Uint8Array[];
    editSecret: Uint8Array;
    streamId: Uint8Array;
}
export declare function craftEditMsg(p: EditMessageParameters): CraftedEditMsg;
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
    isVerified: boolean;
}
/**
 * Decodes a single 16,384-byte EditMsg frame into its fields.
 */
export declare function decodeEditMsgFrame(frame: Uint8Array): DecodedEditMsgFrame;
export declare function verifyEditStep(editSecret: Uint8Array, currentChainTip: Uint8Array, maxSteps?: number): boolean;
/**
 * Sorts a complete set of decoded EditMsg frames by chunkIndex, stitches their content together,
 * and verifies `editSecret` against `currentChainTip` (defaults to `first.messageId` for first edit).
 */
export declare function assembleEditMsg(frames: DecodedEditMsgFrame[], currentChainTip?: Uint8Array, maxSteps?: number): AssembledEditMsg;
//# sourceMappingURL=craftEditMsg.d.ts.map