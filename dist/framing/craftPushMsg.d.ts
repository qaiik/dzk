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
export declare const PushMsgFlags: {
    readonly IsGroup: 1;
    readonly IsReply: 2;
};
export declare function readPushMsgFlags(mask: number): {
    isGroup: boolean;
    isDm: boolean;
    isReply: boolean;
    isNotReply: boolean;
};
export interface PushMessageParameters {
    isGroup: boolean;
    isReply: boolean;
    convoId: Uint8Array;
    content: Uint8Array;
    replyingTo?: Uint8Array;
}
export interface CraftedPushMsg {
    frames: Uint8Array[];
    messageId: Uint8Array;
    messageSecret: Uint8Array;
    streamId: Uint8Array;
}
export declare function craftPushMsg(p: PushMessageParameters): CraftedPushMsg;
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
export declare function decodePushMsgFrame(frame: Uint8Array): DecodedPushMsgFrame;
/**
 * Sorts a complete set of decoded frames by chunkIndex and stitches their content together.
 */
export declare function assemblePushMsg(frames: DecodedPushMsgFrame[]): AssembledPushMsg;
//# sourceMappingURL=craftPushMsg.d.ts.map