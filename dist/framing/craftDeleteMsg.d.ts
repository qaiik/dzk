export interface DeleteMessageParameters {
    convoId: Uint8Array;
    messageId: Uint8Array;
    secretH_0: Uint8Array;
}
export interface DecodedDeleteMessage {
    convoId: Uint8Array;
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
export declare function craftDeleteMessage(p: DeleteMessageParameters): Uint8Array;
export interface DecodedDeleteMessage {
    convoId: Uint8Array;
    messageId: Uint8Array;
    secretH_0: Uint8Array;
    isVerified: boolean;
}
export declare function verifyDeleteMessage(secretH_0: Uint8Array, messageId: Uint8Array, maxSteps?: number): boolean;
export declare function decodeDeleteMessage(frame: Uint8Array, maxSteps?: number): DecodedDeleteMessage;
//# sourceMappingURL=craftDeleteMsg.d.ts.map