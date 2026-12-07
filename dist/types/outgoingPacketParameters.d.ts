export declare const OGPA_PACKET_LEN: number;
export interface OutgoingPacketParameters {
    nonceBuf: Uint8Array;
    messagePlaintext: Uint8Array;
    messageKey: Uint8Array;
    pqKemCiphertext: Uint8Array;
}
export declare function createOutgoingPacket(p: OutgoingPacketParameters): Uint8Array;
//# sourceMappingURL=outgoingPacketParameters.d.ts.map