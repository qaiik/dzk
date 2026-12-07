export declare const Opcodes: {
    readonly CoverPkt: 0;
    readonly PushMsg: 1;
    readonly EditMsg: 2;
    readonly DeleteMsg: 3;
    readonly DmInvite: 4;
    readonly GroupInvite: 5;
};
export declare function padFrame(frame: Uint8Array, offset: number): Uint8Array;
export declare function createCoverFrame(): Uint8Array;
export declare function isCoverFrame(frame: Uint8Array): boolean;
/**
 * Deterministically derives a 32-byte conversation/group ID from all participants'
 * ephemeral public keys (sorted smallest-to-largest bytewise).
 */
export declare function deriveConvoId(publicKeys: Uint8Array[]): Uint8Array;
export declare const DEFAULT_CHAIN_STEPS = 16;
export declare function hashChainStep(input: Uint8Array, steps: number): Uint8Array;
export declare function deriveMessageId(messageSecret: Uint8Array, totalSteps?: number): Uint8Array;
export declare function bytesEqual(a: Uint8Array, b: Uint8Array): boolean;
//# sourceMappingURL=framing.d.ts.map