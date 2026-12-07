export declare const GroupInviteFlags: {
    readonly IsRotation: 1;
};
export declare function deriveGroupConvoId(groupKey: Uint8Array): Uint8Array;
export interface GroupInviteParameters {
    groupKey?: Uint8Array;
    title?: string;
    previousConvoId?: Uint8Array;
}
export interface CraftedGroupInvite {
    frame: Uint8Array;
    groupKey: Uint8Array;
    convoId: Uint8Array;
}
export interface DecodedGroupInvite {
    isRotation: boolean;
    groupKey: Uint8Array;
    convoId: Uint8Array;
    previousConvoId: Uint8Array;
    title: string;
    isVerified: boolean;
}
export declare function craftGroupInvite(p?: GroupInviteParameters): CraftedGroupInvite;
export declare function decodeGroupInviteFrame(frame: Uint8Array): DecodedGroupInvite;
//# sourceMappingURL=craftGroupInvite.d.ts.map