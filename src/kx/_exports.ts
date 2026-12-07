export * from "./genKeyPair";

export function packFlags(flags: Record<number, boolean | undefined>): number {
    let mask = 0;
    for (const [bit, enabled] of Object.entries(flags)) {
        if (enabled) mask |= Number(bit);
    }
    return mask;
}

export function hasFlag(mask: number, bit: number): boolean {
    return (mask & bit) !== 0;
}

export function setFlag(mask: number, bit: number): number {
    return mask | bit;
}

export function clearFlag(mask: number, bit: number): number {
    return mask & ~bit;
}
