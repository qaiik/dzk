export const utf8 = (m: string) => new TextEncoder().encode(m);
export const dutf8 = (m: Uint8Array) => new TextDecoder().decode(m);