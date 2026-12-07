import { KiB } from "./dataSize";

const NONCE_LEN = 24;
const PQ_CT_LEN = 1088;
const MSG_LEN = KiB(16); // 16,384
const TAG_LEN = 16;

export const sizes = {
    Nonce: NONCE_LEN,
    PqCiphertext: PQ_CT_LEN,
    MessagePlaintext: MSG_LEN,
    AuthTag: TAG_LEN,
    OutgoingPacket: NONCE_LEN + PQ_CT_LEN + MSG_LEN + TAG_LEN, // 17,512
    Mk768PublicKey: 1184,
    Mk768SecretKey: 2400,
    Mk768Ciphertext: PQ_CT_LEN,
    Mk768SharedSecret: 32,
    DeleteHeader: 97,
} as const satisfies Record<string, number>;
