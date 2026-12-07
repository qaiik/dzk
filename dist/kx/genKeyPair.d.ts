export interface Mk768KeyPair {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
}
export interface Mk768EncapsulationResult {
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
}
export declare function assertValidMk768KeyPair(kp: Mk768KeyPair): void;
export declare function generatePair(seed?: Uint8Array): Mk768KeyPair;
/**
 * Encapsulates a 32-byte shared secret with a recipient's ML-KEM-768 public key.
 * Returns { ciphertext (1088 B), sharedSecret (32 B) }.
 */
export declare function encapsulate(recipientPublicKey: Uint8Array): Mk768EncapsulationResult;
/**
 * Decapsulates a 1088-byte ciphertext using the recipient's ML-KEM-768 secret key
 * to recover the 32-byte shared secret.
 */
export declare function decapsulate(ciphertext: Uint8Array, recipientSecretKey: Uint8Array): Uint8Array;
export declare function wipePair(kp: Mk768KeyPair): void;
//# sourceMappingURL=genKeyPair.d.ts.map