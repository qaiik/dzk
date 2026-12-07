import { sizes } from "../util/sizes";
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export interface Mk768KeyPair {
    publicKey: Uint8Array; // must be .byteLength === sizes.Mk768PublicKey (1184)
    secretKey: Uint8Array; // must be .byteLength === sizes.Mk768SecretKey (2400)
}

export interface Mk768EncapsulationResult {
    ciphertext: Uint8Array;   // sizes.Mk768Ciphertext (1088 B)
    sharedSecret: Uint8Array; // sizes.Mk768SharedSecret (32 B)
}

export function assertValidMk768KeyPair(kp: Mk768KeyPair): void {
    if (kp.publicKey.byteLength !== sizes.Mk768PublicKey) {
        throw new Error(`Invalid MK768 publicKey length: expected ${sizes.Mk768PublicKey}, got ${kp.publicKey.byteLength}`);
    }
    if (kp.secretKey.byteLength !== sizes.Mk768SecretKey) {
        throw new Error(`Invalid MK768 secretKey length: expected ${sizes.Mk768SecretKey}, got ${kp.secretKey.byteLength}`);
    }
}

export function generatePair(seed?: Uint8Array): Mk768KeyPair {
    if (seed !== undefined && seed.byteLength !== 64) {
        throw new Error(`Invalid MK768 seed length: expected 64, got ${seed.byteLength}`);
    }
    const kp = ml_kem768.keygen(seed);
    assertValidMk768KeyPair(kp);
    return kp;
}

/**
 * Encapsulates a 32-byte shared secret with a recipient's ML-KEM-768 public key.
 * Returns { ciphertext (1088 B), sharedSecret (32 B) }.
 */
export function encapsulate(recipientPublicKey: Uint8Array): Mk768EncapsulationResult {
    if (recipientPublicKey.byteLength !== sizes.Mk768PublicKey) {
        throw new Error(`Invalid MK768 publicKey length: expected ${sizes.Mk768PublicKey}, got ${recipientPublicKey.byteLength}`);
    }
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientPublicKey);
    return {
        ciphertext: cipherText,
        sharedSecret,
    };
}

/**
 * Decapsulates a 1088-byte ciphertext using the recipient's ML-KEM-768 secret key
 * to recover the 32-byte shared secret.
 */
export function decapsulate(ciphertext: Uint8Array, recipientSecretKey: Uint8Array): Uint8Array {
    if (ciphertext.byteLength !== sizes.Mk768Ciphertext) {
        throw new Error(`Invalid MK768 ciphertext length: expected ${sizes.Mk768Ciphertext}, got ${ciphertext.byteLength}`);
    }
    if (recipientSecretKey.byteLength !== sizes.Mk768SecretKey) {
        throw new Error(`Invalid MK768 secretKey length: expected ${sizes.Mk768SecretKey}, got ${recipientSecretKey.byteLength}`);
    }
    return ml_kem768.decapsulate(ciphertext, recipientSecretKey);
}

export function wipePair(kp: Mk768KeyPair): void {
    kp.secretKey.fill(0);
}
