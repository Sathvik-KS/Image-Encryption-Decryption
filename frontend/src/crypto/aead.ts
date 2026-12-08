/**
 * AES-256-GCM AEAD wrapper around Web Crypto (globalThis.crypto.subtle).
 *
 * Web Crypto is the browser's standard crypto implementation — no third-party
 * library, no custom cryptography. GCM provides confidentiality AND integrity:
 * decrypt() throws if the ciphertext, tag, or associated data has changed.
 *
 * IMPORTANT: Web Crypto's AES-GCM `encrypt` returns ciphertext || tag
 * concatenated. This module SPLITS them so the container can store them
 * separately (tag is the last 16 bytes of the container).
 */

export const AES_KEY_BYTES = 32; // AES-256
export const GCM_NONCE_BYTES = 12;
export const GCM_TAG_BYTES = 16;

export class AeadError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "AeadError";
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause;
  }
}

export interface AeadResult {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

async function importKey(key: Uint8Array): Promise<CryptoKey> {
  if (key.length !== AES_KEY_BYTES) {
    throw new AeadError(`AES-256 key must be ${AES_KEY_BYTES} bytes, got ${key.length}`);
  }
  return crypto.subtle.importKey("raw", key as unknown as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function checkNonce(nonce: Uint8Array): void {
  if (nonce.length !== GCM_NONCE_BYTES) {
    throw new AeadError(`GCM nonce must be ${GCM_NONCE_BYTES} bytes, got ${nonce.length}`);
  }
}

/**
 * Encrypt with AES-256-GCM. `aad` is authenticated but not encrypted — we use
 * the raw container header bytes so any header tampering is detected.
 */
export async function aesGcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<AeadResult> {
  checkNonce(nonce);
  const cryptoKey = await importKey(key);
  const params: AesGcmParams = {
    name: "AES-GCM",
    iv: nonce as unknown as BufferSource,
    tagLength: GCM_TAG_BYTES * 8,
    additionalData: aad as unknown as BufferSource,
  };
  const combined = new Uint8Array(
    await crypto.subtle.encrypt(params, cryptoKey, plaintext as unknown as BufferSource),
  );
  if (combined.length < GCM_TAG_BYTES) {
    throw new AeadError("encrypt produced output shorter than the tag");
  }
  const splitAt = combined.length - GCM_TAG_BYTES;
  return {
    ciphertext: combined.slice(0, splitAt),
    tag: combined.slice(splitAt),
  };
}

/**
 * Decrypt with AES-256-GCM. Throws AeadError if authentication fails.
 * The tag must be exactly 16 bytes and is re-appended before calling Web Crypto.
 */
export async function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  checkNonce(nonce);
  if (tag.length !== GCM_TAG_BYTES) {
    throw new AeadError(`GCM tag must be ${GCM_TAG_BYTES} bytes, got ${tag.length}`);
  }
  const cryptoKey = await importKey(key);
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.length);
  const params: AesGcmParams = {
    name: "AES-GCM",
    iv: nonce as unknown as BufferSource,
    tagLength: GCM_TAG_BYTES * 8,
    additionalData: aad as unknown as BufferSource,
  };
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(params, cryptoKey, combined as unknown as BufferSource),
    );
  } catch (err) {
    throw new AeadError("AES-GCM authentication failed (tampered or wrong key)", err);
  }
}
