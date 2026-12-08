/**
 * End-to-end encrypt/decrypt for the prototype.
 *
 * Flow (encrypt):
 *   1. generate random salt (16 bytes) and nonce (12 bytes)
 *   2. deriveKey(passphrase, salt)
 *   3. packPayload(filename, mime, imageBytes)  -> plaintext with embedded SHA-256
 *   4. build + serialize header; use THOSE EXACT BYTES as the AEAD associated data
 *   5. AES-256-GCM encrypt plaintext -> ciphertext + tag
 *   6. write container = header || ciphertext || tag
 *
 * Flow (decrypt) reverses it, with strict validation at every step.
 *
 * The server never sees the passphrase, the key, or any plaintext. Only the
 * opaque container bytes leave the browser.
 */

import {
  AEAD_ID_AES_256_GCM,
  ContainerFormatError,
  FORMAT_VERSION,
  KDF_ID_ARGON2ID,
  KDF_OUT_LEN,
  KDF_PROFILE_V1,
  NONCE_LEN,
  TAG_LEN,
  type ContainerHeader,
  parseContainer,
  serializeContainer,
  serializeHeader,
} from "./container.ts";
import { aesGcmDecrypt, aesGcmEncrypt } from "./aead.ts";
import { KDF_PROFILE_V1_PARAMS, deriveKey, type KdfParams } from "./kdf.ts";
import { packPayload, unpackPayload } from "./payload.ts";

export const SALT_BYTES = 16;

export interface EncryptInput {
  image: Uint8Array;
  filename: string;
  mime: string;
  passphrase: string;
  kdfParams?: KdfParams;
}

export interface DecryptOutput {
  image: Uint8Array;
  filename: string;
  mime: string;
}

export class CryptoError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "CryptoError";
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause;
  }
}

/** Cryptographically secure random bytes. */
function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export async function encrypt(input: EncryptInput): Promise<Uint8Array> {
  const params = input.kdfParams ?? KDF_PROFILE_V1_PARAMS;
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_LEN);

  const key = await deriveKey(input.passphrase, salt, params);
  const plaintext = await packPayload({
    filename: input.filename,
    mime: input.mime,
    image: input.image,
  });

  const header: ContainerHeader = {
    formatVersion: FORMAT_VERSION,
    kdfId: KDF_ID_ARGON2ID,
    kdfProfile: KDF_PROFILE_V1,
    kdfMemKib: params.memoryKib,
    kdfIters: params.iterations,
    kdfParallelism: params.parallelism,
    kdfOutLen: KDF_OUT_LEN,
    saltLen: salt.length,
    salt,
    aeadId: AEAD_ID_AES_256_GCM,
    nonceLen: nonce.length,
    nonce,
    tagLen: TAG_LEN,
    ciphertextLen: plaintext.length,
  };

  // The header commits to ciphertext_len. GCM ciphertext length == plaintext
  // length, so the declared value is already correct; assert it so the AAD
  // bytes are provably the same bytes written into the container.
  header.ciphertextLen = plaintext.length;
  const headerBytes = serializeHeader(header);
  const { ciphertext, tag } = await aesGcmEncrypt(key, nonce, plaintext, headerBytes);
  if (ciphertext.length !== header.ciphertextLen) {
    throw new CryptoError("internal error: ciphertext length does not match declared length");
  }

  return serializeContainer({ header, ciphertext, tag });
}

export async function decrypt(containerBytes: Uint8Array, passphrase: string): Promise<DecryptOutput> {
  let parsed;
  try {
    parsed = parseContainer(containerBytes);
  } catch (err) {
    if (err instanceof ContainerFormatError) throw new CryptoError(`invalid container: ${err.message}`, err);
    throw err;
  }

  const { header, ciphertext, tag } = parsed;

  // Re-serialize the header from parsed fields; for a byte-exact container this
  // equals the original header (which is what was used as AAD at encrypt time).
  const headerBytes = serializeHeader(header);

  const key = await deriveKey(
    passphrase,
    header.salt,
    {
      memoryKib: header.kdfMemKib,
      iterations: header.kdfIters,
      parallelism: header.kdfParallelism,
      outLen: header.kdfOutLen,
    },
  );

  let plaintext: Uint8Array;
  try {
    plaintext = await aesGcmDecrypt(key, header.nonce, ciphertext, tag, headerBytes);
  } catch (err) {
    throw new CryptoError("decryption failed: wrong passphrase or tampered container", err);
  }

  const { filename, mime, image } = await unpackPayload(plaintext);
  return { image, filename, mime };
}
