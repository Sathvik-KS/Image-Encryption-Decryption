/**
 * Argon2id key derivation wrapper around hash-wasm (pinned 4.12.0).
 *
 * Why hash-wasm: zero dependencies, MIT, WASM implementation of Argon2id v1.3,
 * widely used. Its last release was 2024-11 (documented, accepted risk); we
 * mitigate by cross-checking its output against the PHC reference (node-argon2)
 * and RFC 9106 vectors. See tools/crosscheck-*.mjs.
 *
 * The KDF turns the user's passphrase + random salt into a 32-byte AES key.
 * Argon2id is memory-hard, which makes offline guessing expensive.
 *
 * SAFETY: parameter bounds are enforced HERE, before any hash is computed.
 * This prevents a malicious container from forcing huge memory use on decrypt.
 */

import { argon2id } from "hash-wasm";
import { LIMITS, KDF_OUT_LEN, KDF_PROFILE_V1 } from "./container.ts";

export interface KdfParams {
  memoryKib: number;
  iterations: number;
  parallelism: number;
  outLen: number;
}

/** The canonical v1 profile: 64 MiB, 3 passes, 1 lane, 32-byte key. */
export const KDF_PROFILE_V1_PARAMS: KdfParams = {
  memoryKib: 65536,
  iterations: 3,
  parallelism: 1,
  outLen: 32,
};

export { KDF_PROFILE_V1 };

export class KdfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KdfError";
  }
}

/** Validate parameters against the absolute envelope. Throws before any work is done. */
export function assertKdfParamsInEnvelope(p: KdfParams): void {
  if (!Number.isInteger(p.memoryKib) || p.memoryKib < LIMITS.memKibMin || p.memoryKib > LIMITS.memKibMax) {
    throw new KdfError(`memoryKib out of envelope [${LIMITS.memKibMin}, ${LIMITS.memKibMax}]: ${p.memoryKib}`);
  }
  if (!Number.isInteger(p.iterations) || p.iterations < LIMITS.itersMin || p.iterations > LIMITS.itersMax) {
    throw new KdfError(`iterations out of envelope [${LIMITS.itersMin}, ${LIMITS.itersMax}]: ${p.iterations}`);
  }
  if (
    !Number.isInteger(p.parallelism) ||
    p.parallelism < LIMITS.parallelismMin ||
    p.parallelism > LIMITS.parallelismMax
  ) {
    throw new KdfError(
      `parallelism out of envelope [${LIMITS.parallelismMin}, ${LIMITS.parallelismMax}]: ${p.parallelism}`,
    );
  }
  if (p.outLen !== KDF_OUT_LEN) {
    throw new KdfError(`outLen must be ${KDF_OUT_LEN}: ${p.outLen}`);
  }
}

/** Derive a 32-byte key from a passphrase (UTF-8) and salt. */
export async function deriveKey(
  passphrase: string,
  salt: Uint8Array,
  params: KdfParams = KDF_PROFILE_V1_PARAMS,
): Promise<Uint8Array> {
  assertKdfParamsInEnvelope(params);
  if (passphrase.length === 0) {
    throw new KdfError("passphrase must not be empty");
  }
  if (salt.length < LIMITS.saltLenMin || salt.length > LIMITS.saltLenMax) {
    throw new KdfError(`salt length out of bounds: ${salt.length}`);
  }
  const key = await argon2id({
    password: new TextEncoder().encode(passphrase),
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKib,
    hashLength: params.outLen,
    outputType: "binary",
  });
  if (key.length !== KDF_OUT_LEN) {
    throw new KdfError(`derived key has unexpected length ${key.length}`);
  }
  return key;
}
