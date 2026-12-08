/**
 * Binary container format (v1) — serialization and parsing only.
 *
 * This module is PURE: it has no cryptographic dependency. That means the
 * byte layout can be tested exactly, independently of AES-GCM or Argon2id.
 *
 * Wire layout (big-endian).
 *
 *   offset  size  field
 *   0       8     magic            = "IMGCRYPT" (ASCII)
 *   8       2     format_version   = 0x0001
 *   10      1     kdf_id           = 0x01   (Argon2id)
 *   11      1     kdf_profile      = 0x01   (hint only; numeric params are authoritative)
 *   12      4     kdf_mem_kib      (KiB)
 *   16      4     kdf_iters
 *   20      2     kdf_parallelism
 *   22      1     kdf_out_len      = 32
 *   23      1     salt_len
 *   24      salt_len    salt
 *   24+S    1     aead_id          = 0x01   (AES-256-GCM)
 *   25+S    1     nonce_len        = 12
 *   26+S    12    nonce
 *   38+S    1     tag_len          = 16     (a 1-byte FIELD whose value is 16)
 *   39+S    8     ciphertext_len   (excludes the tag)
 *   47+S    C     ciphertext
 *   47+S+C  16    tag
 *
 * header_len = 47 + salt_len   (63 for the canonical 16-byte salt)
 * total      = header_len + ciphertext_len + 16
 */

export const MAGIC = new Uint8Array([0x49, 0x4d, 0x47, 0x43, 0x52, 0x59, 0x50, 0x54]); // "IMGCRYPT"
export const FORMAT_VERSION = 0x0001;

export const KDF_ID_ARGON2ID = 0x01;
export const KDF_PROFILE_V1 = 0x01;
export const AEAD_ID_AES_256_GCM = 0x01;

export const KDF_OUT_LEN = 32;
export const NONCE_LEN = 12;
export const TAG_LEN = 16;

/**
 * Bytes that come BEFORE the variable-length salt:
 * magic(8) + version(2) + kdf_id(1) + kdf_profile(1) + mem(4) + iters(4)
 * + parallelism(2) + out_len(1) + salt_len(1) = 24
 */
export const HEADER_BYTES_BEFORE_SALT = 24;

/**
 * Bytes that come AFTER the variable-length salt:
 * aead_id(1) + nonce_len(1) + nonce(12) + tag_len(1) + ciphertext_len(8) = 23
 */
export const HEADER_BYTES_AFTER_SALT = 23;

/**
 * Fixed header bytes excluding the variable salt = 24 + 23 = 47.
 * So header_len = 47 + salt_len (63 for a canonical 16-byte salt).
 *
 * NOTE: an earlier design note stated "63 fixed + salt" (79). That was an
 * arithmetic slip: the 63 figure already included the 16-byte salt. This
 * prototype uses the literal field layout as authoritative: 47 + salt_len.
 */
export const FIXED_HEADER_BYTES = HEADER_BYTES_BEFORE_SALT + HEADER_BYTES_AFTER_SALT;

/** Parser safety bounds (absolute envelope, not the app's chosen profile). */
export const LIMITS = {
  saltLenMin: 16,
  saltLenMax: 64,
  memKibMin: 19456, // 19 MiB
  memKibMax: 262144, // 256 MiB
  itersMin: 1,
  itersMax: 10,
  parallelismMin: 1,
  parallelismMax: 4,
} as const;

export interface ContainerHeader {
  formatVersion: number;
  kdfId: number;
  kdfProfile: number;
  kdfMemKib: number;
  kdfIters: number;
  kdfParallelism: number;
  kdfOutLen: number;
  saltLen: number;
  salt: Uint8Array;
  aeadId: number;
  nonceLen: number;
  nonce: Uint8Array;
  tagLen: number;
  ciphertextLen: number;
}

export interface Container {
  header: ContainerHeader;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

export class ContainerFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContainerFormatError";
  }
}

function writeU32(view: DataView, offset: number, value: number): void {
  view.setUint32(offset, value, false);
}
function writeU16(view: DataView, offset: number, value: number): void {
  view.setUint16(offset, value, false);
}
function writeU8(view: DataView, offset: number, value: number): void {
  view.setUint8(offset, value);
}
function writeU64(view: DataView, offset: number, value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new ContainerFormatError(`ciphertext_len out of safe integer range: ${value}`);
  }
  // Split to avoid BigInt requirement and to be explicit about big-endianness.
  const hi = Math.floor(value / 2 ** 32);
  const lo = value >>> 0;
  view.setUint32(offset, hi, false);
  view.setUint32(offset + 4, lo, false);
}
function readU64(view: DataView, offset: number): number {
  const hi = view.getUint32(offset, false);
  const lo = view.getUint32(offset + 4, false);
  const value = hi * 2 ** 32 + lo;
  if (!Number.isSafeInteger(value)) {
    throw new ContainerFormatError("ciphertext_len exceeds safe integer range");
  }
  return value;
}

export function headerLength(saltLen: number): number {
  return FIXED_HEADER_BYTES + saltLen;
}

export function containerLength(ciphertextLen: number, saltLen: number): number {
  return headerLength(saltLen) + ciphertextLen + TAG_LEN;
}

/** Validate parameters before serialization. Fails loudly on anything out of envelope. */
export function validateHeaderParameters(h: ContainerHeader): void {
  if (h.formatVersion !== FORMAT_VERSION) {
    throw new ContainerFormatError(`unsupported format_version: ${h.formatVersion}`);
  }
  if (h.kdfId !== KDF_ID_ARGON2ID) {
    throw new ContainerFormatError(`unsupported kdf_id: ${h.kdfId}`);
  }
  if (h.aeadId !== AEAD_ID_AES_256_GCM) {
    throw new ContainerFormatError(`unsupported aead_id: ${h.aeadId}`);
  }
  if (h.kdfOutLen !== KDF_OUT_LEN) {
    throw new ContainerFormatError(`kdf_out_len must be ${KDF_OUT_LEN}, got ${h.kdfOutLen}`);
  }
  if (h.nonceLen !== NONCE_LEN) {
    throw new ContainerFormatError(`nonce_len must be ${NONCE_LEN}, got ${h.nonceLen}`);
  }
  if (h.tagLen !== TAG_LEN) {
    throw new ContainerFormatError(`tag_len must be ${TAG_LEN}, got ${h.tagLen}`);
  }
  if (h.saltLen < LIMITS.saltLenMin || h.saltLen > LIMITS.saltLenMax) {
    throw new ContainerFormatError(`salt_len out of bounds: ${h.saltLen}`);
  }
  if (h.salt.length !== h.saltLen) {
    throw new ContainerFormatError("salt length does not match salt_len field");
  }
  if (h.nonce.length !== h.nonceLen) {
    throw new ContainerFormatError("nonce length does not match nonce_len field");
  }
  if (h.kdfMemKib < LIMITS.memKibMin || h.kdfMemKib > LIMITS.memKibMax) {
    throw new ContainerFormatError(`kdf_mem_kib out of bounds: ${h.kdfMemKib}`);
  }
  if (h.kdfIters < LIMITS.itersMin || h.kdfIters > LIMITS.itersMax) {
    throw new ContainerFormatError(`kdf_iters out of bounds: ${h.kdfIters}`);
  }
  if (h.kdfParallelism < LIMITS.parallelismMin || h.kdfParallelism > LIMITS.parallelismMax) {
    throw new ContainerFormatError(`kdf_parallelism out of bounds: ${h.kdfParallelism}`);
  }
  if (h.ciphertextLen <= 0) {
    throw new ContainerFormatError(`ciphertext_len must be > 0, got ${h.ciphertextLen}`);
  }
}

/**
 * Serialize the header only. The returned bytes are exactly the bytes that
 * must be used as the AEAD associated data (AAD) — no re-serialization.
 */
export function serializeHeader(h: ContainerHeader): Uint8Array {
  validateHeaderParameters(h);
  const len = headerLength(h.saltLen);
  const out = new Uint8Array(len);
  const view = new DataView(out.buffer);

  out.set(MAGIC, 0);
  writeU16(view, 8, h.formatVersion);
  writeU8(view, 10, h.kdfId);
  writeU8(view, 11, h.kdfProfile);
  writeU32(view, 12, h.kdfMemKib);
  writeU32(view, 16, h.kdfIters);
  writeU16(view, 20, h.kdfParallelism);
  writeU8(view, 22, h.kdfOutLen);
  writeU8(view, 23, h.saltLen);
  out.set(h.salt, 24);
  const base = 24 + h.saltLen;
  writeU8(view, base, h.aeadId);
  writeU8(view, base + 1, h.nonceLen);
  out.set(h.nonce, base + 2);
  writeU8(view, base + 14, h.tagLen);
  writeU64(view, base + 15, h.ciphertextLen);

  return out;
}

/** Serialize a full container: header || ciphertext || tag. */
export function serializeContainer(c: Container): Uint8Array {
  if (c.tag.length !== TAG_LEN) {
    throw new ContainerFormatError(`tag must be ${TAG_LEN} bytes, got ${c.tag.length}`);
  }
  if (c.ciphertext.length === 0) {
    throw new ContainerFormatError("ciphertext must not be empty");
  }
  // The header always describes what is actually stored.
  const header: ContainerHeader = { ...c.header, ciphertextLen: c.ciphertext.length };
  const headerBytes = serializeHeader(header);
  const total = headerBytes.length + c.ciphertext.length + TAG_LEN;
  const out = new Uint8Array(total);
  out.set(headerBytes, 0);
  out.set(c.ciphertext, headerBytes.length);
  out.set(c.tag, headerBytes.length + c.ciphertext.length);
  return out;
}

/** Parse header bytes out of a full container. */
export function parseHeader(bytes: Uint8Array): { header: ContainerHeader; headerLen: number } {
  if (bytes.length < FIXED_HEADER_BYTES + LIMITS.saltLenMin) {
    throw new ContainerFormatError("container too short for any valid header");
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (bytes[i] !== MAGIC[i]) {
      throw new ContainerFormatError("bad magic: not an IMGCRYPT container");
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const formatVersion = view.getUint16(8, false);
  if (formatVersion !== FORMAT_VERSION) {
    throw new ContainerFormatError(`unsupported format_version: ${formatVersion}`);
  }
  const kdfId = view.getUint8(10);
  const kdfProfile = view.getUint8(11);
  const kdfMemKib = view.getUint32(12, false);
  const kdfIters = view.getUint32(16, false);
  const kdfParallelism = view.getUint16(20, false);
  const kdfOutLen = view.getUint8(22);
  const saltLen = view.getUint8(23);

  const headerLen = headerLength(saltLen);
  if (bytes.length < headerLen) {
    throw new ContainerFormatError("buffer too short for declared salt_len");
  }
  const salt = bytes.slice(24, 24 + saltLen);
  const base = 24 + saltLen;
  const aeadId = view.getUint8(base);
  const nonceLen = view.getUint8(base + 1);
  const nonce = bytes.slice(base + 2, base + 14);
  const tagLen = view.getUint8(base + 14);
  const ciphertextLen = readU64(view, base + 15);

  const header: ContainerHeader = {
    formatVersion,
    kdfId,
    kdfProfile,
    kdfMemKib,
    kdfIters,
    kdfParallelism,
    kdfOutLen,
    saltLen,
    salt,
    aeadId,
    nonceLen,
    nonce,
    tagLen,
    ciphertextLen,
  };
  validateHeaderParameters(header);
  return { header, headerLen };
}

/** Parse a full container into header, ciphertext, and tag. */
export function parseContainer(bytes: Uint8Array): Container {
  const { header, headerLen } = parseHeader(bytes);
  const expectedTotal = headerLen + header.ciphertextLen + TAG_LEN;
  if (bytes.length < expectedTotal) {
    throw new ContainerFormatError(
      `truncated container: expected ${expectedTotal} bytes, got ${bytes.length}`,
    );
  }
  if (bytes.length > expectedTotal) {
    throw new ContainerFormatError(
      `trailing bytes after container: expected ${expectedTotal}, got ${bytes.length}`,
    );
  }
  const ciphertext = bytes.slice(headerLen, headerLen + header.ciphertextLen);
  const tag = bytes.slice(headerLen + header.ciphertextLen, expectedTotal);
  return { header, ciphertext, tag };
}
