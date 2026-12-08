/**
 * Inner encrypted payload format (v1) — pure packing/unpacking plus SHA-256.
 *
 * The original filename and MIME type are hidden INSIDE the encrypted plaintext
 * so the server never learns them. Layout (big-endian):
 *
 *   offset  size  field
 *   0       1     name_len        (bytes of UTF-8 filename)
 *   1       N     name            UTF-8 filename bytes
 *   1+N     2     mime_len        (bytes of UTF-8 MIME)
 *   3+N     M     mime            UTF-8 MIME bytes
 *   3+N+M   8     image_len       (exact original image byte count)
 *   11+N+M  L     image           exact original image bytes (never re-encoded)
 *   11+N+M+L 32   sha256          SHA-256 of everything BEFORE this digest
 *
 * SHA-256 uses Web Crypto (globalThis.crypto.subtle), so this module still has
 * no third-party dependency.
 */

export const MAX_FILENAME_BYTES = 255;
export const MAX_MIME_BYTES = 127;

export interface InnerPayload {
  filename: string;
  mime: string;
  image: Uint8Array;
}

export interface UnpackedPayload extends InnerPayload {
  /** Digest read from the payload; caller should recompute and compare. */
  sha256: Uint8Array;
}

export class PayloadFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PayloadFormatError";
  }
}

function writeU64(view: DataView, offset: number, value: number): void {
  view.setUint32(offset, Math.floor(value / 2 ** 32), false);
  view.setUint32(offset + 4, value >>> 0, false);
}
function readU64(view: DataView, offset: number): number {
  return view.getUint32(offset, false) * 2 ** 32 + view.getUint32(offset + 4, false);
}

function decodeUtf8(bytes: Uint8Array, what: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new PayloadFormatError(`${what} is not valid UTF-8`);
  }
}

/** Total plaintext length for given component sizes (includes the trailing digest). */
export function payloadLength(nameLen: number, mimeLen: number, imageLen: number): number {
  return 1 + nameLen + 2 + mimeLen + 8 + imageLen + 32;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return new Uint8Array(digest);
}

/**
 * Pack the payload and append SHA-256 over the preceding bytes.
 * Byte-exact: the image is copied verbatim, never re-encoded.
 */
export async function packPayload(input: InnerPayload): Promise<Uint8Array> {
  const nameBytes = new TextEncoder().encode(input.filename);
  const mimeBytes = new TextEncoder().encode(input.mime);

  if (nameBytes.length === 0) throw new PayloadFormatError("filename must not be empty");
  if (nameBytes.length > MAX_FILENAME_BYTES)
    throw new PayloadFormatError(`filename exceeds ${MAX_FILENAME_BYTES} bytes`);
  if (mimeBytes.length === 0) throw new PayloadFormatError("mime must not be empty");
  if (mimeBytes.length > MAX_MIME_BYTES)
    throw new PayloadFormatError(`mime exceeds ${MAX_MIME_BYTES} bytes`);
  if (input.image.length === 0) throw new PayloadFormatError("image must not be empty");

  const imageLen = input.image.length;
  const preimageLen = 1 + nameBytes.length + 2 + mimeBytes.length + 8 + imageLen;
  const preimage = new Uint8Array(preimageLen);
  const view = new DataView(preimage.buffer);

  let o = 0;
  view.setUint8(o, nameBytes.length);
  o += 1;
  preimage.set(nameBytes, o);
  o += nameBytes.length;
  view.setUint16(o, mimeBytes.length, false);
  o += 2;
  preimage.set(mimeBytes, o);
  o += mimeBytes.length;
  writeU64(view, o, imageLen);
  o += 8;
  preimage.set(input.image, o);

  const digest = await sha256(preimage);
  const out = new Uint8Array(preimageLen + 32);
  out.set(preimage, 0);
  out.set(digest, preimageLen);
  return out;
}

/** Unpack a plaintext payload and validate its internal digest. */
export async function unpackPayload(plaintext: Uint8Array): Promise<UnpackedPayload> {
  const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  let o = 0;

  if (plaintext.length < 1 + 1 + 2 + 1 + 8 + 1 + 32) {
    throw new PayloadFormatError("payload too short");
  }

  const nameLen = view.getUint8(o);
  o += 1;
  if (nameLen === 0 || nameLen > MAX_FILENAME_BYTES)
    throw new PayloadFormatError(`invalid filename length: ${nameLen}`);
  if (o + nameLen + 2 > plaintext.length) throw new PayloadFormatError("truncated filename");
  const filename = decodeUtf8(plaintext.slice(o, o + nameLen), "filename");
  o += nameLen;

  const mimeLen = view.getUint16(o, false);
  o += 2;
  if (mimeLen === 0 || mimeLen > MAX_MIME_BYTES)
    throw new PayloadFormatError(`invalid mime length: ${mimeLen}`);
  if (o + mimeLen + 8 > plaintext.length) throw new PayloadFormatError("truncated mime");
  const mime = decodeUtf8(plaintext.slice(o, o + mimeLen), "mime");
  o += mimeLen;

  const imageLen = readU64(view, o);
  o += 8;
  if (!Number.isSafeInteger(imageLen)) throw new PayloadFormatError("image length out of range");
  if (imageLen === 0) throw new PayloadFormatError("image must not be empty");
  if (o + imageLen + 32 !== plaintext.length) {
    throw new PayloadFormatError(
      `payload length mismatch: expected ${o + imageLen + 32}, got ${plaintext.length}`,
    );
  }
  const image = plaintext.slice(o, o + imageLen);
  o += imageLen;
  const embedded = plaintext.slice(o, o + 32);

  const recomputed = await sha256(plaintext.slice(0, o));
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= recomputed[i]! ^ embedded[i]!;
  if (diff !== 0) throw new PayloadFormatError("payload SHA-256 mismatch");

  return { filename, mime, image, sha256: embedded };
}
