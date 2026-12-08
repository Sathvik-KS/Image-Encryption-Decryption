"""
OpenCV-based Image Encryption & Decryption Engine.

Implements a lossless, authenticated two-stage image cipher using OpenCV and NumPy:
  1. Confusion: Keyed pixel-coordinate permutation (PCG64 seeded by PBKDF2-HMAC-SHA256).
  2. Diffusion: Bidirectional keystream XOR-chaining (SHAKE-256 XOF + forward/backward
     cumulative XOR) for full-image avalanche sensitivity.
  3. Authentication: Embedded PNG ancillary chunk (`cvEc`) carrying salt, cipher metadata,
     and HMAC-SHA256 over the ciphertext pixels so wrong passphrases or tampered images
     are rejected before decryption.
"""
import hashlib
import hmac
import secrets
import struct
import zlib
from dataclasses import dataclass
from typing import Tuple

import cv2
import numpy as np

CHUNK_TYPE = b'cvEc'
FORMAT_VERSION = 1
SALT_LEN = 16
TAG_LEN = 32
PBKDF2_ITERATIONS = 100_000
PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'


@dataclass(frozen=True)
class EncryptionResult:
    encrypted_png: bytes
    original_img: np.ndarray
    cipher_img: np.ndarray
    width: int
    height: int
    channels: int


@dataclass(frozen=True)
class DecryptionResult:
    decrypted_png: bytes
    restored_img: np.ndarray
    width: int
    height: int
    channels: int


def _derive_keys(passphrase: str, salt: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    """Derive independent keys for permutation, forward/backward diffusion, and HMAC."""
    if not passphrase:
        raise ValueError("Passphrase cannot be empty.")
    dk = hashlib.pbkdf2_hmac(
        'sha256',
        passphrase.encode('utf-8'),
        salt,
        PBKDF2_ITERATIONS,
        dklen=128,
    )
    return dk[0:32], dk[32:64], dk[64:96], dk[96:128]


def _decode_image(image_bytes: bytes) -> np.ndarray:
    """Decode raw image bytes with OpenCV while preserving alpha/grayscale channels."""
    if not image_bytes:
        raise ValueError("Empty image data.")
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
    if img is None:
        raise ValueError("Unsupported or corrupted image file.")
    if img.dtype != np.uint8:
        # Normalize 16-bit images cleanly to uint8 for consistent PNG cipher representation
        img = (img >> 8).astype(np.uint8) if img.dtype == np.uint16 else img.astype(np.uint8)
    if img.ndim not in (2, 3):
        raise ValueError("Image must be 2D grayscale or 3D color.")
    return img


def _encode_png(img: np.ndarray) -> bytes:
    """Encode an OpenCV NumPy array as lossless PNG bytes."""
    ok, buf = cv2.imencode('.png', img, [cv2.IMWRITE_PNG_COMPRESSION, 6])
    if not ok:
        raise ValueError("Failed to encode PNG with OpenCV.")
    return buf.tobytes()


def _embed_png_chunk(png_bytes: bytes, chunk_type: bytes, data: bytes) -> bytes:
    """Insert an ancillary PNG chunk immediately before the IEND chunk."""
    if not png_bytes.startswith(PNG_SIGNATURE):
        raise ValueError("Invalid PNG stream.")
    iend_marker = b'\x00\x00\x00\x00IEND\xaeB`\x82'
    if not png_bytes.endswith(iend_marker):
        raise ValueError("Malformed PNG stream: missing IEND.")
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    chunk = struct.pack('>I', len(data)) + chunk_type + data + struct.pack('>I', crc)
    return png_bytes[:-len(iend_marker)] + chunk + iend_marker


def _extract_png_chunk(png_bytes: bytes, target_type: bytes) -> bytes:
    """Parse PNG chunks and return the payload of the target ancillary chunk."""
    if not png_bytes.startswith(PNG_SIGNATURE):
        raise ValueError("Encrypted file is not a valid PNG image.")
    pos = len(PNG_SIGNATURE)
    total = len(png_bytes)
    while pos + 12 <= total:
        length = struct.unpack('>I', png_bytes[pos:pos + 4])[0]
        ctype = png_bytes[pos + 4:pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > total:
            raise ValueError("Truncated PNG chunk.")
        data = png_bytes[data_start:data_end]
        stored_crc = struct.unpack('>I', png_bytes[data_end:data_end + 4])[0]
        computed_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        if stored_crc != computed_crc:
            raise ValueError("PNG chunk CRC mismatch; file is corrupted.")
        if ctype == target_type:
            return data
        if ctype == b'IEND':
            break
        pos = data_end + 4
    raise ValueError("This PNG does not contain OpenCV encryption metadata (cvEc chunk).")


def _build_sbox(key: bytes) -> Tuple[np.ndarray, np.ndarray]:
    """Build a keyed 8-bit bijective S-box and its inverse."""
    rng = np.random.Generator(np.random.PCG64(int.from_bytes(key, 'big')))
    sbox = rng.permutation(256).astype(np.uint8)
    inv_sbox = np.empty(256, dtype=np.uint8)
    inv_sbox[sbox] = np.arange(256, dtype=np.uint8)
    return sbox, inv_sbox


def _apply_cipher(img: np.ndarray, perm_key: bytes, diff_key1: bytes, diff_key2: bytes) -> np.ndarray:
    """Apply keyed pixel permutation, nonlinear S-box, and bidirectional XOR-chaining diffusion."""
    height, width = img.shape[:2]
    channels = 1 if img.ndim == 2 else img.shape[2]
    num_pixels = height * width
    total_bytes = num_pixels * channels

    # Stage 1: Confusion — permute pixel coordinates
    flat_pixels = img.reshape(num_pixels, channels)
    rng = np.random.Generator(np.random.PCG64(int.from_bytes(perm_key, 'big')))
    perm = rng.permutation(num_pixels)
    permuted_bytes = flat_pixels[perm].reshape(total_bytes)

    # Stage 2: Diffusion — forward XOR-chain -> S-box -> backward XOR-chain -> S-box -> forward XOR-chain
    k1 = np.frombuffer(hashlib.shake_256(diff_key1).digest(total_bytes), dtype=np.uint8)
    k2 = np.frombuffer(hashlib.shake_256(diff_key2).digest(total_bytes), dtype=np.uint8)
    k3 = np.frombuffer(hashlib.shake_256(diff_key1 + diff_key2).digest(total_bytes), dtype=np.uint8)
    sbox, _ = _build_sbox(hashlib.sha256(b'sbox' + diff_key1 + diff_key2).digest())

    p1 = np.bitwise_xor.accumulate(np.bitwise_xor(permuted_bytes, k1))
    s1 = sbox[p1]
    p2 = np.bitwise_xor.accumulate(np.bitwise_xor(s1, k2)[::-1])[::-1]
    s2 = sbox[p2]
    p3 = np.bitwise_xor.accumulate(np.bitwise_xor(s2, k3))

    if channels == 1:
        return p3.reshape(height, width)
    return p3.reshape(height, width, channels)


def _reverse_cipher(cipher_img: np.ndarray, perm_key: bytes, diff_key1: bytes, diff_key2: bytes) -> np.ndarray:
    """Reverse bidirectional diffusion, S-box, and pixel permutation to recover exact original pixels."""
    height, width = cipher_img.shape[:2]
    channels = 1 if cipher_img.ndim == 2 else cipher_img.shape[2]
    num_pixels = height * width
    total_bytes = num_pixels * channels

    c_bytes = cipher_img.reshape(total_bytes)
    k1 = np.frombuffer(hashlib.shake_256(diff_key1).digest(total_bytes), dtype=np.uint8)
    k2 = np.frombuffer(hashlib.shake_256(diff_key2).digest(total_bytes), dtype=np.uint8)
    k3 = np.frombuffer(hashlib.shake_256(diff_key1 + diff_key2).digest(total_bytes), dtype=np.uint8)
    _, inv_sbox = _build_sbox(hashlib.sha256(b'sbox' + diff_key1 + diff_key2).digest())

    # Reverse Pass 3 (forward cumulative XOR)
    s2_xor_k3 = c_bytes.copy()
    if total_bytes > 1:
        s2_xor_k3[1:] = np.bitwise_xor(c_bytes[1:], c_bytes[:-1])
    p2 = inv_sbox[np.bitwise_xor(s2_xor_k3, k3)]

    # Reverse Pass 2 (backward cumulative XOR)
    s1_xor_k2 = p2.copy()
    if total_bytes > 1:
        s1_xor_k2[:-1] = np.bitwise_xor(p2[:-1], p2[1:])
    p1 = inv_sbox[np.bitwise_xor(s1_xor_k2, k2)]

    # Reverse Pass 1 (forward cumulative XOR)
    p_xor_k1 = p1.copy()
    if total_bytes > 1:
        p_xor_k1[1:] = np.bitwise_xor(p1[1:], p1[:-1])
    permuted_bytes = np.bitwise_xor(p_xor_k1, k1)

    # Reverse Stage 1 (inverse permutation)
    rng = np.random.Generator(np.random.PCG64(int.from_bytes(perm_key, 'big')))
    perm = rng.permutation(num_pixels)
    restored_pixels = np.empty((num_pixels, channels), dtype=np.uint8)
    restored_pixels[perm] = permuted_bytes.reshape(num_pixels, channels)

    if channels == 1:
        return restored_pixels.reshape(height, width)
    return restored_pixels.reshape(height, width, channels)


def encrypt_image_opencv(image_bytes: bytes, passphrase: str) -> EncryptionResult:
    """
    Encrypt an image into a viewable, authenticated PNG using OpenCV.
    """
    img = _decode_image(image_bytes)
    height, width = img.shape[:2]
    channels = 1 if img.ndim == 2 else img.shape[2]

    salt = secrets.token_bytes(SALT_LEN)
    perm_key, diff_key1, diff_key2, mac_key = _derive_keys(passphrase, salt)

    cipher_img = _apply_cipher(img, perm_key, diff_key1, diff_key2)
    raw_png = _encode_png(cipher_img)

    # Authenticate header + cipher pixels so wrong passphrases or tampering fail cleanly
    header = struct.pack('>BBIIB', FORMAT_VERSION, channels, height, width, SALT_LEN) + salt
    tag = hmac.new(mac_key, header + cipher_img.tobytes(), hashlib.sha256).digest()
    encrypted_png = _embed_png_chunk(raw_png, CHUNK_TYPE, header + tag)

    return EncryptionResult(
        encrypted_png=encrypted_png,
        original_img=img,
        cipher_img=cipher_img,
        width=width,
        height=height,
        channels=channels,
    )


def encrypt_image_with_avalanche(image_bytes: bytes, passphrase: str) -> Tuple[EncryptionResult, np.ndarray]:
    """
    Encrypt an image and also produce a 1-bit-perturbed cipher image (using the same keys)
    to measure NPCR & UACI differential attack resistance.
    """
    img = _decode_image(image_bytes)
    height, width = img.shape[:2]
    channels = 1 if img.ndim == 2 else img.shape[2]

    salt = secrets.token_bytes(SALT_LEN)
    perm_key, diff_key1, diff_key2, mac_key = _derive_keys(passphrase, salt)

    cipher_img = _apply_cipher(img, perm_key, diff_key1, diff_key2)
    raw_png = _encode_png(cipher_img)

    header = struct.pack('>BBIIB', FORMAT_VERSION, channels, height, width, SALT_LEN) + salt
    tag = hmac.new(mac_key, header + cipher_img.tobytes(), hashlib.sha256).digest()
    encrypted_png = _embed_png_chunk(raw_png, CHUNK_TYPE, header + tag)

    perturbed = img.copy()
    if perturbed.ndim == 2:
        perturbed[0, 0] ^= 1
    else:
        perturbed[0, 0, 0] ^= 1
    perturbed_cipher = _apply_cipher(perturbed, perm_key, diff_key1, diff_key2)

    result = EncryptionResult(
        encrypted_png=encrypted_png,
        original_img=img,
        cipher_img=cipher_img,
        width=width,
        height=height,
        channels=channels,
    )
    return result, perturbed_cipher


def decrypt_image_opencv(encrypted_png_bytes: bytes, passphrase: str) -> DecryptionResult:
    """
    Decrypt an authenticated OpenCV-encrypted PNG back to the exact original pixels.
    """
    meta = _extract_png_chunk(encrypted_png_bytes, CHUNK_TYPE)
    min_len = 11 + SALT_LEN + TAG_LEN
    if len(meta) != min_len:
        raise ValueError("Invalid encryption metadata length.")

    version, channels, height, width, salt_len = struct.unpack('>BBIIB', meta[:11])
    if version != FORMAT_VERSION or salt_len != SALT_LEN:
        raise ValueError("Unsupported encryption format version.")

    salt = meta[11:11 + SALT_LEN]
    stored_tag = meta[11 + SALT_LEN:]
    header = meta[:11 + SALT_LEN]

    cipher_img = _decode_image(encrypted_png_bytes)
    actual_channels = 1 if cipher_img.ndim == 2 else cipher_img.shape[2]
    if cipher_img.shape[:2] != (height, width) or actual_channels != channels:
        raise ValueError("Encrypted image dimensions do not match authenticated metadata.")

    perm_key, diff_key1, diff_key2, mac_key = _derive_keys(passphrase, salt)
    expected_tag = hmac.new(mac_key, header + cipher_img.tobytes(), hashlib.sha256).digest()
    if not hmac.compare_digest(stored_tag, expected_tag):
        raise ValueError("Invalid passphrase or tampered encrypted image.")

    restored_img = _reverse_cipher(cipher_img, perm_key, diff_key1, diff_key2)
    decrypted_png = _encode_png(restored_img)

    return DecryptionResult(
        decrypted_png=decrypted_png,
        restored_img=restored_img,
        width=width,
        height=height,
        channels=channels,
    )
