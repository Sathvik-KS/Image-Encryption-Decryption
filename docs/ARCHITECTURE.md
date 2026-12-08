# Architecture — Image Encryption-Decryption using OpenCV

## System Overview

```
┌─────────────────────┐    HTTPS / JWT    ┌──────────────────────────┐
│ React + TypeScript  │ ◄───────────────► │ Django + DRF Backend     │
│ Frontend (Vite)     │                   │                          │
└─────────────────────┘                   │ 1. OpenCV Cipher Engine  │
         │                                │    (cv2 + numpy + HMAC)  │
         │ Vault Mode:                    │ 2. OpenCV Cryptanalysis  │
         │ Web Crypto                     │    (Hist, Entropy, NPCR) │
         │ (AES-256-GCM + Argon2id)       │ 3. Encrypted Vault API   │
         ▼                                └──────────────────────────┘
  ┌──────────────┐                                     │
  │ .enc         │                                     ▼
  │ Containers   │                        ┌──────────────────────────┐
  └──────────────┘                        │ SQLite DB + media/       │
                                          │ (Users, File Metadata)   │
                                          └──────────────────────────┘
```

## Workflows

### 1. OpenCV Visual Cipher & Cryptanalysis (`/api/opencv/`)
1. User uploads an image (PNG, JPG, WebP, BMP) and enters a passphrase.
2. Backend decodes pixels with `cv2.imdecode(..., cv2.IMREAD_UNCHANGED)`.
3. `PBKDF2-HMAC-SHA256` derives permutation, diffusion, S-box, and HMAC keys from `(passphrase, 16B salt)`.
4. **Confusion**: Keyed `PCG64` pixel-coordinate permutation scrambles spatial layout.
5. **Diffusion**: Forward XOR-chain → keyed 8-bit S-box → backward XOR-chain using `SHAKE-256` keystream.
6. Backend encodes the cipher pixels with `cv2.imencode('.png', ...)` and embeds a `cvEc` PNG chunk containing `(version, channels, height, width, salt, HMAC-SHA256)`.
7. `opencv_metrics.py` computes `cv2.calcHist` histograms, Shannon entropy, adjacent-pixel correlation, and NPCR/UACI avalanche metrics.
8. On decryption, `/api/opencv/decrypt/` verifies the `cvEc` HMAC tag and reverses diffusion + permutation for bit-for-bit lossless recovery.

### 2. Zero-Knowledge Encrypted Vault (`/api/files/`)
1. Browser derives a 256-bit key via Argon2id (`hash-wasm`, 64 MiB, `t=3`, `p=1`).
2. Browser packs filename, MIME type, image bytes, and SHA-256 digest into a binary payload and encrypts with AES-256-GCM (header bound as AAD).
3. Server validates container structure (`api/validators/container.py`), enforces 500 MiB per-user quota, and stores the opaque container under a random storage key (`api/services/storage.py`).
