# Image Encryption-Decryption using OpenCV

A full-stack image security & cryptanalysis platform built with **OpenCV**, **NumPy**, **Django REST Framework**, and **React + TypeScript**.

It combines:
1. **OpenCV Visual Cipher & Cryptanalysis Lab** — Lossless, authenticated pixel-domain encryption (`cv2` + `numpy`) that outputs a **viewable scrambled PNG** with embedded HMAC-SHA256 authentication and real-time security metrics.
2. **Zero-Knowledge Encrypted Vault** — Client-side **AES-256-GCM + Argon2id** encryption in the browser, storing only opaque `.enc` containers on the server.

---

## Key Features

### 1. OpenCV Image Encryption & Decryption Engine (`api/services/opencv_crypto.py`)
- **OpenCV Pixel Decoding/Encoding**: Uses `cv2.imdecode` and `cv2.imencode` to process Grayscale, BGR, and BGRA (alpha-preserving) images losslessly.
- **Key Derivation**: `PBKDF2-HMAC-SHA256` (100,000 iterations, random 16-byte salt) derives independent subkeys for permutation, diffusion, S-box, and MAC.
- **Confusion (Coordinate Permutation)**: Keyed `PCG64` pixel-coordinate permutation destroys all spatial structure.
- **Diffusion (Nonlinear S-Box + Bidirectional Chaining)**: Forward cumulative XOR → keyed 8-bit bijective S-box → backward cumulative XOR with `SHAKE-256` keystream, achieving full-image avalanche sensitivity.
- **Self-Contained Authenticated PNG (`cvEc` chunk)**: Embeds salt, dimensions, and `HMAC-SHA256` tag inside a standard PNG ancillary chunk (`cvEc`). The encrypted file opens normally in any image viewer while rejecting wrong passphrases or tampered pixels.
- **Bit-for-Bit Lossless Recovery**: Decryption restores the exact original pixel matrix (`MSE = 0.0`, `PSNR = ∞`).

### 2. OpenCV Cryptanalysis Metrics (`api/services/opencv_metrics.py`)
- **Channel Histograms** (`cv2.calcHist`): Visualizes original clustered histograms vs. uniform encrypted distributions.
- **Shannon Entropy**: Measures information randomness (encrypted approaches `8.0 bits/pixel`).
- **Adjacent Pixel Correlation**: Horizontal, vertical, and diagonal Pearson correlation (drops from `>0.85` to `~0.00`).
- **Differential Attack Resistance**: Measures **NPCR** (`>99.6%`) and **UACI** (`~33.4%`) on a 1-bit-perturbed input.

### 3. Zero-Knowledge Vault (`frontend/src/crypto/` + `api/`)
- Client-side **Argon2id** (`hash-wasm`) + **AES-256-GCM** (`Web Crypto API`) with AAD-authenticated headers.
- JWT authentication with refresh token rotation & blacklisting, per-user 500 MiB storage quota, and path-traversal-safe storage.

---

## Quick Start

### Backend (Django + OpenCV)
```bash
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

### Frontend (React + TypeScript + Vite)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`, register an account, and launch **OpenCV Cipher Lab** from the dashboard.

---

## Running Tests

```bash
# Django API + OpenCV Engine & Metrics tests (25 tests)
python manage.py test api

# Frontend TypeScript & Vite production build
cd frontend && npm run build
```
