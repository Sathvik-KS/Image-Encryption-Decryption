"""
OpenCV Cryptanalysis & Visual Security Metrics.

Computes standard image-encryption quality benchmarks using OpenCV and NumPy:
  - Channel histograms (via cv2.calcHist)
  - Shannon entropy (bits/pixel, ideal encrypted ~8.0)
  - Adjacent pixel correlation (horizontal, vertical, diagonal; ideal encrypted ~0.0)
  - Differential attack resistance: NPCR (%) and UACI (%)
  - Lossless reconstruction check: MSE and PSNR
"""
from typing import Dict, List

import cv2
import numpy as np


def compute_channel_histograms(img: np.ndarray, bins: int = 64) -> Dict[str, List[int]]:
    """Compute per-channel pixel intensity histograms using cv2.calcHist."""
    if img.ndim == 2:
        hist = cv2.calcHist([img], [0], None, [bins], [0, 256]).flatten().astype(int).tolist()
        return {'gray': hist}

    channels = img.shape[2]
    # OpenCV uses BGR/BGRA order
    b = cv2.calcHist([img], [0], None, [bins], [0, 256]).flatten().astype(int).tolist()
    g = cv2.calcHist([img], [1], None, [bins], [0, 256]).flatten().astype(int).tolist()
    r = cv2.calcHist([img], [2], None, [bins], [0, 256]).flatten().astype(int).tolist()
    result = {'red': r, 'green': g, 'blue': b}
    if channels == 4:
        a = cv2.calcHist([img], [3], None, [bins], [0, 256]).flatten().astype(int).tolist()
        result['alpha'] = a
    return result


def compute_shannon_entropy(img: np.ndarray) -> float:
    """Compute global Shannon entropy (bits per byte/pixel, max 8.0 for uint8)."""
    counts = np.bincount(img.ravel(), minlength=256).astype(np.float64)
    total = counts.sum()
    if total == 0:
        return 0.0
    probs = counts[counts > 0] / total
    entropy = -np.sum(probs * np.log2(probs))
    return round(float(entropy), 5)


def _pearson_corr(x: np.ndarray, y: np.ndarray) -> float:
    """Compute Pearson correlation coefficient safely."""
    if x.size < 2:
        return 0.0
    x_f = x.astype(np.float64)
    y_f = y.astype(np.float64)
    x_std = np.std(x_f)
    y_std = np.std(y_f)
    if x_std == 0.0 or y_std == 0.0:
        return 0.0
    corr = np.mean((x_f - np.mean(x_f)) * (y_f - np.mean(y_f))) / (x_std * y_std)
    return round(float(corr), 5)


def compute_adjacent_correlation(img: np.ndarray, max_samples: int = 5000) -> Dict[str, float]:
    """Compute horizontal, vertical, and diagonal adjacent-pixel correlation on luminance."""
    if img.ndim == 3:
        if img.shape[2] == 4:
            gray = cv2.cvtColor(img, cv2.COLOR_BGRA2GRAY)
        else:
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    else:
        gray = img

    h, w = gray.shape
    if h < 2 or w < 2:
        return {'horizontal': 0.0, 'vertical': 0.0, 'diagonal': 0.0}

    rng = np.random.default_rng(42)
    n_h = min(max_samples, h * (w - 1))
    ys_h = rng.integers(0, h, size=n_h)
    xs_h = rng.integers(0, w - 1, size=n_h)
    horiz = _pearson_corr(gray[ys_h, xs_h], gray[ys_h, xs_h + 1])

    n_v = min(max_samples, (h - 1) * w)
    ys_v = rng.integers(0, h - 1, size=n_v)
    xs_v = rng.integers(0, w, size=n_v)
    vert = _pearson_corr(gray[ys_v, xs_v], gray[ys_v + 1, xs_v])

    n_d = min(max_samples, (h - 1) * (w - 1))
    ys_d = rng.integers(0, h - 1, size=n_d)
    xs_d = rng.integers(0, w - 1, size=n_d)
    diag = _pearson_corr(gray[ys_d, xs_d], gray[ys_d + 1, xs_d + 1])

    return {
        'horizontal': horiz,
        'vertical': vert,
        'diagonal': diag,
    }


def compute_npcr_uaci(cipher1: np.ndarray, cipher2: np.ndarray) -> Dict[str, float]:
    """
    Compute Number of Pixels Change Rate (NPCR %) and Unified Average Changing
    Intensity (UACI %) between two cipher images produced from 1-bit-different inputs.
    Ideal values for an 8-bit cipher: NPCR ~99.61%, UACI ~33.46%.
    """
    if cipher1.shape != cipher2.shape:
        raise ValueError("Cipher images must have identical shapes.")
    diff_mask = np.any(cipher1 != cipher2, axis=2) if cipher1.ndim == 3 else (cipher1 != cipher2)
    npcr = float(np.mean(diff_mask) * 100.0)
    uaci = float(np.mean(np.abs(cipher1.astype(np.float64) - cipher2.astype(np.float64)) / 255.0) * 100.0)
    return {
        'npcr': round(npcr, 4),
        'uaci': round(uaci, 4),
    }


def compute_mse_psnr(original: np.ndarray, restored: np.ndarray) -> Dict[str, float]:
    """Compute Mean Squared Error and Peak Signal-to-Noise Ratio (dB)."""
    if original.shape != restored.shape:
        raise ValueError("Images must have identical shapes.")
    diff = original.astype(np.float64) - restored.astype(np.float64)
    mse = float(np.mean(diff ** 2))
    if mse == 0.0:
        return {'mse': 0.0, 'psnr': float('inf'), 'lossless': True}
    psnr = float(10.0 * np.log10((255.0 ** 2) / mse))
    return {'mse': round(mse, 6), 'psnr': round(psnr, 2), 'lossless': False}


def build_encryption_report(
    original_img: np.ndarray,
    cipher_img: np.ndarray,
    perturbed_cipher_img: np.ndarray,
) -> Dict:
    """Assemble full OpenCV cryptanalysis report for the UI and API."""
    return {
        'dimensions': {
            'width': int(original_img.shape[1]),
            'height': int(original_img.shape[0]),
            'channels': int(1 if original_img.ndim == 2 else original_img.shape[2]),
        },
        'entropy': {
            'original': compute_shannon_entropy(original_img),
            'encrypted': compute_shannon_entropy(cipher_img),
        },
        'correlation': {
            'original': compute_adjacent_correlation(original_img),
            'encrypted': compute_adjacent_correlation(cipher_img),
        },
        'differential': compute_npcr_uaci(cipher_img, perturbed_cipher_img),
        'histograms': {
            'original': compute_channel_histograms(original_img, bins=64),
            'encrypted': compute_channel_histograms(cipher_img, bins=64),
        },
    }
