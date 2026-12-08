import base64
import cv2
import numpy as np
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient

from api.services.opencv_crypto import (
    decrypt_image_opencv,
    encrypt_image_opencv,
    encrypt_image_with_avalanche,
)
from api.services.opencv_metrics import (
    build_encryption_report,
    compute_mse_psnr,
)


def _make_sample_bgr_png(width: int = 96, height: int = 96) -> bytes:
    """Generate a structured gradient + geometric test image so correlation is high."""
    y = np.linspace(0, 255, height, dtype=np.uint8)[:, None]
    x = np.linspace(0, 255, width, dtype=np.uint8)[None, :]
    b = np.broadcast_to(x, (height, width)).copy()
    g = np.broadcast_to(y, (height, width)).copy()
    r = ((b.astype(np.uint16) + g.astype(np.uint16)) // 2).astype(np.uint8)
    img = np.stack([b, g, r], axis=2)
    cv2.rectangle(img, (16, 16), (64, 64), (255, 255, 255), -1)
    ok, buf = cv2.imencode('.png', img)
    assert ok
    return buf.tobytes()


class OpenCVCryptoEngineTests(TestCase):
    def test_bgr_roundtrip_is_lossless(self):
        orig_bytes = _make_sample_bgr_png()
        orig_img = cv2.imdecode(np.frombuffer(orig_bytes, np.uint8), cv2.IMREAD_UNCHANGED)

        enc = encrypt_image_opencv(orig_bytes, 'StrongPass!123')
        # Encrypted bytes must still be a valid PNG decodable by OpenCV
        decoded_cipher = cv2.imdecode(np.frombuffer(enc.encrypted_png, np.uint8), cv2.IMREAD_UNCHANGED)
        self.assertIsNotNone(decoded_cipher)
        self.assertEqual(decoded_cipher.shape, orig_img.shape)
        self.assertFalse(np.array_equal(decoded_cipher, orig_img))

        dec = decrypt_image_opencv(enc.encrypted_png, 'StrongPass!123')
        self.assertTrue(np.array_equal(orig_img, dec.restored_img))
        quality = compute_mse_psnr(orig_img, dec.restored_img)
        self.assertTrue(quality['lossless'])
        self.assertEqual(quality['mse'], 0.0)

    def test_grayscale_and_bgra_roundtrip(self):
        # Grayscale
        gray = np.tile(np.arange(64, dtype=np.uint8) * 4, (64, 1))
        _, gray_buf = cv2.imencode('.png', gray)
        enc_g = encrypt_image_opencv(gray_buf.tobytes(), 'gray-key')
        dec_g = decrypt_image_opencv(enc_g.encrypted_png, 'gray-key')
        self.assertTrue(np.array_equal(gray, dec_g.restored_img))

        # BGRA with alpha channel
        bgra = np.zeros((48, 48, 4), dtype=np.uint8)
        bgra[:, :, 0] = 120
        bgra[:, :, 2] = 200
        bgra[:, :, 3] = 180
        _, bgra_buf = cv2.imencode('.png', bgra)
        enc_a = encrypt_image_opencv(bgra_buf.tobytes(), 'alpha-key')
        dec_a = decrypt_image_opencv(enc_a.encrypted_png, 'alpha-key')
        self.assertTrue(np.array_equal(bgra, dec_a.restored_img))

    def test_wrong_passphrase_rejected(self):
        orig_bytes = _make_sample_bgr_png(64, 64)
        enc = encrypt_image_opencv(orig_bytes, 'correct-passphrase')
        with self.assertRaises(ValueError):
            decrypt_image_opencv(enc.encrypted_png, 'wrong-passphrase')

    def test_tampered_cipher_rejected(self):
        orig_bytes = _make_sample_bgr_png(64, 64)
        enc = encrypt_image_opencv(orig_bytes, 'secret')
        # Re-encoding through OpenCV strips the cvEc chunk -> rejected
        cipher = cv2.imdecode(np.frombuffer(enc.encrypted_png, np.uint8), cv2.IMREAD_UNCHANGED)
        _, stripped = cv2.imencode('.png', cipher)
        with self.assertRaises(ValueError):
            decrypt_image_opencv(stripped.tobytes(), 'secret')

        # Flipping a byte inside the PNG payload -> CRC or HMAC failure
        mutated = bytearray(enc.encrypted_png)
        mutated[-20] ^= 0xFF
        with self.assertRaises(ValueError):
            decrypt_image_opencv(bytes(mutated), 'secret')

    def test_cryptanalysis_metrics_show_strong_diffusion(self):
        orig_bytes = _make_sample_bgr_png(128, 128)
        enc, perturbed = encrypt_image_with_avalanche(orig_bytes, 'metrics-pass')
        report = build_encryption_report(enc.original_img, enc.cipher_img, perturbed)

        self.assertGreater(report['entropy']['encrypted'], 7.9)
        self.assertGreater(report['correlation']['original']['horizontal'], 0.8)
        self.assertLess(abs(report['correlation']['encrypted']['horizontal']), 0.1)
        self.assertLess(abs(report['correlation']['encrypted']['vertical']), 0.1)
        self.assertGreater(report['differential']['npcr'], 99.0)
        self.assertGreater(report['differential']['uaci'], 25.0)
        self.assertLess(report['differential']['uaci'], 42.0)


class OpenCVAPITests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username='cvuser', password='Password123!')

    def test_opencv_endpoints_require_auth(self):
        resp = self.client.post('/api/opencv/encrypt/', {})
        self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_opencv_encrypt_and_decrypt_api_roundtrip(self):
        self.client.force_authenticate(user=self.user)
        orig_bytes = _make_sample_bgr_png(80, 80)
        orig_img = cv2.imdecode(np.frombuffer(orig_bytes, np.uint8), cv2.IMREAD_UNCHANGED)

        upload = SimpleUploadedFile('sample.png', orig_bytes, content_type='image/png')
        enc_resp = self.client.post('/api/opencv/encrypt/', {
            'image': upload,
            'passphrase': 'ApiSecretPass!99',
        }, format='multipart')
        self.assertEqual(enc_resp.status_code, status.HTTP_200_OK)
        self.assertIn('encrypted_png_base64', enc_resp.data)
        self.assertIn('report', enc_resp.data)

        enc_png = base64.b64decode(enc_resp.data['encrypted_png_base64'])
        enc_upload = SimpleUploadedFile('sample_opencv_encrypted.png', enc_png, content_type='image/png')
        dec_resp = self.client.post('/api/opencv/decrypt/', {
            'image': enc_upload,
            'passphrase': 'ApiSecretPass!99',
        }, format='multipart')
        self.assertEqual(dec_resp.status_code, status.HTTP_200_OK)

        dec_png = base64.b64decode(dec_resp.data['decrypted_png_base64'])
        dec_img = cv2.imdecode(np.frombuffer(dec_png, np.uint8), cv2.IMREAD_UNCHANGED)
        self.assertTrue(np.array_equal(orig_img, dec_img))

        # Wrong passphrase via API returns 400
        enc_upload_bad = SimpleUploadedFile('sample_opencv_encrypted.png', enc_png, content_type='image/png')
        bad_resp = self.client.post('/api/opencv/decrypt/', {
            'image': enc_upload_bad,
            'passphrase': 'WrongPassword',
        }, format='multipart')
        self.assertEqual(bad_resp.status_code, status.HTTP_400_BAD_REQUEST)
