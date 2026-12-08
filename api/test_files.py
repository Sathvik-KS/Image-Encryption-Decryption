import os
from django.contrib.auth.models import User
from django.conf import settings
from rest_framework.test import APITestCase
from rest_framework import status
from rest_framework_simplejwt.tokens import RefreshToken
from api.models import EncryptedFile

MAGIC = b'IMGCRYPT'


def make_minimal_container():
    # Create a minimal valid-looking container header for testing
    # This won't actually decrypt but will pass basic validation
    header = bytearray(63)
    header[0:8] = MAGIC
    header[8:10] = (1).to_bytes(2, 'big')  # version
    header[10] = 1  # kdf_id
    header[11] = 1  # kdf_profile
    header[12:16] = (65536).to_bytes(4, 'big')  # mem
    header[16:20] = (3).to_bytes(4, 'big')  # iters
    header[20:22] = (1).to_bytes(2, 'big')  # parallelism
    header[22] = 32  # out_len
    header[23] = 16  # salt_len
    # salt at 24-39
    header[40] = 1  # aead_id
    header[41] = 12  # nonce_len
    # nonce at 42-53
    header[54] = 16  # tag_len
    header[55:63] = (10).to_bytes(8, 'big')  # ciphertext_len
    # Add dummy ciphertext and tag
    return bytes(header) + bytes(10) + bytes(16)


class FileTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='ComplexPass123!')
        self.token = str(RefreshToken.for_user(self.user).access_token)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token)
    
    def test_upload_invalid_container(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        bad_file = SimpleUploadedFile("bad.enc", b"not a container", content_type="application/octet-stream")
        response = self.client.post('/api/files/upload/', {'file': bad_file})
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
    
    def test_ownership_isolation_download(self):
        other_user = User.objects.create_user(username='other', password='ComplexPass123!')
        other_file = EncryptedFile.objects.create(
            owner=other_user,
            storage_key='test123.enc',
            container_size=100,
            label='Encrypted Image'
        )
        response = self.client.get(f'/api/files/{other_file.id}/download/')
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
    
    def test_ownership_isolation_delete(self):
        other_user = User.objects.create_user(username='other', password='ComplexPass123!')
        other_file = EncryptedFile.objects.create(
            owner=other_user,
            storage_key='test456.enc',
            container_size=100,
            label='Encrypted Image'
        )
        response = self.client.delete(f'/api/files/{other_file.id}/')
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        # File should still exist
        self.assertTrue(EncryptedFile.objects.filter(id=other_file.id).exists())
    
    def test_quota_release_on_delete(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        import tempfile
        import os
        
        # Create a file record
        encrypted_file = EncryptedFile.objects.create(
            owner=self.user,
            storage_key='test789.enc',
            container_size=1000,
            label='Encrypted Image'
        )
        # Create actual file
        storage_path = os.path.join(settings.MEDIA_ROOT, 'encrypted', 'test789.enc')
        os.makedirs(os.path.dirname(storage_path), exist_ok=True)
        with open(storage_path, 'wb') as f:
            f.write(b'x' * 1000)
        
        response = self.client.delete(f'/api/files/{encrypted_file.id}/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertFalse(EncryptedFile.objects.filter(id=encrypted_file.id).exists())
        self.assertFalse(os.path.exists(storage_path))
    
    def test_list_only_own_files(self):
        other_user = User.objects.create_user(username='other2', password='ComplexPass123!')
        EncryptedFile.objects.create(owner=self.user, storage_key='mine.enc', container_size=100, label='Mine')
        EncryptedFile.objects.create(owner=other_user, storage_key='theirs.enc', container_size=200, label='Theirs')
        
        response = self.client.get('/api/files/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 1)
        self.assertEqual(response.data[0]['label'], 'Mine')
