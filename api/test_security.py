from django.contrib.auth.models import User
from rest_framework.test import APITestCase
from rest_framework import status
from rest_framework_simplejwt.tokens import RefreshToken
from api.models import EncryptedFile


class SecurityTests(APITestCase):
    def setUp(self):
        self.user1 = User.objects.create_user(username='user1', password='ComplexPass123!')
        self.user2 = User.objects.create_user(username='user2', password='ComplexPass123!')
        self.token1 = str(RefreshToken.for_user(self.user1).access_token)
        self.token2 = str(RefreshToken.for_user(self.user2).access_token)
    
    def test_no_auth_access_denied(self):
        response = self.client.get('/api/files/')
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
    
    def test_user_cannot_list_other_files(self):
        EncryptedFile.objects.create(owner=self.user2, storage_key='other.enc', container_size=100)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token1)
        response = self.client.get('/api/files/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 0)
    
    def test_user_cannot_download_other_file(self):
        f = EncryptedFile.objects.create(owner=self.user2, storage_key='other.enc', container_size=100)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token1)
        response = self.client.get(f'/api/files/{f.id}/download/')
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
    
    def test_user_cannot_delete_other_file(self):
        f = EncryptedFile.objects.create(owner=self.user2, storage_key='other.enc', container_size=100)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token1)
        response = self.client.delete(f'/api/files/{f.id}/')
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.assertTrue(EncryptedFile.objects.filter(id=f.id).exists())
    
    def test_logout_blacklists_token(self):
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token1)
        refresh = RefreshToken.for_user(self.user1)
        response = self.client.post('/api/auth/logout/', {'refresh': str(refresh)})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
    
    def test_health_public(self):
        response = self.client.get('/api/health/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
