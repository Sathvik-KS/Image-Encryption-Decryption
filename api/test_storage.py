from django.contrib.auth.models import User
from rest_framework.test import APITestCase
from rest_framework import status
from api.models import EncryptedFile
from rest_framework_simplejwt.tokens import RefreshToken


class StorageTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='ComplexPass123!')
        self.token = str(RefreshToken.for_user(self.user).access_token)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer ' + self.token)
    
    def test_list_files_empty(self):
        response = self.client.get('/api/files/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 0)
    
    def test_unauthorized_access(self):
        self.client.credentials()
        response = self.client.get('/api/files/')
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
    
    def test_cross_user_access(self):
        other_user = User.objects.create_user(username='other', password='ComplexPass123!')
        other_file = EncryptedFile.objects.create(
            owner=other_user,
            storage_key='test123.enc',
            container_size=100,
            label='Encrypted Image'
        )
        response = self.client.delete(f'/api/files/{other_file.id}/')
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
