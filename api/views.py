import base64
import os
from pathlib import Path

from django.contrib.auth.models import User
from django.db import transaction
from django.conf import settings
from rest_framework import status, generics
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView

from api.models import EncryptedFile
from api.serializers.auth import UserRegistrationSerializer, UserSerializer
from api.serializers.files import EncryptedFileSerializer, EncryptedFileUploadSerializer
from api.services.storage import EncryptedStorageService
from api.services.opencv_crypto import encrypt_image_with_avalanche, decrypt_image_opencv
from api.services.opencv_metrics import build_encryption_report
from api.validators.container import validate_container_header


class RegisterView(generics.CreateAPIView):
    queryset = User.objects.all()
    permission_classes = (AllowAny,)
    serializer_class = UserRegistrationSerializer
    throttle_scope = 'register'
    
    def get_throttles(self):
        from rest_framework.throttling import ScopedRateThrottle
        self.throttle_scope = 'register'
        return [ScopedRateThrottle()]
    
    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        
        refresh = RefreshToken.for_user(user)
        
        return Response({
            'user': UserSerializer(user).data,
            'refresh': str(refresh),
            'access': str(refresh.access_token),
        }, status=status.HTTP_201_CREATED)


class LogoutView(APIView):
    permission_classes = (IsAuthenticated,)
    
    def post(self, request):
        try:
            refresh_token = request.data.get("refresh")
            if refresh_token:
                token = RefreshToken(refresh_token)
                token.blacklist()
        except Exception:
            pass
        return Response({'message': 'Successfully logged out'}, status=status.HTTP_200_OK)


class HealthCheckView(APIView):
    permission_classes = (AllowAny,)
    
    def get(self, request):
        return Response({'status': 'healthy'}, status=status.HTTP_200_OK)


class EncryptedFileListView(generics.ListAPIView):
    serializer_class = EncryptedFileSerializer
    permission_classes = (IsAuthenticated,)
    
    def get_queryset(self):
        return EncryptedFile.objects.filter(owner=self.request.user)


class EncryptedFileUploadView(APIView):
    """Upload an encrypted container. Server never sees plaintext or passphrase."""
    permission_classes = (IsAuthenticated,)
    
    def post(self, request):
        serializer = EncryptedFileUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        
        uploaded_file = serializer.validated_data['file']
        label = serializer.validated_data.get('label', 'Encrypted Image')
        
        # Read all bytes (container is small, max 10MB image + overhead)
        file_content = uploaded_file.read()
        
        # Validate container structure before storing
        try:
            validate_container_header(file_content)
        except ValueError as e:
            return Response({'error': True, 'message': str(e)}, status=status.HTTP_400_BAD_REQUEST)
        
        # Enforce per-user quota
        storage_service = EncryptedStorageService()
        current_usage = storage_service.get_user_quota_usage(request.user)
        new_size = len(file_content)
        if current_usage + new_size > settings.PER_USER_QUOTA_BYTES:
            return Response(
                {'error': True, 'message': 'Storage quota exceeded (500 MiB limit)'},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            )
        
        # Save file with random name and create DB record atomically
        storage_key = storage_service.generate_storage_key()
        file_path = storage_service.storage_dir / storage_key
        
        try:
            with open(file_path, 'wb') as f:
                f.write(file_content)
            
            with transaction.atomic():
                encrypted_file = EncryptedFile.objects.create(
                    owner=request.user,
                    storage_key=storage_key,
                    container_size=len(file_content),
                    label=label
                )
            return Response(
                EncryptedFileSerializer(encrypted_file).data,
                status=status.HTTP_201_CREATED
            )
        except Exception:
            # Clean up partial file on failure
            if file_path.exists():
                try:
                    os.remove(file_path)
                except Exception:
                    pass
            return Response(
                {'error': True, 'message': 'Failed to save file'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )


class EncryptedFileDownloadView(APIView):
    permission_classes = (IsAuthenticated,)
    
    def get(self, request, file_id):
        try:
            encrypted_file = EncryptedFile.objects.get(id=file_id, owner=request.user)
        except EncryptedFile.DoesNotExist:
            return Response({'error': True, 'message': 'File not found'}, status=status.HTTP_404_NOT_FOUND)
        
        try:
            storage_service = EncryptedStorageService()
            file_content = storage_service.read_file(encrypted_file.storage_key)
            
            from django.http import HttpResponse
            response = HttpResponse(file_content, content_type='application/octet-stream')
            response['Content-Disposition'] = f'attachment; filename="{encrypted_file.id}.enc"'
            response['Content-Length'] = len(file_content)
            return response
        except Exception:
            return Response({'error': True, 'message': 'File not found'}, status=status.HTTP_404_NOT_FOUND)


class EncryptedFileDeleteView(APIView):
    permission_classes = (IsAuthenticated,)
    
    def delete(self, request, file_id):
        try:
            with transaction.atomic():
                encrypted_file = EncryptedFile.objects.select_for_update().get(id=file_id, owner=request.user)
                storage_service = EncryptedStorageService()
                storage_service.delete_file(encrypted_file.storage_key)
                encrypted_file.delete()
        except EncryptedFile.DoesNotExist:
            return Response({'error': True, 'message': 'File not found'}, status=status.HTTP_404_NOT_FOUND)
        
        return Response({'message': 'File deleted successfully'}, status=status.HTTP_200_OK)


class OpenCVEncryptView(APIView):
    """Encrypt an uploaded image using OpenCV chaotic permutation + diffusion."""
    permission_classes = (IsAuthenticated,)

    def post(self, request):
        uploaded_file = request.FILES.get('image')
        passphrase = request.data.get('passphrase', '')

        if not uploaded_file:
            return Response({'error': True, 'message': 'No image file provided.'}, status=status.HTTP_400_BAD_REQUEST)
        if not passphrase:
            return Response({'error': True, 'message': 'Passphrase is required.'}, status=status.HTTP_400_BAD_REQUEST)
        if uploaded_file.size > settings.MAX_ORIGINAL_IMAGE_SIZE:
            return Response({'error': True, 'message': 'Image exceeds 10 MiB limit.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            image_bytes = uploaded_file.read()
            result, perturbed_cipher = encrypt_image_with_avalanche(image_bytes, passphrase)
            report = build_encryption_report(result.original_img, result.cipher_img, perturbed_cipher)
        except ValueError as exc:
            return Response({'error': True, 'message': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        stem = Path(uploaded_file.name).stem or 'image'
        encoded = base64.b64encode(result.encrypted_png).decode('ascii')
        return Response({
            'encrypted_png_base64': encoded,
            'filename': f'{stem}_opencv_encrypted.png',
            'size_bytes': len(result.encrypted_png),
            'report': report,
        }, status=status.HTTP_200_OK)


class OpenCVDecryptView(APIView):
    """Decrypt an authenticated OpenCV-encrypted PNG back to the original image."""
    permission_classes = (IsAuthenticated,)

    def post(self, request):
        uploaded_file = request.FILES.get('image')
        passphrase = request.data.get('passphrase', '')

        if not uploaded_file:
            return Response({'error': True, 'message': 'No encrypted PNG file provided.'}, status=status.HTTP_400_BAD_REQUEST)
        if not passphrase:
            return Response({'error': True, 'message': 'Passphrase is required.'}, status=status.HTTP_400_BAD_REQUEST)
        if uploaded_file.size > settings.MAX_ENCRYPTED_CONTAINER_SIZE:
            return Response({'error': True, 'message': 'File exceeds size limit.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            encrypted_bytes = uploaded_file.read()
            result = decrypt_image_opencv(encrypted_bytes, passphrase)
        except ValueError as exc:
            return Response({'error': True, 'message': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        stem = Path(uploaded_file.name).stem.replace('_opencv_encrypted', '') or 'image'
        encoded = base64.b64encode(result.decrypted_png).decode('ascii')
        return Response({
            'decrypted_png_base64': encoded,
            'filename': f'{stem}_decrypted.png',
            'width': result.width,
            'height': result.height,
            'channels': result.channels,
            'size_bytes': len(result.decrypted_png),
        }, status=status.HTTP_200_OK)
