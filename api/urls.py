from django.urls import path
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework.decorators import api_view, throttle_classes
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.response import Response

from api.views import (
    RegisterView, LogoutView, HealthCheckView,
    EncryptedFileListView, EncryptedFileUploadView,
    EncryptedFileDownloadView, EncryptedFileDeleteView,
    OpenCVEncryptView, OpenCVDecryptView,
)


@api_view(['POST'])
@throttle_classes([ScopedRateThrottle])
def login_throttled(request, *args, **kwargs):
    from rest_framework.settings import api_settings
    # Set throttle scope
    request.throttle_scope = 'login'
    view = TokenObtainPairView()
    return view.post(request)


urlpatterns = [
    path('auth/register/', RegisterView.as_view(), name='register'),
    path('auth/login/', TokenObtainPairView.as_view(), name='login'),
    path('auth/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('auth/logout/', LogoutView.as_view(), name='logout'),
    path('health/', HealthCheckView.as_view(), name='health'),
    path('files/', EncryptedFileListView.as_view(), name='file-list'),
    path('files/upload/', EncryptedFileUploadView.as_view(), name='file-upload'),
    path('files/<uuid:file_id>/download/', EncryptedFileDownloadView.as_view(), name='file-download'),
    path('files/<uuid:file_id>/', EncryptedFileDeleteView.as_view(), name='file-delete'),
    path('opencv/encrypt/', OpenCVEncryptView.as_view(), name='opencv-encrypt'),
    path('opencv/decrypt/', OpenCVDecryptView.as_view(), name='opencv-decrypt'),
]
