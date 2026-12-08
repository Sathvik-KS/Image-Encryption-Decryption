from rest_framework import serializers
from api.models import EncryptedFile


class EncryptedFileSerializer(serializers.ModelSerializer):
    class Meta:
        model = EncryptedFile
        fields = ('id', 'label', 'container_size', 'created_at')
        read_only_fields = ('id', 'container_size', 'created_at')


class EncryptedFileUploadSerializer(serializers.Serializer):
    file = serializers.FileField(required=True)
    label = serializers.CharField(max_length=100, required=False, default="Encrypted Image")
    
    def validate_file(self, value):
        from django.conf import settings
        if value.size > getattr(settings, 'MAX_ENCRYPTED_CONTAINER_SIZE', 12 * 1024 * 1024):
            raise serializers.ValidationError("Container file is too large.")
        return value
