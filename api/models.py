from django.db import models
from django.contrib.auth.models import User
from django.core.validators import MinValueValidator
import uuid


class EncryptedFile(models.Model):
    """Stores metadata for encrypted container files. No plaintext filenames/MIME stored."""
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name='encrypted_files')
    storage_key = models.CharField(max_length=255, unique=True, help_text="Server-generated filename")
    container_size = models.BigIntegerField(validators=[MinValueValidator(1)])
    label = models.CharField(max_length=100, default="Encrypted Image", help_text="Neutral label only")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['owner', '-created_at']),
        ]
    
    def __str__(self):
        return f"{self.owner.username} - {self.label} ({self.container_size} bytes)"
