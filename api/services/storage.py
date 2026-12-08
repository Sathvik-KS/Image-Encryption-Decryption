import os
import uuid
from django.conf import settings
from django.db.models import Sum


class EncryptedStorageService:
    """Handles secure storage of encrypted containers."""
    
    def __init__(self):
        self.storage_dir = settings.MEDIA_ROOT / 'encrypted'
        os.makedirs(self.storage_dir, exist_ok=True)
    
    def generate_storage_key(self):
        """Generate a server-side random filename to prevent guessing."""
        return f"{uuid.uuid4().hex}.enc"
    
    def save_file(self, uploaded_file):
        """Save encrypted container to disk with server-generated name."""
        storage_key = self.generate_storage_key()
        file_path = self.storage_dir / storage_key
        
        with open(file_path, 'wb+') as destination:
            for chunk in uploaded_file.chunks():
                destination.write(chunk)
        
        return storage_key, file_path.stat().st_size
    
    def get_file_path(self, storage_key):
        """Get path for a stored file with traversal protection."""
        # Prevent path traversal
        if os.path.sep in storage_key or (os.path.altsep and os.path.altsep in storage_key):
            raise ValueError("Invalid storage key")
        
        file_path = self.storage_dir / storage_key
        # Ensure the resolved path is within storage_dir
        if not str(file_path.resolve()).startswith(str(self.storage_dir.resolve())):
            raise ValueError("Invalid storage key")
        
        return file_path
    
    def read_file(self, storage_key):
        """Read encrypted container from disk."""
        file_path = self.get_file_path(storage_key)
        with open(file_path, 'rb') as f:
            return f.read()
    
    def delete_file(self, storage_key):
        """Delete encrypted container from disk."""
        try:
            file_path = self.get_file_path(storage_key)
            if file_path.exists():
                os.remove(file_path)
                return True
        except Exception:
            pass
        return False
    
    def get_user_quota_usage(self, user):
        """Calculate total storage used by user."""
        from api.models import EncryptedFile
        total = EncryptedFile.objects.filter(owner=user).aggregate(
            total=Sum('container_size')
        )['total']
        return total or 0
