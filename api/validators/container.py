import struct


MAGIC = b'IMGCRYPT'
MAGIC_LEN = 8


def validate_container_header(data):
    """
    Validate basic container structure without decrypting.
    Checks magic bytes and basic format constraints.
    """
    if len(data) < 63 + 16:  # minimum possible size
        raise ValueError("Container too small")
    
    if data[:MAGIC_LEN] != MAGIC:
        raise ValueError("Invalid container format")
    
    # Check format version
    format_version = struct.unpack('>H', data[8:10])[0]
    if format_version != 1:
        raise ValueError("Unsupported container version")
    
    # Check basic constraints
    salt_len = data[23]
    if salt_len < 16 or salt_len > 64:
        raise ValueError("Invalid salt length")
    
    kdf_mem_kib = struct.unpack('>I', data[12:16])[0]
    if kdf_mem_kib < 19456 or kdf_mem_kib > 262144:
        raise ValueError("Invalid KDF parameters")
    
    return True
