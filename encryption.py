import os
from cryptography.fernet import Fernet

# Load the encryption key from environment variables
encryption_key = os.environ.get("DATA_ENCRYPTION_KEY")

if not encryption_key:
    raise RuntimeError(
        "DATA_ENCRYPTION_KEY is not configured."
    )

cipher = Fernet(encryption_key.encode("utf-8"))


def encrypt_data(value):
    """Encrypt confidential text before database storage."""
    return cipher.encrypt(
        value.encode("utf-8")
    ).decode("utf-8")


def decrypt_data(value):
    """Decrypt confidential text for authorised display."""
    return cipher.decrypt(
        value.encode("utf-8")
    ).decode("utf-8")