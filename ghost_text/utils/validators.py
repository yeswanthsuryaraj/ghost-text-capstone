"""
Ghost Text - Input Validation and Security Sanity Checks
Validates encryption keys, file sizes, payload frames, and carrier constraints.
"""

import base64
import re
from typing import Tuple


MAX_TEXT_SIZE_BYTES = 10 * 1024 * 1024     # 10 MB
MAX_IMAGE_SIZE_BYTES = 25 * 1024 * 1024    # 25 MB
ALLOWED_IMAGE_EXTENSIONS = {'.png', '.bmp'}


class ValidationError(Exception):
    """Raised when validation fails."""
    pass


def validate_aes_key(key_input: str) -> bytes:
    """
    Validate and convert user key input into 32 raw bytes (AES-256).
    Supports:
      - 32-byte Base64 encoded string (approx 43-44 chars)
      - 64-character hexadecimal string
    """
    if not key_input or not isinstance(key_input, str):
        raise ValidationError("Key cannot be empty.")

    clean_key = key_input.strip()

    # Check Hex format (64 hex characters)
    if len(clean_key) == 64 and all(c in '0123456789abcdefABCDEF' for c in clean_key):
        try:
            raw_key = bytes.fromhex(clean_key)
            if len(raw_key) == 32:
                return raw_key
        except ValueError:
            pass

    # Check Base64 format
    try:
        # Add padding if needed
        pad_len = len(clean_key) % 4
        if pad_len != 0:
            clean_key += '=' * (4 - pad_len)
        raw_key = base64.b64decode(clean_key)
        if len(raw_key) == 32:
            return raw_key
        raise ValidationError(
            f"Decoded key length is {len(raw_key)} bytes ({len(raw_key)*8} bits). "
            f"AES-256 requires exactly 32 bytes (256 bits)."
        )
    except Exception as e:
        if isinstance(e, ValidationError):
            raise
        raise ValidationError(
            "Invalid key format. Please provide a valid 32-byte Base64 string "
            "or 64-character Hexadecimal string."
        )


def validate_carrier_text(text: str) -> bool:
    """Validate carrier text size and encoding."""
    if not text or len(text.strip()) == 0:
        raise ValidationError("Carrier text cannot be empty.")
    encoded = text.encode('utf-8')
    if len(encoded) > MAX_TEXT_SIZE_BYTES:
        raise ValidationError(f"Carrier text exceeds maximum limit of {MAX_TEXT_SIZE_BYTES // (1024*1024)} MB.")
    return True


def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent directory traversal attacks."""
    cleaned = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', filename)
    # Strip any leading slashes or dots
    cleaned = cleaned.lstrip('./\\')
    return cleaned if cleaned else "stego_artifact"
