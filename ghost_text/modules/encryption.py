"""
Ghost Text - Cryptographic Payload Preparation Engine
Implements military-grade AES-256-GCM authenticated encryption.
Handles key generation, unique 96-bit nonce generation, authentication tag verification,
tamper-evident envelope packaging, and zero-knowledge operational telemetry logging.
"""

import base64
import json
import os
import secrets
from datetime import datetime
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ghost_text.utils.helpers import crc32_checksum, from_base64, sha256_hash, to_base64
from ghost_text.utils.validators import ValidationError, validate_aes_key


PROTOCOL_VERSION = "1.0"
MAGIC_HEADER = "GHOST_TEXT_GCM"
NONCE_LENGTH_BYTES = 12   # 96-bit nonce recommended by NIST SP 800-38D
TAG_LENGTH_BYTES = 16     # 128-bit authentication tag
KEY_LENGTH_BYTES = 32     # 256-bit AES key


class EncryptionError(Exception):
    """Base exception for encryption-related failures."""
    pass


class DecryptionError(Exception):
    """Raised when decryption fails due to corrupted data, bad tag, or wrong key."""
    pass


class CorruptedPayloadError(DecryptionError):
    """Raised when the envelope structure or checksum is invalid."""
    pass


def generate_key() -> str:
    """
    Generate a cryptographically secure 256-bit (32-byte) AES key.
    Returns:
        Base64-encoded string representation of the 32-byte key.
    """
    raw_key = secrets.token_bytes(KEY_LENGTH_BYTES)
    return base64.b64encode(raw_key).decode('ascii')


def generate_key_hex() -> str:
    """Generate a 256-bit AES key as a 64-character hexadecimal string."""
    raw_key = secrets.token_bytes(KEY_LENGTH_BYTES)
    return raw_key.hex()


def encrypt_message(
    plaintext: str,
    key_input: Union[str, bytes],
    associated_data: Optional[bytes] = None
) -> Dict[str, Any]:
    """
    Encrypt a plaintext message using AES-256-GCM.
    
    Args:
        plaintext: The secret text message to encrypt.
        key_input: 32-byte key as Base64 string, Hex string, or raw bytes.
        associated_data: Optional additional authenticated data (AAD) bound to the ciphertext.
        
    Returns:
        Dictionary containing the full envelope:
            - magic: Protocol identifier
            - version: Protocol version
            - created_at: Timestamp
            - nonce_b64: Base64 12-byte nonce
            - ciphertext_b64: Base64 ciphertext + 16-byte GCM authentication tag
            - tag_length: 16
            - checksum: SHA-256 hash of ciphertext for quick tamper pre-check
            - payload_size: Size in bytes of the plaintext
            - raw_envelope_json: Serialized JSON string of the package
            - raw_envelope_b64: Base64-encoded serialized JSON string
    """
    if not isinstance(plaintext, str):
        raise EncryptionError("Plaintext must be a string.")
    if len(plaintext) == 0:
        raise EncryptionError("Plaintext message cannot be empty.")

    # Validate and normalize key
    if isinstance(key_input, bytes):
        if len(key_input) != KEY_LENGTH_BYTES:
            raise EncryptionError(f"Raw key must be exactly {KEY_LENGTH_BYTES} bytes.")
        raw_key = key_input
    else:
        try:
            raw_key = validate_aes_key(key_input)
        except ValidationError as e:
            raise EncryptionError(str(e))

    plaintext_bytes = plaintext.encode('utf-8')

    # Generate unique 96-bit nonce
    nonce = secrets.token_bytes(NONCE_LENGTH_BYTES)

    # Perform AES-GCM authenticated encryption
    try:
        aesgcm = AESGCM(raw_key)
        # AESGCM.encrypt appends the 16-byte authentication tag to the end of ciphertext
        ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext_bytes, associated_data)
    except Exception as e:
        raise EncryptionError(f"AES-GCM encryption failed: {str(e)}")

    nonce_b64 = to_base64(nonce)
    ciphertext_b64 = to_base64(ciphertext_and_tag)
    ct_checksum = sha256_hash(ciphertext_and_tag)
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')

    envelope = {
        "magic": MAGIC_HEADER,
        "version": PROTOCOL_VERSION,
        "created_at": timestamp,
        "nonce": nonce_b64,
        "ciphertext": ciphertext_b64,
        "tag_length": TAG_LENGTH_BYTES,
        "checksum": ct_checksum,
        "metadata": {
            "cipher": "AES-256-GCM",
            "plaintext_length": len(plaintext_bytes)
        }
    }

    raw_json = json.dumps(envelope, separators=(',', ':'))
    raw_b64 = to_base64(raw_json.encode('utf-8'))

    return {
        "magic": MAGIC_HEADER,
        "version": PROTOCOL_VERSION,
        "created_at": timestamp,
        "nonce_b64": nonce_b64,
        "ciphertext_b64": ciphertext_b64,
        "tag_length": TAG_LENGTH_BYTES,
        "checksum": ct_checksum,
        "payload_size": len(plaintext_bytes),
        "raw_envelope_json": raw_json,
        "raw_envelope_b64": raw_b64,
        "envelope_dict": envelope
    }


def decrypt_message(
    payload_input: Union[Dict[str, Any], str, bytes],
    key_input: Union[str, bytes],
    associated_data: Optional[bytes] = None
) -> str:
    """
    Authenticate and decrypt a Ghost Text payload envelope using AES-256-GCM.
    
    Args:
        payload_input: Either envelope dictionary, Base64 JSON string, raw JSON string, or bytes.
        key_input: 32-byte key as Base64 string, Hex string, or raw bytes.
        associated_data: Optional AAD if used during encryption.
        
    Returns:
        Decrypted original plaintext string.
        
    Raises:
        CorruptedPayloadError: Envelope corrupted or tampered.
        DecryptionError: Incorrect key or GCM authentication tag mismatch.
    """
    # 1. Parse payload envelope
    envelope: Dict[str, Any]
    if isinstance(payload_input, dict):
        envelope = payload_input
    elif isinstance(payload_input, bytes):
        try:
            # Try parsing as JSON directly or Base64-encoded JSON
            try:
                decoded_str = payload_input.decode('utf-8')
                if decoded_str.strip().startswith('{'):
                    envelope = json.loads(decoded_str)
                else:
                    # Might be Base64-encoded JSON
                    envelope = json.loads(from_base64(decoded_str).decode('utf-8'))
            except Exception:
                envelope = json.loads(from_base64(payload_input.decode('ascii')).decode('utf-8'))
        except Exception as e:
            raise CorruptedPayloadError(f"Failed to parse binary payload envelope: {str(e)}")
    elif isinstance(payload_input, str):
        clean_str = payload_input.strip()
        try:
            if clean_str.startswith('{'):
                envelope = json.loads(clean_str)
            else:
                envelope = json.loads(from_base64(clean_str).decode('utf-8'))
        except Exception as e:
            raise CorruptedPayloadError(f"Failed to decode or parse payload envelope: {str(e)}")
    else:
        raise CorruptedPayloadError("Unsupported payload input type.")

    # 2. Validate envelope integrity & structure
    if envelope.get("magic") != MAGIC_HEADER:
        raise CorruptedPayloadError(
            f"Invalid magic header '{envelope.get('magic')}'. Expected '{MAGIC_HEADER}'."
        )

    nonce_b64 = envelope.get("nonce")
    ciphertext_b64 = envelope.get("ciphertext")
    expected_checksum = envelope.get("checksum")

    if not nonce_b64 or not ciphertext_b64:
        raise CorruptedPayloadError("Payload envelope missing required nonce or ciphertext fields.")

    try:
        nonce = from_base64(nonce_b64)
        ciphertext_and_tag = from_base64(ciphertext_b64)
    except Exception as e:
        raise CorruptedPayloadError(f"Failed to decode Base64 cryptographic components: {str(e)}")

    if len(nonce) != NONCE_LENGTH_BYTES:
        raise CorruptedPayloadError(
            f"Invalid nonce length ({len(nonce)} bytes). Expected {NONCE_LENGTH_BYTES} bytes."
        )

    if len(ciphertext_and_tag) < TAG_LENGTH_BYTES:
        raise CorruptedPayloadError("Ciphertext payload is too short to contain a valid authentication tag.")

    # Checksum pre-validation
    if expected_checksum:
        actual_checksum = sha256_hash(ciphertext_and_tag)
        if actual_checksum != expected_checksum:
            raise CorruptedPayloadError(
                "Payload integrity checksum mismatch! The ciphertext has been modified or corrupted."
            )

    # 3. Validate decryption key
    if isinstance(key_input, bytes):
        if len(key_input) != KEY_LENGTH_BYTES:
            raise DecryptionError(f"Decryption key must be exactly {KEY_LENGTH_BYTES} bytes.")
        raw_key = key_input
    else:
        try:
            raw_key = validate_aes_key(key_input)
        except ValidationError as e:
            raise DecryptionError(str(e))

    # 4. Decrypt and verify GCM tag
    try:
        aesgcm = AESGCM(raw_key)
        decrypted_bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data)
        return decrypted_bytes.decode('utf-8')
    except InvalidTag:
        raise DecryptionError(
            "Authentication failed: Invalid encryption key or ciphertext has been tampered with."
        )
    except UnicodeDecodeError:
        raise DecryptionError(
            "Decryption succeeded cryptographically, but the output could not be decoded as UTF-8 text."
        )
    except Exception as e:
        raise DecryptionError(f"Decryption failed: {str(e)}")
