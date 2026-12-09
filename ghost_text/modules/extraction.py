"""
Ghost Text - Unified Carrier Extraction & Decryption Engine
Automatically identifies carrier format (Text vs Image), extracts hidden steganographic envelopes,
and performs authenticated AES-256-GCM decryption with comprehensive error handling.
"""

import io
import os
from typing import Any, Dict, Optional, Tuple, Union

from PIL import Image

from ghost_text.modules.encryption import (
    CorruptedPayloadError,
    DecryptionError,
    decrypt_message
)
from ghost_text.modules.image_steganography import (
    ImageIntegrityError,
    ImageStegoError,
    StegoHeaderNotFoundError,
    extract_payload_from_image
)
from ghost_text.modules.text_steganography import (
    IntegrityCheckFailedError,
    PayloadNotFoundError,
    TextStegoError,
    extract_payload_from_text
)


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
BMP_MAGIC = b"BM"


class ExtractionPipelineError(Exception):
    """Raised when the unified extraction pipeline fails."""
    pass


def identify_carrier_type(file_bytes: bytes, filename: str = "") -> str:
    """
    Automatically identify carrier type based on magic bytes and content heuristics.
    
    Returns:
        'IMAGE' for PNG/BMP, 'TEXT' for text documents, or 'UNKNOWN'.
    """
    if not file_bytes:
        return "UNKNOWN"

    # Check image magic bytes
    if file_bytes.startswith(PNG_MAGIC) or file_bytes.startswith(BMP_MAGIC):
        return "IMAGE"

    ext = os.path.splitext(filename.lower())[1] if filename else ""
    if ext in ['.png', '.bmp']:
        return "IMAGE"

    # Check if text
    if ext in ['.txt', '.log', '.csv', '.md', '.json', '.html', '.xml']:
        return "TEXT"

    # Attempt UTF-8 decoding heuristic
    try:
        sample = file_bytes[:4096].decode('utf-8')
        # Ensure no null bytes indicative of binary
        if '\x00' not in sample:
            return "TEXT"
    except UnicodeDecodeError:
        pass

    return "UNKNOWN"


def extract_from_carrier(
    file_bytes: bytes,
    filename: str = ""
) -> Tuple[str, str, Dict[str, Any]]:
    """
    Extract hidden encrypted payload from unknown carrier.
    
    Returns:
        Tuple of (carrier_type, raw_payload_str, metrics_dict).
        
    Raises:
        ExtractionPipelineError: Unsupported carrier or extraction failure.
    """
    carrier_type = identify_carrier_type(file_bytes, filename)

    if carrier_type == "IMAGE":
        try:
            pil_img = Image.open(io.BytesIO(file_bytes))
            payload_str, metrics = extract_payload_from_image(pil_img)
            return "IMAGE", payload_str, metrics
        except StegoHeaderNotFoundError as e:
            raise ExtractionPipelineError(f"Image Analysis: {str(e)}")
        except ImageIntegrityError as e:
            raise ExtractionPipelineError(f"Image Integrity Failure: {str(e)}")
        except Exception as e:
            raise ExtractionPipelineError(f"Image Extraction Failed: {str(e)}")

    elif carrier_type == "TEXT":
        try:
            text_content = file_bytes.decode('utf-8')
        except UnicodeDecodeError:
            try:
                text_content = file_bytes.decode('latin-1')
            except Exception as e:
                raise ExtractionPipelineError(f"Text Encoding Error: {str(e)}")

        try:
            payload_str, metrics = extract_payload_from_text(text_content)
            return "TEXT", payload_str, metrics
        except PayloadNotFoundError as e:
            raise ExtractionPipelineError(f"Text Analysis: {str(e)}")
        except IntegrityCheckFailedError as e:
            raise ExtractionPipelineError(f"Text Integrity Failure: {str(e)}")
        except Exception as e:
            raise ExtractionPipelineError(f"Text Extraction Failed: {str(e)}")

    else:
        # Try both sequentially as fallback
        try:
            pil_img = Image.open(io.BytesIO(file_bytes))
            payload_str, metrics = extract_payload_from_image(pil_img)
            return "IMAGE", payload_str, metrics
        except Exception:
            pass

        try:
            text_content = file_bytes.decode('utf-8')
            payload_str, metrics = extract_payload_from_text(text_content)
            return "TEXT", payload_str, metrics
        except Exception:
            pass

        raise ExtractionPipelineError(
            "Unsupported or unrecognized carrier format. Please upload a valid PNG/BMP image or UTF-8 text file."
        )


def decrypt_extracted_data(
    payload_str: str,
    key_input: str
) -> Tuple[str, Dict[str, Any]]:
    """
    Authenticate and decrypt payload using AES-256-GCM.
    
    Returns:
        Tuple of (recovered_plaintext, envelope_metadata).
        
    Raises:
        ExtractionPipelineError: Decryption or authentication failed.
    """
    try:
        plaintext = decrypt_message(payload_str, key_input)
        return plaintext, {"status": "AUTHENTICATED_AND_DECRYPTED"}
    except (DecryptionError, CorruptedPayloadError) as e:
        raise ExtractionPipelineError(str(e))
    except Exception as e:
        raise ExtractionPipelineError(f"Unexpected decryption error: {str(e)}")
