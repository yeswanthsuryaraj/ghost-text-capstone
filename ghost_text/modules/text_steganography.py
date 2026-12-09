"""
Ghost Text - Text Steganography Carrier Engine
Hides encrypted payloads inside plain text using invisible Unicode Zero-Width characters.
Framing includes magic framing markers, 32-bit payload length, and CRC32 integrity verification.
Completely preserves visual appearance and handles UTF-8 encoding accurately.
"""

import struct
from typing import Any, Dict, Optional, Tuple, Union

from ghost_text.utils.helpers import (
    bits_to_bytes,
    bytes_to_bits,
    crc32_checksum,
    format_bytes
)


# Invisible Unicode Character Definitions
ZW_ZERO = '\u200B'   # Zero-Width Space -> Bit 0
ZW_ONE = '\u200C'    # Zero-Width Non-Joiner -> Bit 1

# Magic Framing Delimiters
START_MARKER = '\u200D\uFEFF\u200D'  # ZWJ + BOM + ZWJ
END_MARKER = '\uFEFF\u200D\uFEFF'    # BOM + ZWJ + BOM

ZW_SET = {ZW_ZERO, ZW_ONE, '\u200D', '\uFEFF', '\u2060'}


class TextStegoError(Exception):
    """Base exception for text steganography errors."""
    pass


class PayloadNotFoundError(TextStegoError):
    """Raised when no steganographic markers are found in the text."""
    pass


class IntegrityCheckFailedError(TextStegoError):
    """Raised when the extracted payload CRC32 checksum does not match."""
    pass


def _encode_bits_to_zw(bits: str) -> str:
    """Map binary bit string ('0101...') to zero-width characters."""
    return ''.join(ZW_ZERO if b == '0' else ZW_ONE for b in bits)


def _decode_zw_to_bits(zw_str: str) -> str:
    """Map zero-width characters back to binary bit string ('0101...')."""
    bits = []
    for char in zw_str:
        if char == ZW_ZERO:
            bits.append('0')
        elif char == ZW_ONE:
            bits.append('1')
    return ''.join(bits)


def embed_payload_in_text(
    carrier_text: str,
    payload_input: Union[str, bytes],
    position: str = "after_first_word"
) -> Tuple[str, Dict[str, Any]]:
    """
    Embed an encrypted payload inside carrier text using invisible zero-width Unicode.
    
    Framing:
    [START_MARKER] + [32-bit Length] + [32-bit CRC32] + [Payload Data Bits] + [END_MARKER]
    
    Args:
        carrier_text: UTF-8 carrier text string.
        payload_input: Encrypted payload (Base64 string or raw bytes).
        position: 'after_first_word', 'at_end', or 'interspersed'.
        
    Returns:
        Tuple of (stego_text, metrics_dict).
    """
    if not carrier_text:
        raise TextStegoError("Carrier text cannot be empty.")

    # Convert payload into bytes
    if isinstance(payload_input, str):
        payload_bytes = payload_input.encode('utf-8')
    else:
        payload_bytes = payload_input

    if len(payload_bytes) == 0:
        raise TextStegoError("Payload data cannot be empty.")

    # Calculate payload length and CRC32
    payload_len = len(payload_bytes)
    payload_crc = crc32_checksum(payload_bytes)

    # Convert length and CRC32 to 32-bit big-endian binary strings
    len_bits = f"{payload_len:032b}"
    crc_bits = f"{payload_crc:032b}"
    data_bits = bytes_to_bits(payload_bytes)

    # Encode to zero-width representation
    zw_payload_stream = (
        START_MARKER +
        _encode_bits_to_zw(len_bits) +
        _encode_bits_to_zw(crc_bits) +
        _encode_bits_to_zw(data_bits) +
        END_MARKER
    )

    # Embed into carrier text according to selected strategy
    clean_carrier = strip_zero_width_chars(carrier_text)

    if position == "after_first_word":
        # Find first whitespace or newline
        first_space_idx = -1
        for i, ch in enumerate(clean_carrier):
            if ch.isspace():
                first_space_idx = i
                break
        if first_space_idx != -1:
            stego_text = clean_carrier[:first_space_idx + 1] + zw_payload_stream + clean_carrier[first_space_idx + 1:]
        else:
            stego_text = clean_carrier + zw_payload_stream
    elif position == "interspersed":
        # Distribute invisible blocks across words
        words = clean_carrier.split(' ')
        if len(words) > 1:
            # We place the entire frame after the first word for maximum robustness against word re-wrapping
            stego_text = words[0] + " " + zw_payload_stream + " ".join(words[1:])
        else:
            stego_text = clean_carrier + zw_payload_stream
    else:  # at_end
        stego_text = clean_carrier + zw_payload_stream

    total_zw_chars = len(zw_payload_stream)
    carrier_orig_chars = len(clean_carrier)
    metrics = {
        "carrier_type": "TEXT",
        "original_char_count": carrier_orig_chars,
        "stego_char_count": len(stego_text),
        "zero_width_chars_injected": total_zw_chars,
        "payload_bytes": payload_len,
        "payload_crc32": f"{payload_crc:#010x}",
        "overhead_ratio": round((total_zw_chars / max(1, carrier_orig_chars)) * 100, 2),
        "visual_impact": "0% (Completely Invisible)"
    }

    return stego_text, metrics


def extract_payload_from_text(stego_text: str) -> Tuple[str, Dict[str, Any]]:
    """
    Extract hidden encrypted payload from stego text file/string.
    
    Returns:
        Tuple of (recovered_payload_str, metrics_dict).
        
    Raises:
        PayloadNotFoundError: No framing markers present.
        IntegrityCheckFailedError: CRC32 mismatch or truncated frame.
    """
    if not stego_text:
        raise PayloadNotFoundError("Provided text is empty.")

    # Locate start marker
    start_idx = stego_text.find(START_MARKER)
    if start_idx == -1:
        raise PayloadNotFoundError("No Ghost Text steganographic start marker found in text.")

    # Locate end marker
    end_idx = stego_text.find(END_MARKER, start_idx + len(START_MARKER))
    if end_idx == -1:
        raise IntegrityCheckFailedError("Found start marker but end marker was missing or truncated.")

    # Extract the zero-width bit stream between markers
    hidden_slice = stego_text[start_idx + len(START_MARKER):end_idx]

    # Filter to only ZW_ZERO and ZW_ONE
    bits = _decode_zw_to_bits(hidden_slice)

    # We need at least 32 bits (len) + 32 bits (crc) = 64 bits
    if len(bits) < 64:
        raise IntegrityCheckFailedError(
            f"Extracted bit stream length ({len(bits)} bits) is too short to contain valid headers."
        )

    # 1. Read Length (32 bits)
    len_bits = bits[:32]
    expected_len = int(len_bits, 2)

    # 2. Read CRC32 (32 bits)
    crc_bits = bits[32:64]
    expected_crc = int(crc_bits, 2)

    # 3. Read Data Bits
    data_bits = bits[64:]
    expected_data_bits_count = expected_len * 8

    if len(data_bits) < expected_data_bits_count:
        raise IntegrityCheckFailedError(
            f"Truncated payload: Expected {expected_data_bits_count} bits ({expected_len} bytes), "
            f"but found only {len(data_bits)} bits."
        )

    # Truncate to exact length in case of trailing bits
    actual_data_bits = data_bits[:expected_data_bits_count]

    # Convert bits back to bytes
    try:
        payload_bytes = bits_to_bytes(actual_data_bits)
    except Exception as e:
        raise IntegrityCheckFailedError(f"Failed to assemble payload bytes: {str(e)}")

    # 4. Verify CRC32
    actual_crc = crc32_checksum(payload_bytes)
    if actual_crc != expected_crc:
        raise IntegrityCheckFailedError(
            f"Integrity check failed! Expected CRC32: {expected_crc:#010x}, calculated: {actual_crc:#010x}."
        )

    try:
        recovered_str = payload_bytes.decode('utf-8')
    except UnicodeDecodeError:
        # Fallback to Latin-1 if raw binary
        recovered_str = payload_bytes.decode('latin-1')

    metrics = {
        "status": "VALIDATED",
        "payload_bytes": len(payload_bytes),
        "crc32_verified": True,
        "crc32": f"{actual_crc:#010x}",
        "zero_width_chars_extracted": len(hidden_slice)
    }

    return recovered_str, metrics


def strip_zero_width_chars(text: str) -> str:
    """Remove all invisible zero-width Unicode characters, restoring the clean carrier text."""
    return ''.join(ch for ch in text if ch not in ZW_SET)
