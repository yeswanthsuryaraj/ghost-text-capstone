"""
Ghost Text - Helper Utilities
Cryptographic hashing, byte/bit manipulation, encoding/decoding, and synthetic generators.
"""

import base64
import hashlib
import io
import os
import secrets
import struct
import zlib
from datetime import datetime
from typing import Tuple, Union
from PIL import Image, ImageDraw


def sha256_hash(data: Union[bytes, str]) -> str:
    """Compute SHA-256 hex digest of bytes or string."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def crc32_checksum(data: bytes) -> int:
    """Compute 32-bit CRC checksum."""
    return zlib.crc32(data) & 0xFFFFFFFF


def to_base64(data: bytes) -> str:
    """Encode bytes to standard Base64 string."""
    return base64.b64encode(data).decode('ascii')


def from_base64(b64_str: str) -> bytes:
    """Decode standard Base64 string to bytes."""
    # Handle possible whitespace or line breaks
    cleaned = b64_str.strip().replace("\n", "").replace("\r", "")
    # Add padding if needed
    missing_padding = len(cleaned) % 4
    if missing_padding:
        cleaned += '=' * (4 - missing_padding)
    return base64.b64decode(cleaned)


def bytes_to_bits(data: bytes) -> str:
    """Convert bytes into a binary string representation ('0101...')."""
    return ''.join(f'{byte:08b}' for byte in data)


def bits_to_bytes(bits: str) -> bytes:
    """Convert a binary string ('0101...') back into bytes."""
    if len(bits) % 8 != 0:
        raise ValueError(f"Bit string length ({len(bits)}) is not a multiple of 8.")
    byte_array = bytearray()
    for i in range(0, len(bits), 8):
        byte_array.append(int(bits[i:i + 8], 2))
    return bytes(byte_array)


def format_bytes(num_bytes: int) -> str:
    """Format byte count into human-readable string (KB, MB, GB)."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:3.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} TB"


def get_timestamp() -> str:
    """Get current UTC timestamp in ISO 8601 format."""
    return datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')


def generate_sample_carrier_text() -> str:
    """Generate professional realistic academic/enterprise carrier text."""
    return (
        "QUARTERLY INFRASTRUCTURE SECURITY REVIEW\n"
        "Project: Project Horizon Cloud Migration\n"
        "Department: Enterprise Architecture & Information Security\n\n"
        "1. Executive Summary\n"
        "The preliminary assessment of the cloud perimeter indicates standard compliance with "
        "NIST Special Publication 800-53 controls. Identity provider federation tests were completed "
        "without critical vulnerabilities identified during automated penetration testing rounds.\n\n"
        "2. Network Topology & Microsegmentation\n"
        "Ingress filtering across VPC gateway endpoints enforces strict mutual TLS (mTLS) for all "
        "service-to-service RPC invocations. Latency benchmarks demonstrate negligible overhead across "
        "multi-region database replica synchronization channels.\n\n"
        "3. Future Milestones\n"
        "Key rotation schedules will proceed in accordance with standard operating procedures. Next "
        "cycle audits are scheduled for Q3 review.\n"
    )


def generate_sample_carrier_image(width: int = 400, height: int = 300) -> Image.Image:
    """Generate a high-quality synthetic carrier image with gradient & patterns."""
    img = Image.new("RGB", (width, height))
    draw = ImageDraw.Draw(img)

    # Draw smooth tech gradient
    for y in range(height):
        r = int(15 + (y / height) * 40)
        g = int(25 + (y / height) * 60)
        b = int(60 + (y / height) * 120)
        draw.line([(0, y), (width, y)], fill=(r, g, b))

    # Add geometric tech grid
    for x in range(0, width, 40):
        draw.line([(x, 0), (x, height)], fill=(40, 70, 140, 100), width=1)
    for y in range(0, height, 40):
        draw.line([(0, y), (width, y)], fill=(40, 70, 140, 100), width=1)

    # Add central tech emblem
    center_x, center_y = width // 2, height // 2
    draw.ellipse(
        [center_x - 60, center_y - 60, center_x + 60, center_y + 60],
        outline=(0, 220, 255),
        width=3
    )
    draw.ellipse(
        [center_x - 35, center_y - 35, center_x + 35, center_y + 35],
        outline=(160, 90, 255),
        width=2
    )
    return img
