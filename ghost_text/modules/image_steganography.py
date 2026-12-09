"""
Ghost Text - Image Steganography Carrier Engine
Implements Least Significant Bit (LSB) embedding on RGB channels of PNG and BMP images.
Features pre-embedding capacity validation, 128-bit header with CRC32 integrity verification,
lossless PNG export, visual difference generation, and PSNR/MSE fidelity calculations.
"""

import io
import math
import struct
from typing import Any, Dict, Optional, Tuple, Union

import numpy as np
from PIL import Image

from ghost_text.utils.helpers import crc32_checksum, format_bytes


MAGIC_HEADER = b"GTX_IMG\x01"  # 8 bytes magic identifier & version 1
HEADER_FORMAT = ">8sII"        # 8 bytes magic, 4 bytes len, 4 bytes crc32 = 16 bytes
HEADER_SIZE_BYTES = struct.calcsize(HEADER_FORMAT)  # 16 bytes = 128 bits


class ImageStegoError(Exception):
    """Base exception for image steganography errors."""
    pass


class CapacityExceededError(ImageStegoError):
    """Raised when the payload is larger than the maximum capacity of the image."""
    pass


class StegoHeaderNotFoundError(ImageStegoError):
    """Raised when the carrier image does not contain a valid Ghost Text stego header."""
    pass


class ImageIntegrityError(ImageStegoError):
    """Raised when the extracted payload CRC32 does not match."""
    pass


def calculate_image_capacity(image: Image.Image) -> Dict[str, Any]:
    """
    Calculate maximum payload capacity for an image in bytes.
    Uses 1 bit per RGB channel (3 bits per pixel).
    """
    width, height = image.size
    total_pixels = width * height
    total_bits_available = total_pixels * 3  # R, G, B
    max_payload_bytes = (total_bits_available // 8) - HEADER_SIZE_BYTES
    max_payload_bytes = max(0, max_payload_bytes)

    return {
        "width": width,
        "height": height,
        "total_pixels": total_pixels,
        "total_bits_available": total_bits_available,
        "header_size_bytes": HEADER_SIZE_BYTES,
        "max_payload_bytes": max_payload_bytes,
        "max_payload_formatted": format_bytes(max_payload_bytes)
    }


def compute_image_metrics(orig_arr: np.ndarray, stego_arr: np.ndarray) -> Dict[str, float]:
    """
    Compute MSE and PSNR (Peak Signal-to-Noise Ratio) between original and stego image arrays.
    """
    diff = orig_arr.astype(np.float64) - stego_arr.astype(np.float64)
    mse = np.mean(diff ** 2)

    if mse == 0:
        psnr = 100.0  # Identical
    else:
        psnr = 10.0 * math.log10((255.0 ** 2) / mse)

    # Count modified pixels
    changed_pixels = np.sum(np.any(orig_arr != stego_arr, axis=-1))
    total_pixels = orig_arr.shape[0] * orig_arr.shape[1]
    change_pct = (changed_pixels / total_pixels) * 100.0

    return {
        "mse": round(float(mse), 6),
        "psnr": round(float(psnr), 2),
        "changed_pixels": int(changed_pixels),
        "total_pixels": int(total_pixels),
        "change_percentage": round(float(change_pct), 3)
    }


def generate_visual_difference_map(orig_img: Image.Image, stego_img: Image.Image, amplification: int = 50) -> Image.Image:
    """
    Generate an amplified visual difference map to clearly visualize modified LSBs.
    """
    orig_rgb = orig_img.convert("RGB")
    stego_rgb = stego_img.convert("RGB")

    orig_arr = np.array(orig_rgb, dtype=np.int16)
    stego_arr = np.array(stego_rgb, dtype=np.int16)

    diff = np.abs(orig_arr - stego_arr) * amplification
    diff = np.clip(diff, 0, 255).astype(np.uint8)

    return Image.fromarray(diff, mode="RGB")


def embed_payload_in_image(
    carrier_image: Image.Image,
    payload_input: Union[str, bytes]
) -> Tuple[Image.Image, Dict[str, Any]]:
    """
    Embed an encrypted payload inside an image using LSB steganography.
    
    Args:
        carrier_image: PIL Image (PNG or BMP, RGB or RGBA).
        payload_input: Payload as Base64 string or bytes.
        
    Returns:
        Tuple of (stego_image_pil, metrics_dict).
        
    Raises:
        CapacityExceededError: Payload exceeds maximum capacity.
        ImageStegoError: Embedding error.
    """
    if isinstance(payload_input, str):
        payload_bytes = payload_input.encode('utf-8')
    else:
        payload_bytes = payload_input

    payload_len = len(payload_bytes)
    if payload_len == 0:
        raise ImageStegoError("Payload cannot be empty.")

    # Convert to RGB to ensure standard 3-channel layout
    rgb_img = carrier_image.convert("RGB")
    width, height = rgb_img.size

    # Check capacity
    cap = calculate_image_capacity(rgb_img)
    if payload_len > cap["max_payload_bytes"]:
        raise CapacityExceededError(
            f"Payload size ({format_bytes(payload_len)}) exceeds image maximum capacity of "
            f"{format_bytes(cap['max_payload_bytes'])}. Image resolution is {width}x{height}."
        )

    # Build Header: [MAGIC: 8B][LEN: 4B][CRC32: 4B]
    payload_crc = crc32_checksum(payload_bytes)
    header_bytes = struct.pack(HEADER_FORMAT, MAGIC_HEADER, payload_len, payload_crc)
    full_data = header_bytes + payload_bytes

    # Convert full data to bits
    data_bits = ''.join(f"{byte:08b}" for byte in full_data)
    total_bits = len(data_bits)

    # Convert image to numpy array for fast manipulation
    img_array = np.array(rgb_img, dtype=np.uint8)
    flat_channels = img_array.reshape(-1)

    # Embed bits into flat RGB channels
    bit_array = np.array([int(b) for b in data_bits], dtype=np.uint8)
    
    # Replace LSB: clear 0th bit with & ~1, then | bit
    flat_channels[:total_bits] = (flat_channels[:total_bits] & ~1) | bit_array

    # Reshape back to image
    stego_array = flat_channels.reshape(img_array.shape)
    stego_image = Image.fromarray(stego_array, mode="RGB")

    # Calculate fidelity metrics
    orig_array = np.array(rgb_img, dtype=np.uint8)
    metrics = compute_image_metrics(orig_array, stego_array)
    metrics.update({
        "carrier_type": "IMAGE_PNG",
        "dimensions": f"{width}x{height}",
        "payload_bytes": payload_len,
        "payload_crc32": f"{payload_crc:#010x}",
        "capacity_used_pct": round((payload_len / cap["max_payload_bytes"]) * 100, 2),
        "fidelity_rating": "Near Perfect (Imperceptible)" if metrics["psnr"] > 60 else "Good"
    })

    return stego_image, metrics


def extract_payload_from_image(stego_image: Image.Image) -> Tuple[str, Dict[str, Any]]:
    """
    Extract hidden encrypted payload from an image carrier.
    
    Args:
        stego_image: PIL Image (PNG or BMP).
        
    Returns:
        Tuple of (recovered_payload_str, metrics_dict).
        
    Raises:
        StegoHeaderNotFoundError: Magic header missing.
        ImageIntegrityError: Checksum or length corruption.
    """
    rgb_img = stego_image.convert("RGB")
    width, height = rgb_img.size
    total_pixels = width * height
    total_bits_available = total_pixels * 3

    if total_bits_available < HEADER_SIZE_BYTES * 8:
        raise StegoHeaderNotFoundError("Image is too small to contain a Ghost Text header.")

    img_array = np.array(rgb_img, dtype=np.uint8)
    flat_channels = img_array.reshape(-1)

    # 1. Extract Header Bits (128 bits)
    header_bits_count = HEADER_SIZE_BYTES * 8
    header_lsbs = flat_channels[:header_bits_count] & 1
    
    # Pack bits to bytes
    header_bytes_list = bytearray()
    for i in range(0, header_bits_count, 8):
        byte_val = 0
        for bit in header_lsbs[i:i + 8]:
            byte_val = (byte_val << 1) | int(bit)
        header_bytes_list.append(byte_val)
    header_bytes = bytes(header_bytes_list)

    # Unpack header
    try:
        magic, payload_len, expected_crc = struct.unpack(HEADER_FORMAT, header_bytes)
    except Exception as e:
        raise StegoHeaderNotFoundError(f"Failed to unpack header: {str(e)}")

    if magic != MAGIC_HEADER:
        raise StegoHeaderNotFoundError(
            "No valid Ghost Text steganographic signature found in this image."
        )

    # Validate payload length sanity
    max_possible_payload = (total_bits_available // 8) - HEADER_SIZE_BYTES
    if payload_len > max_possible_payload or payload_len <= 0:
        raise ImageIntegrityError(
            f"Corrupted header: Payload length of {payload_len} bytes exceeds available capacity "
            f"of {max_possible_payload} bytes."
        )

    # 2. Extract Payload Bits
    payload_bits_count = payload_len * 8
    start_bit = header_bits_count
    end_bit = start_bit + payload_bits_count

    payload_lsbs = flat_channels[start_bit:end_bit] & 1

    payload_bytes_list = bytearray()
    for i in range(0, payload_bits_count, 8):
        byte_val = 0
        for bit in payload_lsbs[i:i + 8]:
            byte_val = (byte_val << 1) | int(bit)
        payload_bytes_list.append(byte_val)
    payload_bytes = bytes(payload_bytes_list)

    # 3. Verify CRC32
    actual_crc = crc32_checksum(payload_bytes)
    if actual_crc != expected_crc:
        raise ImageIntegrityError(
            f"Image payload CRC32 integrity check failed! Expected {expected_crc:#010x}, got {actual_crc:#010x}. "
            f"Image may have been compressed, cropped, or modified."
        )

    try:
        payload_str = payload_bytes.decode('utf-8')
    except UnicodeDecodeError:
        payload_str = payload_bytes.decode('latin-1')

    metrics = {
        "status": "VALIDATED",
        "carrier_type": "IMAGE",
        "dimensions": f"{width}x{height}",
        "payload_bytes": payload_len,
        "crc32_verified": True,
        "crc32": f"{actual_crc:#010x}"
    }

    return payload_str, metrics
