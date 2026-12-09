"""
Ghost Text - Heuristic Steganalysis Engine
Provides rule-based and statistical steganalysis for text and image carriers.
Features Chi-Square (PoV) analysis, LSB Shannon entropy calculation, zero-width character inspection,
visual bitplane extraction, and file format anomaly detection.
Clearly emphasizes probabilistic heuristic indicators over absolute cryptographic proof.
"""

import collections
import io
import math
import os
import struct
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from PIL import Image

from ghost_text.modules.text_steganography import (
    END_MARKER,
    START_MARKER,
    ZW_ONE,
    ZW_SET,
    ZW_ZERO
)
from ghost_text.utils.helpers import sha256_hash


class SteganalysisEngine:
    """Multi-carrier steganalysis analyzer."""

    @staticmethod
    def calculate_shannon_entropy(data: Union[bytes, str, np.ndarray]) -> float:
        """
        Calculate Shannon entropy in bits per symbol (0.0 to 8.0 for bytes, 0.0 to 1.0 for binary).
        """
        if isinstance(data, str):
            data = data.encode('utf-8', errors='ignore')
        elif isinstance(data, np.ndarray):
            data = data.tobytes()

        if len(data) == 0:
            return 0.0

        counts = collections.Counter(data)
        total = len(data)
        entropy = 0.0
        for count in counts.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @classmethod
    def analyze_text(cls, text_content: str) -> Dict[str, Any]:
        """
        Perform deep text steganalysis for invisible Unicode zero-width sequences.
        """
        total_chars = len(text_content)
        if total_chars == 0:
            return {
                "carrier_type": "TEXT",
                "risk_score": 0.0,
                "severity": "LOW",
                "indicators": ["Empty text file"],
                "zero_width_count": 0,
                "zero_width_ratio": 0.0,
                "entropy": 0.0
            }

        # Count zero-width characters
        zw_counts = {ch: text_content.count(ch) for ch in ZW_SET}
        total_zw = sum(zw_counts.values())
        zw_ratio = total_zw / total_chars

        # Look for framing markers
        has_start_marker = START_MARKER in text_content
        has_end_marker = END_MARKER in text_content

        # Shannon entropy
        visible_text = ''.join(c for c in text_content if c not in ZW_SET)
        overall_entropy = cls.calculate_shannon_entropy(text_content)

        indicators = []
        risk_score = 0.0

        if total_zw > 0:
            indicators.append(f"Detected {total_zw} invisible Unicode zero-width characters.")
            if total_zw > 50:
                risk_score += 40.0
            elif total_zw > 10:
                risk_score += 25.0
            else:
                risk_score += 15.0

        if zw_ratio > 0.05:
            indicators.append(f"Unusually high zero-width character density ({zw_ratio * 100:.2f}% of text).")
            risk_score += 25.0

        if has_start_marker and has_end_marker:
            indicators.append("Confirmed Ghost Text steganographic framing markers (Start & End tags found).")
            risk_score += 35.0
        elif has_start_marker or has_end_marker:
            indicators.append("Partial steganographic framing marker detected.")
            risk_score += 20.0

        risk_score = min(100.0, max(0.0, risk_score))

        severity = (
            "CRITICAL" if risk_score >= 75
            else "HIGH" if risk_score >= 50
            else "MEDIUM" if risk_score >= 30
            else "LOW"
        )

        return {
            "carrier_type": "TEXT",
            "total_chars": total_chars,
            "visible_chars": len(visible_text),
            "zero_width_count": total_zw,
            "zero_width_ratio": round(zw_ratio, 4),
            "zw_breakdown": {f"U+{ord(k):04X}": v for k, v in zw_counts.items() if v > 0},
            "has_framing_markers": has_start_marker and has_end_marker,
            "shannon_entropy": round(overall_entropy, 3),
            "risk_score": round(risk_score, 1),
            "severity": severity,
            "indicators": indicators if indicators else ["No steganographic zero-width anomalies detected."],
            "disclaimer": "Heuristic Steganalysis: Character distribution anomaly detection. Confirms hidden Unicode streams."
        }

    @classmethod
    def analyze_image(cls, image_input: Union[Image.Image, bytes]) -> Dict[str, Any]:
        """
        Perform heuristic image steganalysis on PNG/BMP images.
        Calculates Chi-Square distribution on Pairs of Values, LSB bitplane entropy,
        and extracts visual LSB plane.
        """
        if isinstance(image_input, bytes):
            img = Image.open(io.BytesIO(image_input))
            raw_bytes_len = len(image_input)
            has_raw = True
            raw_bytes = image_input
        else:
            img = image_input
            has_raw = False
            raw_bytes = b""
            raw_bytes_len = 0

        rgb_img = img.convert("RGB")
        width, height = rgb_img.size
        img_arr = np.array(rgb_img, dtype=np.uint8)

        # 1. Extract LSB plane
        lsb_plane = img_arr & 1
        flat_lsbs = lsb_plane.reshape(-1)

        # 2. Compute LSB Shannon Entropy
        # For a single bit stream, max entropy is 1.0 bit
        p1 = float(np.mean(flat_lsbs))
        p0 = 1.0 - p1
        if p0 == 0 or p1 == 0:
            lsb_entropy = 0.0
        else:
            lsb_entropy = -(p0 * math.log2(p0) + p1 * math.log2(p1))

        # 3. Chi-Square (Pairs of Values - PoV) Attack
        # Pairs: (0,1), (2,3), ..., (254, 255)
        # Natural images have distinct frequencies; LSB replacement makes them equal.
        chi_sq_stat = 0.0
        degrees_of_freedom = 0
        flat_pixels = img_arr.reshape(-1)
        hist = np.bincount(flat_pixels, minlength=256)

        for i in range(0, 256, 2):
            count_even = hist[i]
            count_odd = hist[i + 1]
            total_pair = count_even + count_odd
            if total_pair > 10:  # Threshold to avoid tiny sample noise
                expected = total_pair / 2.0
                chi_sq_stat += ((count_even - expected) ** 2) / expected + ((count_odd - expected) ** 2) / expected
                degrees_of_freedom += 1

        # Normalized Chi-Square metric
        reduced_chi_sq = (chi_sq_stat / degrees_of_freedom) if degrees_of_freedom > 0 else 1.0

        # 4. Check for Ghost Text signature in header
        has_ghost_header = False
        try:
            # First 8 bytes of LSBs
            header_bits = flat_lsbs[:128]
            hbytes = bytearray()
            for bidx in range(0, 128, 8):
                val = 0
                for bit in header_bits[bidx:bidx + 8]:
                    val = (val << 1) | int(bit)
                hbytes.append(val)
            if bytes(hbytes).startswith(b"GTX_IMG"):
                has_ghost_header = True
        except Exception:
            pass

        # 5. Check for trailing data (PNG overlay / appended data after IEND chunk)
        trailing_data_detected = False
        trailing_bytes_count = 0
        if has_raw and raw_bytes.startswith(b"\x89PNG"):
            iend_idx = raw_bytes.find(b"IEND")
            if iend_idx != -1:
                # IEND chunk has 4 bytes 'IEND' + 4 bytes CRC = 8 bytes
                expected_end = iend_idx + 8
                if len(raw_bytes) > expected_end + 4:
                    trailing_data_detected = True
                    trailing_bytes_count = len(raw_bytes) - expected_end

        # Scoring heuristics
        risk_score = 0.0
        indicators = []

        if has_ghost_header:
            indicators.append("Confirmed Ghost Text LSB steganographic signature ('GTX_IMG') in pixel channels.")
            risk_score += 65.0

        # LSB bitplane entropy check
        # Typical natural images: LSB entropy is between 0.65 and 0.94 due to visual coherence.
        # Encrypted ciphertext pushes LSB entropy to 0.985 - 1.000.
        if lsb_entropy > 0.995:
            indicators.append(f"Extremely high LSB bitplane entropy ({lsb_entropy:.4f} / 1.000), indicating pseudorandom distribution.")
            risk_score += 25.0
        elif lsb_entropy > 0.980:
            indicators.append(f"Elevated LSB bitplane entropy ({lsb_entropy:.4f} / 1.000).")
            risk_score += 15.0

        # Chi-Square PoV equalization
        # In pure stego LSB, reduced chi-square drops significantly towards 0
        if reduced_chi_sq < 0.25 and lsb_entropy > 0.95:
            indicators.append(f"Pairs-of-Values equalization detected (Reduced Chi-Square: {reduced_chi_sq:.3f}).")
            risk_score += 20.0

        if trailing_data_detected:
            indicators.append(f"Suspicious trailing overlay payload detected after PNG EOF ({trailing_bytes_count} bytes).")
            risk_score += 30.0

        risk_score = min(100.0, max(0.0, risk_score))
        severity = (
            "CRITICAL" if risk_score >= 75
            else "HIGH" if risk_score >= 50
            else "MEDIUM" if risk_score >= 30
            else "LOW"
        )

        return {
            "carrier_type": "IMAGE",
            "resolution": f"{width}x{height}",
            "total_pixels": width * height,
            "lsb_entropy": round(lsb_entropy, 4),
            "lsb_ones_ratio": round(p1, 4),
            "reduced_chi_square": round(reduced_chi_sq, 4),
            "has_ghost_header": has_ghost_header,
            "trailing_data_detected": trailing_data_detected,
            "trailing_bytes": trailing_bytes_count,
            "risk_score": round(risk_score, 1),
            "severity": severity,
            "indicators": indicators if indicators else ["No suspicious LSB anomalies or steganographic signatures detected."],
            "disclaimer": "Heuristic Steganalysis: Statistical indicators (Chi-Square, LSB entropy) identify anomalous randomness. Heuristic analysis provides probabilistic indicators rather than definitive cryptographic proof."
        }

    @staticmethod
    def extract_visual_lsb_plane(img: Image.Image) -> Image.Image:
        """
        Extract the 0th bit plane as a displayable black & white image (visual attack).
        Visual attack reveals noise vs structural coherence.
        """
        rgb_img = img.convert("RGB")
        arr = np.array(rgb_img, dtype=np.uint8)
        lsb = (arr & 1) * 255
        return Image.fromarray(lsb.astype(np.uint8), mode="RGB")
