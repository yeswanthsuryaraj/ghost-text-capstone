"""
Unit Tests for Text Steganography Engine
"""

import unittest
from ghost_text.modules.text_steganography import (
    IntegrityCheckFailedError,
    PayloadNotFoundError,
    TextStegoError,
    embed_payload_in_text,
    extract_payload_from_text,
    strip_zero_width_chars
)
from ghost_text.utils.helpers import generate_sample_carrier_text


class TestTextSteganography(unittest.TestCase):

    def setUp(self):
        self.carrier = generate_sample_carrier_text()
        self.payload = "eyJtYWdpYyI6ICJHT1NUX1RFWFQifQ=="  # Sample b64 payload

    def test_text_embed_and_extract_success(self):
        """Test embedding encrypted payload into text and recovering exact payload."""
        stego_text, metrics = embed_payload_in_text(self.carrier, self.payload)
        
        self.assertGreater(metrics["zero_width_chars_injected"], 0)
        self.assertEqual(metrics["payload_bytes"], len(self.payload.encode('utf-8')))

        # Extract
        recovered, ext_metrics = extract_payload_from_text(stego_text)
        self.assertEqual(recovered, self.payload)
        self.assertTrue(ext_metrics["crc32_verified"])

    def test_visual_preservation(self):
        """Test that removing zero-width characters restores exact original carrier text."""
        stego_text, _ = embed_payload_in_text(self.carrier, self.payload)
        cleaned = strip_zero_width_chars(stego_text)
        self.assertEqual(cleaned, self.carrier)

    def test_missing_marker_raises_error(self):
        """Test extraction from normal clean text without stego markers raises PayloadNotFoundError."""
        with self.assertRaises(PayloadNotFoundError):
            extract_payload_from_text(self.carrier)

    def test_corrupted_payload_crc_mismatch(self):
        """Test that modifying hidden zero-width bits triggers an integrity check error."""
        stego_text, _ = embed_payload_in_text(self.carrier, self.payload)
        
        # Corrupt stego text by replacing one zero-width char with another
        # Find first ZW_ZERO ('\u200B') and flip to ZW_ONE ('\u200C')
        idx = stego_text.find('\u200B')
        if idx != -1:
            corrupted_text = stego_text[:idx] + '\u200C' + stego_text[idx + 1:]
            with self.assertRaises((IntegrityCheckFailedError, TextStegoError)):
                extract_payload_from_text(corrupted_text)

    def test_empty_carrier_rejected(self):
        """Test rejection of empty carrier text."""
        with self.assertRaises(TextStegoError):
            embed_payload_in_text("", self.payload)


if __name__ == '__main__':
    unittest.main()
