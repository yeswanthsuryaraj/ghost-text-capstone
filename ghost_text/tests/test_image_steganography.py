"""
Unit Tests for Image Steganography Engine
"""

import io
import unittest
from PIL import Image
from ghost_text.modules.image_steganography import (
    CapacityExceededError,
    ImageIntegrityError,
    StegoHeaderNotFoundError,
    calculate_image_capacity,
    embed_payload_in_image,
    extract_payload_from_image,
    generate_visual_difference_map
)
from ghost_text.utils.helpers import generate_sample_carrier_image


class TestImageSteganography(unittest.TestCase):

    def setUp(self):
        self.carrier_img = generate_sample_carrier_image(width=100, height=80)
        self.payload = "GHOST_TEXT_ENCRYPTED_PAYLOAD_TEST_DATA_1234567890"

    def test_image_embed_and_extract_success(self):
        """Test LSB embedding and exact recovery from PNG image."""
        stego_img, metrics = embed_payload_in_image(self.carrier_img, self.payload)
        
        self.assertEqual(metrics["carrier_type"], "IMAGE_PNG")
        self.assertGreater(metrics["psnr"], 60.0)  # High visual fidelity
        self.assertLess(metrics["mse"], 0.1)

        # Extract
        recovered, ext_metrics = extract_payload_from_image(stego_img)
        self.assertEqual(recovered, self.payload)
        self.assertTrue(ext_metrics["crc32_verified"])

    def test_capacity_exceeded_error(self):
        """Test that embedding payload larger than image capacity raises CapacityExceededError."""
        tiny_img = Image.new("RGB", (10, 10))  # 100 pixels = 300 bits = ~37 bytes (minus 16B header = 21B cap)
        giant_payload = "A" * 500
        with self.assertRaises(CapacityExceededError):
            embed_payload_in_image(tiny_img, giant_payload)

    def test_clean_image_extraction_fails(self):
        """Test that extracting from an un-stegoed image raises StegoHeaderNotFoundError."""
        clean_img = Image.new("RGB", (50, 50), color=(100, 150, 200))
        with self.assertRaises(StegoHeaderNotFoundError):
            extract_payload_from_image(clean_img)

    def test_visual_difference_generation(self):
        """Test that visual difference map is successfully generated."""
        stego_img, _ = embed_payload_in_image(self.carrier_img, self.payload)
        diff_img = generate_visual_difference_map(self.carrier_img, stego_img)
        self.assertIsInstance(diff_img, Image.Image)
        self.assertEqual(diff_img.size, self.carrier_img.size)


if __name__ == '__main__':
    unittest.main()
