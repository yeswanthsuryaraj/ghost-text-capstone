"""
End-to-End Integration Tests for Ghost Text
Tests the complete multi-carrier lifecycle:
Plaintext -> AES-256-GCM -> Steganography -> Extraction -> Decryption
"""

import io
import unittest
from PIL import Image

from ghost_text.modules.encryption import (
    DecryptionError,
    decrypt_message,
    encrypt_message,
    generate_key
)
from ghost_text.modules.extraction import (
    ExtractionPipelineError,
    decrypt_extracted_data,
    extract_from_carrier,
    identify_carrier_type
)
from ghost_text.modules.image_steganography import embed_payload_in_image
from ghost_text.modules.text_steganography import embed_payload_in_text
from ghost_text.utils.helpers import (
    generate_sample_carrier_image,
    generate_sample_carrier_text
)


class TestEndToEndWorkflows(unittest.TestCase):

    def setUp(self):
        self.secret_message = "CRITICAL DEFENSE BRIEF: Project Ghost Text validation token #8841-Alpha."
        self.key = generate_key()

    def test_text_carrier_full_lifecycle(self):
        """End-to-end test: Plaintext -> AES-256-GCM -> Text Stego -> Unified Extraction -> AES Decrypt."""
        # 1. Encrypt message
        enc_res = encrypt_message(self.secret_message, self.key)
        self.assertIn("raw_envelope_b64", enc_res)

        # 2. Embed into text carrier
        carrier_text = generate_sample_carrier_text()
        stego_text, embed_metrics = embed_payload_in_text(carrier_text, enc_res["raw_envelope_b64"])
        self.assertGreater(embed_metrics["zero_width_chars_injected"], 0)

        # 3. Simulate file upload bytes
        stego_bytes = stego_text.encode('utf-8')
        carrier_type = identify_carrier_type(stego_bytes, "quarterly_brief.txt")
        self.assertEqual(carrier_type, "TEXT")

        # 4. Extract from carrier
        extracted_type, raw_payload, ext_metrics = extract_from_carrier(stego_bytes, "quarterly_brief.txt")
        self.assertEqual(extracted_type, "TEXT")
        self.assertEqual(raw_payload, enc_res["raw_envelope_b64"])

        # 5. Decrypt using key
        recovered_plaintext, dec_meta = decrypt_extracted_data(raw_payload, self.key)
        self.assertEqual(recovered_plaintext, self.secret_message)
        self.assertEqual(dec_meta["status"], "AUTHENTICATED_AND_DECRYPTED")

    def test_image_carrier_full_lifecycle(self):
        """End-to-end test: Plaintext -> AES-256-GCM -> Image Stego -> Unified Extraction -> AES Decrypt."""
        # 1. Encrypt message
        enc_res = encrypt_message(self.secret_message, self.key)

        # 2. Embed into image carrier
        carrier_img = generate_sample_carrier_image(200, 200)
        stego_img, img_metrics = embed_payload_in_image(carrier_img, enc_res["raw_envelope_b64"])
        self.assertGreater(img_metrics["psnr"], 60.0)

        # 3. Save as PNG bytes
        img_buffer = io.BytesIO()
        stego_img.save(img_buffer, format="PNG")
        stego_bytes = img_buffer.getvalue()

        # 4. Detect carrier type
        carrier_type = identify_carrier_type(stego_bytes, "architecture.png")
        self.assertEqual(carrier_type, "IMAGE")

        # 5. Extract from carrier
        extracted_type, raw_payload, ext_metrics = extract_from_carrier(stego_bytes, "architecture.png")
        self.assertEqual(extracted_type, "IMAGE")
        self.assertEqual(raw_payload, enc_res["raw_envelope_b64"])

        # 6. Decrypt
        recovered_plaintext, dec_meta = decrypt_extracted_data(raw_payload, self.key)
        self.assertEqual(recovered_plaintext, self.secret_message)

    def test_wrong_key_fails_cleanly(self):
        """Test that supplying an incorrect key yields a clean, descriptive authentication error."""
        enc_res = encrypt_message(self.secret_message, self.key)
        wrong_key = generate_key()

        with self.assertRaises(ExtractionPipelineError):
            decrypt_extracted_data(enc_res["raw_envelope_b64"], wrong_key)

    def test_corrupted_file_handling(self):
        """Test extraction from random corrupted binary data fails with clean ExtractionPipelineError."""
        corrupted_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00\xFF" * 100
        with self.assertRaises(ExtractionPipelineError):
            extract_from_carrier(corrupted_bytes, "corrupted.png")


if __name__ == '__main__':
    unittest.main()
