"""
Unit Tests for Cryptographic Engine (AES-256-GCM)
"""

import unittest
from ghost_text.modules.encryption import (
    CorruptedPayloadError,
    DecryptionError,
    EncryptionError,
    decrypt_message,
    encrypt_message,
    generate_key,
    generate_key_hex
)
from ghost_text.utils.validators import ValidationError, validate_aes_key


class TestEncryptionModule(unittest.TestCase):

    def setUp(self):
        self.sample_message = "TOP SECRET: Operational deployment scheduled at 0400 hours."
        self.key_b64 = generate_key()

    def test_key_generation(self):
        """Test valid 256-bit key generation in Base64 and Hex formats."""
        key_b64 = generate_key()
        raw_key = validate_aes_key(key_b64)
        self.assertEqual(len(raw_key), 32)

        key_hex = generate_key_hex()
        raw_hex_key = validate_aes_key(key_hex)
        self.assertEqual(len(raw_hex_key), 32)

    def test_invalid_key_format(self):
        """Test rejection of malformed or short keys."""
        with self.assertRaises(ValidationError):
            validate_aes_key("short_key_123")

        with self.assertRaises(ValidationError):
            validate_aes_key("")

    def test_encryption_and_decryption_success(self):
        """Test successful end-to-end encryption and authenticated decryption."""
        res = encrypt_message(self.sample_message, self.key_b64)
        self.assertIn("nonce_b64", res)
        self.assertIn("ciphertext_b64", res)
        self.assertIn("checksum", res)

        decrypted = decrypt_message(res["envelope_dict"], self.key_b64)
        self.assertEqual(decrypted, self.sample_message)

    def test_string_envelope_decryption(self):
        """Test decryption from raw JSON string and Base64 string."""
        res = encrypt_message(self.sample_message, self.key_b64)
        
        # Test raw JSON string
        dec_from_json = decrypt_message(res["raw_envelope_json"], self.key_b64)
        self.assertEqual(dec_from_json, self.sample_message)

        # Test Base64-encoded envelope
        dec_from_b64 = decrypt_message(res["raw_envelope_b64"], self.key_b64)
        self.assertEqual(dec_from_b64, self.sample_message)

    def test_incorrect_key_fails(self):
        """Test that decrypting with the wrong key triggers DecryptionError."""
        res = encrypt_message(self.sample_message, self.key_b64)
        wrong_key = generate_key()
        with self.assertRaises(DecryptionError):
            decrypt_message(res["envelope_dict"], wrong_key)

    def test_tampered_ciphertext_fails(self):
        """Test that modifying even a single character of ciphertext fails authentication."""
        res = encrypt_message(self.sample_message, self.key_b64)
        env = res["envelope_dict"].copy()
        
        # Tamper with ciphertext string
        ct = env["ciphertext"]
        tampered_ct = ("A" if ct[0] != "A" else "B") + ct[1:]
        env["ciphertext"] = tampered_ct

        with self.assertRaises((DecryptionError, CorruptedPayloadError)):
            decrypt_message(env, self.key_b64)

    def test_empty_plaintext_rejected(self):
        """Test rejection of empty plaintext."""
        with self.assertRaises(EncryptionError):
            encrypt_message("", self.key_b64)

    def test_unicode_plaintext(self):
        """Test encryption of complex multilingual Unicode and emoji text."""
        complex_text = "🔒 Highly Confidential 秘密 🛡️ 12345! @#$%"
        res = encrypt_message(complex_text, self.key_b64)
        decrypted = decrypt_message(res["envelope_dict"], self.key_b64)
        self.assertEqual(decrypted, complex_text)


if __name__ == '__main__':
    unittest.main()
