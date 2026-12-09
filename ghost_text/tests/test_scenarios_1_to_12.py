"""
Scenario Verification Suite: Scenarios 1 through 12
Directly validates all 12 college capstone test cases mandated in Section 11.
"""

import io
import os
import sys
import unittest
from PIL import Image

# Ensure project root is in path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)
for p in [CURRENT_DIR, PARENT_DIR, os.path.dirname(PARENT_DIR)]:
    if p not in sys.path:
        sys.path.insert(0, p)

from ghost_text.modules.encryption import (
    CorruptedPayloadError,
    DecryptionError,
    decrypt_message,
    encrypt_message,
    generate_key
)
from ghost_text.modules.exfiltration_detection import ExfiltrationDetector
from ghost_text.modules.extraction import (
    ExtractionPipelineError,
    decrypt_extracted_data,
    extract_from_carrier,
    identify_carrier_type
)
from ghost_text.modules.image_steganography import (
    ImageIntegrityError,
    StegoHeaderNotFoundError,
    embed_payload_in_image,
    extract_payload_from_image
)
from ghost_text.modules.report_generator import (
    export_detection_history_csv,
    generate_security_report_pdf
)
from ghost_text.modules.steganalysis import SteganalysisEngine
from ghost_text.modules.text_steganography import (
    IntegrityCheckFailedError,
    PayloadNotFoundError,
    TextStegoError,
    embed_payload_in_text,
    extract_payload_from_text
)
from ghost_text.utils.helpers import (
    generate_sample_carrier_image,
    generate_sample_carrier_text
)


class TestCapstoneScenarios(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        print("\n=======================================================")
        print("  GHOST TEXT: VERIFYING CAPSTONE SCENARIOS 1 TO 12")
        print("=======================================================")
        cls.detector = ExfiltrationDetector()
        cls.key = generate_key()
        cls.test_plaintext = "TOP SECRET: Ghost Text Capstone Project Validation Token #2026."

    def test_scenario_01_encrypt_and_decrypt(self):
        """Scenario 1: Encrypt a sample message and decrypt it successfully."""
        print("\n[Scenario 1] Encrypt sample message & decrypt successfully")
        enc = encrypt_message(self.test_plaintext, self.key)
        self.assertIn("nonce_b64", enc)
        self.assertIn("ciphertext_b64", enc)
        
        decrypted = decrypt_message(enc["envelope_dict"], self.key)
        self.assertEqual(decrypted, self.test_plaintext)
        print("  -> Passed: AES-256-GCM successfully encrypted and decrypted plaintext.")

    def test_scenario_02_and_03_text_steganography(self):
        """
        Scenario 2: Encrypt a message and hide it inside a text carrier.
        Scenario 3: Extract the hidden payload from the text file.
        """
        print("\n[Scenario 2 & 3] Hide inside text carrier & Extract payload")
        enc = encrypt_message(self.test_plaintext, self.key)
        carrier_text = generate_sample_carrier_text()
        
        # Scenario 2
        stego_text, metrics = embed_payload_in_text(carrier_text, enc["raw_envelope_b64"])
        self.assertGreater(metrics["zero_width_chars_injected"], 0)
        print(f"  -> Scenario 2 Passed: Injected {metrics['zero_width_chars_injected']} zero-width characters into carrier.")

        # Scenario 3
        extracted_payload, ext_metrics = extract_payload_from_text(stego_text)
        self.assertEqual(extracted_payload, enc["raw_envelope_b64"])
        self.assertTrue(ext_metrics["crc32_verified"])
        print("  -> Scenario 3 Passed: Extracted payload matches exact Base64 envelope with CRC32 match.")

    def test_scenario_04_05_06_image_steganography(self):
        """
        Scenario 4: Encrypt a message and hide it inside a PNG image.
        Scenario 5: Extract the hidden payload from the image.
        Scenario 6: Decrypt the extracted payload.
        """
        print("\n[Scenario 4, 5 & 6] Hide inside PNG, Extract, and Decrypt")
        enc = encrypt_message(self.test_plaintext, self.key)
        carrier_img = generate_sample_carrier_image(200, 200)

        # Scenario 4
        stego_img, img_metrics = embed_payload_in_image(carrier_img, enc["raw_envelope_b64"])
        self.assertGreater(img_metrics["psnr"], 60.0)
        print(f"  -> Scenario 4 Passed: LSB embedded into PNG. PSNR fidelity: {img_metrics['psnr']} dB.")

        # Scenario 5
        recovered_payload, ext_img_metrics = extract_payload_from_image(stego_img)
        self.assertEqual(recovered_payload, enc["raw_envelope_b64"])
        self.assertTrue(ext_img_metrics["crc32_verified"])
        print("  -> Scenario 5 Passed: Extracted payload from LSB channels with verified CRC32.")

        # Scenario 6
        recovered_plaintext, _ = decrypt_extracted_data(recovered_payload, self.key)
        self.assertEqual(recovered_plaintext, self.test_plaintext)
        print("  -> Scenario 6 Passed: Decrypted extracted payload to original plaintext.")

    def test_scenario_07_incorrect_key_decryption(self):
        """Scenario 7: Attempt decryption using an incorrect key."""
        print("\n[Scenario 7] Attempt decryption with incorrect key")
        enc = encrypt_message(self.test_plaintext, self.key)
        wrong_key = generate_key()

        with self.assertRaises((DecryptionError, ExtractionPipelineError)):
            decrypt_extracted_data(enc["raw_envelope_b64"], wrong_key)
        print("  -> Passed: Decryption rejected with authentication failure on invalid key.")

    def test_scenario_08_corrupted_file_extraction(self):
        """Scenario 8: Attempt extraction from a corrupted file."""
        print("\n[Scenario 8] Attempt extraction from corrupted file")
        # Text corruption
        corrupted_text = "Standard text with incomplete marker \u200D\uFEFF\u200D but no valid payload bits."
        with self.assertRaises((IntegrityCheckFailedError, ExtractionPipelineError, TextStegoError)):
            extract_from_carrier(corrupted_text.encode('utf-8'), "corrupted.txt")

        # Corrupted image bytes
        corrupted_img_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00\x01\x02\x03" * 50
        with self.assertRaises(ExtractionPipelineError):
            extract_from_carrier(corrupted_img_bytes, "corrupted.png")
        print("  -> Passed: Corrupted files safely caught and reported.")

    def test_scenario_09_analyze_normal_image(self):
        """Scenario 9: Analyze a normal image."""
        print("\n[Scenario 9] Analyze normal clean image")
        normal_img = generate_sample_carrier_image(200, 200)
        analysis = SteganalysisEngine.analyze_image(normal_img)
        self.assertFalse(analysis["has_ghost_header"])
        self.assertEqual(analysis["severity"], "LOW")
        print(f"  -> Passed: Clean image flagged as {analysis['severity']} severity (Risk: {analysis['risk_score']}).")

    def test_scenario_10_analyze_suspicious_image(self):
        """Scenario 10: Analyze a suspicious test image."""
        print("\n[Scenario 10] Analyze suspicious stego test image")
        enc = encrypt_message(self.test_plaintext, self.key)
        carrier_img = generate_sample_carrier_image(200, 200)
        stego_img, _ = embed_payload_in_image(carrier_img, enc["raw_envelope_b64"])

        analysis = SteganalysisEngine.analyze_image(stego_img)
        self.assertTrue(analysis["has_ghost_header"])
        self.assertIn(analysis["severity"], ["HIGH", "CRITICAL"])
        print(f"  -> Passed: Suspicious image flagged as {analysis['severity']} (Risk: {analysis['risk_score']}).")

    def test_scenario_11_analyze_file_transfer_logs(self):
        """Scenario 11: Analyze simulated file-transfer logs."""
        print("\n[Scenario 11] Analyze simulated file-transfer logs")
        test_logs = [
            {"src_ip": "192.168.1.50", "dst_ip": "185.220.101.5", "filename": "exfil_1.png", "file_size_bytes": 10000000, "protocol": "HTTPS"},
            {"src_ip": "192.168.1.50", "dst_ip": "185.220.101.5", "filename": "exfil_2.png", "file_size_bytes": 10000000, "protocol": "HTTPS"},
            {"src_ip": "192.168.1.50", "dst_ip": "185.220.101.5", "filename": "exfil_3.png", "file_size_bytes": 10000000, "protocol": "HTTPS"},
            {"src_ip": "192.168.1.20", "dst_ip": "10.0.0.1", "filename": "normal.pdf", "file_size_bytes": 50000, "protocol": "SMB"}
        ]
        results = self.detector.analyze_transfer_logs(test_logs)
        high_risk_entries = [r for r in results if r["risk_score"] >= 50]
        self.assertGreater(len(high_risk_entries), 0)
        print(f"  -> Passed: Analyzed {len(results)} transfer logs; correctly identified {len(high_risk_entries)} high-risk events.")

    def test_scenario_12_generate_and_export_security_report(self):
        """Scenario 12: Generate and export a security report."""
        print("\n[Scenario 12] Generate and export security report (PDF & CSV)")
        sample_event = {
            "filename": "suspicious_carrier.png",
            "file_size_formatted": "2.4 MB",
            "file_hash_sha256": "4a5b6c7d8e9f0123456789abcdef0123456789abcdef0123456789abcdef0123",
            "risk_score": 88.0,
            "severity": "CRITICAL",
            "destination_ip": "185.220.101.5",
            "alerts": [
                {"rule": "GHOST_HEADER_MATCH", "severity": "CRITICAL", "description": "Covert header present in LSB plane", "mitigation": "Block egress."}
            ],
            "findings_breakdown": {
                "steganalysis": {
                    "carrier_type": "IMAGE",
                    "resolution": "800x600",
                    "lsb_entropy": 0.998,
                    "reduced_chi_square": 0.15,
                    "has_ghost_header": True
                }
            }
        }
        # PDF Report
        pdf_bytes = generate_security_report_pdf(sample_event)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertGreater(len(pdf_bytes), 1500)

        # CSV Export
        csv_str = export_detection_history_csv([sample_event])
        self.assertIn("suspicious_carrier.png", csv_str)
        print("  -> Passed: Successfully generated both publication-grade PDF and CSV audit exports.")


if __name__ == '__main__':
    unittest.main()
