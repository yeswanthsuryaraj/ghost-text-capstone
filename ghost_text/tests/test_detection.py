"""
Unit Tests for Detection, Steganalysis, and Exfiltration Engines
"""

import unittest
from PIL import Image
from ghost_text.modules.encryption import encrypt_message, generate_key
from ghost_text.modules.exfiltration_detection import ExfiltrationDetector
from ghost_text.modules.image_steganography import embed_payload_in_image
from ghost_text.modules.report_generator import (
    export_detection_history_csv,
    generate_security_report_pdf
)
from ghost_text.modules.steganalysis import SteganalysisEngine
from ghost_text.modules.text_steganography import embed_payload_in_text
from ghost_text.utils.helpers import (
    generate_sample_carrier_image,
    generate_sample_carrier_text
)


class TestDetectionModule(unittest.TestCase):

    def setUp(self):
        self.detector = ExfiltrationDetector()
        self.key = generate_key()
        self.secret = "Highly sensitive intellectual property file."
        self.enc_res = encrypt_message(self.secret, self.key)

    def test_clean_vs_stego_text_detection(self):
        """Test steganalysis differentiates clean text from stego text containing zero-width markers."""
        clean_text = generate_sample_carrier_text()
        clean_analysis = SteganalysisEngine.analyze_text(clean_text)
        self.assertEqual(clean_analysis["zero_width_count"], 0)
        self.assertEqual(clean_analysis["severity"], "LOW")

        # Stego text
        stego_text, _ = embed_payload_in_text(clean_text, self.enc_res["raw_envelope_b64"])
        stego_analysis = SteganalysisEngine.analyze_text(stego_text)
        self.assertGreater(stego_analysis["zero_width_count"], 0)
        self.assertTrue(stego_analysis["has_framing_markers"])
        self.assertIn(stego_analysis["severity"], ["HIGH", "CRITICAL"])

    def test_clean_vs_stego_image_detection(self):
        """Test steganalysis detects LSB stego header and high LSB entropy."""
        clean_img = generate_sample_carrier_image(150, 150)
        clean_analysis = SteganalysisEngine.analyze_image(clean_img)
        self.assertFalse(clean_analysis["has_ghost_header"])

        # Stego image
        stego_img, _ = embed_payload_in_image(clean_img, self.enc_res["raw_envelope_b64"])
        stego_analysis = SteganalysisEngine.analyze_image(stego_img)
        self.assertTrue(stego_analysis["has_ghost_header"])
        self.assertIn(stego_analysis["severity"], ["HIGH", "CRITICAL"])

    def test_suspicious_destination_and_exfiltration_risk(self):
        """Test rule-based engine flags suspicious IPs and calculates risk severity."""
        test_bytes = b"Sample exfiltration test content."
        result = self.detector.analyze_file(
            file_bytes=test_bytes,
            filename="data_dump.txt",
            destination_ip="185.220.101.5"  # Known TOR Exit node
        )
        self.assertGreaterEqual(result["risk_score"], 35.0)
        self.assertIn("SUSPICIOUS_DESTINATION_MATCH", [a["rule"] for a in result["alerts"]])

    def test_network_log_beaconing_detection(self):
        """Test beaconing detection when multiple transfers occur between same endpoints."""
        simulated_logs = [
            {"src_ip": "10.0.0.5", "dst_ip": "185.220.101.5", "filename": f"part_{i}.png", "file_size": 200000, "protocol": "HTTPS"}
            for i in range(5)
        ]
        analyzed_logs = self.detector.analyze_transfer_logs(simulated_logs)
        self.assertEqual(len(analyzed_logs), 5)
        # Check that beaconing was flagged
        any_beaconing = any("Beaconing" in str(l["alerts"]) for l in analyzed_logs)
        self.assertTrue(any_beaconing)

    def test_pdf_report_generation(self):
        """Test PDF generation produces valid non-empty PDF bytes."""
        sample_incident = {
            "filename": "exfil_carrier.png",
            "file_size_formatted": "1.2 MB",
            "file_hash_sha256": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "risk_score": 88.5,
            "severity": "CRITICAL",
            "destination_ip": "185.220.101.5",
            "alerts": [
                {"rule": "TEST_ALERT", "severity": "CRITICAL", "description": "Test alert description", "mitigation": "Isolate host."}
            ],
            "findings_breakdown": {
                "steganalysis": {
                    "carrier_type": "IMAGE",
                    "resolution": "800x600",
                    "lsb_entropy": 0.998,
                    "reduced_chi_square": 0.12,
                    "has_ghost_header": True
                }
            }
        }
        pdf_bytes = generate_security_report_pdf(sample_incident)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertGreater(len(pdf_bytes), 1000)

    def test_csv_export(self):
        """Test CSV export generates valid structured CSV text."""
        sample_events = [
            {"id": 1, "timestamp": "2026-11-20 20:00:00", "source_name": "test.png", "carrier_type": "IMAGE", "risk_score": 85.0, "severity": "CRITICAL", "destination_ip": "185.220.101.5", "file_hash": "hash1", "file_size_bytes": 1024, "findings_summary": "Alert summary"}
        ]
        csv_str = export_detection_history_csv(sample_events)
        self.assertIn("id,timestamp,source_name", csv_str)
        self.assertIn("CRITICAL", csv_str)


if __name__ == '__main__':
    unittest.main()
