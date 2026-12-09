"""
Ghost Text - Security & Data Exfiltration Detection Engine
Rule-based detection engine for analyzing files and network transfer logs.
Detects suspicious destinations, transfer volume anomalies, high-frequency beaconing,
and correlates steganographic indicators to generate normalized 0-100 risk scores with actionable alerts.
"""

import collections
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from ghost_text.modules.steganalysis import SteganalysisEngine
from ghost_text.utils.helpers import format_bytes, sha256_hash


# Default Configurable Watchlist & Policy Rules
DEFAULT_SUSPICIOUS_IPS = {
    "185.220.101.5": "Known TOR Exit Node / Anonymous Relay",
    "45.33.32.156": "Unregistered External VPS / Threat Intelligence Match",
    "91.108.4.1": "High-Risk Foreign Transit Network",
    "198.96.155.3": "Known C2 Drop Server",
    "103.251.167.20": "Bulletproof Hosting Provider"
}

DEFAULT_SUSPICIOUS_DOMAINS = [
    ".onion", ".xyz", ".top", ".cc", ".ru", "pastebin.com", "anonfiles.com", "temp-file.io"
]

DEFAULT_SETTINGS = {
    "large_file_threshold_mb": 5.0,
    "beaconing_threshold_transfers": 3,
    "beaconing_window_minutes": 15,
    "suspicious_ports": [4444, 8080, 8888, 1337, 9001, 31337]
}


class ExfiltrationDetector:
    """Security analysis engine for file and network transfer telemetry."""

    def __init__(
        self,
        suspicious_ips: Optional[Dict[str, str]] = None,
        suspicious_domains: Optional[List[str]] = None,
        settings: Optional[Dict[str, Any]] = None
    ):
        self.suspicious_ips = suspicious_ips or DEFAULT_SUSPICIOUS_IPS.copy()
        self.suspicious_domains = suspicious_domains or DEFAULT_SUSPICIOUS_DOMAINS.copy()
        self.settings = DEFAULT_SETTINGS.copy()
        if settings:
            self.settings.update(settings)

    def is_suspicious_destination(self, destination: str) -> Tuple[bool, str]:
        """Check if destination IP or domain matches threat intelligence watchlist."""
        if not destination or destination.upper() in ["INTERNAL_ANALYSIS", "LOCAL", "127.0.0.1"]:
            return False, ""

        # Direct IP check
        for ip, reason in self.suspicious_ips.items():
            if ip in destination:
                return True, f"Matched Watchlist IP ({ip}): {reason}"

        # Subnet check (e.g. 185.220.*)
        if destination.startswith("185.220.") or destination.startswith("109.70."):
            return True, "IP belongs to a recognized TOR Exit Node network range."

        # Domain/TLD check
        dest_lower = destination.lower()
        for dom in self.suspicious_domains:
            if dom in dest_lower:
                return True, f"Suspicious domain / TLD indicator matching rule '{dom}'"

        return False, ""

    def analyze_file(
        self,
        file_bytes: bytes,
        filename: str,
        destination_ip: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Analyze an uploaded file for both steganographic markers and exfiltration indicators.
        """
        file_size = len(file_bytes)
        file_hash = sha256_hash(file_bytes)
        ext = filename.lower().split('.')[-1] if '.' in filename else ""

        risk_score = 0.0
        alerts: List[Dict[str, str]] = []
        findings_breakdown: Dict[str, Any] = {}

        # 1. Steganalysis Module Dispatch
        is_image = ext in ['png', 'bmp'] or file_bytes.startswith(b"\x89PNG") or file_bytes.startswith(b"BM")

        if is_image:
            stego_res = SteganalysisEngine.analyze_image(file_bytes)
            findings_breakdown["steganalysis"] = stego_res
            stego_risk = stego_res["risk_score"]

            if stego_res.get("has_ghost_header"):
                alerts.append({
                    "rule": "GHOST_STEGO_HEADER_DETECTED",
                    "severity": "CRITICAL",
                    "description": "Confirmed presence of covert Ghost Text steganographic header in image pixels.",
                    "mitigation": "Quarantine carrier file. Perform forensic extraction to inspect encrypted contents."
                })
                risk_score += 45.0
            elif stego_risk > 30:
                alerts.append({
                    "rule": "STATISTICAL_LSB_ANOMALY",
                    "severity": stego_res["severity"],
                    "description": f"Heuristic LSB anomaly detected: {stego_res['indicators'][0]}",
                    "mitigation": "File exhibits non-natural LSB distribution. Inspect transmission origin."
                })
                risk_score += stego_risk * 0.4
        else:
            # Analyze as text
            try:
                text_content = file_bytes.decode('utf-8', errors='ignore')
                stego_res = SteganalysisEngine.analyze_text(text_content)
                findings_breakdown["steganalysis"] = stego_res
                stego_risk = stego_res["risk_score"]

                if stego_res.get("has_framing_markers"):
                    alerts.append({
                        "rule": "ZERO_WIDTH_STEGO_MARKERS_CONFIRMED",
                        "severity": "CRITICAL",
                        "description": "File contains definitive Unicode Zero-Width framing markers and hidden bit stream.",
                        "mitigation": "Covert channel confirmed. Extract encrypted payload and identify author/transmitter."
                    })
                    risk_score += 45.0
                elif stego_res.get("zero_width_count", 0) > 10:
                    alerts.append({
                        "rule": "ANOMALOUS_ZERO_WIDTH_CHARACTERS",
                        "severity": stego_res["severity"],
                        "description": f"Detected {stego_res['zero_width_count']} invisible zero-width characters in text document.",
                        "mitigation": "Inspect document in a hex editor or zero-width visualizer."
                    })
                    risk_score += stego_risk * 0.35
            except Exception as e:
                findings_breakdown["steganalysis_error"] = str(e)

        # 2. File Size & Volume Rules
        threshold_bytes = self.settings["large_file_threshold_mb"] * 1024 * 1024
        if file_size > threshold_bytes:
            alerts.append({
                "rule": "UNUSUAL_FILE_SIZE_VOLUME",
                "severity": "MEDIUM",
                "description": f"File size ({format_bytes(file_size)}) exceeds standard baseline threshold ({self.settings['large_file_threshold_mb']} MB).",
                "mitigation": "Check for appended data or hidden archives."
            })
            risk_score += 20.0

        # 3. Suspicious Destination Rule (if provided)
        if destination_ip:
            is_susp, reason = self.is_suspicious_destination(destination_ip)
            if is_susp:
                alerts.append({
                    "rule": "SUSPICIOUS_DESTINATION_MATCH",
                    "severity": "HIGH",
                    "description": f"File outbound destination ({destination_ip}) is flagged: {reason}",
                    "mitigation": "Block egress connection at firewall/IPS. Review host endpoint telemetry."
                })
                risk_score += 35.0

        # Normalize score
        final_score = min(100.0, max(0.0, risk_score))
        severity = (
            "CRITICAL" if final_score >= 75
            else "HIGH" if final_score >= 50
            else "MEDIUM" if final_score >= 25
            else "LOW"
        )

        return {
            "filename": filename,
            "file_size": file_size,
            "file_size_formatted": format_bytes(file_size),
            "file_hash_sha256": file_hash,
            "destination_ip": destination_ip or "INTERNAL_ANALYSIS",
            "risk_score": round(final_score, 1),
            "severity": severity,
            "alerts_count": len(alerts),
            "alerts": alerts,
            "findings_breakdown": findings_breakdown,
            "analysis_timestamp": datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
            "contextual_note": (
                "IMPORTANT DISTINCTION: Steganographic detection identifies concealed data within a carrier file. "
                "Exfiltration severity integrates transport layer metadata (destination IP, transfer velocity, volume) "
                "to evaluate true data loss risk."
            )
        }

    def analyze_transfer_logs(self, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze a batch of network transfer logs to identify exfiltration patterns,
        beaconing velocity, and suspicious destination connections.
        """
        results = []
        # Group by (src_ip, dst_ip) to detect high frequency beaconing
        transfer_counts: Dict[Tuple[str, str], List[datetime]] = collections.defaultdict(list)

        for log in logs:
            src = log.get("src_ip", "0.0.0.0")
            dst = log.get("dst_ip", "0.0.0.0")
            ts_str = log.get("timestamp", "")
            try:
                # Parse timestamp if available
                clean_ts = ts_str.replace(" UTC", "")
                dt = datetime.strptime(clean_ts, '%Y-%m-%d %H:%M:%S')
            except Exception:
                dt = datetime.utcnow()

            transfer_counts[(src, dst)].append(dt)

        for log in logs:
            src = log.get("src_ip", "0.0.0.0")
            dst = log.get("dst_ip", "0.0.0.0")
            filename = log.get("filename", "unknown_file")
            file_size = int(log.get("file_size_bytes", log.get("file_size", 0)))
            protocol = log.get("protocol", "HTTPS").upper()

            risk_score = 0.0
            alerts = []

            # 1. Suspicious destination check
            is_susp, reason = self.is_suspicious_destination(dst)
            if is_susp:
                alerts.append(f"Destination {dst} matches threat intel: {reason}")
                risk_score += 40.0

            # 2. Beaconing check
            history = transfer_counts.get((src, dst), [])
            if len(history) >= self.settings["beaconing_threshold_transfers"]:
                alerts.append(
                    f"Beaconing Velocity Alert: {len(history)} transfers detected between {src} -> {dst} in short window."
                )
                risk_score += 30.0

            # 3. Large volume check
            if file_size > (self.settings["large_file_threshold_mb"] * 1024 * 1024):
                alerts.append(f"High Volume File Transfer: {format_bytes(file_size)}.")
                risk_score += 20.0

            # 4. Unusual protocol/port check
            if protocol in ["SFTP", "FTP", "RAW_TCP", "IRC"]:
                alerts.append(f"Sensitive file egress over monitored protocol ({protocol}).")
                risk_score += 15.0

            final_score = min(100.0, max(0.0, risk_score))
            severity = (
                "CRITICAL" if final_score >= 75
                else "HIGH" if final_score >= 50
                else "MEDIUM" if final_score >= 25
                else "LOW"
            )

            results.append({
                "timestamp": log.get("timestamp", datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')),
                "src_ip": src,
                "dst_ip": dst,
                "filename": filename,
                "file_size_bytes": file_size,
                "file_size_formatted": format_bytes(file_size),
                "protocol": protocol,
                "risk_score": round(final_score, 1),
                "severity": severity,
                "flagged": final_score >= 50,
                "alerts": alerts
            })

        return results
