# GHOST TEXT
### Dual-Carrier Framework for Text and Image Steganography with AES-256-GCM Encryption and Exfiltration Detection

![Ghost Text Cyber Banner](ghost_text/assets/logo.png)

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](https://opensource.org/licenses/MIT)
[![Streamlit](https://img.shields.io/badge/Frontend-Streamlit-red.svg)](https://streamlit.io/)
[![Cryptography: AES-GCM](https://img.shields.io/badge/Cipher-AES--256--GCM-cyan.svg)](https://cryptography.io/)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-blue.svg)]()

---

## 1. Executive Summary & Abstract

**Ghost Text** is a comprehensive, production-grade academic capstone project designed to investigate covert data channels, cryptographic confidentiality, and behavioral data exfiltration detection. The framework implements a complete **dual-carrier steganography engine** capable of concealing military-grade **AES-256-GCM authenticated ciphertexts** within everyday enterprise digital artifacts:
1. **Text Carrier:** Leverages invisible Unicode Zero-Width characters (`\u200B`, `\u200C`, `\u200D`, `\uFEFF`) to embed binary streams into text documents without altering visible characters or visual layout.
2. **Image Carrier:** Leverages Least Significant Bit (LSB) replacement across the 24-bit RGB pixel plane of lossless PNG and BMP images, achieving imperceptible visual fidelity (PSNR > 65 dB).

On the defensive front, **Ghost Text** features a multi-layered **Steganalysis & Exfiltration Detection Engine** that evaluates statistical anomalies (Westfeld Pairs-of-Values $\chi^2$ test, LSB Shannon bitplane entropy, visual bitplane noise inspection) alongside transport-layer telemetry (outbound destination IP threat intelligence, egress transfer velocity, beaconing frequency, and volumetric thresholds).

---

## 2. Project Architecture

```
d:\CSA51\
├── app.py                      # Root launcher (supports 'streamlit run' & 'python app.py')
├── run_app.py                  # Standalone execution bootstrap
├── requirements.txt            # Project dependencies
├── README.md                   # Comprehensive project documentation
│
└── ghost_text/
    ├── app.py                  # Main Streamlit Cybersecurity Dashboard
    ├── requirements.txt        # Package requirements
    ├── README.md               # Package documentation
    │
    ├── modules/
    │   ├── __init__.py
    │   ├── encryption.py              # Module 1: AES-256-GCM authenticated encryption
    │   ├── text_steganography.py      # Module 2A: Unicode zero-width steganography
    │   ├── image_steganography.py     # Module 2B: 24-bit RGB LSB image steganography
    │   ├── extraction.py              # Module 3: Unified carrier detector & decryptor
    │   ├── steganalysis.py            # Module 4A: Statistical & heuristic steganalysis
    │   ├── exfiltration_detection.py  # Module 4B: Rule-based network exfiltration engine
    │   └── report_generator.py        # Module 5: ReportLab PDF and CSV export engine
    │
    ├── database/
    │   ├── __init__.py
    │   ├── db.py                      # SQLite database telemetry & zero-knowledge store
    │   └── ghost_text.db              # SQLite operational database
    │
    ├── utils/
    │   ├── __init__.py
    │   ├── helpers.py                 # Cryptographic hashing, base64, synthetic generators
    │   └── validators.py              # AES key validation & security sanity checks
    │
    ├── assets/
    │   └── logo.png                   # Custom cybersecurity shield logo
    │
    └── tests/
        ├── __init__.py
        ├── test_encryption.py          # Module 1 cryptographic tests
        ├── test_text_steganography.py  # Module 2A text carrier tests
        ├── test_image_steganography.py # Module 2B image carrier tests
        ├── test_detection.py           # Module 4 & 5 detection & report tests
        ├── test_end_to_end.py          # Complete multi-carrier lifecycle tests
        └── test_scenarios_1_to_12.py   # Explicit validation of Capstone Scenarios 1 to 12
```

---

## 3. Technology Stack

| Component | Technology | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Language** | Python | 3.10 - 3.12 | Core backend, cryptographic routines, data analysis |
| **User Interface** | Streamlit | $\ge$ 1.32.0 | Reactive dark-themed cybersecurity operational dashboard |
| **Encryption** | `cryptography` | $\ge$ 42.0.0 | AES-256-GCM AEAD encryption, random nonce generation |
| **Image Processing**| Pillow (PIL) | $\ge$ 10.0.0 | Pixel channel manipulation, capacity calculation, LSB embedding |
| **Numerical Engine**| NumPy & SciPy | $\ge$ 1.26.0 | Fast matrix bit-plane slicing, MSE/PSNR calculation, Chi-Square |
| **Data Analysis** | Pandas | $\ge$ 2.1.0 | Operational telemetry, event filtering, network log correlation |
| **Visualization** | Plotly | $\ge$ 5.18.0 | Interactive cybersecurity donut charts, threat histograms |
| **Reporting** | ReportLab | $\ge$ 4.0.0 | Publication-grade PDF forensic incident documentation |
| **Database** | SQLite3 | Built-in | Zero-knowledge operational telemetry & incident auditing |
| **Environment** | Windows 10/11 | x64 | Development and presentation operating environment |

---

## 4. Mathematical & Cryptographic Foundations

### A. AES-256-GCM Authenticated Encryption
- **Key Generation:** 256-bit cryptographically secure pseudorandom keys generated via `secrets.token_bytes(32)`.
- **Initialization Vector / Nonce:** Unique 96-bit (12-byte) nonce per message per NIST SP 800-38D recommendations.
- **Authentication Tag:** 128-bit (16-byte) GHASH Galois field MAC verifying both confidentiality and ciphertext integrity.
- **Envelope Serialization:** Packages the protocol magic (`GHOST_TEXT_GCM`), version, 12-byte nonce, ciphertext + tag, and SHA-256 pre-check hash into a tamper-evident Base64 envelope.

### B. Dual-Carrier Steganography Engine

#### 1. Text Steganography (Unicode Zero-Width Mapping)
Maps encrypted payload bits to invisible Unicode control characters:
- Bit `0` $\rightarrow$ Zero-Width Space (`\u200B`)
- Bit `1` $\rightarrow$ Zero-Width Non-Joiner (`\u200C`)
- Start Delimiter $\rightarrow$ `\u200D\uFEFF\u200D` (ZWJ + BOM + ZWJ)
- End Delimiter $\rightarrow$ `\uFEFF\u200D\uFEFF` (BOM + ZWJ + BOM)
- Framing Structure:
  `[START_MARKER][32-bit Length][32-bit CRC32][Payload Bits][END_MARKER]`
- Visual distortion: **0.00%** (rendered appearance is indistinguishable from standard text).

#### 2. Image Steganography (24-bit RGB LSB Plane)
- Embeds payload bits sequentially across Red, Green, and Blue channels.
- Framing Header (16 bytes = 128 bits):
  `[MAGIC: 8 bytes 'GTX_IMG\x01'][PAYLOAD_LEN: 4 bytes uint32_be][CRC32: 4 bytes uint32_be]`
- Pre-embedding capacity validation:
  $$\text{Max Payload Bytes} = \left\lfloor \frac{W \times H \times 3}{8} \right\rfloor - 16$$
- Fidelity Metrics:
  $$MSE = \frac{1}{3 \times W \times H} \sum_{x,y,c} \left(I_{\text{orig}}(x,y,c) - I_{\text{stego}}(x,y,c)\right)^2$$
  $$PSNR = 10 \cdot \log_{10} \left( \frac{255^2}{MSE} \right) \quad (\text{Achieves } > 65 \text{ dB})$$

### C. Heuristic Steganalysis & Exfiltration Engine
- **Westfeld Pairs-of-Values (PoV) $\chi^2$ Attack:** Tests whether adjacent values $(2k, 2k+1)$ have equalized frequencies due to LSB replacement.
- **Shannon LSB Plane Entropy:** Computes the informational entropy of the 0th bit-plane:
  $$H = -\sum_{i \in \{0, 1\}} p_i \log_2(p_i)$$
  Natural images exhibit spatial correlation with $H \in [0.65, 0.94]$. Encrypted pseudorandom payloads push $H \rightarrow 0.995+$.
- **Rule-Based Exfiltration Score:** Normalizes risk from 0 to 100 based on destination threat intelligence, beaconing frequency, file volume anomalies, and confirmed stego signatures.

---

## 5. Installation & Setup Guide

### Prerequisites
- Windows 10 or 11
- Python 3.10, 3.11, or 3.12
- VS Code or preferred IDE

### Step 1: Clone or Open Workspace
Open a PowerShell terminal in `d:\CSA51`:
```powershell
cd d:\CSA51
```

### Step 2: Install Dependencies
Install all required libraries using `pip`:
```powershell
pip install -r requirements.txt
```

*(Or specify your Python path directly, e.g.: `& "C:\Users\surya\AppData\Local\Programs\Python\Python312\python.exe" -m pip install -r requirements.txt`)*

### Step 3: Run the Automated Test Suite
Verify that all 36 unit, integration, and scenario tests pass:
```powershell
$env:PYTHONPATH = "d:\CSA51"
python -m unittest discover -s ghost_text/tests -v
```

---

## 6. How to Run the Application

You can launch Ghost Text using any of the following standard methods:

### Method 1: Direct Streamlit Run (Recommended)
```powershell
streamlit run app.py
```
*(Or: `python -m streamlit run app.py`)*

### Method 2: Python Script Launcher
```powershell
python app.py
```
*(Or: `python run_app.py`)*

Once started, open your web browser to:
**`http://localhost:8501`**

---

## 7. Application Walkthrough (8 Modules)

### 1. Dashboard
- **Executive KPI Cards:** Encrypted messages count, stego carriers generated, files analyzed, suspicious alerts, and exfiltration alerts.
- **Interactive Plotly Visualizations:**
  - Carrier distribution donut chart (TEXT vs PNG vs BMP).
  - Risk severity distribution histogram (LOW, MEDIUM, HIGH, CRITICAL).
- **Interactive Workflow Architecture Card:** Visualizes the complete 5-stage cryptographic covert pipeline.
- **Recent Security Events Table:** Real-time log of security events from the SQLite database.

### 2. Encrypt Message (Module 1)
- Input confidential plaintext messages.
- Generate cryptographically secure 256-bit AES keys (Base64 or Hex).
- Validates 256-bit key structure in real-time.
- Executes AES-256-GCM encryption with 96-bit unique nonce and 16-byte authentication tag.
- Displays Base64 serialized package, SHA-256 pre-check hash, and allows downloading key and payload files.
- Automatically pushes active payload to session state for seamless embedding in Modules 2A and 2B.

### 3. Text Steganography (Module 2A)
- Select current encrypted payload or paste a custom envelope.
- Upload a text file (`.txt`) or click **"Load Standard Enterprise Memo"** to populate a realistic carrier.
- Click **"Embed Payload into Text Carrier"** to inject invisible Unicode Zero-Width characters.
- Inspect metrics: Zero-width character count, hidden payload bytes, overhead ratio.
- Forensic Inspector tab: Visualizes invisible Unicode code points (`U+200B`, `U+200C`).
- Download lossless stego text file (`stego_text_carrier.txt`).

### 4. Image Steganography (Module 2B)
- Select current encrypted payload or paste a custom envelope.
- Upload PNG/BMP image or click **"Generate Synthetic Tech Carrier"**.
- Real-time capacity calculator compares payload size against maximum available LSB byte capacity.
- Click **"Embed Payload into Image (LSB)"**.
- View side-by-side comparison:
  - Original vs Stego Image (PSNR fidelity > 65 dB).
  - 50x Amplified Visual Difference Map exposing modified pixel channels.
- Download lossless stego PNG image (`stego_image.png`).

### 5. Extract & Decrypt (Module 3)
- Upload any carrier file (`.txt`, `.png`, `.bmp`).
- **Auto-Carrier Detector** automatically identifies whether the file is a Text or Image carrier.
- Click **"Extract Hidden Payload"** to extract the bitstream and verify CRC32 integrity.
- Enter the AES-256 decryption key.
- Click **"Decrypt Original Message"** to verify the GCM authentication tag and display the recovered plaintext.
- Robust error handling: Clearly flags incorrect keys, corrupted bitstreams, or unsupported formats.

### 6. Exfiltration Detection (Module 4)
- **Tab 1: File Forensics & Steganalysis:**
  - Upload suspicious files for heuristic analysis.
  - Choose simulated outbound destination (e.g. internal subnet vs Tor exit node).
  - Executes Chi-Square PoV test, LSB Shannon entropy, and visual bitplane noise attack.
  - Calculates normalized Risk Score (0-100) and severity rating (LOW, MEDIUM, HIGH, CRITICAL).
  - Generates downloadable **ReportLab PDF Forensic Reports**.
- **Tab 2: Network Transfer Logs:**
  - Inspect monitored network file transfers.
  - Correlates beaconing velocity, transfer volume anomalies, and threat IP watchlists.

### 7. Security Reports (Module 5)
- Historical audit log table queried directly from SQLite.
- Export complete detection history as CSV (`ghost_text_detection_history.csv`).
- Select any historical incident and generate an individual, publication-grade PDF Forensic Report.

### 8. Settings
- Configure detection policies:
  - High-volume file size alert threshold (MB).
  - Beaconing transfer count threshold.
  - Beaconing time window (minutes).
- Threat intelligence IP watchlist viewer.
- **"Reload Demonstration Baseline Telemetry"** button to populate fresh realistic data for faculty demonstrations.

---

## 8. Verification of Capstone Scenarios (1 to 12)

Ghost Text includes an automated test runner (`ghost_text/tests/test_scenarios_1_to_12.py`) verifying all 12 scenarios required for academic capstone presentation:

| # | Scenario Description | Tested Component | Status |
| :-: | :--- | :--- | :-: |
| **1** | Encrypt a sample message and decrypt it successfully | `modules/encryption.py` | **PASSED** |
| **2** | Encrypt a message and hide it inside a text carrier | `modules/text_steganography.py` | **PASSED** |
| **3** | Extract the hidden payload from the text file | `modules/text_steganography.py` | **PASSED** |
| **4** | Encrypt a message and hide it inside a PNG image | `modules/image_steganography.py` | **PASSED** |
| **5** | Extract the hidden payload from the image | `modules/image_steganography.py` | **PASSED** |
| **6** | Decrypt the extracted payload | `modules/extraction.py` | **PASSED** |
| **7** | Attempt decryption using an incorrect key | `modules/encryption.py` | **PASSED** |
| **8** | Attempt extraction from a corrupted file | `modules/extraction.py` | **PASSED** |
| **9** | Analyze a normal image | `modules/steganalysis.py` | **PASSED** |
| **10**| Analyze a suspicious test image | `modules/steganalysis.py` | **PASSED** |
| **11**| Analyze simulated file-transfer logs | `modules/exfiltration_detection.py` | **PASSED** |
| **12**| Generate and export a security report (PDF & CSV) | `modules/report_generator.py` | **PASSED** |

To execute the scenario suite:
```powershell
python ghost_text/tests/test_scenarios_1_to_12.py
```

---

## 9. Security & Ethical Considerations

1. **Zero-Knowledge Architecture:** Plaintext keys and confidential plaintext messages are never stored in the database. Only operational telemetry (nonce Base64, ciphertext hash, status) is retained for audit logging.
2. **Cryptographic Randomness:** All nonces and encryption keys are sourced from the OS cryptographically secure pseudorandom number generator (`secrets` module).
3. **Detection Limitation Transparency:** The application clearly labels statistical LSB indicators as **heuristic steganalysis**. Statistical anomalies provide probabilistic evidence rather than absolute mathematical certainty. True exfiltration assessments integrate network transport layer metadata.

---

## 10. Authors & Capstone Attribution

- **Project:** Ghost Text // Dual-Carrier Steganography & Exfiltration Detection Framework
- **Domain:** Cybersecurity & Applied Cryptography
- **Department:** Computer Science & Information Security
- **Academic Year:** 2026
