# GHOST TEXT
### Dual-Carrier Framework for Text and Image Steganography with AES-256-GCM Encryption and Exfiltration Detection

![Ghost Text Cyber Banner](assets/logo.png)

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

## 4. How to Run

```powershell
# In PowerShell:
cd d:\CSA51
streamlit run app.py
```
Or:
```powershell
python app.py
```
Access dashboard at **`http://localhost:8501`**.
