"""
Ghost Text - Cybersecurity Operational Dashboard
Dual-Carrier Framework for Text and Image Steganography with AES-256-GCM Encryption and Exfiltration Detection
"""

import inspect
import io
import json
import os
import sys

import pandas as pd
import plotly.express as px
from PIL import Image
import streamlit as st

# Ensure project root is on sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)
for p in [CURRENT_DIR, PARENT_DIR]:
    if p not in sys.path:
        sys.path.insert(0, p)

from ghost_text.database.db import (
    get_dashboard_metrics,
    get_network_logs,
    get_recent_detection_events,
    init_database,
    insert_network_log,
    log_crypto_operation,
    log_detection_event,
    log_stego_operation,
    seed_demo_data
)
from ghost_text.modules.encryption import (
    encrypt_message,
    generate_key,
    generate_key_hex
)
from ghost_text.modules.exfiltration_detection import (
    DEFAULT_SETTINGS,
    DEFAULT_SUSPICIOUS_IPS,
    ExfiltrationDetector
)
from ghost_text.modules.extraction import (
    ExtractionPipelineError,
    decrypt_extracted_data,
    extract_from_carrier,
    identify_carrier_type
)
from ghost_text.modules.image_steganography import (
    calculate_image_capacity,
    embed_payload_in_image,
    generate_visual_difference_map
)
from ghost_text.modules.report_generator import (
    export_detection_history_csv,
    generate_security_report_pdf
)
from ghost_text.modules.steganalysis import SteganalysisEngine
from ghost_text.modules.text_steganography import embed_payload_in_text
from ghost_text.utils.helpers import (
    format_bytes,
    generate_sample_carrier_image,
    generate_sample_carrier_text,
    sha256_hash
)
from ghost_text.utils.validators import ValidationError, validate_aes_key


# --- Streamlit Page Configuration ---
st.set_page_config(
    page_title="Ghost Text // Covert Defense Suite",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize Database and Seed Demo Data on first run
init_database()
seed_demo_data()


# --- Modern Dark Cybersecurity Theme CSS ---
CUSTOM_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

    /* Global Canvas */
    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }

    .stApp {
        background: radial-gradient(circle at 12% 0%, rgba(6, 182, 212, 0.08) 0%, transparent 40%),
                    radial-gradient(circle at 88% 12%, rgba(139, 92, 246, 0.09) 0%, transparent 38%),
                    #060a14;
        color: #e2e8f0;
    }

    /* Clean Translucent Top Header */
    header[data-testid="stHeader"] {
        background: rgba(6, 10, 20, 0.72) !important;
        backdrop-filter: blur(12px);
        border-bottom: 1px solid rgba(148, 163, 184, 0.08);
    }

    #MainMenu, footer {
        visibility: hidden;
    }

    /* Main Content Padding */
    .block-container {
        padding-top: 2.2rem !important;
        padding-bottom: 3rem !important;
        padding-left: 2.2rem !important;
        padding-right: 2.2rem !important;
        max-width: 1420px;
    }

    /* Sidebar Surface */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #090e1c 0%, #070b15 100%) !important;
        border-right: 1px solid rgba(56, 189, 248, 0.12) !important;
    }
    section[data-testid="stSidebar"] .block-container {
        padding-top: 1.25rem !important;
        padding-left: 1rem !important;
        padding-right: 1rem !important;
    }

    /* Sidebar Navigation Radio -> Clean Pill Nav */
    section[data-testid="stSidebar"] div[role="radiogroup"] {
        gap: 6px !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label {
        background: transparent;
        border: 1px solid transparent;
        border-radius: 9px;
        padding: 9px 12px !important;
        margin: 0 !important;
        transition: all 0.18s ease;
        cursor: pointer;
        width: 100%;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
        background: rgba(30, 41, 59, 0.55);
        border-color: rgba(56, 189, 248, 0.22);
    }
    /* Hide default radio circles inside sidebar nav */
    section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child {
        display: none !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label p {
        font-size: 0.88rem !important;
        font-weight: 500 !important;
        color: #94a3b8 !important;
        margin: 0 !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
        background: linear-gradient(90deg, rgba(6, 182, 212, 0.16) 0%, rgba(139, 92, 246, 0.12) 100%) !important;
        border: 1px solid rgba(6, 182, 212, 0.42) !important;
        box-shadow: inset 3px 0 0 #06b6d4, 0 4px 14px rgba(6, 182, 212, 0.08);
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) p {
        color: #f8fafc !important;
        font-weight: 600 !important;
    }

    /* Native Bordered Containers -> Glassmorphic SOC Cards */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: linear-gradient(160deg, rgba(15, 23, 42, 0.78) 0%, rgba(10, 15, 29, 0.94) 100%);
        border: 1px solid rgba(148, 163, 184, 0.14) !important;
        border-radius: 12px !important;
        padding: 1.1rem 1.25rem !important;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        transition: border-color 0.2s ease;
    }
    [data-testid="stVerticalBlockBorderWrapper"]:hover {
        border-color: rgba(56, 189, 248, 0.28) !important;
    }

    /* Headings */
    h1, h2, h3, h4 {
        color: #f8fafc !important;
        letter-spacing: -0.015em;
    }

    .page-header {
        margin-bottom: 1.35rem;
        padding-bottom: 0.9rem;
        border-bottom: 1px solid rgba(148, 163, 184, 0.12);
    }
    .page-badge {
        display: inline-block;
        font-family: 'JetBrains Mono', monospace;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #22d3ee;
        background: rgba(6, 182, 212, 0.12);
        border: 1px solid rgba(6, 182, 212, 0.28);
        padding: 3px 10px;
        border-radius: 999px;
        margin-bottom: 8px;
    }
    .page-title {
        background: linear-gradient(90deg, #f8fafc 0%, #38bdf8 55%, #a855f7 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-size: 1.85rem;
        font-weight: 800;
        line-height: 1.2;
        margin: 0;
    }
    .page-subtitle {
        color: #94a3b8;
        font-size: 0.92rem;
        margin-top: 5px;
        margin-bottom: 0;
    }

    .section-label {
        font-size: 0.8rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #38bdf8;
        margin-bottom: 0.6rem;
    }

    /* KPI Cards */
    .kpi-card {
        background: linear-gradient(160deg, rgba(15, 23, 42, 0.88) 0%, rgba(9, 14, 27, 0.96) 100%);
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-top: 2px solid var(--accent, #06b6d4);
        border-radius: 12px;
        padding: 16px 18px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
        transition: transform 0.18s ease, border-color 0.18s ease;
    }
    .kpi-card:hover {
        transform: translateY(-2px);
        border-color: var(--accent, #06b6d4);
    }
    .kpi-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 8px;
    }
    .kpi-label {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.07em;
        color: #94a3b8;
    }
    .kpi-icon {
        font-size: 16px;
        opacity: 0.9;
    }
    .kpi-value {
        font-size: 28px;
        font-weight: 800;
        color: var(--accent, #f8fafc);
        font-variant-numeric: tabular-nums;
        line-height: 1.1;
    }
    .kpi-foot {
        font-size: 11px;
        color: #64748b;
        margin-top: 6px;
    }

    /* Pipeline Flow */
    .pipeline-grid {
        display: grid;
        grid-template-columns: repeat(5, minmax(0, 1fr));
        gap: 10px;
        margin-top: 8px;
    }
    @media (max-width: 980px) {
        .pipeline-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }
    }
    .pipeline-step {
        background: rgba(11, 17, 32, 0.85);
        border: 1px solid rgba(56, 189, 248, 0.16);
        border-radius: 10px;
        padding: 12px;
        position: relative;
    }
    .pipeline-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 10px;
        font-weight: 700;
        color: #22d3ee;
        background: rgba(6, 182, 212, 0.14);
        padding: 2px 7px;
        border-radius: 4px;
        display: inline-block;
        margin-bottom: 6px;
    }
    .pipeline-name {
        font-size: 13px;
        font-weight: 700;
        color: #f1f5f9;
    }
    .pipeline-desc {
        font-size: 11px;
        color: #94a3b8;
        margin-top: 2px;
    }

    /* Severity Badges */
    .sev-pill {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 999px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 700;
        font-size: 11px;
        letter-spacing: 0.05em;
    }
    .badge-critical {
        background: rgba(239, 68, 68, 0.16);
        color: #f87171;
        border: 1px solid rgba(239, 68, 68, 0.45);
    }
    .badge-high {
        background: rgba(249, 115, 22, 0.16);
        color: #fb923c;
        border: 1px solid rgba(249, 115, 22, 0.45);
    }
    .badge-medium {
        background: rgba(234, 179, 8, 0.16);
        color: #facc15;
        border: 1px solid rgba(234, 179, 8, 0.45);
    }
    .badge-low {
        background: rgba(34, 197, 94, 0.16);
        color: #4ade80;
        border: 1px solid rgba(34, 197, 94, 0.45);
    }

    /* Inputs, Textareas, Selectboxes */
    .stTextInput input,
    .stTextArea textarea {
        background-color: #0b1120 !important;
        color: #f1f5f9 !important;
        border: 1px solid rgba(148, 163, 184, 0.22) !important;
        border-radius: 8px !important;
        font-size: 0.9rem !important;
    }
    .stTextInput input:focus,
    .stTextArea textarea:focus {
        border-color: #06b6d4 !important;
        box-shadow: 0 0 0 1px rgba(6, 182, 212, 0.35) !important;
    }
    div[data-baseweb="select"] > div {
        background-color: #0b1120 !important;
        border: 1px solid rgba(148, 163, 184, 0.22) !important;
        border-radius: 8px !important;
        color: #f1f5f9 !important;
    }

    /* File Uploader */
    [data-testid="stFileUploaderDropzone"] {
        background-color: rgba(11, 17, 32, 0.7) !important;
        border: 1px dashed rgba(56, 189, 248, 0.35) !important;
        border-radius: 10px !important;
    }
    [data-testid="stFileUploaderDropzone"]:hover {
        border-color: #06b6d4 !important;
        background-color: rgba(6, 182, 212, 0.06) !important;
    }

    /* Buttons */
    .stButton > button[kind="primary"] {
        background: linear-gradient(90deg, #0891b2 0%, #6366f1 100%) !important;
        color: #ffffff !important;
        border: none !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        padding: 0.55rem 1rem !important;
        box-shadow: 0 4px 16px rgba(8, 145, 178, 0.28);
        transition: all 0.18s ease;
    }
    .stButton > button[kind="primary"]:hover {
        filter: brightness(1.1);
        box-shadow: 0 6px 20px rgba(99, 102, 241, 0.38);
    }

    .stButton > button:not([kind="primary"]),
    .stDownloadButton > button {
        background-color: #111827 !important;
        color: #e2e8f0 !important;
        border: 1px solid rgba(148, 163, 184, 0.22) !important;
        border-radius: 8px !important;
        font-weight: 500 !important;
        transition: all 0.18s ease;
    }
    .stButton > button:not([kind="primary"]):hover,
    .stDownloadButton > button:hover {
        border-color: #38bdf8 !important;
        color: #38bdf8 !important;
        background-color: rgba(56, 189, 248, 0.08) !important;
    }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 6px;
        background-color: rgba(15, 23, 42, 0.6);
        padding: 4px;
        border-radius: 10px;
        border: 1px solid rgba(148, 163, 184, 0.12);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 7px;
        padding: 6px 14px;
        color: #94a3b8;
        font-weight: 500;
    }
    .stTabs [aria-selected="true"] {
        background-color: rgba(6, 182, 212, 0.16) !important;
        color: #22d3ee !important;
        font-weight: 600 !important;
    }

    /* Metrics */
    [data-testid="stMetric"] {
        background: rgba(11, 17, 32, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.12);
        border-radius: 10px;
        padding: 10px 14px;
    }
    [data-testid="stMetricLabel"] {
        color: #94a3b8 !important;
        font-size: 0.78rem !important;
    }
    [data-testid="stMetricValue"] {
        color: #f8fafc !important;
        font-size: 1.35rem !important;
        font-weight: 700 !important;
    }

    /* Code blocks */
    code {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Status Pill */
    .status-banner {
        display: flex;
        align-items: center;
        gap: 8px;
        background: rgba(16, 185, 129, 0.08);
        border: 1px solid rgba(16, 185, 129, 0.25);
        border-radius: 8px;
        padding: 7px 11px;
        margin: 8px 0 14px 0;
        font-family: 'JetBrains Mono', monospace;
        font-size: 11px;
        color: #34d399;
    }
    .status-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background-color: #10b981;
        box-shadow: 0 0 8px #10b981;
        flex-shrink: 0;
    }

    /* Alert Item */
    .alert-row {
        background: rgba(11, 17, 32, 0.88);
        border: 1px solid rgba(148, 163, 184, 0.12);
        border-left: 3px solid var(--sev-color, #ef4444);
        border-radius: 8px;
        padding: 10px 14px;
        margin-bottom: 10px;
        font-size: 0.85rem;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# --- UI Helpers ---
def render_page_header(badge: str, title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="page-header">
            <div class="page-badge">{badge}</div>
            <h1 class="page-title">{title}</h1>
            <p class="page-subtitle">{subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, icon: str, accent: str, foot: str) -> None:
    st.markdown(
        f"""
        <div class="kpi-card" style="--accent: {accent};">
            <div class="kpi-top">
                <span class="kpi-label">{label}</span>
                <span class="kpi-icon">{icon}</span>
            </div>
            <div class="kpi-value">{value}</div>
            <div class="kpi-foot">{foot}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def st_image_full(img, caption=None) -> None:
    """Render full-width image across both older (1.32) and newer (1.40+) Streamlit."""
    if "use_container_width" in inspect.signature(st.image).parameters:
        st.image(img, caption=caption, use_container_width=True)
    else:
        st.image(img, caption=caption, use_column_width=True)


# --- Session State Initialization ---
defaults = {
    "active_key": "",
    "active_encrypted_payload": "",
    "active_decrypted_text": "",
    "last_stego_text": "",
    "last_stego_img": None,
    "detector_settings": DEFAULT_SETTINGS.copy(),
    "custom_watchlist_ips": DEFAULT_SUSPICIOUS_IPS.copy(),
}
for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v


# --- Sidebar Navigation & Branding ---
NAV_ITEMS = [
    ("◈  Dashboard", "Dashboard"),
    ("🔐  Encrypt Message", "Encrypt Message"),
    ("📄  Text Steganography", "Text Steganography"),
    ("🖼️  Image Steganography", "Image Steganography"),
    ("🔓  Extract & Decrypt", "Extract & Decrypt"),
    ("🛡️  Exfiltration Detection", "Exfiltration Detection"),
    ("📊  Security Reports", "Security Reports"),
    ("⚙️  Settings", "Settings"),
]
NAV_LABELS = [item[0] for item in NAV_ITEMS]
NAV_MAP = {item[0]: item[1] for item in NAV_ITEMS}

with st.sidebar:
    logo_path = os.path.join(CURRENT_DIR, "assets", "logo.png")
    if os.path.exists(logo_path):
        st_image_full(logo_path)
    else:
        st.markdown("<h2 style='color:#22d3ee; margin-bottom:0;'>GHOST TEXT</h2>", unsafe_allow_html=True)

    st.markdown(
        """
        <div class="status-banner">
            <span class="status-dot"></span>
            <span>DEFENSE ENGINE ONLINE</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        "<div style='font-size:10px; font-weight:700; letter-spacing:0.1em; color:#64748b; margin-bottom:6px; padding-left:4px;'>WORKSPACE</div>",
        unsafe_allow_html=True,
    )
    selected_label = st.radio("NAVIGATION", NAV_LABELS, index=0, label_visibility="collapsed")
    page = NAV_MAP[selected_label]

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
    with st.container(border=True):
        st.markdown(
            """
            <div style="font-size:11px; color:#94a3b8; line-height:1.65;">
                <div style="color:#e2e8f0; font-weight:600; margin-bottom:4px;">Active Spec</div>
                • <b>Cipher:</b> AES-256-GCM (AEAD)<br/>
                • <b>Text:</b> Zero-Width Unicode<br/>
                • <b>Image:</b> 24-bit RGB LSB<br/>
                • <b>Audit:</b> Heuristic χ² + Entropy
            </div>
            """,
            unsafe_allow_html=True,
        )


# ==============================================================================
# PAGE 1: DASHBOARD
# ==============================================================================
if page == "Dashboard":
    render_page_header(
        "SOC OVERVIEW // LIVE TELEMETRY",
        "Executive Security Dashboard",
        "Dual-carrier steganography metrics, cryptographic operations, and covert exfiltration alerts.",
    )

    metrics = get_dashboard_metrics()

    kpi1, kpi2, kpi3, kpi4, kpi5 = st.columns(5)
    with kpi1:
        render_kpi_card("Encrypted", str(metrics["total_encrypted"]), "🔐", "#06b6d4", "AES-256-GCM payloads")
    with kpi2:
        render_kpi_card("Stego Carriers", str(metrics["total_stego"]), "🧬", "#a855f7", "Text & PNG generated")
    with kpi3:
        render_kpi_card("Analyzed", str(metrics["total_analyzed"]), "🔍", "#3b82f6", "Files inspected")
    with kpi4:
        render_kpi_card("Suspicious", str(metrics["suspicious_detected"]), "⚠️", "#f97316", "High / Critical files")
    with kpi5:
        render_kpi_card("Exfil Alerts", str(metrics["total_exfil_alerts"]), "🚨", "#ef4444", "Flagged egress logs")

    st.markdown("<div style='height:16px;'></div>", unsafe_allow_html=True)

    # Workflow Visual Pipeline Card
    with st.container(border=True):
        st.markdown("<div class='section-label'>Architecture // Dual-Carrier Covert Pipeline</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <div class="pipeline-grid">
                <div class="pipeline-step">
                    <span class="pipeline-num">01</span>
                    <div class="pipeline-name">Plaintext Input</div>
                    <div class="pipeline-desc">Confidential UTF-8 message</div>
                </div>
                <div class="pipeline-step">
                    <span class="pipeline-num">02</span>
                    <div class="pipeline-name">AES-256-GCM</div>
                    <div class="pipeline-desc">96-bit Nonce + 16B Auth Tag</div>
                </div>
                <div class="pipeline-step">
                    <span class="pipeline-num">03</span>
                    <div class="pipeline-name">Dual Stego Carrier</div>
                    <div class="pipeline-desc">Zero-Width Text / RGB LSB</div>
                </div>
                <div class="pipeline-step">
                    <span class="pipeline-num">04</span>
                    <div class="pipeline-name">Auto-Extraction</div>
                    <div class="pipeline-desc">Magic bytes + CRC32 check</div>
                </div>
                <div class="pipeline-step">
                    <span class="pipeline-num">05</span>
                    <div class="pipeline-name">Auth & Detection</div>
                    <div class="pipeline-desc">Decryption or χ² risk audit</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)

    # Charts Row
    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Carrier Distribution</div>", unsafe_allow_html=True)
            cdist = metrics["carrier_dist"]
            if cdist and sum(cdist.values()) > 0:
                labels = list(cdist.keys())
                values = list(cdist.values())
            else:
                labels = ["TEXT", "IMAGE_PNG"]
                values = [2, 2]

            fig_carrier = px.pie(
                names=labels,
                values=values,
                hole=0.6,
                color_discrete_sequence=["#06b6d4", "#a855f7", "#3b82f6", "#ec4899"],
            )
            fig_carrier.update_traces(
                textposition="inside",
                textinfo="percent+label",
                marker=dict(line=dict(color="#0b1120", width=2)),
            )
            fig_carrier.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#cbd5e1", size=12),
                legend=dict(orientation="h", yanchor="bottom", y=-0.15, xanchor="center", x=0.5),
                margin=dict(t=10, b=30, l=10, r=10),
                height=280,
            )
            st.plotly_chart(fig_carrier, use_container_width=True)

    with col_chart2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Risk Severity Distribution</div>", unsafe_allow_html=True)
            sdist = metrics["severity_dist"]
            sev_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
            sev_counts = [sdist.get(k, 0) for k in sev_order]

            fig_sev = px.bar(
                x=sev_order,
                y=sev_counts,
                color=sev_order,
                color_discrete_map={
                    "LOW": "#22c55e",
                    "MEDIUM": "#eab308",
                    "HIGH": "#f97316",
                    "CRITICAL": "#ef4444",
                },
            )
            fig_sev.update_traces(marker_line_width=0, opacity=0.9)
            fig_sev.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#cbd5e1", size=12),
                xaxis=dict(title=None, showgrid=False),
                yaxis=dict(title="Incidents", gridcolor="rgba(148, 163, 184, 0.1)", zeroline=False),
                showlegend=False,
                margin=dict(t=10, b=20, l=10, r=10),
                height=280,
            )
            st.plotly_chart(fig_sev, use_container_width=True)

    # Recent Security Events Table
    with st.container(border=True):
        st.markdown("<div class='section-label'>Recent Security Analysis Events</div>", unsafe_allow_html=True)
        events = get_recent_detection_events(limit=8)
        if events:
            table_data = []
            for e in events:
                summary = e["findings_summary"]
                table_data.append({
                    "Timestamp": e["timestamp"],
                    "Target Artifact": e["source_name"],
                    "Carrier": e["carrier_type"],
                    "Risk Score": round(float(e["risk_score"]), 1),
                    "Severity": e["severity"],
                    "Destination": e.get("destination_ip", "INTERNAL"),
                    "Finding Summary": summary[:85] + "..." if len(summary) > 85 else summary,
                })
            st.dataframe(
                pd.DataFrame(table_data),
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Risk Score": st.column_config.ProgressColumn(
                        "Risk Score",
                        min_value=0,
                        max_value=100,
                        format="%.1f",
                    ),
                },
            )
        else:
            st.info("No security events recorded yet. Upload a file in Exfiltration Detection.")


# ==============================================================================
# PAGE 2: ENCRYPT MESSAGE (MODULE 1)
# ==============================================================================
elif page == "Encrypt Message":
    render_page_header(
        "MODULE 01 // CRYPTOGRAPHIC PAYLOAD PREPARATION",
        "AES-256-GCM Encryption",
        "Generate a 256-bit key, encrypt confidential plaintext with a unique 96-bit nonce, and package the Base64 envelope.",
    )

    col_enc_l, col_enc_r = st.columns([1.15, 1], gap="large")

    with col_enc_l:
        with st.container(border=True):
            st.markdown("<div class='section-label'>1. Confidential Plaintext</div>", unsafe_allow_html=True)
            plaintext_input = st.text_area(
                "Secret Message to Protect",
                value="CRITICAL BRIEF: Zero-day vulnerability mitigation deployed. Channel key rotation required.",
                height=135,
                help="Encrypted with AES-256-GCM. Plaintext is never stored in SQLite.",
            )
            st.caption(f"Size: {len(plaintext_input.encode('utf-8'))} bytes • {len(plaintext_input)} characters")

            st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>2. Cryptographic Key Management (256-Bit)</div>", unsafe_allow_html=True)

            col_btn1, col_btn2 = st.columns(2)
            with col_btn1:
                if st.button("🔑 Generate Base64 Key", use_container_width=True):
                    st.session_state["active_key"] = generate_key()
                    st.toast("Generated new 256-bit Base64 key")
            with col_btn2:
                if st.button("🧬 Generate Hex Key", use_container_width=True):
                    st.session_state["active_key"] = generate_key_hex()
                    st.toast("Generated new 64-char Hex key")

            show_key = st.checkbox("Reveal key for copying", value=False)
            key_input = st.text_input(
                "AES-256 Key (Base64 or 64-char Hex)",
                value=st.session_state.get("active_key", ""),
                type="default" if show_key else "password",
                help="Must decode to exactly 32 bytes (256 bits).",
            )
            st.session_state["active_key"] = key_input

            if key_input:
                try:
                    raw_k = validate_aes_key(key_input)
                    st.markdown(
                        f"<div style='font-size:12px; color:#4ade80; margin-top:-4px; margin-bottom:10px;'>"
                        f"✓ Valid 256-bit key ({len(raw_k)} bytes)</div>",
                        unsafe_allow_html=True,
                    )
                    if show_key:
                        st.code(key_input, language="text")
                except ValidationError as ve:
                    st.markdown(
                        f"<div style='font-size:12px; color:#f87171; margin-top:-4px; margin-bottom:10px;'>"
                        f"✗ {str(ve)}</div>",
                        unsafe_allow_html=True,
                    )

            encrypt_clicked = st.button("🔒 Encrypt Message (AES-256-GCM)", type="primary", use_container_width=True)
            if encrypt_clicked:
                if not plaintext_input.strip():
                    st.error("Please enter a plaintext message to encrypt.")
                elif not key_input.strip():
                    st.error("Please provide or generate a valid 256-bit AES key.")
                else:
                    try:
                        enc_result = encrypt_message(plaintext_input, key_input)
                        st.session_state["active_encrypted_payload"] = enc_result["raw_envelope_b64"]
                        st.session_state["last_enc_details"] = enc_result

                        log_crypto_operation(
                            operation="ENCRYPT",
                            payload_size=enc_result["payload_size"],
                            nonce_b64=enc_result["nonce_b64"],
                            ciphertext_hash=enc_result["checksum"],
                            status="SUCCESS",
                        )
                        st.success("Payload encrypted and authenticated with AES-256-GCM.")
                    except Exception as e:
                        st.error(f"Encryption failed: {str(e)}")
                        log_crypto_operation(
                            operation="ENCRYPT",
                            payload_size=len(plaintext_input.encode("utf-8")),
                            nonce_b64="",
                            ciphertext_hash="",
                            status="FAILED",
                            error_message=str(e),
                        )

    with col_enc_r:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Encrypted Envelope Telemetry</div>", unsafe_allow_html=True)

            enc_details = st.session_state.get("last_enc_details")
            if enc_details:
                m_a, m_b = st.columns(2)
                with m_a:
                    st.metric("Protocol", f"GCM v{enc_details['version']}")
                with m_b:
                    st.metric("Auth Tag", f"{enc_details['tag_length']} Bytes")

                st.markdown("**Nonce (96-bit Base64)**")
                st.code(enc_details["nonce_b64"], language="text")

                st.markdown("**Ciphertext SHA-256 Checksum**")
                st.code(enc_details["checksum"], language="text")

                st.markdown("**Base64 Serialized Envelope**")
                st.code(enc_details["raw_envelope_b64"], language="text")

                c_d1, c_d2 = st.columns(2)
                with c_d1:
                    st.download_button(
                        label="📥 Download Payload JSON",
                        data=enc_details["raw_envelope_json"],
                        file_name="ghost_text_payload.json",
                        mime="application/json",
                        use_container_width=True,
                    )
                with c_d2:
                    if key_input:
                        st.download_button(
                            label="🔑 Download Key File",
                            data=key_input,
                            file_name="ghost_text_aes256.key",
                            mime="text/plain",
                            use_container_width=True,
                        )

                st.info("Next: Open **Text Steganography** or **Image Steganography** in the sidebar to embed this payload.")
            else:
                st.info("Encrypt a message on the left to inspect its nonce, authentication tag, and Base64 payload.")


# ==============================================================================
# PAGE 3: TEXT STEGANOGRAPHY (MODULE 2A)
# ==============================================================================
elif page == "Text Steganography":
    render_page_header(
        "MODULE 02A // DUAL-CARRIER ENGINE",
        "Text Steganography",
        "Conceal encrypted payloads inside UTF-8 text documents using invisible Unicode zero-width sequences.",
    )

    col_t1, col_t2 = st.columns([1.15, 1], gap="large")

    with col_t1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>1. Encrypted Payload Source</div>", unsafe_allow_html=True)
            payload_source = st.text_area(
                "Encrypted Payload (Base64 Envelope)",
                value=st.session_state.get("active_encrypted_payload", ""),
                height=90,
                help="The AES-GCM encrypted envelope produced in Module 1.",
            )

            st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>2. Carrier Text Document</div>", unsafe_allow_html=True)

            c_opt1, c_opt2 = st.columns([1.4, 1])
            with c_opt1:
                uploaded_carrier_text = st.file_uploader("Upload Carrier (.txt)", type=["txt"])
            with c_opt2:
                st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
                if st.button("Load Sample Memo", use_container_width=True):
                    st.session_state["carrier_text_input"] = generate_sample_carrier_text()

            initial_text = st.session_state.get("carrier_text_input", generate_sample_carrier_text())
            if uploaded_carrier_text is not None:
                try:
                    initial_text = uploaded_carrier_text.read().decode("utf-8")
                except Exception:
                    st.error("Failed to decode uploaded text as UTF-8.")

            carrier_text_input = st.text_area("Carrier Text Content", value=initial_text, height=150)
            st.session_state["carrier_text_input"] = carrier_text_input

            if st.button("✨ Embed Payload into Text Carrier", type="primary", use_container_width=True):
                if not payload_source.strip():
                    st.error("No encrypted payload provided. Encrypt a message in Module 1 first.")
                elif not carrier_text_input.strip():
                    st.error("Carrier text cannot be empty.")
                else:
                    try:
                        stego_txt, metrics = embed_payload_in_text(carrier_text_input, payload_source)
                        st.session_state["last_stego_text"] = stego_txt
                        st.session_state["last_stego_text_metrics"] = metrics

                        log_stego_operation(
                            carrier_type="TEXT",
                            filename="stego_text_output.txt",
                            carrier_size_bytes=len(stego_txt.encode("utf-8")),
                            payload_size_bytes=metrics["payload_bytes"],
                            payload_hash=metrics["payload_crc32"],
                            psnr=None,
                            status="SUCCESS",
                        )
                        st.success("Payload embedded using invisible Unicode zero-width characters.")
                    except Exception as e:
                        st.error(f"Text Steganography failed: {str(e)}")

    with col_t2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Stego Carrier Analysis</div>", unsafe_allow_html=True)

            stego_txt = st.session_state.get("last_stego_text")
            metrics = st.session_state.get("last_stego_text_metrics")

            if stego_txt and metrics:
                m1, m2 = st.columns(2)
                with m1:
                    st.metric("Original Chars", metrics["original_char_count"])
                    st.metric("Payload Bytes", metrics["payload_bytes"])
                with m2:
                    st.metric("Zero-Width Injected", metrics["zero_width_chars_injected"])
                    st.metric("Visual Distortion", "0.0%")

                st.caption(f"CRC32 Framing Checksum: `{metrics['payload_crc32']}`")

                tab1, tab2 = st.tabs(["Rendered Appearance", "Forensic Inspector"])
                with tab1:
                    st.text_area(
                        "Visible Text Preview",
                        value=stego_txt[:450] + ("..." if len(stego_txt) > 450 else ""),
                        height=150,
                        disabled=True,
                    )
                with tab2:
                    zw_sample = [f"U+{ord(c):04X}" for c in stego_txt if ord(c) in [0x200B, 0x200C, 0x200D, 0xFEFF]][:24]
                    st.markdown("**Sample Embedded Unicode Code Points**")
                    st.code(" ".join(zw_sample), language="text")

                st.download_button(
                    label="📥 Download Stego Text File",
                    data=stego_txt.encode("utf-8"),
                    file_name="stego_text_carrier.txt",
                    mime="text/plain",
                    use_container_width=True,
                )
            else:
                st.info("Embed a payload on the left to inspect zero-width metrics and download the stego carrier.")


# ==============================================================================
# PAGE 4: IMAGE STEGANOGRAPHY (MODULE 2B)
# ==============================================================================
elif page == "Image Steganography":
    render_page_header(
        "MODULE 02B // DUAL-CARRIER ENGINE",
        "Image Steganography",
        "Embed encrypted payloads inside 24-bit RGB pixel channels of PNG or BMP images using LSB replacement.",
    )

    col_i1, col_i2 = st.columns([1.15, 1], gap="large")

    with col_i1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>1. Encrypted Payload Source</div>", unsafe_allow_html=True)
            img_payload_source = st.text_area(
                "Encrypted Payload (Base64 Envelope)",
                value=st.session_state.get("active_encrypted_payload", ""),
                height=85,
                help="The AES-GCM encrypted envelope produced in Module 1.",
            )

            st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>2. Carrier Image (PNG / BMP)</div>", unsafe_allow_html=True)

            c_img_opt1, c_img_opt2 = st.columns([1.4, 1])
            with c_img_opt1:
                uploaded_img = st.file_uploader("Upload Carrier (.png, .bmp)", type=["png", "bmp"])
            with c_img_opt2:
                st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
                if st.button("Generate Tech Carrier", use_container_width=True):
                    st.session_state["carrier_img_obj"] = generate_sample_carrier_image(400, 300)

            if uploaded_img is not None:
                try:
                    active_img = Image.open(uploaded_img)
                    st.session_state["carrier_img_obj"] = active_img
                except Exception as e:
                    st.error(f"Failed to open uploaded image: {str(e)}")
                    active_img = st.session_state.get("carrier_img_obj", generate_sample_carrier_image(400, 300))
            else:
                active_img = st.session_state.get("carrier_img_obj", generate_sample_carrier_image(400, 300))

            cap = calculate_image_capacity(active_img)
            payload_bytes_len = len(img_payload_source.encode("utf-8"))
            is_overflow = payload_bytes_len > cap["max_payload_bytes"]

            c_cap1, c_cap2, c_cap3 = st.columns(3)
            with c_cap1:
                st.metric("Resolution", f"{cap['width']}×{cap['height']}")
            with c_cap2:
                st.metric("Max Capacity", cap["max_payload_formatted"])
            with c_cap3:
                st.metric("Payload Size", format_bytes(payload_bytes_len))

            if is_overflow:
                st.error(f"Payload exceeds image capacity by {format_bytes(payload_bytes_len - cap['max_payload_bytes'])}.")

            st_image_full(active_img, caption="Active Carrier Preview")

            if st.button("🖼️ Embed Payload into Image (LSB)", type="primary", use_container_width=True):
                if not img_payload_source.strip():
                    st.error("No encrypted payload provided. Encrypt a message in Module 1 first.")
                elif is_overflow:
                    st.error("Cannot embed: Payload exceeds carrier capacity. Choose a larger image.")
                else:
                    try:
                        stego_pil, img_metrics = embed_payload_in_image(active_img, img_payload_source)
                        st.session_state["last_stego_img"] = stego_pil
                        st.session_state["last_stego_img_metrics"] = img_metrics
                        st.session_state["last_orig_img"] = active_img

                        buf = io.BytesIO()
                        stego_pil.save(buf, format="PNG")
                        stego_png_bytes = buf.getvalue()

                        log_stego_operation(
                            carrier_type="IMAGE_PNG",
                            filename="stego_carrier.png",
                            carrier_size_bytes=len(stego_png_bytes),
                            payload_size_bytes=img_metrics["payload_bytes"],
                            payload_hash=img_metrics["payload_crc32"],
                            psnr=img_metrics["psnr"],
                            status="SUCCESS",
                        )
                        st.success(f"Payload embedded into LSB channels. PSNR: {img_metrics['psnr']} dB.")
                    except Exception as e:
                        st.error(f"Image Steganography failed: {str(e)}")

    with col_i2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>LSB Fidelity & Visual Difference</div>", unsafe_allow_html=True)

            stego_img = st.session_state.get("last_stego_img")
            img_metrics = st.session_state.get("last_stego_img_metrics")
            orig_img = st.session_state.get("last_orig_img")

            if stego_img and img_metrics:
                m1, m2 = st.columns(2)
                with m1:
                    st.metric("PSNR Fidelity", f"{img_metrics['psnr']} dB")
                    st.metric("Modified Pixels", f"{img_metrics['changed_pixels']} ({img_metrics['change_percentage']}%)")
                with m2:
                    st.metric("Mean Squared Error", f"{img_metrics['mse']}")
                    st.metric("Capacity Utilized", f"{img_metrics['capacity_used_pct']}%")

                tab1, tab2 = st.tabs(["Stego Output", "Amplified Diff (50×)"])
                with tab1:
                    st_image_full(stego_img, caption="Stego Image (Imperceptible Distortion)")
                with tab2:
                    if orig_img:
                        diff_map = generate_visual_difference_map(orig_img, stego_img, amplification=50)
                        st_image_full(diff_map, caption="50× Amplified LSB Channel Delta")

                buf = io.BytesIO()
                stego_img.save(buf, format="PNG")
                st.download_button(
                    label="📥 Download Lossless Stego PNG",
                    data=buf.getvalue(),
                    file_name="stego_image.png",
                    mime="image/png",
                    use_container_width=True,
                )
            else:
                st.info("Embed a payload to inspect PSNR fidelity, difference visualization, and download the lossless PNG.")


# ==============================================================================
# PAGE 5: EXTRACT & DECRYPT (MODULE 3)
# ==============================================================================
elif page == "Extract & Decrypt":
    render_page_header(
        "MODULE 03 // RECEIVER WORKFLOW",
        "Carrier Extraction & Decryption",
        "Automatically detect carrier format, validate framing checksums, and verify AES-256-GCM authentication.",
    )

    col_ex1, col_ex2 = st.columns([1.05, 1], gap="large")

    with col_ex1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>1. Upload Steganographic Carrier</div>", unsafe_allow_html=True)

            uploaded_stego_file = st.file_uploader(
                "Upload Stego File (.txt, .png, .bmp)",
                type=["txt", "png", "bmp"],
                help="Accepts UTF-8 text with zero-width characters or lossless PNG/BMP images.",
            )

            stego_file_bytes = None
            stego_filename = ""
            detected_carrier = "NONE"

            if uploaded_stego_file is not None:
                stego_file_bytes = uploaded_stego_file.read()
                stego_filename = uploaded_stego_file.name
                detected_carrier = identify_carrier_type(stego_file_bytes, stego_filename)

                st.markdown(
                    f"""
                    <div style="background:#0b1120; padding:12px 14px; border-radius:8px; border:1px solid rgba(56,189,248,0.2); margin:10px 0 14px 0;">
                        <div style="font-size:12px; color:#94a3b8;">Target File: <code style="color:#f1f5f9;">{stego_filename}</code> ({format_bytes(len(stego_file_bytes))})</div>
                        <div style="font-size:12px; color:#94a3b8; margin-top:4px;">Detected Carrier: <span style="color:#22d3ee; font-weight:700;">{detected_carrier}</span></div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            if st.button("🔍 Extract Hidden Payload", type="primary", use_container_width=True):
                if not stego_file_bytes:
                    st.error("Please upload a stego carrier file first.")
                else:
                    try:
                        ctype, raw_payload, metrics = extract_from_carrier(stego_file_bytes, stego_filename)
                        st.session_state["extracted_carrier_type"] = ctype
                        st.session_state["extracted_raw_payload"] = raw_payload
                        st.session_state["extracted_metrics"] = metrics
                        st.success(f"Extracted payload from {ctype} carrier. CRC32 integrity verified.")
                    except ExtractionPipelineError as ee:
                        st.error(f"Extraction Error: {str(ee)}")
                    except Exception as e:
                        st.error(f"Unexpected error during extraction: {str(e)}")

    with col_ex2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>2. Authenticated AES-GCM Decryption</div>", unsafe_allow_html=True)

            extracted_payload = st.session_state.get("extracted_raw_payload", "")
            if extracted_payload:
                metrics = st.session_state.get("extracted_metrics", {})
                st.caption(f"CRC32 Verified: `{metrics.get('crc32', 'N/A')}` • Payload: {metrics.get('payload_bytes', len(extracted_payload))} bytes")
                st.code(extracted_payload[:140] + ("..." if len(extracted_payload) > 140 else ""), language="text")
            else:
                st.info("Extract a payload from a carrier on the left to proceed with decryption.")

            dec_key_input = st.text_input(
                "Enter AES-256 Key (Base64 or Hex)",
                value=st.session_state.get("active_key", ""),
                type="password",
                help="Must match the original 256-bit key used during encryption.",
            )

            if st.button("🔓 Decrypt Original Message", type="primary", use_container_width=True):
                if not extracted_payload:
                    st.error("No extracted payload available.")
                elif not dec_key_input.strip():
                    st.error("Please enter the AES-256 decryption key.")
                else:
                    try:
                        plaintext, _ = decrypt_extracted_data(extracted_payload, dec_key_input)
                        st.session_state["active_decrypted_text"] = plaintext

                        log_crypto_operation(
                            operation="DECRYPT",
                            payload_size=len(plaintext.encode("utf-8")),
                            nonce_b64="EXTRACTED",
                            ciphertext_hash=sha256_hash(extracted_payload.encode("utf-8")),
                            status="SUCCESS",
                        )
                        st.success("GCM authentication tag verified. Plaintext recovered.")
                    except ExtractionPipelineError as de:
                        st.error(f"Decryption / Authentication Failure: {str(de)}")
                        log_crypto_operation(
                            operation="DECRYPT",
                            payload_size=0,
                            nonce_b64="FAILED",
                            ciphertext_hash="",
                            status="FAILED",
                            error_message=str(de),
                        )

            decrypted_text = st.session_state.get("active_decrypted_text", "")
            if decrypted_text:
                st.markdown("**Recovered Plaintext Message**")
                st.text_area("Decrypted Output", value=decrypted_text, height=115, disabled=True, label_visibility="collapsed")
                st.download_button(
                    label="📥 Download Recovered Plaintext",
                    data=decrypted_text,
                    file_name="recovered_secret.txt",
                    mime="text/plain",
                    use_container_width=True,
                )


# ==============================================================================
# PAGE 6: EXFILTRATION DETECTION (MODULE 4)
# ==============================================================================
elif page == "Exfiltration Detection":
    render_page_header(
        "MODULE 04 // SECURITY ANALYST WORKFLOW",
        "Exfiltration Detection & Steganalysis",
        "Heuristic Chi-Square & LSB entropy inspection paired with rule-based egress risk scoring.",
    )

    det_tab1, det_tab2 = st.tabs(["📁 File Forensics & Steganalysis", "🌐 Network Transfer Logs"])

    detector = ExfiltrationDetector(
        suspicious_ips=st.session_state.get("custom_watchlist_ips"),
        settings=st.session_state.get("detector_settings"),
    )

    with det_tab1:
        col_d1, col_d2 = st.columns([1.05, 1], gap="large")

        with col_d1:
            with st.container(border=True):
                st.markdown("<div class='section-label'>1. Target File Inspection</div>", unsafe_allow_html=True)
                suspect_file = st.file_uploader(
                    "Upload File to Analyze (.png, .bmp, .txt, .pdf, etc.)",
                    type=["png", "bmp", "txt", "pdf", "docx", "bin"],
                )

                st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
                st.markdown("<div class='section-label'>2. Monitored Egress Destination</div>", unsafe_allow_html=True)
                dest_choice = st.selectbox(
                    "Simulated Outbound Destination",
                    [
                        "INTERNAL_ANALYSIS",
                        "185.220.101.5 (Known TOR Exit Node)",
                        "45.33.32.156 (Threat Intelligence VPS)",
                        "91.108.4.1 (High-Risk Foreign Transit)",
                        "10.0.4.12 (Internal Enterprise Subnet)",
                        "Custom IP / Domain",
                    ],
                )

                if dest_choice == "Custom IP / Domain":
                    target_dest = st.text_input("Destination IP or Hostname", value="attacker-drop.xyz")
                else:
                    target_dest = dest_choice.split(" ")[0]

                if st.button("🛡️ Execute Security Analysis", type="primary", use_container_width=True):
                    if suspect_file is None:
                        st.error("Please upload a file for analysis.")
                    else:
                        file_bytes = suspect_file.read()
                        filename = suspect_file.name

                        analysis_res = detector.analyze_file(file_bytes, filename, destination_ip=target_dest)
                        st.session_state["last_file_analysis"] = analysis_res
                        st.session_state["last_analyzed_bytes"] = file_bytes

                        summary = "; ".join([a["description"] for a in analysis_res["alerts"]]) or "No alerts triggered."
                        log_detection_event(
                            source_name=filename,
                            carrier_type=analysis_res["findings_breakdown"].get("steganalysis", {}).get("carrier_type", "UNKNOWN"),
                            file_hash=analysis_res["file_hash_sha256"],
                            file_size_bytes=analysis_res["file_size"],
                            risk_score=analysis_res["risk_score"],
                            severity=analysis_res["severity"],
                            findings_summary=summary,
                            findings_json=analysis_res,
                            destination_ip=target_dest,
                        )
                        st.success("Security evaluation completed and logged.")

        with col_d2:
            with st.container(border=True):
                st.markdown("<div class='section-label'>Forensic Risk Assessment</div>", unsafe_allow_html=True)

                analysis = st.session_state.get("last_file_analysis")
                if analysis:
                    rscore = analysis["risk_score"]
                    sev = analysis["severity"]
                    sev_class = f"badge-{sev.lower()}"
                    sev_color_map = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#22c55e"}

                    st.markdown(
                        f"""
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                            <div>
                                <div style="font-size:11px; color:#94a3b8; text-transform:uppercase;">Composite Risk Score</div>
                                <div style="font-size:28px; font-weight:800; color:#22d3ee;">{rscore}<span style="font-size:14px; color:#64748b;"> / 100</span></div>
                            </div>
                            <span class="sev-pill {sev_class}">{sev} SEVERITY</span>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                    st.progress(min(1.0, max(0.0, rscore / 100.0)))

                    st.caption(f"SHA-256: `{analysis['file_hash_sha256'][:36]}...` • Destination: `{analysis['destination_ip']}`")

                    alerts = analysis.get("alerts", [])
                    if alerts:
                        for a in alerts:
                            acol = sev_color_map.get(a["severity"], "#ef4444")
                            st.markdown(
                                f"""
                                <div class="alert-row" style="--sev-color:{acol};">
                                    <div style="font-weight:700; color:#f8fafc;">[{a['rule']}] <span style="color:{acol};">{a['severity']}</span></div>
                                    <div style="color:#cbd5e1; margin-top:3px;">{a['description']}</div>
                                    <div style="color:#94a3b8; font-size:12px; margin-top:4px;"><b>Mitigation:</b> {a['mitigation']}</div>
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                    else:
                        st.success("No security alerts triggered. File exhibits benign statistical characteristics.")

                    stego_info = analysis.get("findings_breakdown", {}).get("steganalysis", {})
                    if stego_info:
                        with st.expander("Heuristic Steganalysis Telemetry", expanded=True):
                            if stego_info.get("carrier_type") == "IMAGE":
                                s1, s2, s3 = st.columns(3)
                                s1.metric("LSB Entropy", stego_info.get("lsb_entropy", 0.0))
                                s2.metric("Reduced χ²", stego_info.get("reduced_chi_square", 0.0))
                                s3.metric("Ghost Header", "FOUND" if stego_info.get("has_ghost_header") else "NONE")

                                raw_b = st.session_state.get("last_analyzed_bytes")
                                if raw_b:
                                    try:
                                        pim = Image.open(io.BytesIO(raw_b))
                                        lsb_plane_img = SteganalysisEngine.extract_visual_lsb_plane(pim)
                                        st.image(lsb_plane_img, caption="Extracted LSB Bit-0 Plane (Visual Attack)", width=260)
                                    except Exception:
                                        pass
                            else:
                                s1, s2, s3 = st.columns(3)
                                s1.metric("ZW Chars", stego_info.get("zero_width_count", 0))
                                s2.metric("Entropy", stego_info.get("shannon_entropy", 0.0))
                                s3.metric("Markers", "FOUND" if stego_info.get("has_framing_markers") else "NONE")
                            st.caption(stego_info.get("disclaimer", ""))

                    pdf_bytes = generate_security_report_pdf(analysis)
                    st.download_button(
                        label="📄 Export Forensic Incident Report (PDF)",
                        data=pdf_bytes,
                        file_name=f"Forensic_Report_{analysis['filename']}.pdf",
                        mime="application/pdf",
                        use_container_width=True,
                    )
                else:
                    st.info("Upload a file and run security analysis to inspect risk scores, heuristic steganalysis, and PDF reports.")

    with det_tab2:
        with st.container(border=True):
            c_log_hdr, c_log_btn = st.columns([3, 1])
            with c_log_hdr:
                st.markdown("<div class='section-label'>Monitored Network File Transfers</div>", unsafe_allow_html=True)
            with c_log_btn:
                if st.button("⚡ Simulate Burst Log Scan", use_container_width=True):
                    sim_batch = [
                        {"src_ip": "192.168.1.77", "dst_ip": "185.220.101.5", "filename": "q4_export_part1.png", "file_size_bytes": 6400000, "protocol": "HTTPS"},
                        {"src_ip": "192.168.1.77", "dst_ip": "185.220.101.5", "filename": "q4_export_part2.png", "file_size_bytes": 6800000, "protocol": "HTTPS"},
                        {"src_ip": "192.168.1.77", "dst_ip": "185.220.101.5", "filename": "q4_export_part3.png", "file_size_bytes": 6200000, "protocol": "SFTP"},
                    ]
                    analyzed_batch = detector.analyze_transfer_logs(sim_batch)
                    for item in analyzed_batch:
                        insert_network_log(
                            src_ip=item["src_ip"],
                            dst_ip=item["dst_ip"],
                            filename=item["filename"],
                            file_size_bytes=item["file_size_bytes"],
                            protocol=item["protocol"],
                            risk_score=item["risk_score"],
                            severity=item["severity"],
                            flagged=item["flagged"],
                            timestamp=item["timestamp"],
                        )
                    st.toast("Simulated transfer batch analyzed and recorded.")

            net_logs = get_network_logs(limit=30)
            if net_logs:
                df_net = pd.DataFrame(net_logs)
                df_net["size"] = df_net["file_size_bytes"].apply(format_bytes)
                df_net["status"] = df_net["flagged"].apply(lambda x: "FLAGGED" if x else "ALLOW")
                st.dataframe(
                    df_net[["timestamp", "src_ip", "dst_ip", "filename", "size", "protocol", "risk_score", "severity", "status"]],
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.1f"),
                    },
                )
            else:
                st.info("No network transfer logs available.")


# ==============================================================================
# PAGE 7: SECURITY REPORTS (MODULE 5)
# ==============================================================================
elif page == "Security Reports":
    render_page_header(
        "MODULE 05 // AUDIT & COMPLIANCE",
        "Security Audit & Forensic Reports",
        "Review SQLite incident history, export SIEM-ready CSV logs, and generate PDF forensic dossiers.",
    )

    all_events = get_recent_detection_events(limit=100)
    total_count = len(all_events)
    susp_count = sum(1 for e in all_events if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL"))
    high_crit_count = sum(1 for e in all_events if e["severity"] in ("HIGH", "CRITICAL"))
    carriers_count = len({e["carrier_type"] for e in all_events})

    rk1, rk2, rk3, rk4 = st.columns(4)
    with rk1:
        render_kpi_card("Files Audited", str(total_count), "📂", "#06b6d4", "Stored in SQLite")
    with rk2:
        render_kpi_card("Suspicious", str(susp_count), "🔎", "#eab308", "Medium or higher risk")
    with rk3:
        render_kpi_card("High / Critical", str(high_crit_count), "🚨", "#ef4444", "Immediate review")
    with rk4:
        render_kpi_card("Carrier Types", str(carriers_count), "🧬", "#a855f7", "Distinct vectors seen")

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    col_r1, col_r2 = st.columns([1.9, 1], gap="large")

    with col_r1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Historical Detection Log</div>", unsafe_allow_html=True)
            if all_events:
                df_events = pd.DataFrame(all_events)
                st.dataframe(
                    df_events[["id", "timestamp", "source_name", "carrier_type", "risk_score", "severity", "destination_ip", "findings_summary"]],
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.1f"),
                    },
                )

                csv_data = export_detection_history_csv(all_events)
                st.download_button(
                    label="📥 Export Full Detection History (CSV)",
                    data=csv_data,
                    file_name="ghost_text_detection_history.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
            else:
                st.info("No historical detection events logged.")

    with col_r2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Individual Forensic PDF</div>", unsafe_allow_html=True)

            if all_events:
                event_options = {f"#{e['id']} • {e['source_name']} ({e['severity']})": e for e in all_events}
                chosen_key = st.selectbox("Select Incident Record", list(event_options.keys()))
                chosen_event = event_options[chosen_key]

                st.markdown(
                    f"""
                    <div style="background:#0b1120; border:1px solid rgba(148,163,184,0.14); border-radius:8px; padding:12px; margin:8px 0 14px 0; font-size:12px; color:#cbd5e1;">
                        <div><b>Artifact:</b> {chosen_event['source_name']}</div>
                        <div><b>Carrier:</b> {chosen_event['carrier_type']}</div>
                        <div><b>Risk Score:</b> {chosen_event['risk_score']} / 100 ({chosen_event['severity']})</div>
                        <div><b>Destination:</b> {chosen_event.get('destination_ip', 'INTERNAL')}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                try:
                    parsed_json = json.loads(chosen_event.get("findings_json", "{}"))
                except Exception:
                    parsed_json = {}

                incident_payload = {
                    "filename": chosen_event["source_name"],
                    "file_size_formatted": format_bytes(chosen_event["file_size_bytes"]),
                    "file_hash_sha256": chosen_event["file_hash"],
                    "risk_score": chosen_event["risk_score"],
                    "severity": chosen_event["severity"],
                    "destination_ip": chosen_event.get("destination_ip", "INTERNAL"),
                    "analysis_timestamp": chosen_event["timestamp"],
                    "alerts": parsed_json.get("alerts", [
                        {
                            "rule": "HISTORICAL_EVENT",
                            "severity": chosen_event["severity"],
                            "description": chosen_event["findings_summary"],
                            "mitigation": "Review network logs.",
                        }
                    ]),
                    "findings_breakdown": parsed_json.get("findings_breakdown", {}),
                }

                pdf_out = generate_security_report_pdf(incident_payload)
                st.download_button(
                    label="📄 Download Incident Report (PDF)",
                    data=pdf_out,
                    file_name=f"Incident_Report_{chosen_event['id']}.pdf",
                    mime="application/pdf",
                    type="primary",
                    use_container_width=True,
                )
            else:
                st.info("No incidents available to export.")


# ==============================================================================
# PAGE 8: SETTINGS
# ==============================================================================
elif page == "Settings":
    render_page_header(
        "CONFIGURATION // POLICY ENGINE",
        "System Settings & Threat Watchlist",
        "Tune exfiltration thresholds, inspect watchlist indicators, and manage demonstration telemetry.",
    )

    col_s1, col_s2 = st.columns(2, gap="large")

    with col_s1:
        with st.container(border=True):
            st.markdown("<div class='section-label'>1. Detection Thresholds</div>", unsafe_allow_html=True)

            cur_settings = st.session_state["detector_settings"]
            max_file_size = st.slider(
                "High-Volume File Size Alert (MB)",
                min_value=1.0,
                max_value=50.0,
                value=float(cur_settings.get("large_file_threshold_mb", 5.0)),
                step=1.0,
            )
            beacon_count = st.slider(
                "Beaconing Threshold (Transfers in Window)",
                min_value=2,
                max_value=10,
                value=int(cur_settings.get("beaconing_threshold_transfers", 3)),
                step=1,
            )
            beacon_window = st.slider(
                "Beaconing Time Window (Minutes)",
                min_value=5,
                max_value=60,
                value=int(cur_settings.get("beaconing_window_minutes", 15)),
                step=5,
            )

            if st.button("💾 Apply Detection Thresholds", type="primary", use_container_width=True):
                st.session_state["detector_settings"]["large_file_threshold_mb"] = max_file_size
                st.session_state["detector_settings"]["beaconing_threshold_transfers"] = beacon_count
                st.session_state["detector_settings"]["beaconing_window_minutes"] = beacon_window
                st.success("Detection policy thresholds updated for active session.")

            st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>2. Threat Intelligence IP Watchlist</div>", unsafe_allow_html=True)
            watchlist_lines = "\n".join(
                f"{ip:<16} # {desc}" for ip, desc in st.session_state["custom_watchlist_ips"].items()
            )
            st.code(watchlist_lines, language="text")

    with col_s2:
        with st.container(border=True):
            st.markdown("<div class='section-label'>Demonstration & Database Controls</div>", unsafe_allow_html=True)
            st.write("Reset and repopulate baseline synthetic cybersecurity telemetry for demonstrations.")

            if st.button("🔄 Reload Demonstration Baseline Telemetry", use_container_width=True):
                seed_demo_data(force=True)
                st.success("Reset and seeded baseline demonstration telemetry.")

            st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)
            st.markdown("<div class='section-label'>Cryptographic & Engine Specifications</div>", unsafe_allow_html=True)
            st.markdown(
                """
                - **Cipher Algorithm:** AES-256-GCM (NIST SP 800-38D AEAD)
                - **Key Length:** 256 bits (32 bytes, CSPRNG)
                - **Nonce Length:** 96 bits (12 bytes, unique per operation)
                - **Auth Tag:** 128 bits (16 bytes)
                - **Text Stego:** Unicode Zero-Width (`\\u200B` / `\\u200C`)
                - **Image Stego:** 24-bit RGB LSB Plane (PNG / BMP Lossless)
                - **Steganalysis:** Westfeld χ² PoV & Shannon LSB Plane Entropy
                """
            )
