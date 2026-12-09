"""
Ghost Text - Streamlit Application Launcher
Configures isolated workspace environment and launches the cybersecurity dashboard.
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# Set isolated workspace home
os.environ["USERPROFILE"] = BASE_DIR
os.environ["HOME"] = BASE_DIR
os.environ["PYTHONPATH"] = BASE_DIR

# Ensure .streamlit directory with valid non-interactive config & credentials
st_dir = os.path.join(BASE_DIR, ".streamlit")
os.makedirs(st_dir, exist_ok=True)

cred_file = os.path.join(st_dir, "credentials.toml")
if not os.path.exists(cred_file):
    with open(cred_file, "w", encoding="utf-8") as f:
        f.write('[general]\nemail = ""\n')

cfg_file = os.path.join(st_dir, "config.toml")
if not os.path.exists(cfg_file):
    with open(cfg_file, "w", encoding="utf-8") as f:
        f.write(
            '[theme]\nbase = "dark"\nprimaryColor = "#06b6d4"\n'
            'backgroundColor = "#060a14"\nsecondaryBackgroundColor = "#0d1424"\n'
            'textColor = "#e2e8f0"\nfont = "sans serif"\n\n'
            '[browser]\ngatherUsageStats = false\n\n[server]\nheadless = true\nport = 8501\n'
        )

import streamlit.web.bootstrap as bootstrap

if __name__ == "__main__":
    app_path = os.path.join(BASE_DIR, "ghost_text", "app.py")
    port = int(os.environ.get("PORT", 8501))
    flag_options = {
        "server.port": port,
        "server.headless": True,
        "browser.gatherUsageStats": False,
    }
    bootstrap.load_config_options(flag_options=flag_options)
    bootstrap.run(app_path, False, [], flag_options)
