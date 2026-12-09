"""
Ghost Text - Root Entrypoint Launcher
Seamlessly supports both:
  1. streamlit run app.py
  2. python app.py
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GHOST_DIR = os.path.join(BASE_DIR, "ghost_text")

for path in [BASE_DIR, GHOST_DIR]:
    if path not in sys.path:
        sys.path.insert(0, path)

# Check if running within a Streamlit server context
def _is_running_in_streamlit() -> bool:
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx
        return get_script_run_ctx() is not None
    except Exception:
        return False

if _is_running_in_streamlit():
    app_target = os.path.join(GHOST_DIR, "app.py")
    with open(app_target, "r", encoding="utf-8") as f:
        code = f.read()
    exec(compile(code, app_target, 'exec'), globals())
else:
    # Started as `python app.py`, launch Streamlit runner
    import streamlit.web.bootstrap as bootstrap
    
    # Configure workspace directories
    os.environ["USERPROFILE"] = BASE_DIR
    os.environ["HOME"] = BASE_DIR
    os.environ["PYTHONPATH"] = BASE_DIR
    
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
                '[browser]\ngatherUsageStats = false\n\n[server]\nheadless = false\nport = 8501\n'
            )
        
    app_target = os.path.join(GHOST_DIR, "app.py")
    flag_options = {
        "server.port": 8501,
        "server.headless": False,
        "browser.gatherUsageStats": False,
    }
    bootstrap.load_config_options(flag_options=flag_options)
    bootstrap.run(app_target, False, [], flag_options)
