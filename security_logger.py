import json
import os
from datetime import datetime

LOG_FILE = os.path.join(os.getenv("APPDATA"), "AESDocrypt", "security_log.json")
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)


# Callback update UI
update_ui_callback = None

def set_update_ui_callback(callback):
    """
    callback : function tanpa argumen
    Digunakan oleh UI untuk otomatis update log
    """
    global update_ui_callback
    update_ui_callback = callback

def log_failed_decryption(target, decrypt_type, reason="Wrong password"):
    """
    target        : nama file / sumber data
    decrypt_type  : FILE / TEXT
    reason        : alasan gagal
    """

    log_entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": decrypt_type,
        "target": target,
        "reason": reason
    }

    logs = []

    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r") as f:
                logs = json.load(f)
        except Exception:
            logs = []

    logs.append(log_entry)

    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=4)

    # panggil untuk update log otomatis
    if update_ui_callback:
        update_ui_callback()
