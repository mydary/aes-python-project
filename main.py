import customtkinter as ctk
from tkinter import filedialog
import os, json
from datetime import datetime, timedelta
from security_logger import log_failed_decryption, LOG_FILE, set_update_ui_callback
from CTkMessagebox import CTkMessagebox  
import hashlib
from aes_steps import encrypt_text_custom, decrypt_text_custom
from aes_utils import encrypt_file, decrypt_file

# SECURITY STORAGE
SECURITY_FILE = os.path.join(os.getenv("APPDATA"), "AESDocrypt", "security_state.json")
os.makedirs(os.path.dirname(SECURITY_FILE), exist_ok=True)
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")

ACCENT = "#22d3ee"
BG = "#0b0f1a"
CARD = "#111827"


def matrix_to_hex(matrix):
    return [[f"{b:02x}" for b in row] for row in matrix]


class AESApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("AESDocrypt")
        self.geometry("680x740")
        self.resizable(False, False)
        self.configure(fg_color=BG)

        self.file_path = None
        self.text_file_path = None
        self.aes_steps = []

        # ===== SECURITY STATE =====
        self.failed_attempts = 0
        self.lock_until = None
        self.load_security_state()

        
        # TABS
        self.tabs = ctk.CTkTabview(self, corner_radius=20)
        self.tabs.pack(padx=20, pady=20, fill="both", expand=True)

        self.tab_file = self.tabs.add("Kunci File")
        self.tab_text = self.tabs.add("Kunci Teks")
        self.tab_process = self.tabs.add("Proses")
        self.tab_log = self.tabs.add("Log percobaan Gagal")
        self.tab_guide = self.tabs.add("Panduan Pengguna")

        self.build_file_tab()
        self.build_text_tab()
        self.build_process_tab()
        self.build_log_tab()
        self.build_guide_tab()

        #update log
        set_update_ui_callback(self.update_log_tab)

    
    #SECURITY 
    def load_security_state(self):
        if not os.path.exists(SECURITY_FILE):
            return
        try:
            with open(SECURITY_FILE, "r") as f:
                data = json.load(f)

            self.failed_attempts = data.get("failed_attempts", 0)
            lock_until = data.get("lock_until")

            if lock_until:
                self.lock_until = datetime.fromisoformat(lock_until)
        except Exception:
            self.failed_attempts = 0
            self.lock_until = None

    def save_security_state(self):
        data = {
            "failed_attempts": self.failed_attempts,
            "lock_until": self.lock_until.isoformat() if self.lock_until else None
        }
        with open(SECURITY_FILE, "w") as f:
            json.dump(data, f)

    def reset_security(self):
        self.failed_attempts = 0
        self.lock_until = None
        if os.path.exists(SECURITY_FILE):
            os.remove(SECURITY_FILE)

    def is_locked(self):
        if not self.lock_until:
            return False
        if datetime.now() >= self.lock_until:
            self.reset_security()
            return False
        remaining = int((self.lock_until - datetime.now()).total_seconds())
        CTkMessagebox(title="🔒 Decryption Locked",
                      message=f"Terlalu banyak percobaan gagal.\nCoba lagi dalam {remaining} detik",
                      icon="cancel")
        return True

    def register_failed_attempt(self):
        self.failed_attempts += 1

        if self.failed_attempts >= 3:
            self.lock_until = datetime.now() + timedelta(minutes=1)
            self.save_security_state()
            CTkMessagebox(title="🔒 Locked",
                          message="Password salah 3 kali.\nDekripsi dikunci selama 1 menit.",
                          icon="cancel")
        else:
            self.save_security_state()
            CTkMessagebox(title="Error",
                          message=f"Password salah.\nSisa percobaan: {3 - self.failed_attempts}",
                          icon="cancel")

        # Update log tab otomatis
        if hasattr(self, 'log_box'):
            self.update_log_tab()

    
    # FILE TAB
    def build_file_tab(self):
        frame = ctk.CTkFrame(self.tab_file, fg_color=CARD, corner_radius=20)
        frame.pack(padx=15, pady=15, fill="both", expand=True)

        ctk.CTkLabel(
            frame,
            text="AESDocrypt Enkripsi File",
            font=("Segoe UI", 20, "bold"),
            text_color=ACCENT
        ).pack(pady=15)

        self.file_label = ctk.CTkLabel(frame, text="Pilih file terlebih dahulu!")
        self.file_label.pack(pady=10)

        ctk.CTkButton(
            frame, text="Pilih file",
            command=self.choose_file,
            fg_color=ACCENT, text_color="black",
            height=42, width=220
        ).pack(pady=10)

        ctk.CTkLabel(frame, text="Password").pack(pady=(15, 5))
        self.file_pass = ctk.CTkEntry(frame, show="•", height=40, width=260)
        self.file_pass.pack()
        self.delete_original_var = ctk.BooleanVar(value=False)
        ctk.CTkLabel(frame, text="Hint Password (opsional)").pack_forget()
        self.file_hint_label = ctk.CTkLabel(frame, text="Hint Password (opsional)")

        self.file_hint = ctk.CTkEntry(frame, height=38, width=260)
        self.file_hint.pack_forget()
        self.delete_original_checkbox = ctk.CTkCheckBox(
            frame,
            text="Hapus file asli setelah berhasil",
            variable=self.delete_original_var
        )
        self.delete_original_checkbox.pack(pady=8)


        ctk.CTkButton(
            frame, text="Enkripsi File",
            command=self.encrypt_file_action,
            fg_color="#22c55e", height=44, width=240
        ).pack(pady=12)

        ctk.CTkButton(
            frame, text="Dekripsi File",
            command=self.decrypt_file_action,
            fg_color="#ef4444", height=44, width=240
        ).pack(pady=12)

    def choose_file(self):
        self.file_path = filedialog.askopenfilename()
        if self.file_path:
            self.file_label.configure(text=f"📄 {os.path.basename(self.file_path)}")
        # tampilkan hint hanya saat ada file (untuk enkripsi)
        self.file_hint_label.pack(pady=(10, 5))
        self.file_hint.pack()


    def encrypt_file_action(self):
        if not self.file_path:
            CTkMessagebox(title="Error", message="Pilih file terlebih dahulu!", icon="cancel")
            return

        password = self.file_pass.get()
        if not password:
            CTkMessagebox(title="Error", message="Key kosong", icon="cancel")
            return

        output = self.file_path + ".enc"

        try:
            encrypt_file(self.file_path, output, password, self.file_hint.get())

            #HAPUS FILE ASLI
            if self.delete_original_var.get():
                os.remove(self.file_path)

            CTkMessagebox(title="Success", message="Enkripsi file berhasil", icon="check")

        except Exception as e:
            CTkMessagebox(title="Error", message=f"Gagal enkripsi:\n{e}", icon="cancel")


    def decrypt_file_action(self):
        self.file_hint_label.pack_forget()
        self.file_hint.pack_forget()

        if self.is_locked():
            return

        if not self.file_path or not self.file_path.endswith(".enc"):
            CTkMessagebox(title="Error", message="Pilih file .enc", icon="cancel")
            return

        password = self.file_pass.get()
        if not password:
            CTkMessagebox(title="Error", message="Key kosong", icon="cancel")
            return

        try:
            output = self.file_path[:-4]
            decrypt_file(self.file_path, output, password)

            #HAPUS FILE .enc 
            if self.delete_original_var.get():
                os.remove(self.file_path)

            self.reset_security()
            CTkMessagebox(title="Success", message="Dekripsi berhasil", icon="check")

        except Exception as e:
            msg = str(e)

            hint_msg = ""
            if msg.startswith("WRONG_PASSWORD::"):
                hint = msg.split("::", 1)[1]
                if hint:
                    hint_msg = f"\n\n💡 Hint password:\n{hint}"

            log_failed_decryption(
                target=os.path.basename(self.file_path),
                decrypt_type="FILE",
                reason="Wrong password"
            )

            self.register_failed_attempt()

            CTkMessagebox(
                title="Password Salah",
                message="Password yang dimasukkan salah." + hint_msg,
                icon="cancel"
            )



    
    # TEXT TAB
    def build_text_tab(self):
        frame = ctk.CTkFrame(self.tab_text, fg_color=CARD, corner_radius=20)
        frame.pack(padx=15, pady=15, fill="both", expand=True)

        ctk.CTkLabel(
            frame, text="ENKRIPSI TEKS AES-128",
            font=("Segoe UI", 20, "bold"), text_color=ACCENT
        ).pack(pady=15)

        self.text_input = ctk.CTkTextbox(frame, height=90)
        self.text_input.pack(padx=20, fill="x")

        ctk.CTkLabel(frame, text="Key Enkripsi").pack(pady=(15, 5))
        self.text_pass = ctk.CTkEntry(frame, show="•", height=40)
        self.text_pass.pack()

        ctk.CTkButton(
            frame, text="🔒 Enkripsi",
            command=self.encrypt_text_action,
            fg_color="#22c55e", height=44, width=240
        ).pack(pady=15)

        self.text_output = ctk.CTkTextbox(frame, height=70)
        self.text_output.pack(padx=20, fill="x")

        ctk.CTkButton(
            frame, text="📂 Pilih File AESX",
            command=self.choose_text_file,
            fg_color=ACCENT, height=44, width=240
        ).pack(pady=10)
        
        ctk.CTkButton(
            frame, text="🔓 Dekripsi Teks",
            command=self.decrypt_text_action_fixed,
            fg_color="#ef4444", height=44, width=240
        ).pack(pady=10)
    def choose_text_file(self):
        path = filedialog.askopenfilename(
            filetypes=[("AES Custom Text", "*.aesx")]
        )
        if path:
            self.text_file_path = path
            CTkMessagebox(title="Info", message="File AESX dipilih", icon="info")

    def encrypt_text_action(self):
        plaintext = self.text_input.get("0.0", "end").strip()
        password = self.text_pass.get()

        if not plaintext or not password:
            CTkMessagebox(title="Error", message="Input kosong!", icon="cancel")
            return

        #ENKRIPSI
        cipher_hex, k0_hex, steps = encrypt_text_custom(plaintext, password)

        self.text_output.delete("0.0", "end")
        self.text_output.insert("0.0", cipher_hex)

        self.aes_steps = steps
        self.update_process_tab()

        
        # SIMPAN FILE TEKS(.aesx)
        save_path = filedialog.asksaveasfilename(
            defaultextension=".aesx",
            filetypes=[("AES Custom Text", "*.aesx")],
            title="Simpan hasil enkripsi teks"
        )

        if save_path:
            aesx_data = {
                "magic": "AESX1",
                "pwd_hash": hashlib.sha256(password.encode()).hexdigest(),
                "cipher": cipher_hex
            }

            with open(save_path, "w") as f:
                json.dump(aesx_data, f, indent=4)

        CTkMessagebox(title="Success", message="Enkripsi teks berhasil", icon="check")


    def decrypt_text_action_fixed(self):
        if self.is_locked():
            return

        if not self.text_file_path:
            CTkMessagebox(
                title="Error",
                message="Pilih file AESX terlebih dahulu!",
                icon="cancel"
            )
            return

        password = self.text_pass.get()
        if not password:
            CTkMessagebox(
                title="Error",
                message="Masukkan password!",
                icon="cancel"
            )
            return

        try:
            
            # BACA FILE AESX
            with open(self.text_file_path, "r") as f:
                data = json.load(f)

            
            # VALIDASI FORMAT
            if data.get("magic") != "AESX1":
                raise ValueError("Invalid AESX file")

            
            # VALIDASI PASSWORD (HASH)
            pwd_hash_input = hashlib.sha256(password.encode()).hexdigest()
            if pwd_hash_input != data.get("pwd_hash"):
                raise ValueError("Wrong password")

            
            # DEKRIPSI
            cipher_hex = data.get("cipher")
            if not cipher_hex:
                raise ValueError("Ciphertext missing")

            plaintext = decrypt_text_custom(cipher_hex, password)


            # TAMPILKAN HASIL
            self.text_input.delete("0.0", "end")
            self.text_input.insert("0.0", plaintext)

            
            # RESET SECURITY 
            self.reset_security()

            CTkMessagebox(
                title="Success",
                message="Dekripsi teks berhasil",
                icon="check"
            )

        except Exception:
            # LOG KEGAGALAN
            log_failed_decryption(
                target=os.path.basename(self.text_file_path),
                decrypt_type="TEXT",
                reason="Wrong password or corrupted AESX file"
            )

            self.register_failed_attempt()

            CTkMessagebox(
                title="Error",
                message="Password salah atau file rusak",
                icon="cancel"
            )




    
    # PROCESS TAB
    def build_process_tab(self):
        frame = ctk.CTkFrame(self.tab_process, fg_color=CARD, corner_radius=20)
        frame.pack(padx=15, pady=15, fill="both", expand=True)

        self.round_selector = ctk.CTkComboBox(
            frame, values=[], command=self.show_round_process
        )
        self.round_selector.pack(pady=10)

        self.process_box = ctk.CTkTextbox(frame, height=420)
        self.process_box.pack(padx=20, pady=10, fill="both", expand=True)

    def update_process_tab(self):
        values = [f"Round {s['round']} - {s['stage']}" for s in self.aes_steps]
        self.round_selector.configure(values=values)
        if values:
            self.round_selector.set(values[0])
            self.show_round_process(values[0])

    def show_round_process(self, selection):
        self.process_box.delete("0.0", "end")
        for step in self.aes_steps:
            if f"Round {step['round']} - {step['stage']}" == selection:
                for row in matrix_to_hex(step["state"]):
                    self.process_box.insert("end", " ".join(row) + "\n")
                break

    
    # LOG TAB
    def build_log_tab(self):
        frame = ctk.CTkFrame(self.tab_log, fg_color=CARD, corner_radius=20)
        frame.pack(padx=15, pady=15, fill="both", expand=True)

        ctk.CTkLabel(
            frame,
            text="Log Percobaan Gagal",
            font=("Segoe UI", 20, "bold"),
            text_color=ACCENT
        ).pack(pady=15)

        self.log_box = ctk.CTkTextbox(frame, height=550)
        self.log_box.pack(padx=20, pady=10, fill="both", expand=True)

        ctk.CTkButton(
            frame, text="🔄 Refresh Log",
            command=self.update_log_tab,
            fg_color=ACCENT, height=40
        ).pack(pady=10)

        self.update_log_tab()
    def build_guide_tab(self):
        frame = ctk.CTkFrame(self.tab_guide, fg_color=CARD, corner_radius=20)
        frame.pack(padx=15, pady=15, fill="both", expand=True)

        ctk.CTkLabel(
            frame,
            text="📘 Panduan Pengguna AESDocrypt",
            font=("Segoe UI", 20, "bold"),
            text_color=ACCENT
        ).pack(pady=15)

        guide_box = ctk.CTkTextbox(frame, wrap="word")
        guide_box.pack(padx=20, pady=10, fill="both", expand=True)

        guide_text = """
    AESDocrypt adalah aplikasi enkripsi dokumen dan teks menggunakan algoritma AES-128.

    ====================================================
    📂 A. ENKRIPSI FILE
    ====================================================
    1. Buka tab "File Encryption"
    2. Klik tombol "Pilih file"
    3. Masukkan password enkripsi
    4. (Opsional) Isi hint password
    5. (Opsional) Centang "Hapus file asli"
    6. Klik "Enkripsi File"
    7. File akan berubah menjadi *.enc

    ====================================================
    📂 B. DEKRIPSI FILE
    ====================================================
    1. Pilih file dengan ekstensi .enc
    2. Masukkan password yang sama
    3. Klik "Dekripsi File"
    4. Jika password salah 3x, sistem akan terkunci 1 menit
    5. Hint password akan ditampilkan jika tersedia

    ====================================================
    📝 C. ENKRIPSI TEKS
    ====================================================
    1. Buka tab "Text Encryption"
    2. Masukkan teks asli
    3. Masukkan password
    4. Klik "Enkripsi"
    5. Ciphertext akan muncul
    6. File *.aesx dapat disimpan

    ====================================================
    📝 D. DEKRIPSI TEKS
    ====================================================
    1. Klik "Dekripsi file teks"
    2. Pilih file *.aesx
    3. Masukkan password
    4. Jika benar, plaintext ditampilkan kembali

    ====================================================
    🔐 E. KEAMANAN SISTEM
    ====================================================
    • Password salah dicatat ke log
    • 3x salah → aplikasi terkunci sementara
    • Log kegagalan dapat dilihat di tab "Failed Attempts Log"
    • Password tidak pernah disimpan dalam bentuk asli

    ====================================================
    ℹ️ CATATAN
    ====================================================
    • Jangan lupa password karena AES bersifat irreversible
    • Gunakan password yang kuat dan mudah diingat
    """

        guide_box.insert("0.0", guide_text)
        guide_box.configure(state="disabled")

    def update_log_tab(self):
        self.log_box.delete("0.0", "end")

        if not os.path.exists(LOG_FILE):
            self.log_box.insert("0.0", "Belum ada percobaan gagal.")
            return

        try:
            with open(LOG_FILE, "r") as f:
                logs = json.load(f)

            if not logs:
                self.log_box.insert("0.0", "Belum ada percobaan gagal.")
                return

            for entry in reversed(logs):
                self.log_box.insert(
                    "end",
                    f"[{entry['time']}] {entry['type']} - {entry['target']} -> {entry['reason']}\n"
                )
        except Exception as e:
            self.log_box.insert("0.0", f"Gagal memuat logs: {e}")


if __name__ == "__main__":
    AESApp().mainloop()