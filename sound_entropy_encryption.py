"""
Sound-Entropy Encryption  (for learning only)
How it works:  plain text -> microphone audio capture -> entropy -> AES-256 key -> encrypted text

by Miso Kimiti
misokalya@yahoo.com
"""

import base64
import hashlib
import math
import os
import threading
import tkinter as tk
from collections import Counter
from tkinter import ttk, messagebox

import numpy as np
import sounddevice as sd
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SAMPLE_RATE = 44100
DURATION = 3  # seconds of audio to capture
FOOTER = "by Miso Kimiti | Instagram: @miso_geek"


def shannon_entropy_per_byte(data: bytes) -> float:
    """Shannon entropy in bits per byte (8.0 = perfectly uniform)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Sound-Entropy Encryption Program")
        h = min(760, self.winfo_screenheight() - 100)
        self.geometry(f"820x{h}")
        self.minsize(600, 400)
        self.key = None
        self.build_ui()

    # GUI
    def build_ui(self):
        pad = {"padx": 10, "pady": 4}

        # Footer pinned to the bottom of the window
        ttk.Label(self, text=FOOTER, foreground="#a33").pack(side="bottom", pady=4)

        # Scrollable area: Canvas + Scrollbar + inner frame ("body")
        container = ttk.Frame(self)
        container.pack(fill="both", expand=True)
        bg = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        self.scroller = tk.Canvas(container, highlightthickness=0, bg=bg)
        vsb = ttk.Scrollbar(container, orient="vertical",
                            command=self.scroller.yview)
        self.scroller.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.scroller.pack(side="left", fill="both", expand=True)

        body = ttk.Frame(self.scroller)
        win = self.scroller.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", lambda e: self.scroller.configure(
            scrollregion=self.scroller.bbox("all")))
        self.scroller.bind("<Configure>",
                           lambda e: self.scroller.itemconfigure(win, width=e.width))
        # Mouse wheel (Windows/macOS use <MouseWheel>, Linux uses Button-4/5)
        self.bind_all("<MouseWheel>", lambda e: self.scroller.yview_scroll(
            int(-e.delta / 120) or (-1 if e.delta > 0 else 1), "units"))
        self.bind_all("<Button-4>", lambda e: self.scroller.yview_scroll(-1, "units"))
        self.bind_all("<Button-5>", lambda e: self.scroller.yview_scroll(1, "units"))

        # Step 1: plain text
        f1 = ttk.LabelFrame(body, text="1. Plain text")
        f1.pack(fill="x", **pad)
        self.plain = tk.Text(f1, height=3, wrap="word")
        self.plain.pack(fill="x", padx=6, pady=6)
        self.plain.insert("1.0", "Enter your message here")

        # Step 2: entropy
        f2 = ttk.LabelFrame(body, text="2. Entropy generation (live microphone)")
        f2.pack(fill="x", **pad)
        self.btn_capture = ttk.Button(
            f2, text=f"Capture {DURATION}s of sound & generate key",
            command=self.start_capture)
        self.btn_capture.pack(anchor="w", padx=6, pady=6)
        self.canvas = tk.Canvas(f2, height=80, bg="#111", highlightthickness=0)
        self.canvas.pack(fill="x", padx=6)
        self.stats = tk.StringVar(value="No audio captured yet.")
        ttk.Label(f2, textvariable=self.stats, justify="left").pack(
            anchor="w", padx=6, pady=4)
        ttk.Label(f2, text="Raw entropy bits (least-significant bit of each "
                           "audio sample, first 256 shown):").pack(anchor="w", padx=6)
        self.bits = tk.Text(f2, height=3, wrap="char", font=("Courier", 9))
        self.bits.pack(fill="x", padx=6, pady=6)

        # Step 3: key
        f3 = ttk.LabelFrame(body, text="3. Generated encryption key "
                                       "(SHA-256 of the captured audio, 256-bit)")
        f3.pack(fill="x", **pad)
        self.key_var = tk.StringVar(value="(capture audio first)")
        ttk.Entry(f3, textvariable=self.key_var, font=("Courier", 9),
                  state="readonly").pack(fill="x", padx=6, pady=6)

        # Step 4: ciphertext + decrypted result
        f4 = ttk.LabelFrame(body, text="4. Encrypted output (AES-256-GCM, Base64)")
        f4.pack(fill="x", **pad)
        bar = ttk.Frame(f4)
        bar.pack(fill="x", padx=6, pady=6)
        self.btn_enc = ttk.Button(bar, text="Encrypt", command=self.encrypt,
                                  state="disabled")
        self.btn_enc.pack(side="left")
        self.btn_dec = ttk.Button(bar, text="Decrypt (verify)", command=self.decrypt,
                                  state="disabled")
        self.btn_dec.pack(side="left", padx=6)
        self.cipher = tk.Text(f4, height=4, wrap="char", font=("Courier", 9))
        self.cipher.pack(fill="x", padx=6)
        ttk.Label(f4, text="Decrypted result:").pack(anchor="w", padx=6, pady=(8, 0))
        self.decrypted = tk.Text(f4, height=3, wrap="word", state="disabled",
                                 bg="#eaf7ea")
        self.decrypted.pack(fill="x", padx=6, pady=6)

        

    # capture the audio
    def start_capture(self):
        self.btn_capture.config(state="disabled")
        self.stats.set("Recording... make some noise (talk, clap, tap)!")
        threading.Thread(target=self.record, daemon=True).start()

    def record(self):
        try:
            audio = sd.rec(int(DURATION * SAMPLE_RATE), samplerate=SAMPLE_RATE,
                           channels=1, dtype="int16")
            sd.wait()
            self.after(0, self.process_audio, audio.flatten())
        except Exception as e:
            self.after(0, self.capture_failed, str(e))

    def capture_failed(self, msg):
        self.btn_capture.config(state="normal")
        self.stats.set("Capture failed.")
        messagebox.showerror("Microphone error", msg)

    # generate entropy
    def process_audio(self, samples: np.ndarray):
        self.draw_waveform(samples)

        # Least-significant bit of every sample: the most noise-like part.
        lsb = (samples & 1).astype(np.uint8)
        lsb_bytes = np.packbits(lsb).tobytes()

        # Conditioning: hash raw audio + LSBs into a uniform 256-bit key.
        self.key = hashlib.sha256(samples.tobytes() + lsb_bytes).digest()

        ent_raw = shannon_entropy_per_byte(samples.astype(np.int16).tobytes())
        ent_lsb = shannon_entropy_per_byte(lsb_bytes)
        ent_key = shannon_entropy_per_byte(self.key)
        self.stats.set(
            f"Samples: {len(samples):,}   |   Entropy bits harvested: {len(lsb):,}\n"
            f"Entropy of raw audio bytes: {ent_raw:.2f} / 8 bits per byte\n"
            f"Entropy of LSB stream:      {ent_lsb:.2f} / 8 bits per byte\n"
            f"Entropy of final key:       {ent_key:.2f} / 8 "
            f"(only 32 bytes, so a lower score is normal)")

        self.bits.delete("1.0", "end")
        self.bits.insert("1.0", "".join(map(str, lsb[:256])))
        self.key_var.set(self.key.hex())

        self.btn_capture.config(state="normal", text="Capture again (new key)")
        self.btn_enc.config(state="normal")

    def draw_waveform(self, samples):
        c = self.canvas
        c.update_idletasks()
        c.delete("all")
        w = c.winfo_width() or 780
        h = 80
        n = min(w, len(samples))
        chunk = len(samples) // n
        mid = h / 2
        for x in range(n):
            seg = samples[x * chunk:(x + 1) * chunk]
            lo, hi = seg.min() / 32768, seg.max() / 32768
            c.create_line(x, mid - hi * mid, x, mid - lo * mid, fill="#4af")

    # encryption
    def encrypt(self):
        text = self.plain.get("1.0", "end-1c").encode("utf-8")
        nonce = os.urandom(12)  # must be unique per message; not secret
        ct = AESGCM(self.key).encrypt(nonce, text, None)
        self.cipher.delete("1.0", "end")
        self.cipher.insert("1.0", base64.b64encode(nonce + ct).decode())
        self.btn_dec.config(state="normal")
        self.show_result("")  # clear any old result

    def decrypt(self):
        try:
            blob = base64.b64decode(self.cipher.get("1.0", "end-1c").strip())
            nonce, ct = blob[:12], blob[12:]
            pt = AESGCM(self.key).decrypt(nonce, ct, None).decode("utf-8")
        except Exception:
            pt = "[Decryption failed: wrong key or tampered data]"
        self.show_result(pt)
        # Scroll to the bottom so the result is always visible
        self.update_idletasks()
        self.scroller.yview_moveto(1.0)

    def show_result(self, text):
        self.decrypted.config(state="normal")
        self.decrypted.delete("1.0", "end")
        self.decrypted.insert("1.0", text)
        self.decrypted.config(state="disabled")


if __name__ == "__main__":
    App().mainloop()
