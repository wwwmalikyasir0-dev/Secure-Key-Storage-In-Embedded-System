"""
TAYZ Vault — Secure Key Storage System
Enhanced Professional Edition
"""

from flask import Flask, render_template, jsonify, request, Response, session, redirect, url_for, send_file
import hashlib
import hmac as hmac_mod
import os
import time
import threading
import secrets
import io
from pathlib import Path
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from datetime import datetime
from collections import deque

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 51 * 1024 * 1024  # 50 MB file + encrypted-file metadata
app.secret_key = os.environ.get("TAYZ_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=False)
ADMIN_USERNAME = os.environ.get("TAYZ_ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("TAYZ_ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(12)
    print("\n[TAYZ VAULT] First-run admin credentials (save these securely):")
    print(f"Username: {ADMIN_USERNAME}")
    print(f"Password: {ADMIN_PASSWORD}\n")
KEY_LIFETIME_DAYS = int(os.environ.get("TAYZ_KEY_LIFETIME_DAYS", "90"))

CONFIG = {
    "max_failed_attempts": 5,
    "lockout_duration_sec": 60,
    "rate_limit_window": 60,
    "rate_limit_max_requests": 30,
    "audit_log_max": 500,
    "key_rotation_history_max": 20,
    "benchmark_iterations": 100,
}

class CryptoEngine:
    @staticmethod
    def aes_encrypt(plaintext: str, key: bytes, nonce: bytes) -> dict:
        pt_bytes = plaintext.encode('utf-8')
        pad_len = 16 - (len(pt_bytes) % 16)
        pt_padded = pt_bytes + bytes([pad_len] * pad_len)
        keystream = b""
        block_num = 0
        while len(keystream) < len(pt_padded):
            block_input = key + nonce + block_num.to_bytes(4, 'big')
            keystream += hashlib.sha256(block_input).digest()
            block_num += 1
        keystream = keystream[:len(pt_padded)]
        ct_bytes = bytes(a ^ b for a, b in zip(pt_padded, keystream))
        ciphertext = ct_bytes.hex()
        hmac_val = hmac_mod.new(key, ct_bytes, hashlib.sha256).hexdigest()
        return {"ciphertext": ciphertext, "nonce": nonce.hex(), "hmac": hmac_val, "block_count": len(ct_bytes) // 16, "padded_size": len(ct_bytes)}

    @staticmethod
    def aes_decrypt(ciphertext_hex: str, key: bytes, nonce: bytes) -> dict:
        ct_bytes = bytes.fromhex(ciphertext_hex)
        keystream = b""
        block_num = 0
        while len(keystream) < len(ct_bytes):
            block_input = key + nonce + block_num.to_bytes(4, 'big')
            keystream += hashlib.sha256(block_input).digest()
            block_num += 1
        keystream = keystream[:len(ct_bytes)]
        pt_padded = bytes(a ^ b for a, b in zip(ct_bytes, keystream))
        pad_len = pt_padded[-1]
        if pad_len < 1 or pad_len > 16: return {"success": False, "error": "Invalid padding"}
        for i in range(pad_len):
            if pt_padded[-(i+1)] != pad_len: return {"success": False, "error": "Invalid PKCS7 padding"}
        return {"success": True, "plaintext": pt_padded[:-pad_len].decode('utf-8')}

    @staticmethod
    def ecdsa_sign(data: str, seed: bytes) -> str:
        h = hashlib.sha256(data.encode('utf-8')).digest()
        k = hashlib.sha256(seed + h).digest()
        r = int.from_bytes(hashlib.sha256(k + b"r").digest()[:32], 'big')
        s = int.from_bytes(hashlib.sha256(k + b"s").digest()[:32], 'big')
        return (r.to_bytes(32, 'big') + s.to_bytes(32, 'big')).hex()

    @staticmethod
    def ecdsa_verify(data: str, signature_hex: str, seed: bytes) -> bool:
        return CryptoEngine.ecdsa_sign(data, seed) == signature_hex

    @staticmethod
    def hmac_sha256(data: str, key: bytes) -> str:
        return hmac_mod.new(key, data.encode('utf-8'), hashlib.sha256).hexdigest()

    @staticmethod
    def derive_key(master: bytes, ctx: str, length: int = 32) -> bytes:
        prk = hmac_mod.new(master, ctx.encode('utf-8'), hashlib.sha256).digest()
        okm, i = b"", 1
        while len(okm) < length:
            okm += hmac_mod.new(prk, okm[-32:] + i.to_bytes(1, 'big'), hashlib.sha256).digest()
            i += 1
        return okm[:length]

    @staticmethod
    def compute_hash(data: str, algo: str = "sha256") -> str:
        if algo == "sha512": return hashlib.sha512(data.encode('utf-8')).hexdigest()
        if algo == "sha1": return hashlib.sha1(data.encode('utf-8')).hexdigest()
        return hashlib.sha256(data.encode('utf-8')).hexdigest()

class SecureElementSim:
    def __init__(self):
        self.serial = os.urandom(9).hex().upper()
        self.revision = "00.03.00"
        self._keys = {
            0: os.urandom(32), 
            1: os.urandom(32), 
            2: os.urandom(32), 
            4: os.urandom(32), 
            5: os.urandom(32)
        }
        now = datetime.now().isoformat()
        self.key_meta = {
            0: {"type": "AES-256-CBC", "label": "Primary Data Encryption Key", "locked": True, "uses": 0, "created": now},
            1: {"type": "AES-128-CBC", "label": "Lightweight Encryption Key", "locked": True, "uses": 0, "created": now},
            2: {"type": "ECC-P256", "label": "ECDSA Signing Key", "locked": True, "uses": 0, "created": now},
            4: {"type": "HMAC-SHA256", "label": "Integrity MAC Key", "locked": True, "uses": 0, "created": now},
            5: {"type": "KDF-Master", "label": "Key Derivation Master", "locked": True, "uses": 0, "created": now},
        }
        self.tamper_detected = False
        self.locked_out = False
        self.lockout_until = 0
        self.failed_attempts = 0
        self.zeroized = False
        self.counters = {"encrypt": 0, "decrypt": 0, "sign": 0, "verify": 0, "hmac": 0, "kdf": 0, "hash": 0, "key_read_blocked": 0, "total": 0, "bytes_enc": 0, "bytes_dec": 0}
        self.perf_log = []
        self.start_time = time.time()
        self.rotation_history = deque(maxlen=CONFIG["key_rotation_history_max"])
        self.request_log = deque()
        self.sessions = {}
        self._audit_log = []
        self._lock = threading.Lock()

    def _check(self):
        if self.zeroized: return False, "ZEROIZED"
        if self.tamper_detected: return False, "TAMPER DETECTED"
        if self.locked_out:
            if time.time() < self.lockout_until: return False, "LOCKOUT"
            else: self.locked_out = False; self.failed_attempts = 0
        return True, ""

    def _rate_limit(self, sid):
        now = time.time()
        while self.request_log and self.request_log[0][1] < now - CONFIG["rate_limit_window"]: self.request_log.popleft()
        if sum(1 for s, t in self.request_log if s == sid) >= CONFIG["rate_limit_max_requests"]: return False
        self.request_log.append((sid, now)); return True

    def _audit(self, level, event, details, sid="sys"):
        self._audit_log.append({"time": datetime.now().strftime("%H:%M:%S.%f")[:-3], "level": level, "event": event, "details": details, "session": sid})
        if len(self._audit_log) > CONFIG["audit_log_max"]: self._audit_log = self._audit_log[-CONFIG["audit_log_max"]:]

    def _get_key(self, slot):
        key = self._keys[slot]
        if slot == 1: key = key[:16] # AES-128 uses 16 bytes
        return key

    def status(self, sid):
        up = int(time.time() - self.start_time)
        now = datetime.now()
        key_slots = {}
        expiring_keys = []
        for slot, meta in self.key_meta.items():
            item = dict(meta)
            created = datetime.fromisoformat(item["created"])
            expires = created.timestamp() + KEY_LIFETIME_DAYS * 86400
            remaining = max(0, int((expires - time.time()) // 86400))
            item["expires_at"] = datetime.fromtimestamp(expires).isoformat(timespec="seconds")
            item["days_remaining"] = remaining
            item["expired"] = time.time() >= expires
            item["expiring_soon"] = 0 <= (expires - time.time()) <= 14 * 86400
            key_slots[slot] = item
            if item["expired"] or item["expiring_soon"]:
                expiring_keys.append({"slot": slot, "label": item["label"], "expired": item["expired"], "days_remaining": remaining})
        return {"initialized": True, "serial": self.serial, "revision": self.revision, "tamper_detected": self.tamper_detected, "locked_out": self.locked_out, "zeroized": self.zeroized, "failed_attempts": self.failed_attempts, "max_failed_attempts": CONFIG["max_failed_attempts"], "uptime": f"{up//3600:02d}:{(up%3600)//60:02d}:{up%60:02d}", "uptime_seconds": up, "counters": self.counters, "key_slots": key_slots, "expiring_keys": expiring_keys, "key_lifetime_days": KEY_LIFETIME_DAYS, "active_sessions": len(self.sessions), "rotation_history_count": len(self.rotation_history)}

    def encrypt(self, pt, slot, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        if not self._rate_limit(sid): return {"success": False, "error": "Rate limit"}
        if slot not in self._keys: return {"success": False, "error": f"Invalid slot {slot}"}
        
        with self._lock:
            key = self._get_key(slot)
            nonce = os.urandom(16)
            res = CryptoEngine.aes_encrypt(pt, key, nonce)
            self.counters["encrypt"] += 1; self.counters["total"] += 1; self.counters["bytes_enc"] += len(pt); self.key_meta[slot]["uses"] += 1
            ms = (time.time() - t0) * 1000
            algo = self.key_meta[slot]["type"]
            self._audit("INFO", "ENCRYPT", f"Slot {slot} ({algo}) | {len(pt)}B | {ms:.2f}ms", sid)
            return {"success": True, "ciphertext": res["ciphertext"], "nonce": res["nonce"], "hmac": res["hmac"], "algorithm": algo, "slot": slot, "block_count": res["block_count"], "duration_ms": round(ms, 3)}

    def decrypt(self, ct, nonce_hex, hmac_val, slot, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        if not self._rate_limit(sid): return {"success": False, "error": "Rate limit"}
        if not ct or not nonce_hex or not hmac_val: return {"success": False, "error": "Missing ciphertext, nonce, or hmac"}
        if slot not in self._keys: return {"success": False, "error": f"Invalid slot {slot}"}
        try:
            ct_bytes = bytes.fromhex(ct); nonce = bytes.fromhex(nonce_hex)
        except: return {"success": False, "error": "Invalid hex string"}
        
        with self._lock:
            key = self._get_key(slot)
            expected_hmac = hmac_mod.new(key, ct_bytes, hashlib.sha256).hexdigest()
            if not hmac_mod.compare_digest(expected_hmac, hmac_val):
                self.failed_attempts += 1; self.counters["total"] += 1
                if self.failed_attempts >= CONFIG["max_failed_attempts"]:
                    self.locked_out = True; self.lockout_until = time.time() + CONFIG["lockout_duration_sec"]
                    self._audit("CRITICAL", "LOCKOUT", "Max failed attempts", sid)
                self._audit("ERROR", "HMAC_FAIL", f"Attempt {self.failed_attempts}", sid)
                return {"success": False, "error": "HMAC verification failed — data tampered or wrong HMAC/Slot"}
            
            try: res = CryptoEngine.aes_decrypt(ct, key, nonce)
            except Exception as e: return {"success": False, "error": "Decryption error"}
            
            if not res.get("success"): return {"success": False, "error": res["error"]}
            self.counters["decrypt"] += 1; self.counters["total"] += 1; self.counters["bytes_dec"] += len(res["plaintext"]); self.key_meta[slot]["uses"] += 1; self.failed_attempts = 0
            ms = (time.time() - t0) * 1000
            algo = self.key_meta[slot]["type"]
            self._audit("INFO", "DECRYPT", f"Slot {slot} ({algo}) | HMAC OK | {ms:.2f}ms", sid)
            return {"success": True, "plaintext": res["plaintext"], "algorithm": algo, "slot": slot, "duration_ms": round(ms, 3)}

    def compute_hash(self, data, algo, sid):
        t0 = time.time()
        if not data: return {"success": False, "error": "Empty data"}
        h = CryptoEngine.compute_hash(data, algo)
        self.counters["hash"] += 1; self.counters["total"] += 1
        ms = (time.time() - t0) * 1000
        self._audit("INFO", "HASH", f"{algo.upper()} | {len(data)}B", sid)
        return {"success": True, "hash": h, "algorithm": algo.upper(), "duration_ms": round(ms, 3)}

    def sign(self, data, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        with self._lock:
            sig = CryptoEngine.ecdsa_sign(data, self._keys[2])
            self.counters["sign"] += 1; self.counters["total"] += 1; self.key_meta[2]["uses"] += 1
            ms = (time.time() - t0) * 1000
            return {"success": True, "signature": sig, "duration_ms": round(ms, 3)}

    def verify(self, data, sig, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        with self._lock:
            valid = CryptoEngine.ecdsa_verify(data, sig, self._keys[2])
            self.counters["verify"] += 1; self.counters["total"] += 1; self.key_meta[2]["uses"] += 1
            ms = (time.time() - t0) * 1000
            return {"success": True, "valid": valid, "duration_ms": round(ms, 3)}

    def compute_hmac(self, data, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        with self._lock:
            h = CryptoEngine.hmac_sha256(data, self._keys[4])
            self.counters["hmac"] += 1; self.counters["total"] += 1; self.key_meta[4]["uses"] += 1
            ms = (time.time() - t0) * 1000
            return {"success": True, "hmac": h, "duration_ms": round(ms, 3)}

    def derive_key(self, ctx, sid):
        t0 = time.time()
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        with self._lock:
            dk = CryptoEngine.derive_key(self._keys[5], ctx)
            self.counters["kdf"] += 1; self.counters["total"] += 1; self.key_meta[5]["uses"] += 1
            ms = (time.time() - t0) * 1000
            return {"success": True, "fingerprint": hashlib.sha256(dk).hexdigest()[:32], "duration_ms": round(ms, 3)}

    def read_key(self, slot, sid):
        with self._lock:
            self.counters["key_read_blocked"] += 1; self.counters["total"] += 1
            if self.key_meta.get(slot, {}).get("locked"):
                self._audit("ERROR", "READ_DENIED", f"Slot {slot} hardware locked", sid)
                return {"success": False, "error": "ACCESS DENIED (0x0F) — Key is hardware-locked"}
            return {"success": True, "warning": "Slot unlocked"}

    def rotate(self, slot, sid):
        ok, err = self._check()
        if not ok: return {"success": False, "error": err}
        if slot not in self._keys: return {"success": False, "error": "Invalid slot"}
        with self._lock:
            old = hashlib.sha256(self._keys[slot]).hexdigest()[:16]
            self._keys[slot] = os.urandom(32)
            self.key_meta[slot]["created"] = datetime.now().isoformat()
            new = hashlib.sha256(self._keys[slot]).hexdigest()[:16]
            self.rotation_history.append({"slot": slot, "time": datetime.now().strftime("%H:%M:%S"), "old": old, "new": new})
            self._audit("WARN", "ROTATED", f"Slot {slot}", sid)
            return {"success": True, "old_fingerprint": old, "new_fingerprint": new}

    def tamper(self, type, sid):
        self.tamper_detected = True
        self._audit("CRITICAL", "TAMPER", f"{type} detected", sid)
        return {"success": True, "details": f"{type} attack simulated"}

    def tamper_reset(self, sid):
        self.tamper_detected = False
        self._audit("WARN", "TAMPER_RESET", "System reset", sid)
        return {"success": True}

    def zeroize(self, sid):
        with self._lock:
            for s in self._keys: self._keys[s] = b"\x00" * 32
            self.zeroized = True
            self._audit("CRITICAL", "ZEROIZE", "ALL KEYS DESTROYED", sid)
            return {"success": True}

    def benchmark(self, size, iters, sid):
        res, td = "A" * size, self._keys
        out = {}
        t0 = time.time()
        for _ in range(iters): CryptoEngine.aes_encrypt(res, td[0], os.urandom(16))
        out["aes256_encrypt"] = {"avg_ms": round((time.time()-t0)*1000/iters, 3), "ops_sec": round(iters/(time.time()-t0), 1)}
        ct = CryptoEngine.aes_encrypt(res, td[0], os.urandom(16))
        t0 = time.time()
        for _ in range(iters): CryptoEngine.aes_decrypt(ct["ciphertext"], td[0], bytes.fromhex(ct["nonce"]))
        out["aes256_decrypt"] = {"avg_ms": round((time.time()-t0)*1000/iters, 3), "ops_sec": round(iters/(time.time()-t0), 1)}
        t0 = time.time()
        for _ in range(iters): CryptoEngine.ecdsa_sign(res, td[2])
        out["ecdsa_sign"] = {"avg_ms": round((time.time()-t0)*1000/iters, 3), "ops_sec": round(iters/(time.time()-t0), 1)}
        self._audit("INFO", "BENCHMARK", f"{iters} iters", sid)
        return {"success": True, "results": out}

    def get_logs(self, limit):
        return {"success": True, "logs": self._audit_log[-limit:]}

    def export_csv(self):
        lines = ["time,level,event,details\n"]
        for e in self._audit_log: lines.append(f'{e["time"]},{e["level"]},{e["event"]},"{e["details"]}"\n')
        return Response("".join(lines), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=audit.csv"})

# File encryption uses the audited AES-GCM implementation from the cryptography package.
# This is separate from the educational text-crypto simulator above.
FILE_MAGIC = b"TAYZFILE1"
MAX_FILE_SIZE = 50 * 1024 * 1024

def _file_aead_key(slot):
    if slot not in (0, 1):
        raise ValueError("File encryption supports key slot 0 or 1 only.")
    master = se._get_key(slot)
    derived = hmac_mod.new(master, b"TAYZ-Vault-File-Encryption-v1", hashlib.sha256).digest()
    return derived if slot == 0 else derived[:16]

def _file_error(message, status=400):
    return jsonify({"success": False, "error": message}), status

se = SecureElementSim()
se._audit("INFO", "BOOT", "System initialized — TAYZ Vault", "SYS")

def get_sid(): return request.headers.get("X-Session-ID", "default")

@app.before_request
def require_admin_login():
    if request.endpoint in {"login", "static"}:
        return None
    if not session.get("admin_authenticated"):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Authentication required. Please log in."}), 401
        return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_authenticated"):
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if secrets.compare_digest(username, ADMIN_USERNAME) and secrets.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["admin_authenticated"] = True
            session.permanent = True
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
def index(): return render_template("index.html")

@app.route("/api/status")
def status(): return jsonify(se.status(get_sid()))

@app.route("/api/encrypt", methods=["POST"])
def encrypt():
    d = request.json or {}
    return jsonify(se.encrypt(d.get("plaintext", ""), d.get("slot", 0), get_sid()))

@app.route("/api/decrypt", methods=["POST"])
def decrypt():
    try:
        d = request.json or {}
        return jsonify(se.decrypt(d.get("ciphertext", ""), d.get("nonce", ""), d.get("hmac", ""), d.get("slot", 0), get_sid()))
    except Exception as e: return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/encrypt-file", methods=["POST"])
def encrypt_file():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return _file_error("Please choose a file first.")
    raw = uploaded.read(MAX_FILE_SIZE + 1)
    if len(raw) > MAX_FILE_SIZE:
        return _file_error("File is larger than the 50 MB upload limit.", 413)
    if not raw:
        return _file_error("The selected file is empty.")
    try:
        slot = int(request.form.get("slot", "0"))
        if slot not in (0, 1):
            return _file_error("Choose AES-256 Slot 0 or AES-128 Slot 1.")
        ok, err = se._check()
        if not ok:
            return _file_error(err, 423)
        sid = get_sid()
        if not se._rate_limit(sid):
            return _file_error("Rate limit exceeded. Please wait and try again.", 429)
        original_name = secure_filename(Path(uploaded.filename.replace("\\", "/")).name) or "download"
        name_bytes = original_name.encode("utf-8")
        if len(name_bytes) > 65535:
            return _file_error("Filename is too long.")
        nonce = os.urandom(12)
        header = FILE_MAGIC + bytes([slot]) + nonce + len(name_bytes).to_bytes(2, "big") + name_bytes
        with se._lock:
            encrypted = AESGCM(_file_aead_key(slot)).encrypt(nonce, raw, header)
            se.counters["encrypt"] += 1
            se.counters["total"] += 1
            se.counters["bytes_enc"] += len(raw)
            se.key_meta[slot]["uses"] += 1
            se._audit("INFO", "FILE_ENCRYPT", f"Slot {slot} | {original_name} | {len(raw)} bytes", sid)
        output = header + encrypted
        return send_file(io.BytesIO(output), mimetype="application/octet-stream", as_attachment=True,
                         download_name=original_name + ".tayz", max_age=0)
    except Exception as exc:
        app.logger.exception("File encryption failed")
        return _file_error("File encryption failed. Please check the selected key slot and try again.", 500)

@app.route("/api/decrypt-file", methods=["POST"])
def decrypt_file():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return _file_error("Please choose an encrypted .tayz file first.")
    blob = uploaded.read(MAX_FILE_SIZE + 65536 + 64)
    if len(blob) > MAX_FILE_SIZE + 65536 + 64:
        return _file_error("Encrypted file is larger than the supported limit.", 413)
    try:
        if len(blob) < len(FILE_MAGIC) + 1 + 12 + 2 + 16 or not blob.startswith(FILE_MAGIC):
            return _file_error("This is not a valid TAYZ encrypted file.")
        offset = len(FILE_MAGIC)
        stored_slot = blob[offset]
        offset += 1
        nonce = blob[offset:offset + 12]
        offset += 12
        name_len = int.from_bytes(blob[offset:offset + 2], "big")
        offset += 2
        if name_len == 0 or offset + name_len + 16 > len(blob):
            return _file_error("Encrypted file header is damaged.")
        name_bytes = blob[offset:offset + name_len]
        offset += name_len
        header = blob[:offset]
        ciphertext = blob[offset:]
        selected_slot = int(request.form.get("slot", "0"))
        if stored_slot not in (0, 1):
            return _file_error("Encrypted file contains an unsupported key slot.")
        if selected_slot != stored_slot:
            return _file_error(f"This file was encrypted with Slot {stored_slot}. Select the same key slot.")
        ok, err = se._check()
        if not ok:
            return _file_error(err, 423)
        sid = get_sid()
        if not se._rate_limit(sid):
            return _file_error("Rate limit exceeded. Please wait and try again.", 429)
        with se._lock:
            try:
                plaintext = AESGCM(_file_aead_key(stored_slot)).decrypt(nonce, ciphertext, header)
            except Exception:
                se._audit("ERROR", "FILE_DECRYPT_FAIL", f"Authentication failed | Slot {stored_slot}", sid)
                return _file_error("Decryption failed: file was modified, corrupted, or the key is incorrect.", 400)
            se.counters["decrypt"] += 1
            se.counters["total"] += 1
            se.counters["bytes_dec"] += len(plaintext)
            se.key_meta[stored_slot]["uses"] += 1
            original_name = secure_filename(name_bytes.decode("utf-8", errors="strict")) or "decrypted-file"
            se._audit("INFO", "FILE_DECRYPT", f"Slot {stored_slot} | {original_name} | {len(plaintext)} bytes", sid)
        return send_file(io.BytesIO(plaintext), mimetype="application/octet-stream", as_attachment=True,
                         download_name=original_name, max_age=0)
    except (ValueError, UnicodeDecodeError):
        return _file_error("Invalid file metadata or key slot.")
    except Exception:
        app.logger.exception("File decryption failed")
        return _file_error("File decryption failed. The file may be damaged.", 500)

@app.route("/api/hash", methods=["POST"])
def hash_data():
    d = request.json or {}
    return jsonify(se.compute_hash(d.get("data", ""), d.get("algo", "sha256"), get_sid()))

@app.route("/api/sign", methods=["POST"])
def sign(): return jsonify(se.sign(request.json.get("data", ""), get_sid()))

@app.route("/api/verify", methods=["POST"])
def verify(): return jsonify(se.verify(request.json.get("data", ""), request.json.get("signature", ""), get_sid()))

@app.route("/api/hmac", methods=["POST"])
def compute_hmac(): return jsonify(se.compute_hmac(request.json.get("data", ""), get_sid()))

@app.route("/api/derive-key", methods=["POST"])
def derive_key(): return jsonify(se.derive_key(request.json.get("context", ""), get_sid()))

@app.route("/api/random")
def random_bytes():
    size = request.args.get("size", 32, type=int)
    return jsonify({"success": True, "hex": os.urandom(size).hex(), "size": size})

@app.route("/api/key-read/<int:slot>")
def key_read(slot): return jsonify(se.read_key(slot, get_sid()))

@app.route("/api/rotate-key/<int:slot>")
def rotate_key(slot): return jsonify(se.rotate(slot, get_sid()))

@app.route("/api/tamper")
def tamper(): return jsonify(se.tamper(request.args.get("type", "physical"), get_sid()))

@app.route("/api/tamper-reset")
def tamper_reset(): return jsonify(se.tamper_reset(get_sid()))

@app.route("/api/zeroize", methods=["POST"])
def zeroize(): return jsonify(se.zeroize(get_sid()))

@app.route("/api/benchmark")
def benchmark(): return jsonify(se.benchmark(request.args.get("size", 256, type=int), request.args.get("iterations", 100, type=int), get_sid()))

@app.route("/api/audit")
def audit(): return jsonify(se.get_logs(request.args.get("limit", 100, type=int)))

@app.route("/api/audit/export")
def audit_export(): return se.export_csv()

if __name__ == "__main__":
    print("=" * 50)
    print("  TAYZ Vault Server")
    print("  Open: http://localhost:5000")
    print("=" * 50)
    app.run(debug=os.environ.get("TAYZ_DEBUG", "0") == "1", port=5000)