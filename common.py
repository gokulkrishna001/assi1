import base64
import json
import os
import threading
from dataclasses import dataclass
from typing import Optional, Dict
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

# ---------- Utilities ----------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")
def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

# ---------- RSA key handling ----------
def generate_rsa_keypair(bits: int = 2048):
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=bits, backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key
def save_private_key_pem(private_key, path: str, password: Optional[bytes] = None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc
    )
    with open(path, "wb") as f:
        f.write(pem)
def save_public_key_pem(public_key, path: str):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(path, "wb") as f:
        f.write(pem)
def load_private_key_pem(path: str, password: Optional[bytes] = None):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=password, backend=default_backend())
def load_public_key_pem(path: str):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_public_key(data, backend=default_backend())
def serialize_public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
def deserialize_public_key_pem(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"), backend=default_backend())

# ---------- RSA OAEP ----------
def rsa_encrypt_oaep(pubkey, data: bytes) -> bytes:
    return pubkey.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
def rsa_decrypt_oaep(privkey, ciphertext: bytes) -> bytes:
    return privkey.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )

# ---------- AES-GCM (256) ----------
def aesgcm_new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)
def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: Optional[bytes] = None):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit recommended for GCM
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ct  # ct contains ciphertext || tag
def aesgcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: Optional[bytes] = None) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)

# ---------- Client JSON message log ----------
class MessageLogger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        if not os.path.exists(self.path):
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump([], f, indent=2)
    def append(self, record: Dict):
        with self._lock:
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = []
            data.append(record)
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

# ---------- Wire protocol (JSON lines over TCP) ----------
@dataclass
class WireMessage:
    type: str  # "register" | "session_key" | "message" | "info" | "error"
    payload: Dict
def encode_wire(obj: Dict) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")
def decode_wire(line: bytes) -> Dict:
    return json.loads(line.decode("utf-8").strip())