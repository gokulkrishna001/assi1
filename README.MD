# Simple E2EE Chat (RSA + AES-GCM) — 3 Consoles

**Goal:** Demonstrate end-to-end encryption like WhatsApp (simplified).  
- **Registration:** Clients register *public keys* with the server.  
- **Key Exchange:** Sender generates an **AES-256** session key, encrypts it with Receiver’s **RSA-OAEP** public key, and sends via the server.  
- **Messaging:** Sender encrypts messages with AES-GCM and sends via the server. The server **only sees ciphertext**.

## Files
- `server.py` — central router; logs **encrypted** blobs only.
- `client.py` — run as **sender** or **receiver** console.
- `common.py` — crypto + wire helpers.
- `requirements.txt`

## Install
```bash
python -m venv .venv
# Activate your venv (Windows PowerShell):
. .venv/Scripts/Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
