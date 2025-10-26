import argparse
import json
import os
import socket
import sys
import threading
import time
from typing import Dict, Optional
from common import (
    decode_wire, encode_wire, MessageLogger,
    generate_rsa_keypair, save_private_key_pem, save_public_key_pem,
    load_private_key_pem, serialize_public_key_pem, deserialize_public_key_pem,
    rsa_encrypt_oaep, rsa_decrypt_oaep,
    aesgcm_new_key, aesgcm_encrypt, aesgcm_decrypt, b64e, b64d
)
HOST = "127.0.0.1"
PORT = 5000
# Per-peer session keys
session_keys: Dict[str, bytes] = {}
public_keys_cache: Dict[str, object] = {}  # username -> loaded RSA public key
def debug_print(*args, **kwargs):
    # Toggle to True for verbose local debugging
    if False:
        print(*args, **kwargs)
def ensure_keys(name: str, keydir: str = "keys"):
    os.makedirs(keydir, exist_ok=True)
    priv_path = os.path.join(keydir, f"{name}_private.pem")
    pub_path = os.path.join(keydir, f"{name}_public.pem")
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        priv = load_private_key_pem(priv_path, password=None)
        with open(pub_path, "rb") as f:
            pub_pem = f.read().decode("utf-8")
        return priv, pub_pem
    priv, pub = generate_rsa_keypair()
    save_private_key_pem(priv, priv_path)
    save_public_key_pem(pub, pub_path)
    pub_pem = serialize_public_key_pem(pub)
    return priv, pub_pem
def receiver_loop(name: str, conn: socket.socket, messages_log: MessageLogger):
    """
    Continuously read JSON messages from server and handle:
      - session_key (RSA-encrypted AES key)
      - message (AES-GCM encrypted chat message)
    """
    f_in = conn.makefile("rb")
    while True:
        line = f_in.readline()
        if not line:
            print("[CLIENT] Server closed connection.")
            os._exit(0)
        msg = decode_wire(line)
        mtype = msg.get("type")
        payload = msg.get("payload", {})
        if mtype == "session_key":
            frm = payload.get("from")
            enc_b64 = payload.get("enc_session_key_b64")
            # Show encrypted blob on receiver console (still ciphertext)
            print(f"[{name}] (received enc session key) from {frm}: {enc_b64[:64]}...")
            try:
                aes_key = rsa_decrypt_oaep(receiver_loop.private_key, b64d(enc_b64))
                session_keys[frm] = aes_key
                print(f"[{name}] Session key established for peer '{frm}'.")
            except Exception as e:
                print(f"[{name}] ERROR: Failed to decrypt session key: {e}")
        elif mtype == "message":
            frm = payload.get("from")
            nonce_b64 = payload.get("nonce_b64")
            ct_b64 = payload.get("ciphertext_b64")
            # (1) Show ciphertext first (as per assignment)
            print(f"[{name}] (ciphertext) from {frm}: {ct_b64}")
            # (2) Decrypt and show plaintext
            key = session_keys.get(frm)
            if not key:
                print(f"[{name}] ERROR: no session key for peer '{frm}'.")
                continue
            try:
                plaintext = aesgcm_decrypt(key, b64d(nonce_b64), b64d(ct_b64), aad=f"{frm}->{name}".encode())
                text = plaintext.decode("utf-8")
                print(f"[{name}] (plaintext) from {frm}: {text}")
                # Log both forms to messages.json
                messages_log.append({
                    "direction": "inbound",
                    "from": frm,
                    "to": name,
                    "nonce_b64": nonce_b64,
                    "ciphertext_b64": ct_b64,
                    "plaintext": text,
                    "ts": time.time()
                })
            except Exception as e:
                print(f"[{name}] ERROR: decryption failed: {e}")
        elif mtype == "info":
            # Optional info messages
            pass
        elif mtype == "error":
            print(f"[{name}] SERVER ERROR: {payload.get('reason')}")
receiver_loop.private_key = None  # will be set in main()
def send_session_key(conn: socket.socket, me: str, peer: str, peer_pub_pem: str):
    peer_pub = deserialize_public_key_pem(peer_pub_pem)
    aes_key = aesgcm_new_key()
    enc = rsa_encrypt_oaep(peer_pub, aes_key)
    session_keys[peer] = aes_key
    wire = {
        "type": "session_key",
        "payload": {
            "from": me,
            "to": peer,
            "enc_session_key_b64": b64e(enc)
        }
    }
    conn.sendall(encode_wire(wire))
    print(f"[{me}] Sent encrypted session key to '{peer}'.")
    return aes_key
def send_message(conn: socket.socket, me: str, peer: str, text: str, messages_log: MessageLogger):
    key = session_keys.get(peer)
    if not key:
        print(f"[{me}] No session key with '{peer}'. Use /key to establish one.")
        return
    nonce, ct = aesgcm_encrypt(key, text.encode("utf-8"), aad=f"{me}->{peer}".encode())
    wire = {
        "type": "message",
        "payload": {
            "from": me,
            "to": peer,
            "nonce_b64": b64e(nonce),
            "ciphertext_b64": b64e(ct)
        }
    }
    # Log locally (sender)
    messages_log.append({
        "direction": "outbound",
        "from": me,
        "to": peer,
        "nonce_b64": b64e(nonce),
        "ciphertext_b64": b64e(ct),
        "plaintext": text,
        "ts": time.time()
    })
    conn.sendall(encode_wire(wire))
    print(f"[{me}] sent -> {peer}")

def main():
    parser = argparse.ArgumentParser(description="E2EE Chat Client")
    parser.add_argument("--name", required=True, help="Your username (e.g., Alice or Bob)")
    parser.add_argument("--mode", choices=["sender", "receiver"], required=True,
                        help="sender: type and send messages; receiver: display incoming")
    parser.add_argument("--peer", help="Peer username to talk to (required for sender)")
    parser.add_argument("--server-host", default=HOST)
    parser.add_argument("--server-port", type=int, default=PORT)
    args = parser.parse_args()

    if args.mode == "sender" and not args.peer:
        print("For sender mode, please provide --peer.")
        sys.exit(1)
    # Prepare RSA keys
    private_key, public_key_pem = ensure_keys(args.name)
    receiver_loop.private_key = private_key
    # Prepare messages log
    os.makedirs("logs", exist_ok=True)
    messages_log = MessageLogger(path=os.path.join("logs", f"{args.name}_messages.json"))
    # Connect to server
    conn = socket.create_connection((args.server_host, args.server_port))
    f_out = conn.makefile("wb")
    # Register
    f_out.write(encode_wire({
        "type": "register",
        "payload": {"user": args.name, "public_key_pem": public_key_pem}
    }))
    f_out.flush()
    print(f"[{args.name}] Registered with server.")
    # Start receiver thread
    t = threading.Thread(target=receiver_loop, args=(args.name, conn, messages_log), daemon=True)
    t.start()
    if args.mode == "receiver":
        print(f"[{args.name}] Receiver console ready. Waiting for messages...")
        t.join()
        return
    # Sender interactive loop
    print(f"[{args.name}] Sender console. Peer = {args.peer}")
    print("Commands:\n"
          "  /key           -> establish/refresh session key with peer\n"
          "  /quit          -> exit\n"
          "  <any text>     -> send encrypted message\n")
    # By default, set up a session key once at start:
    print(f"[{args.name}] Tip: type /key to establish a session key before sending.")
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            break
        if not line:
            continue
        if line == "/quit":
            break
        if line == "/key":
            try:
                # Ask server if it knows peer (optional noop — we already can send; kept for UX)
                peer_pub_pem = None  # We don't fetch from server; peer will get session message regardless.
                # In this minimal design, clients don't download keys; we simply send the RSA-encrypted
                # AES key TO the peer via server. The peer's public key is already registered on the server,
                # but the server doesn't expose it (by design). We therefore trust that the peer can decrypt.
                # To show explicit RSA usage, we need a public key locally; easiest UX: read from peer's exported
                # file if present; if not, ask user to copy it over. For this assignment, we'll allow using the PEM
                # file if it exists (created by running the peer client once).
                peer_pub_path = os.path.join("keys", f"{args.peer}_public.pem")
                if not os.path.exists(peer_pub_path):
                    print(f"[{args.name}] ERROR: Missing {peer_pub_path}. Run the receiver once to generate keys.")
                    continue
                with open(peer_pub_path, "r", encoding="utf-8") as f:
                    peer_pub_pem = f.read()
                send_session_key(conn, args.name, args.peer, peer_pub_pem)
            except Exception as e:
                print(f"[{args.name}] ERROR sending session key: {e}")
            continue
        # Normal message
        send_message(conn, args.name, args.peer, line, messages_log)
    try:
        conn.shutdown(socket.SHUT_RDWR)
        conn.close()
    except Exception:
        pass
if __name__ == "__main__":
    main()