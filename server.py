import socket
import threading
from typing import Dict
from common import decode_wire, encode_wire

HOST = "127.0.0.1"
PORT = 5000

# Maps username -> socket
clients: Dict[str, socket.socket] = {}
# Maps username -> public key PEM (str)
public_keys: Dict[str, str] = {}
print_lock = threading.Lock()
def safe_print(*args, **kwargs):
    with print_lock:
        print(*args, **kwargs)
def handle_client(conn: socket.socket, addr):
    user = None
    try:
        with conn.makefile("rb") as f_in, conn.makefile("wb") as f_out:
            while True:
                line = f_in.readline()
                if not line:
                    break
                msg = decode_wire(line)
                mtype = msg.get("type")
                payload = msg.get("payload", {})
                if mtype == "register":
                    user = payload.get("user")
                    pub_pem = payload.get("public_key_pem")
                    if not user or not pub_pem:
                        f_out.write(encode_wire({"type": "error", "payload": {"reason": "invalid register"}}))
                        f_out.flush()
                        continue
                    clients[user] = conn
                    public_keys[user] = pub_pem
                    safe_print(f"[SERVER] Registered user '{user}'.")
                    f_out.write(encode_wire({"type": "info", "payload": {"msg": "registered"}}))
                    f_out.flush()
                elif mtype == "session_key":
                    to_user = payload.get("to")
                    # Log (encrypted only)
                    safe_print(f"[SERVER] (enc) session_key from {payload.get('from')} -> {to_user}: "
                               f"{payload.get('enc_session_key_b64')[:64]}...")
                    if to_user in clients:
                        try:
                            clients[to_user].makefile("wb").write(encode_wire(msg))
                            clients[to_user].makefile("wb").flush()
                        except Exception:
                            # fallback: direct send on socket
                            clients[to_user].sendall(encode_wire(msg))
                    else:
                        safe_print(f"[SERVER] Warning: target '{to_user}' not connected.")
                elif mtype == "message":
                    to_user = payload.get("to")
                    # Server logs ciphertext only (encrypted)
                    safe_print(f"[SERVER] (enc) msg from {payload.get('from')} -> {to_user}: "
                               f"nonce={payload.get('nonce_b64')}, ct={payload.get('ciphertext_b64')[:64]}...")
                    if to_user in clients:
                        try:
                            clients[to_user].makefile("wb").write(encode_wire(msg))
                            clients[to_user].makefile("wb").flush()
                        except Exception:
                            clients[to_user].sendall(encode_wire(msg))
                    else:
                        safe_print(f"[SERVER] Warning: target '{to_user}' not connected.")
                elif mtype == "whohas":
                    # Optional helper: return known public keys list
                    f_out.write(encode_wire({"type": "info", "payload": {"users": list(public_keys.keys())}}))
                    f_out.flush()
                else:
                    f_out.write(encode_wire({"type": "error", "payload": {"reason": "unknown type"}}))
                    f_out.flush()
    except Exception as e:
        safe_print(f"[SERVER] Connection error from {addr}: {e}")
    finally:
        if user:
            clients.pop(user, None)
        conn.close()
        safe_print(f"[SERVER] Disconnected {addr} (user={user})")
def main():
    safe_print(f"[SERVER] Listening on {HOST}:{PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        # Windows does not support SO_REUSEPORT; use REUSEADDR instead
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
if __name__ == "__main__":
    main()