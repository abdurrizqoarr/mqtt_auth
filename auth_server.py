# auth_server.py
import socket, hashlib, secrets, threading

USERS = {
    "device_01": b"key_device_01",
    "device_02": b"key_device_02"
}

def hash_value(value):
    return hashlib.sha256(value).hexdigest()

def handle_client(conn, addr):
    print(f"[+] Connection from {addr}")

    # 1️⃣ Terima ID dari client
    client_id = conn.recv(1024).decode()
    if client_id not in USERS:
        conn.sendall(b"AUTH_FAILED")
        conn.close()
        print("❌ Unknown client:", client_id)
        return

    secret_key = USERS[client_id]

    # 2️⃣ Kirim nonce_b
    nonce_b = secrets.token_bytes(16)
    conn.sendall(nonce_b)

    # 3️⃣ Terima hash(nonce_b + key) dan nonce_c
    data = conn.recv(1024)
    hash_client, nonce_c = data[:64].decode(), data[64:]
    expected_hash = hash_value(nonce_b + secret_key)

    if hash_client != expected_hash:
        conn.sendall(b"AUTH_FAILED")
        conn.close()
        print("❌ Auth failed for", client_id)
        return

    # 4️⃣ Kirim hash(nonce_c + key)
    conn.sendall(hash_value(nonce_c + secret_key).encode())

    # 5️⃣ Kirim session key
    session_key = secrets.token_hex(16).encode()
    conn.sendall(session_key)
    print(f"✅ Auth success for {client_id}, session key:", session_key.decode())

    conn.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 5555))
    server.listen(5)
    print("🔐 Auth Server running on port 5555...")
    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr)).start()

if __name__ == "__main__":
    start_server()
