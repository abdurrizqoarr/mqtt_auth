# publisher.py
import socket, hashlib, secrets, paho.mqtt.client as mqtt
from paho.mqtt.client import CallbackAPIVersion
from crypto import encrypt_message
import random
import time

AUTH_SERVER = "127.0.0.1"
AUTH_PORT = 5555
BROKER = "localhost"
MQTT_PORT = 1883

CLIENT_ID = "device_01"
SECRET_KEY = b"key_device_01"

def hash_value(value):
    return hashlib.sha256(value).hexdigest()

def get_session_key():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((AUTH_SERVER, AUTH_PORT))

    # 1️⃣ Kirim ID
    s.sendall(CLIENT_ID.encode())

    # 2️⃣ Terima nonce_b
    nonce_b = s.recv(1024)

    # 3️⃣ Kirim hash(nonce_b + key) dan nonce_c
    nonce_c = secrets.token_bytes(16)
    hash_client = hash_value(nonce_b + SECRET_KEY).encode()
    s.sendall(hash_client + nonce_c)

    # 4️⃣ Verifikasi hash server
    hash_server = s.recv(1024).decode()
    if hash_server != hash_value(nonce_c + SECRET_KEY):
        print("❌ Server verification failed.")
        s.close()
        return None

    # 5️⃣ Terima session key
    session_key = s.recv(1024).decode()
    print("🔑 Received session key:", session_key)
    s.close()
    return session_key

def main():
    key = get_session_key()
    if not key:
        print("❌ Authentication failed. Cannot publish.")
        return

    client = mqtt.Client(client_id="publisher_1", callback_api_version=CallbackAPIVersion.VERSION1)
    client.username_pw_set(CLIENT_ID, key)
    client.connect(BROKER, MQTT_PORT)

    while True:
        # Membuat suhu acak antara 20 dan 35 derajat Celsius
        suhu = round(random.uniform(20, 35), 2)
        
        # Membuat pesan dengan nilai suhu acak
        msg = f"Data sensor (session={key[:6]}...): suhu={suhu}°C"
        
        # Enkripsi pesan
        ciphertext = encrypt_message(msg)
        
        # Publish ke topik MQTT
        client.publish("iot/demo", ciphertext)
        
        print(f"Pesan terkirim: {ciphertext}")
        
        # Tunggu sebentar sebelum kirim lagi
        time.sleep(5)

if __name__ == "__main__":
    main()
