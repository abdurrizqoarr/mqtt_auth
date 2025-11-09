# subscriber.py
import socket, hashlib, secrets, paho.mqtt.client as mqtt
from paho.mqtt.client import CallbackAPIVersion
from crypto import decrypt_message

AUTH_SERVER = "127.0.0.1"
AUTH_PORT = 5555
BROKER = "localhost"
MQTT_PORT = 1883

CLIENT_ID = "device_02"
SECRET_KEY = b"key_device_02"

def hash_value(value):
    return hashlib.sha256(value).hexdigest()

def get_session_key():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((AUTH_SERVER, AUTH_PORT))
    s.sendall(CLIENT_ID.encode())

    nonce_b = s.recv(1024)
    nonce_c = secrets.token_bytes(16)
    hash_client = hash_value(nonce_b + SECRET_KEY).encode()
    s.sendall(hash_client + nonce_c)

    hash_server = s.recv(1024).decode()
    if hash_server != hash_value(nonce_c + SECRET_KEY):
        print("❌ Server verification failed.")
        s.close()
        return None

    session_key = s.recv(1024).decode()
    print("🔑 Received session key:", session_key)
    s.close()
    return session_key

def on_message(client, userdata, message):
    try:
        plaintext = decrypt_message(message.payload)
        print(f"[Subscriber] Pesan asli: {plaintext}")
    except Exception as e:
        print(f"[Subscriber] Gagal dekripsi: {e}")

def main():
    key = get_session_key()
    if not key:
        print("❌ Authentication failed.")
        return
    
    client = mqtt.Client(client_id="subscriber_1", callback_api_version=CallbackAPIVersion.VERSION1)
    client.username_pw_set(CLIENT_ID, key)
    client.connect(BROKER, MQTT_PORT)

    client.subscribe("iot/demo")
    client.on_message = on_message
    print("📡 Listening for messages...")
    client.loop_forever()

if __name__ == "__main__":
    main()
