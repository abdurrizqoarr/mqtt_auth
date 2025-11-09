from cryptography.fernet import Fernet

# Jalankan sekali untuk buat key baru
# key = Fernet.generate_key()
# print(key.decode())

# Simpan key yang sama di publisher dan subscriber
SECRET_KEY = b'77oHb8OxroOxVZ0n0-sVIqdmAVBijvp1p-igpeCIgPM='  # contoh: b'nmD9...'
cipher = Fernet(SECRET_KEY)

def encrypt_message(message: str) -> bytes:
    """Enkripsi string ke ciphertext bytes"""
    return cipher.encrypt(message.encode())

def decrypt_message(token: bytes) -> str:
    """Dekripsi ciphertext bytes ke string"""
    return cipher.decrypt(token).decode()
