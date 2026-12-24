
import base64
import json
import secrets

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


def generate_key():
    """Membuat kunci DES sepanjang 8 byte."""
    return secrets.token_bytes(8)


def encrypt_text(plaintext, key):
    """Mengenkripsi teks menggunakan DES-CBC."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    if len(key) != 8:
        raise ValueError("Kunci DES harus berukuran 8 byte.")

    iv = secrets.token_bytes(8)

    cipher = DES.new(key, DES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(
        pad(plaintext.encode("utf-8"), DES.block_size)
    )

    result = {
        "algorithm": "DES-CBC",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return json.dumps(result, indent=4)


def decrypt_text(encrypted_data, key):
    """Mendekripsi ciphertext DES-CBC."""

    if len(key) != 8:
        raise ValueError("Kunci DES harus berukuran 8 byte.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "DES-CBC":
        raise ValueError("Format ciphertext bukan DES-CBC.")

    iv = base64.b64decode(data["iv"], validate=True)
    ciphertext = base64.b64decode(
        data["ciphertext"], validate=True
    )

    cipher = DES.new(key, DES.MODE_CBC, iv)

    plaintext = unpad(
        cipher.decrypt(ciphertext),
        DES.block_size
    )

    return plaintext.decode("utf-8")
