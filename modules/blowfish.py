import base64
import json
import secrets

from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import pad, unpad


def generate_key():
    """Membuat kunci Blowfish acak sepanjang 32 byte."""
    return secrets.token_bytes(32)


def encrypt_text(plaintext, key):
    """Mengenkripsi teks menggunakan Blowfish-CBC."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    if not 4 <= len(key) <= 56:
        raise ValueError("Kunci Blowfish harus berukuran 4-56 byte.")

    iv = secrets.token_bytes(Blowfish.block_size)

    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)

    ciphertext = cipher.encrypt(
        pad(plaintext.encode("utf-8"), Blowfish.block_size)
    )

    result = {
        "algorithm": "Blowfish-CBC",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return json.dumps(result, indent=4)


def decrypt_text(encrypted_data, key):
    """Mendekripsi ciphertext Blowfish-CBC."""

    if not 4 <= len(key) <= 56:
        raise ValueError("Kunci Blowfish harus berukuran 4-56 byte.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "Blowfish-CBC":
        raise ValueError("Format ciphertext bukan Blowfish-CBC.")

    iv = base64.b64decode(data["iv"], validate=True)
    ciphertext = base64.b64decode(
        data["ciphertext"], validate=True
    )

    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)

    plaintext = unpad(
        cipher.decrypt(ciphertext),
        Blowfish.block_size
    )

    return plaintext.decode("utf-8")
