
import base64
import json
import secrets

from Crypto.Cipher import AES


def generate_key():
    """Membuat kunci AES-256 secara acak."""
    return secrets.token_bytes(32)


def encrypt_text(plaintext, key):
    """Mengenkripsi teks menggunakan AES-256-GCM."""

    if not plaintext:
        raise ValueError("Teks tidak boleh kosong.")

    if len(key) != 32:
        raise ValueError("Kunci AES-256 harus berukuran 32 byte.")

    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(
        plaintext.encode("utf-8")
    )

    result = {
        "algorithm": "AES-256-GCM",
        "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return json.dumps(result, indent=4)


def decrypt_text(encrypted_data, key):
    """Mendekripsi dan memverifikasi data AES-256-GCM."""

    if len(key) != 32:
        raise ValueError("Kunci AES-256 harus berukuran 32 byte.")

    data = json.loads(encrypted_data)

    if data.get("algorithm") != "AES-256-GCM":
        raise ValueError("Format ciphertext bukan AES-256-GCM.")

    nonce = base64.b64decode(data["nonce"], validate=True)
    tag = base64.b64decode(data["tag"], validate=True)
    ciphertext = base64.b64decode(data["ciphertext"], validate=True)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext.decode("utf-8")
